#!/usr/bin/env python3
# NOTE: live-run status: see "What has and has not been run live" in README.md.
"""ioc-enrich — Enrich an ioc-pusher CSV via Falcon Intel and recommend an action.

The loop-closer for IOC management: read an ioc-pusher-style CSV, enrich each IOC via Falcon
Intelligence (reusing falcon-intel-enrich.py), derive a `suggested_action` from the malicious
confidence, and emit an enriched CSV that ROUND-TRIPS directly into `ioc-pusher.py --input-csv`
(ioc-pusher reads only ioc_type/ioc_value/action/expiration_days and ignores the rest). This
closes the loop: enrich -> decide -> push.

NO write/push actions — this tool only RECOMMENDS. The operator reviews the enriched CSV and runs
ioc-pusher.py. By default `action` is left as the operator's original; `--apply-suggestion`
promotes it (block/detect only) for unattended pipelines (STAGE->PAUSE->SUBMIT posture).

Suggested-action rule:
    high   malicious_confidence -> block
    medium malicious_confidence -> detect
    low / unverified / unknown / no-match -> none  (keep the operator's original action)

Auth: FalconPy directly (Falcon Intelligence READ scopes), via FALCON_RO_*.

Environment variables:
    FALCON_RO_CLIENT_ID / FALCON_RO_CLIENT_SECRET / FALCON_CLOUD   (see falcon-intel-enrich.py)

Enriched CSV columns (fixed order — load-bearing for the ioc-pusher round-trip):
    ioc_type, ioc_value, action, expiration_days,
    malicious_confidence, malware_families, actors, kill_chains, report_count,
    suggested_action, enrich_status, enrich_detail, enriched_at_utc

Usage:
    python ioc-enrich.py --input-csv iocs.csv
    python ioc-enrich.py --input-csv iocs.csv --min-confidence high --apply-suggestion
"""
from __future__ import annotations

import argparse
import csv
import importlib.util
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


from shared.addons.cli import execute
from shared.cli import run_script
from shared.config import getenv_required
from shared.config import load as load_config

LOG = logging.getLogger(__name__)

_STEM = "ioc-enrich"
_REPO = Path(__file__).resolve().parent.parent
_VALID_TYPES = frozenset({"hash", "ip", "domain", "url"})
_DEFAULT_ACTION = "detect"  # mirrors ioc-pusher.py default

# Deterministic, tunable confidence -> recommendation mapping (spec §decision rule).
_CONFIDENCE_TO_ACTION = {
    "high": "block",
    "medium": "detect",
    "low": "none",
    "unverified": "none",
    "": "none",
}

# Confidence ranking for the --min-confidence triage filter.
_CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1, "unverified": 0, "": 0}

# Action ranking for demotion guard: a suggestion must strictly outrank the current action
# to replace it.  "none" suggestions never overwrite; "detect" never demotes "block".
_ACTION_RANK: dict[str, int] = {"block": 2, "detect": 1, "none": 0}

# Enriched-CSV columns in the EXACT order required for the ioc-pusher round-trip.
_OUTPUT_COLS = [
    "ioc_type", "ioc_value", "action", "expiration_days",
    "malicious_confidence", "malware_families", "actors", "kill_chains", "report_count",
    "suggested_action", "enrich_status", "enrich_detail", "enriched_at_utc",
]


# ---------------------------------------------------------------------------
# Reuse M11's enrichment (single source of truth for the Intel logic/assumptions)
# ---------------------------------------------------------------------------

def _load_intel_module():
    script = _REPO / "investigations" / "falcon-intel-enrich.py"
    spec = importlib.util.spec_from_file_location("falcon_intel_enrich", script)
    if not spec or not spec.loader:
        raise ImportError("cannot load falcon-intel-enrich.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_M11 = _load_intel_module()
_enrich_indicator = _M11._enrich_indicator  # tests patch this module-level name


# ---------------------------------------------------------------------------
# Decision rule (pure)
# ---------------------------------------------------------------------------

def _suggested_action(confidence: str) -> str:
    return _CONFIDENCE_TO_ACTION.get(str(confidence or "").strip().lower(), "none")


# ---------------------------------------------------------------------------
# Input
# ---------------------------------------------------------------------------

def _read_iocs(path: str) -> list[dict[str, str]]:
    """Read ioc-pusher-style rows (case-insensitive), preserving action/expiration_days.

    Mirrors ioc-pusher validation: skip rows whose value is empty or whose ioc_type is not in
    {hash,ip,domain,url}. `action` defaults to ioc-pusher's default ("detect") when blank.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"CSV not found: {path}")
    out: list[dict[str, str]] = []
    with p.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        cols = {c.lower(): c for c in (reader.fieldnames or [])}
        if "ioc_type" not in cols or "ioc_value" not in cols:
            raise ValueError(
                f"CSV must have ioc_type + ioc_value. Found: {list(reader.fieldnames or [])}"
            )
        for row in reader:
            ioc_type = str(row.get(cols["ioc_type"], "") or "").strip().lower()
            value = str(row.get(cols["ioc_value"], "") or "").strip()
            if not value or ioc_type not in _VALID_TYPES:
                LOG.warning("Skipping invalid row: type=%s value=%s", ioc_type, value)
                continue
            action = str(row.get(cols.get("action", ""), "") or "").strip().lower() or _DEFAULT_ACTION
            exp = str(row.get(cols.get("expiration_days", ""), "") or "").strip()
            out.append({
                "ioc_type": ioc_type, "ioc_value": value,
                "action": action, "expiration_days": exp,
            })
    return out


# ---------------------------------------------------------------------------
# Enrichment row build (pure given an IntelResultRow)
# ---------------------------------------------------------------------------

def _build_output_row(
    ioc: dict[str, str], intel: Any, apply_suggestion: bool, enriched_at: str,
) -> dict[str, Any]:
    """Combine a preserved input IOC with its IntelResultRow into the enriched output row."""
    confidence = intel.malicious_confidence
    suggested = _suggested_action(confidence)
    action = ioc["action"]
    # --apply-suggestion promotes the action only when the suggestion is STRICTLY higher rank
    # than the current action (block > detect > none).  This prevents demoting "block" to
    # "detect" on medium-confidence hits (demotion guard).
    if apply_suggestion and suggested in _ACTION_RANK:
        if _ACTION_RANK.get(suggested, 0) > _ACTION_RANK.get(action, 0):
            action = suggested
    return {
        "ioc_type": ioc["ioc_type"],
        "ioc_value": ioc["ioc_value"],
        "action": action,
        "expiration_days": ioc["expiration_days"],
        "malicious_confidence": confidence,
        "malware_families": intel.malware_families,
        "actors": intel.actors,
        "kill_chains": intel.kill_chains,
        "report_count": intel.report_count,
        "suggested_action": suggested,
        "enrich_status": intel.status,
        "enrich_detail": intel.detail,
        "enriched_at_utc": enriched_at,
    }


# ---------------------------------------------------------------------------
# Output (fixed-order DictWriter — NOT write_results_csv, which would reorder columns
# and prepend timestamp_utc/status/detail, breaking the ioc-pusher round-trip contract)
# ---------------------------------------------------------------------------

def _write_enriched(rows: list[dict[str, Any]], output_csv: str | None) -> Path:
    if output_csv:
        out_path = Path(output_csv)
    else:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d-%H-%M")
        out_path = Path.cwd() / f"{_STEM}-results-{ts}.csv"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=_OUTPUT_COLS, extrasaction="ignore")
        writer.writeheader()
        for r in rows:
            writer.writerow(r)
    return out_path


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Enrich an ioc-pusher CSV via Falcon Intel and recommend an action.",
    )
    p.add_argument("--input-csv", metavar="PATH", required=True, help="ioc-pusher-style CSV")
    p.add_argument("--output-csv", metavar="PATH", help="Enriched CSV path")
    p.add_argument("--apply-suggestion", action="store_true",
                   help="Overwrite action with suggested_action (block/detect only; default off)")
    p.add_argument("--min-confidence", choices=["high", "medium", "low"],
                   help="Only emit rows at/above this confidence")
    return p.parse_args(argv)


async def run(
    ctx: Any,
    *,
    iocs: list[dict[str, str]],
    apply_suggestion: bool = False,
    min_confidence: str | None = None,
) -> list[dict[str, Any]]:
    """Enrich ``iocs`` (``ioc_type``/``ioc_value``/``action``/``expiration_days`` dicts) via Falcon Intel
    on ``ctx.falcon`` and return the enriched rows (shared by the CLI and the FORGE addon).

    ``min_confidence`` (``high``/``medium``/``low``; falsy = no filter) drops rows below it before
    they are returned. A missing Falcon credential raises MissingCredentialsError (via ctx.client)
    -- never an empty list.
    """
    falcon = ctx.client("falcon")
    enriched_at = datetime.now(timezone.utc).isoformat()
    min_rank = _CONFIDENCE_RANK.get(min_confidence, 0) if min_confidence else 0

    rows: list[dict[str, Any]] = []
    for ioc in iocs:
        intel = await _enrich_indicator(falcon, ioc["ioc_value"], ioc["ioc_type"])
        conf = str(intel.malicious_confidence or "").lower()
        if min_confidence and _CONFIDENCE_RANK.get(conf, 0) < min_rank:
            continue
        rows.append(_build_output_row(ioc, intel, apply_suggestion, enriched_at))
    return rows


async def _run_cli(ctx: Any, **params: Any) -> Any:
    """CLI wrapper over the ctx-built Falcon client (the one the addon uses, so HUNT_NO_VERIFY_SSL and
    the proxy apply). It replays the old FalconClient.create order: credential pair (execute replays
    the SystemExit text), then FALCON_CLOUD (the prebuilt ctx.falcon defaults to us-1)."""
    ctx.client("falcon")
    getenv_required("FALCON_CLOUD")
    return await run(ctx, **params)


def _finish_cli(output_csv: str | None):
    """The CLI's bespoke tail: the fixed-column enriched CSV (NOT write_results_csv, see
    _write_enriched), the summary line, and exit 1 when any enrichment errored."""
    def finish(result: Any) -> int:
        rows: list[dict[str, Any]] = result
        counts = {"high": 0, "medium": 0, "low": 0, "unmatched": 0}
        promoted = errors = 0
        for out_row in rows:
            conf = str(out_row["malicious_confidence"] or "").lower()
            if conf in counts:
                counts[conf] += 1
            elif out_row["enrich_status"] != "ok":
                counts["unmatched"] += 1
            if out_row["suggested_action"] == "block":
                promoted += 1
            if out_row["enrich_status"] == "error":
                errors += 1

        out_path = _write_enriched(rows, output_csv)
        print(
            f"{len(rows)} enriched, {counts['high']} high / {counts['medium']} medium / "
            f"{counts['low']} low / {counts['unmatched']} unmatched; "
            f"{promoted} promoted to block -> {out_path}"
        )
        return 1 if errors else 0
    return finish


async def main(cfg: Any) -> int:
    args = _parse_args()
    iocs = _read_iocs(args.input_csv)
    # credentials come from the environment; a direct main(None) caller never loaded secrets
    # here — resolved outside the try so a load_config() ImportError propagates normally
    # instead of being mislabeled as "falconpy not installed"
    resolved_cfg = cfg if cfg is not None else load_config()
    try:
        return await execute(
            _run_cli,
            tier="ro",
            params={
                "iocs": iocs,
                "apply_suggestion": args.apply_suggestion,
                "min_confidence": args.min_confidence,
            },
            platforms=("falcon",),
            cfg=resolved_cfg,
            finish=_finish_cli(args.output_csv),
        )
    except ImportError:   # falconpy is imported when the ctx builds the Falcon client
        print("falconpy not installed — cannot enrich.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    if "--help" in sys.argv[1:] or "-h" in sys.argv[1:]:
        _parse_args(["--help"])  # argparse prints and exits before run_script loads secrets
    raise SystemExit(run_script(main))
