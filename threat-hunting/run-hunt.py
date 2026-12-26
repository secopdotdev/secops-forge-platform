#!/usr/bin/env python3
# NOTE: live verification pending credentials — unit-tested against mocks only.
"""run-hunt — Dispatch a threat-hunt workflow module across platforms and write a normalized CSV.

Loads a pure hunt module from `workflows/`, builds the per-platform executors (the only
network-touching code), runs the harness, and writes a single _NORM_COLS-schema CSV + summary.

Read-only (hunts are queries — no --dry-run). Adding a hunt = drop a module in workflows/.

Environment variables (reused; only the platforms you run need theirs):
    Defender AH:  DEFENDER_RO_CLIENT_ID/SECRET, DEFENDER_TENANT_ID, DEFENDER_BASE_URL
    Sentinel:     SENTINEL_WORKSPACE_ID (+ SENTINEL_RO_* -> DEFENDER_RO_* fallback)
    CrowdStrike:  FALCON_RO_CLIENT_ID/SECRET, FALCON_CLOUD

Usage:
    python run-hunt.py --hunt lateral-movement
    python run-hunt.py --hunt c2-beaconing --platforms defender,sentinel --output-csv hits.csv
"""
from __future__ import annotations

import argparse
import csv
import importlib
import logging
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent

from shared.cli import run_script  # noqa: E402
from workflows._harness import _NORM_COLS, PLATFORMS, run_hunt  # noqa: E402

LOG = logging.getLogger(__name__)
_STEM = "run-hunt"

_VALID_CLOUDS: frozenset[str] = frozenset({"us-1", "us-2", "eu-1", "us-gov-1"})


def _validate_falcon_cloud() -> str:
    """Return the validated FALCON_CLOUD value or raise ValueError for untrusted input.

    Prevents SSRF from a tampered environment variable being interpolated into the
    CrowdStrike base URL without validation.
    """
    cloud = os.getenv("FALCON_CLOUD", "us-1")
    if cloud not in _VALID_CLOUDS:
        raise ValueError(
            f"FALCON_CLOUD={cloud!r} is not a valid CrowdStrike cloud region. "
            f"Allowed: {sorted(_VALID_CLOUDS)}"
        )
    return cloud


def _load_hunt(name: str) -> Any:
    """Resolve a hyphenated --hunt value to its underscored module (workflows.<name>).

    Returns Any: a hunt module exposes build_queries/normalize as module-level functions, which
    structurally satisfy the HuntModule protocol at runtime (pyright can't verify a ModuleType).
    """
    return importlib.import_module(f"workflows.{name.replace('-', '_')}")


# ---------------------------------------------------------------------------
# Per-platform executors (the live, network-touching layer — untested-live)
# ---------------------------------------------------------------------------

def _build_executors(cfg: Any) -> dict[str, Any]:
    """Return {platform: async (query) -> rows}.

    Builds one AddonContext (tier="ro") that owns auth/transport for all three
    platforms; the closures just call through to its pre-built clients.
    `_validate_falcon_cloud()` is called lazily inside the `crowdstrike` closure
    (only when that executor actually runs, matching the pre-migration
    behavior): AddonContext.from_env's Falcon resolution path (_ctx_falcon ->
    _falcon_options -> _cloud_base_url) falls back silently to the us-1 base URL
    for an unrecognized FALCON_CLOUD value rather than rejecting it, so this
    script's own SSRF guard must keep doing the rejecting -- but only when
    CrowdStrike is actually in the selected platforms, so a bad FALCON_CLOUD
    value never blocks a defender/sentinel-only run.
    """
    from shared.addons.context import AddonContext

    ctx_holder: dict[str, Any] = {}

    async def _ctx() -> AddonContext:
        if "ctx" not in ctx_holder:
            built = await AddonContext.from_env(
                cfg, tier="ro", platforms=("defender", "sentinel", "falcon")
            )
            if built.defender is not None:
                # AddonContext builds DefenderClient via from_app(cfg, app) (no
                # base= kwarg), which leaves _base at the class default
                # "https://api.security.microsoft.com" and never reads
                # DEFENDER_BASE_URL — unlike DefenderClient.from_env, which does.
                # The old closure here read DEFENDER_BASE_URL with a different
                # default ("https://api-us.security.microsoft.com"); preserve
                # that exact old behavior rather than silently changing it.
                built.defender._base = os.getenv(
                    "DEFENDER_BASE_URL", "https://api-us.security.microsoft.com"
                )
            ctx_holder["ctx"] = built
        return ctx_holder["ctx"]

    async def defender(query: str) -> list[dict[str, Any]]:
        ctx = await _ctx()
        return await ctx.defender.run_hunting_query(query)

    async def sentinel(query: str) -> list[dict[str, Any]]:
        ctx = await _ctx()
        # The old closure never passed a timespan to query_workspace (default
        # None -> no "timespan" key in the request body), relying solely on the
        # ago({hours}h) filter the hunt module already embeds in the KQL itself
        # (workflows/*.py build_queries). SentinelClient.run_kql defaults to
        # timespan="PT24H", which would silently override that embedded window
        # for any --hours value other than 24 — pass timespan=None explicitly
        # to preserve the exact old query-window behavior.
        return await ctx.sentinel.run_kql(query, timespan=None)

    async def crowdstrike(query: str) -> list[dict[str, Any]]:
        _validate_falcon_cloud()
        ctx = await _ctx()
        ql = await ctx.falcon.call_raw("Alerts", "query_alerts_v2", filter=query, limit=9999)
        ids = (ql.get("body") or {}).get("resources") or []
        if not ids:
            return []
        det = await ctx.falcon.call_raw("Alerts", "get_alerts_v2", body={"composite_ids": ids})
        return (det.get("body") or {}).get("resources") or []

    return {"defender": defender, "sentinel": sentinel, "crowdstrike": crowdstrike}


def _write_csv(rows: list[dict[str, Any]], output_csv: str | None) -> Path:
    if output_csv:
        out = Path(output_csv)
    else:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d-%H-%M")
        out = Path.cwd() / f"{_STEM}-results-{ts}.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=out.parent, suffix=".csv.tmp")
    try:
        with os.fdopen(fd, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=_NORM_COLS, extrasaction="ignore")
            w.writeheader()
            for r in rows:
                w.writerow(r)
        os.replace(tmp, out)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return out


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Dispatch a threat-hunt workflow across platforms.")
    p.add_argument("--hunt", required=True, help="Hunt module name (hyphenated, e.g. lateral-movement)")
    p.add_argument("--platforms", default=",".join(PLATFORMS), help="Comma subset of defender,sentinel,crowdstrike")
    p.add_argument("--hours", type=int, default=24, help="Look-back window passed to build_queries")
    p.add_argument("--output-csv", metavar="PATH", help="Override output CSV path")
    return p.parse_args(argv)


async def main(cfg: Any) -> int:
    args = _parse_args()
    try:
        module = _load_hunt(args.hunt)
    except ModuleNotFoundError:
        print(f"Unknown hunt '{args.hunt}'. Add workflows/{args.hunt.replace('-', '_')}.py.",
              file=sys.stderr)
        return 2
    platforms = [p.strip() for p in args.platforms.split(",") if p.strip() in PLATFORMS]
    executors = _build_executors(cfg)
    rows, summary = await run_hunt(module, {"hours": args.hours}, platforms, executors)
    out = _write_csv(rows, args.output_csv)
    print(f"hunt={summary['hunt']} ({summary['mitre']}): {summary['total']} row(s) "
          f"{summary['by_platform']} -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_script(main))
