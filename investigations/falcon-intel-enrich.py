#!/usr/bin/env python3
# NOTE: live-run status: see "What has and has not been run live" in README.md.
"""falcon-intel-enrich — Enrich indicators/actors via CrowdStrike Falcon Intelligence (read-only).

Given indicator value(s) (--value or --input-csv) or actor name(s) (--actor), queries Falcon
Intel and emits IntelResultRow CSV (malicious_confidence, malware_families, associated actors,
kill_chains, report_count), plus an optional markdown adversary profile for --actor.

Read-only (Falcon Intelligence READ scopes); issues NO state-changing calls, so there is no
--dry-run (mirrors risky-user-check.py). The push step remains ioc-pusher.py (FALCON_RW).

Auth: FalconPy directly (owns its OAuth2 lifecycle — NOT routed through shared/auth).

Environment variables:
    FALCON_RO_CLIENT_ID       Required. CrowdStrike read-only OAuth2 client ID
    FALCON_RO_CLIENT_SECRET   Required. CrowdStrike read-only client secret
    FALCON_CLOUD              Required. us-1 | us-2 | eu-1 | us-gov-1 (default us-1)

Scopes to grant on the FALCON_RO API client (read-only; additive):
    Actors (Falcon Intelligence) - Read       (query_actor_entities)
    Indicators (Falcon Intelligence) - Read   (query_indicator_entities)
    Reports (Falcon Intelligence) - Read       (deferred — report-title resolution is a follow-up)

CSV columns (IntelResultRow):
    timestamp_utc, status, detail, ioc_value, ioc_type, malicious_confidence,
    malware_families, actors, kill_chains, report_count, suggested_action

Output:
    falcon-intel-enrich-results-{YYYY-MM-DD-HH-MM}.csv  (or --output-csv PATH)

Usage:
    python falcon-intel-enrich.py --value 1.2.3.4 --type ip
    python falcon-intel-enrich.py --input-csv iocs.csv
    python falcon-intel-enrich.py --actor "FANCY BEAR" --profile-md profile.md
"""
from __future__ import annotations

import argparse
import csv
import logging
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


from shared.addons.cli import ExitMap, OutputSpec, execute
from shared.cli import run_script
from shared.config import getenv_required
from shared.errors import format_api_error, redact_bearer_tokens
from shared.io import atomic_write_text, write_results_csv
from shared.kql import FqlValidationError, escape_fql_literal, validate_fql_literal
from shared.platform.falcon import FalconClient
from shared.result import IntelResultRow

LOG = logging.getLogger(__name__)

_STEM = "falcon-intel-enrich"


# ---------------------------------------------------------------------------
# FQL / flattening helpers (pure — directly unit-tested)
# ---------------------------------------------------------------------------

def _indicator_filter(value: str) -> str:
    """Build the FQL ``indicator:'value'`` filter for an IOC value.

    The IOC value originates from an untrusted CSV; reject FQL metacharacters at the
    boundary (the FQL value-lookup escape grammar is undocumented), then escape as
    defense-in-depth. Raises ``FqlValidationError`` on an unsafe value — callers turn
    that into an error row so one crafted IOC cannot break out of the literal or stop
    the batch.
    """
    return f"indicator:'{escape_fql_literal(validate_fql_literal(value))}'"


def _as_str_list(value: Any) -> list[str]:
    """Normalize an intel list field whose elements may be str or {'value'/'name':...} dicts."""
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for el in value:
        if isinstance(el, str):
            if el:
                out.append(el)
        elif isinstance(el, dict):
            v = el.get("value") or el.get("name") or el.get("slug") or ""
            if v:
                out.append(str(v))
    return out


def _join(value: Any) -> str:
    return "; ".join(_as_str_list(value))


# ---------------------------------------------------------------------------
# Mapping (pure)
# ---------------------------------------------------------------------------

def _map_indicator(resource: dict[str, Any], value: str, ioc_type: str) -> IntelResultRow:
    """Map a Falcon Intel indicator resource to an IntelResultRow."""
    reports = resource.get("reports") or []
    return IntelResultRow.ok(
        ioc_value=str(resource.get("indicator", "") or value),
        ioc_type=ioc_type,
        malicious_confidence=str(resource.get("malicious_confidence", "") or "").lower(),
        malware_families=_join(resource.get("malware_families")),
        actors=_join(resource.get("actors")),
        kill_chains=_join(resource.get("kill_chains")),
        report_count=len(reports) if isinstance(reports, list) else 0,
        suggested_action="",  # Script 1 reports; it does not decide
    )


# ---------------------------------------------------------------------------
# Collection
# ---------------------------------------------------------------------------

def _error_detail(body: dict[str, Any], status_code: int) -> str:
    detail = format_api_error(status_code, body.get("errors"))
    detail = redact_bearer_tokens(detail)
    if status_code == 403:
        detail += " (check Falcon Intelligence READ scopes on the FALCON_RO client)"
    return detail


async def _enrich_indicator(falcon: FalconClient, value: str, ioc_type: str) -> IntelResultRow:
    """Query Falcon Intel for one indicator value -> a single IntelResultRow."""
    try:
        flt = _indicator_filter(value)
    except FqlValidationError as exc:
        return IntelResultRow.error(
            detail=f"unsafe IOC value rejected before query: {exc}",
            ioc_value=value, ioc_type=ioc_type,
        )
    try:
        resources = await falcon.call(
            "Intel", "query_indicator_entities",
            filter=flt, limit=1, include_relations=True,
        )
    except RuntimeError as e:
        return IntelResultRow.error(
            detail=f"query_indicator_entities error: {e}",
            ioc_value=value, ioc_type=ioc_type,
        )
    if not resources:
        return IntelResultRow.skipped(
            detail="no intel match", ioc_value=value, ioc_type=ioc_type,
        )
    return _map_indicator(resources[0], value, ioc_type)


async def _enrich_actor(falcon: FalconClient, name: str) -> list[IntelResultRow]:
    """Query Falcon Intel for actors matching a name (free-text q) -> rows + raw resources."""
    try:
        resources = await falcon.call("Intel", "query_actor_entities", q=name, limit=5)
    except RuntimeError as e:
        return [IntelResultRow.error(
            detail=f"query_actor_entities error: {e}",
            ioc_value=name, ioc_type="actor",
        )]
    if not resources:
        return [IntelResultRow.skipped(detail="no actor match", ioc_value=name, ioc_type="actor")]
    rows: list[IntelResultRow] = []
    for actor in resources:
        rows.append(IntelResultRow.ok(
            ioc_value=str(actor.get("slug", "") or actor.get("name", "") or name),
            ioc_type="actor",
            actors=str(actor.get("name", "") or name),
        ))
    return rows


# ---------------------------------------------------------------------------
# Markdown adversary profile (pure)
# ---------------------------------------------------------------------------

def _render_actor_profile(actor: dict[str, Any]) -> str:
    """Render a markdown adversary profile from a Falcon Intel actor resource.

    Uses CONFIRMED fields (motivations, target_industries, target_countries, created_date,
    last_modified_date). ASSUMPTION fields (origins, activity dates) are best-effort.
    """
    name = str(actor.get("name", "") or "")
    slug = str(actor.get("slug", "") or "")
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    def _values(key: str) -> str:
        return "; ".join(_as_str_list(actor.get(key))) or "—"

    type_name = (actor.get("type") or {}).get("name", "") if isinstance(actor.get("type"), dict) else ""
    sub_name = (actor.get("sub_type") or {}).get("name", "") if isinstance(actor.get("sub_type"), dict) else ""

    lines = [
        f"# Adversary Profile - {name} ({slug})",
        f"_Generated {ts}_",
        "",
        f"- **Type / sub-type:** {type_name or '—'} / {sub_name or '—'}",
        f"- **Motivations:** {_values('motivations')}",
        f"- **Target industries:** {_values('target_industries')}",
        f"- **Target countries:** {_values('target_countries')}",
        f"- **Origins:** {_values('origins')}",  # ASSUMPTION: may be absent
        f"- **Created / last modified:** {actor.get('created_date', '—')} / {actor.get('last_modified_date', '—')}",
        "",
        "## Description",
        str(actor.get("short_description", "") or ""),
        "",
        str(actor.get("description", "") or ""),
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Input / output
# ---------------------------------------------------------------------------

def _read_iocs_csv(path: str) -> list[tuple[str, str]]:
    """Read (ioc_value, ioc_type) pairs from a CSV, case-insensitive columns."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"CSV not found: {path}")
    out: list[tuple[str, str]] = []
    with p.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        cols = {c.lower(): c for c in (reader.fieldnames or [])}
        if "ioc_value" not in cols:
            raise ValueError(f"CSV missing 'ioc_value' column. Found: {list(reader.fieldnames or [])}")
        for row in reader:
            value = str(row.get(cols["ioc_value"], "") or "").strip()
            if not value:
                continue
            ioc_type = str(row.get(cols.get("ioc_type", ""), "") or "").strip().lower()
            out.append((value, ioc_type))
    return out


def _write_rows(rows: Iterable[IntelResultRow], output_csv: str | None) -> Path:
    written = write_results_csv(rows, _STEM)
    if output_csv:
        final = Path(output_csv)
        final.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(written), str(final))
        return final
    return written


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Enrich indicators/actors via CrowdStrike Falcon Intelligence (read-only).",
    )
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--value", help="Single indicator value")
    src.add_argument("--input-csv", metavar="PATH", help="CSV with ioc_value (+ optional ioc_type)")
    src.add_argument("--actor", help="Adversary name(s), comma-separated")
    p.add_argument("--type", choices=["hash", "ip", "domain", "url"],
                   help="Indicator type (required with --value)")
    # NOTE: report_count is already populated from the indicator query's include_relations.
    # A --reports flag to additionally resolve report TITLES (via query_report_entities) is
    # DEFERRED (not a no-op flag): it needs extra API calls + the Reports READ scope and the
    # report-entity shape is unconfirmed. Defer to a credentialed follow-up.
    p.add_argument("--profile-md", metavar="PATH", help="Write a markdown adversary profile (--actor)")
    p.add_argument("--output-csv", metavar="PATH", help="Override output CSV path")
    return p.parse_args(argv)


async def run(
    ctx: Any,
    *,
    value: str | None = None,
    type: str = "",
    input_csv: str | None = None,
    actor: str | None = None,
    profile_md: str | None = None,
) -> list[dict[str, Any]]:
    """Enrich indicators / actors (shared by the CLI and the FORGE addon)."""
    falcon = ctx.client("falcon")

    rows: list[IntelResultRow] = []
    if actor:
        names = [n.strip() for n in actor.split(",") if n.strip()]
        for name in names:
            rows += await _enrich_actor(falcon, name)
        if profile_md and names:
            try:
                resources = await falcon.call("Intel", "query_actor_entities", q=names[0], limit=1)
                if resources:
                    atomic_write_text(Path(profile_md), _render_actor_profile(resources[0]))
                    print(f"Wrote adversary profile -> {profile_md}")
            except RuntimeError as e:
                LOG.warning("Failed to fetch profile for %s: %s", names[0], e)
    else:
        if input_csv:
            pairs = _read_iocs_csv(input_csv)
        else:
            pairs = [(value, type or "")]
        for v, ioc_type in pairs:
            rows.append(await _enrich_indicator(falcon, v, ioc_type))
    return [r.to_dict() for r in rows]


async def _run_cli(ctx: Any, **params: Any) -> list[dict[str, Any]]:
    """CLI wrapper over the ctx-built Falcon client (the one the addon uses, so HUNT_NO_VERIFY_SSL and
    the proxy apply). It replays the old FalconClient.create order: credential pair (execute replays
    the SystemExit text), then FALCON_CLOUD (the prebuilt ctx.falcon defaults to us-1)."""
    ctx.client("falcon")
    getenv_required("FALCON_CLOUD")
    return await run(ctx, **params)


async def main(cfg: Any) -> int:
    args = _parse_args()
    if args.value and not args.type:
        print("--value requires --type {hash,ip,domain,url}.", file=sys.stderr)
        return 2

    return await execute(
        _run_cli,
        tier="ro",
        params={
            "value": args.value,
            "type": args.type or "",
            "input_csv": args.input_csv,
            "actor": args.actor,
            "profile_md": args.profile_md,
        },
        platforms=("falcon",),
        cfg=cfg,
        output=OutputSpec(
            stem=_STEM,
            output_csv=args.output_csv,
            writer=_write_rows,
            announce="Wrote {n} row(s) ({ok} ok, {errors} error) -> {path}",
        ),
        exit_map=ExitMap(),
    )


if __name__ == "__main__":
    raise SystemExit(run_script(main))
