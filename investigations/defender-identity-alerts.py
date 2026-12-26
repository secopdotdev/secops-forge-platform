#!/usr/bin/env python3
# NOTE: live-run status: see "What has and has not been run live" in README.md.
"""defender-identity-alerts — Export Microsoft Defender for Identity (MDI) alerts to CSV.

Pulls MDI alerts via the Microsoft Graph Security `alerts_v2` API
(`serviceSource eq 'microsoftDefenderForIdentity'`), maps each alert to one IdentityResultRow,
and writes a timestamped CSV. MDI has no standalone REST API — it surfaces through Graph.

DEFERRED (spec §2): the `--include-hunting` Identity* Advanced-Hunting enrichment is NOT
implemented here. It is a separate auth + KQL query path against the Defender XDR AH endpoint,
and spec §2 is internally inconsistent about its primary (Defender AH) vs fallback (Sentinel)
routing. The confirmed primary MDI surface is alerts_v2; AH enrichment is deferred to a
follow-up that can resolve the routing. (No no-op flag is exposed — an honest deferral.)

Auth: Microsoft confidential-client via shared/auth. Token audience is the GRAPH default
(https://graph.microsoft.com/.default) — distinct from the MDVM securitycenter audience.

Environment variables:
    DEFENDER_RO_CLIENT_ID       Required. Defender/Graph read-only app registration client ID
    DEFENDER_RO_CLIENT_SECRET   Required. Client secret
    DEFENDER_TENANT_ID          Required (falls back to AZURE_TENANT_ID)

Permission (application, admin consent) on the DEFENDER_RO Graph app:
    SecurityAlert.Read.All      (security/alerts_v2)

CSV columns (IdentityResultRow):
    timestamp_utc, status, detail, upn, source_platform, risk_level, risk_score,
    detection_type, last_seen, entity_id

Output:
    defender-identity-alerts-results-{YYYY-MM-DD-HH-MM}.csv  (or --output-csv PATH)

Usage:
    python defender-identity-alerts.py
    python defender-identity-alerts.py --hours 72 --severity high
    python defender-identity-alerts.py --upn alice@corp.com
    python defender-identity-alerts.py --dry-run
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from shared.addons.cli import ExitMap, OutputSpec, execute
from shared.cli import run_script
from shared.config import load as load_config, getenv_required
from shared.io import write_results_csv
from shared.platform.graph import GraphClient
from shared.result import IdentityResultRow

LOG = logging.getLogger(__name__)

_STEM = "defender-identity-alerts"
_PLATFORM = "defender-identity"
_MDI_SOURCE = "microsoftDefenderForIdentity"


# ---------------------------------------------------------------------------
# Filter construction (pure — directly unit-tested)
# ---------------------------------------------------------------------------

def _escape_odata(value: str) -> str:
    """Escape an OData string literal: single quotes are doubled (injection-safe)."""
    return value.replace("'", "''")


def build_filter(hours: int, severity: str | None, upn: str | None) -> str:
    """Build the alerts_v2 $filter string (MDI source + window [+ severity] [+ UPN evidence])."""
    window = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    parts = [
        f"serviceSource eq '{_MDI_SOURCE}'",
        f"createdDateTime ge {window}",
    ]
    if severity:
        parts.append(f"severity eq '{_escape_odata(severity)}'")
    if upn:
        safe = _escape_odata(upn)
        parts.append(
            "evidence/any(e: e/microsoft.graph.security.userEvidence/userAccount/"
            f"userPrincipalName eq '{safe}')"
        )
    return " and ".join(parts)


# ---------------------------------------------------------------------------
# Alert -> row mapping (pure)
# ---------------------------------------------------------------------------

def _extract_upn(alert: dict[str, Any]) -> str:
    """First userEvidence userPrincipalName, lowercased. `evidence[]` is heterogeneous."""
    for ev in alert.get("evidence") or []:
        if not isinstance(ev, dict):
            continue
        account = ev.get("userAccount") or {}
        upn = str(account.get("userPrincipalName", "") or "")
        if upn:
            return upn.strip().lower()
    return ""


def _map_alert(alert: dict[str, Any]) -> IdentityResultRow:
    detection_type = str(alert.get("title", "") or "") or str(alert.get("category", "") or "")
    last_seen = str(
        alert.get("lastUpdateDateTime", "") or alert.get("createdDateTime", "") or ""
    )
    return IdentityResultRow.ok(
        upn=_extract_upn(alert),
        source_platform=_PLATFORM,
        risk_level=str(alert.get("severity", "") or "").lower(),
        risk_score=None,  # MDI has no numeric score
        detection_type=detection_type,
        last_seen=last_seen,
        entity_id=str(alert.get("id", "") or ""),
    )


# ---------------------------------------------------------------------------
# Collection (async — Graph alerts_v2 with pagination)
# ---------------------------------------------------------------------------

async def collect(
    graph_client: GraphClient,
    odata_filter: str,
) -> list[IdentityResultRow]:
    """Fetch MDI alerts across pages, mapping each to a row.

    On a non-2xx response records ONE error row and stops, rather than raising, so main can
    still write a CSV and exit non-zero.
    """
    rows: list[IdentityResultRow] = []
    params = {"$filter": odata_filter, "$top": "1000"}

    try:
        async for alert in graph_client.paginate("/security/alerts_v2", params=params):
            rows.append(_map_alert(alert))
    except Exception as e:
        detail = f"alerts_v2 error: {str(e)[:200]}"
        rows.append(IdentityResultRow.error(detail=detail, source_platform=_PLATFORM))

    return rows


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def _write_rows(rows: Iterable[IdentityResultRow], output_csv: str | None) -> Path:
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
        description="Export Microsoft Defender for Identity alerts (Graph alerts_v2) to CSV.",
    )
    p.add_argument("--hours", type=int, default=24, help="Look-back window in hours (default 24)")
    p.add_argument("--severity", choices=["low", "medium", "high", "informational"],
                   help="Filter to a single severity")
    p.add_argument("--upn", metavar="UPN", help="Filter to alerts whose evidence names this UPN")
    p.add_argument("--output-csv", metavar="PATH", help="Override output CSV path")
    p.add_argument("--dry-run", action="store_true",
                   help="Build filter + auth, make NO API call")
    return p.parse_args(argv)


async def run(
    ctx: Any,
    *,
    hours: int = 24,
    severity: str | None = "medium",
    upn: str | None = None,
    dry_run: bool = False,
) -> list[dict[str, Any]]:
    """Export MDI alerts (shared by the CLI and the FORGE addon)."""
    odata_filter = build_filter(hours, severity or None, upn or None)

    if dry_run:
        LOG.info("[dry-run] alerts_v2 $filter: %s", odata_filter)
        rows: list[IdentityResultRow] = [
            IdentityResultRow.dry_run(source_platform=_PLATFORM, detail=odata_filter)
        ]
    else:
        LOG.info("Querying MDI alerts_v2 (last %dh)", hours)
        rows = await collect(ctx.client("graph"), odata_filter)
    return [r.to_dict() for r in rows]


async def main(cfg: Any) -> int:
    args = _parse_args()
    return await execute(
        run,
        tier="ro",
        params={
            "hours": args.hours,
            "severity": args.severity,
            "upn": args.upn,
            "dry_run": args.dry_run,
        },
        platforms=("graph",),
        cfg=cfg,
        env={} if args.dry_run else None,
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
