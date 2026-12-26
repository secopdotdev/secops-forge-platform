#!/usr/bin/env python3
# NOTE: live-run status: see "What has and has not been run live" in README.md.
"""mdca-alerts-export — Export Microsoft Defender for Cloud Apps (MDCA) signals to CSV.

Two read-only sources, selectable via --source:
  alerts     (default) — MDCA alerts via Graph Security alerts_v2
                         (serviceSource eq 'microsoftDefenderForCloudApps').
  activities          — MDCA activity events via the CloudAppEvents Advanced Hunting table
                         (same POST /api/advancedqueries/run pattern as defender-poll-to-csv.py).
  both                — run both and concatenate.

Each signal maps to one CloudAlertResultRow.

CRITICAL: the MDCA serviceSource enum is `microsoftDefenderForCloudApps` — NOT
`microsoftCloudAppSecurity` (the retired v1 value, which silently returns ZERO rows).

Auth: reuses the DEFENDER_RO confidential-client app. The two sources use different token
audiences from the same MSAL app:
  alerts     -> https://graph.microsoft.com/.default        (needs SecurityAlert.Read.All)
  activities -> cfg.defender.scope (api.security.microsoft.com)  (needs AdvancedHunting.Read.All)

Environment variables:
    DEFENDER_RO_CLIENT_ID / DEFENDER_RO_CLIENT_SECRET   Required.
    DEFENDER_TENANT_ID    Required (falls back to AZURE_TENANT_ID).
    DEFENDER_BASE_URL     Optional. Activities AH host (default https://api-us.security.microsoft.com).

Permissions on the DEFENDER_RO Graph app (application, admin consent):
    SecurityAlert.Read.All     (alerts path, shared with defender-identity-alerts.py)
    AdvancedHunting.Read.All   (activities path, also used by defender-poll-to-csv.py)

CSV columns (CloudAlertResultRow):
    timestamp_utc, status, detail, alert_id, source, title, category, severity, alert_status,
    service_source, detection_source, app, account, ip_address, created_utc, classification,
    determination, alert_web_url, incident_id

Output:
    mdca-alerts-export-results-{YYYY-MM-DD-HH-MM}.csv  (or --output-csv PATH)

Usage:
    python mdca-alerts-export.py
    python mdca-alerts-export.py --source both --hours 72 --severity high --severity medium
    python mdca-alerts-export.py --source activities --limit 2000
"""
from __future__ import annotations

import argparse
import logging
import os
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from shared.addons.cli import ExitMap, OutputSpec, execute
from shared.cli import run_script
from shared.config import AppConfig
from shared.io import write_results_csv
from shared.platform.defender import DefenderClient
from shared.platform.graph import GraphClient
from shared.result import CloudAlertResultRow

LOG = logging.getLogger(__name__)

_STEM = "mdca-alerts-export"
# The CORRECTED serviceSource enum — microsoftCloudAppSecurity is the retired v1 value and
# silently returns zero rows on alerts_v2.
_MDCA_SOURCE = "microsoftDefenderForCloudApps"


# ---------------------------------------------------------------------------
# Filter / query construction (pure)
# ---------------------------------------------------------------------------

def _alerts_filter(hours: int) -> str:
    window = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"serviceSource eq '{_MDCA_SOURCE}' and createdDateTime ge {window}"


def _activities_query(hours: int, limit: int) -> str:
    return (
        f"CloudAppEvents | where Timestamp > ago({hours}h) "
        f"| order by Timestamp desc | limit {limit}"
    )


# ---------------------------------------------------------------------------
# Mapping (pure)
# ---------------------------------------------------------------------------

def _map_alert(alert: dict[str, Any]) -> CloudAlertResultRow:
    categories = alert.get("categories") or []
    category = ""
    if isinstance(categories, list) and categories:
        category = str(categories[0] or "")
    if not category:
        category = str(alert.get("category", "") or "")  # deprecated scalar fallback
    account = str(alert.get("assignedTo", "") or "") or str(alert.get("actorDisplayName", "") or "")
    return CloudAlertResultRow.ok(
        alert_id=str(alert.get("id", "") or ""),
        source="alert",
        title=str(alert.get("title", "") or ""),
        category=category,
        severity=str(alert.get("severity", "") or "").lower(),
        alert_status=str(alert.get("status", "") or ""),
        service_source=str(alert.get("serviceSource", "") or ""),
        detection_source=str(alert.get("detectionSource", "") or ""),
        account=account,
        created_utc=str(alert.get("createdDateTime", "") or ""),
        classification=str(alert.get("classification", "") or ""),
        determination=str(alert.get("determination", "") or ""),
        alert_web_url=str(alert.get("alertWebUrl", "") or ""),
        incident_id=str(alert.get("incidentId", "") or ""),
    )


def _map_activity(ev: dict[str, Any]) -> CloudAlertResultRow:
    title = str(ev.get("ActionType", "") or "") or str(ev.get("ActivityType", "") or "")
    return CloudAlertResultRow.ok(
        source="activity",
        title=title,
        app=str(ev.get("Application", "") or ""),
        account=str(ev.get("AccountDisplayName", "") or ""),
        ip_address=str(ev.get("IPAddress", "") or ""),
        created_utc=str(ev.get("Timestamp", "") or ""),
    )


def _passes_filters(row: CloudAlertResultRow, severities: set[str], statuses: set[str]) -> bool:
    if severities and row.severity not in severities:
        return False
    if statuses and row.alert_status not in statuses:
        return False
    return True


# ---------------------------------------------------------------------------
# Collection (async)
# ---------------------------------------------------------------------------

async def _collect_alerts(
    graph_client: GraphClient, hours: int,
    severities: set[str], statuses: set[str],
) -> list[CloudAlertResultRow]:
    """Page MDCA alerts via alerts_v2; apply client-side severity/status filters."""
    rows: list[CloudAlertResultRow] = []
    try:
        async for alert in graph_client.list_alerts(_alerts_filter(hours)):
            row = _map_alert(alert)
            if _passes_filters(row, severities, statuses):
                rows.append(row)
    except Exception as ex:
        rows.append(CloudAlertResultRow.error(
            source="alert", detail=f"alerts_v2 error: {str(ex)[:200]}",
        ))
        return rows
    # Sort newest-first client-side. We omit $orderby (some tenants 400 on it) and rely on
    # ISO-8601 createdDateTime being lexically sortable; empty timestamps sort last.
    rows.sort(key=lambda r: r.created_utc, reverse=True)
    return rows


async def _collect_activities(
    defender_client: DefenderClient, hours: int, limit: int,
) -> list[CloudAlertResultRow]:
    """Run the CloudAppEvents AH query (defender-poll-to-csv pattern). Empty is not an error."""
    try:
        results = await defender_client.run_hunting_query(_activities_query(hours, limit))
    except Exception as ex:
        return [CloudAlertResultRow.error(
            source="activity", detail=f"CloudAppEvents AH error: {str(ex)[:200]}",
        )]
    if not results:
        LOG.info("0 activity rows (verify the Cloud Apps connector is enabled in Defender XDR).")
    return [_map_activity(ev) for ev in results]


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def _write_rows(rows: Iterable[CloudAlertResultRow], output_csv: str | None) -> Path:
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
        description="Export Defender for Cloud Apps alerts/activities to CSV (read-only).",
    )
    p.add_argument("--source", choices=["alerts", "activities", "both"], default="alerts")
    p.add_argument("--hours", type=int, default=24, help="Look-back window (default 24)")
    p.add_argument("--severity", action="append", choices=["informational", "low", "medium", "high"],
                   help="Client-side alert severity filter (repeatable)")
    p.add_argument("--status", action="append", choices=["new", "inProgress", "resolved"],
                   help="Client-side alert status filter (repeatable)")
    p.add_argument("--limit", type=int, default=5000, help="Activities AH row cap (default 5000)")
    p.add_argument("--output-csv", metavar="PATH", help="Override output CSV path")
    return p.parse_args(argv)


def _activities_client(ctx: Any) -> tuple[Any, bool]:
    """The Defender client for the activities query, and whether this call built (and must close) it.

    DefenderClient.from_env honoured DEFENDER_BASE_URL / DEFENDER_VULN_SCOPE; the ctx-built client
    carries neither, so when either is set a copy on the same MSAL app is built with them (note 7).
    With neither set the prebuilt ``ctx.defender`` is used as is.
    """
    base_client = ctx.client("defender")
    scope = os.environ.get("DEFENDER_VULN_SCOPE")
    base = os.environ.get("DEFENDER_BASE_URL")
    if scope is None and base is None:
        return base_client, False
    return DefenderClient.from_app(ctx.cfg, base_client.app, scope=scope, base=base), True


async def run(
    ctx: Any,
    *,
    source: str = "alerts",
    hours: int = 24,
    limit: int = 5000,
    severities: set[str] | None = None,
    statuses: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Export MDCA alerts and/or activities (shared by the CLI and the FORGE addon).

    The alerts leg runs on ``ctx.graph``, the activities leg on ``ctx.defender``; a missing client
    raises MissingCredentialsError (via ctx.client) -- never an empty list. Severity/status filters
    are client-side and CLI-supplied (the addon passes none).
    """
    severities = severities or set()
    statuses = statuses or set()
    rows: list[CloudAlertResultRow] = []
    if source in ("alerts", "both"):
        graph_client = ctx.client("graph")
        LOG.info("Querying MDCA alerts_v2 (last %dh)", hours)
        rows += await _collect_alerts(graph_client, hours, severities, statuses)
    if source in ("activities", "both"):
        defender_client, owned = _activities_client(ctx)
        try:
            LOG.info("Querying MDCA CloudAppEvents (last %dh)", hours)
            rows += await _collect_activities(defender_client, hours, limit)
        finally:
            if owned:
                await defender_client.aclose()
    return [r.to_dict() for r in rows]


async def main(cfg: AppConfig) -> int:
    args = _parse_args()
    return await execute(
        run,
        tier="ro",
        params={
            "source": args.source,
            "hours": args.hours,
            "limit": args.limit,
            "severities": set(args.severity or []),
            "statuses": set(args.status or []),
        },
        platforms=("defender", "graph"),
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
