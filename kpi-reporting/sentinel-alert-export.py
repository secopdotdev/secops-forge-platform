#!/usr/bin/env python3
"""sentinel-alert-export — Export Sentinel SecurityAlert / SecurityIncident tables to CSV.

Environment variables:
    SENTINEL_WORKSPACE_ID       Required. Log Analytics workspace GUID
    DEFENDER_TENANT_ID          Required. AAD tenant ID (falls back to AZURE_TENANT_ID)
    SENTINEL_RO_CLIENT_ID       Optional. Read-only app; falls back to DEFENDER_RO_CLIENT_ID / DEFENDER_RW_CLIENT_ID.
    SENTINEL_RO_CLIENT_SECRET   Optional. Falls back to DEFENDER_RO_CLIENT_SECRET / DEFENDER_RW_CLIENT_SECRET.

Usage:
    python sentinel-alert-export.py --table SecurityAlert --hours 24
    python sentinel-alert-export.py --table both --hours 8 --output-csv brief.csv
"""
from __future__ import annotations

import argparse
import asyncio
import logging
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd


from shared.addons.cli import execute
from shared.config import load as load_config, ensure_secrets_loaded
from shared.platform.sentinel import SentinelClient  # noqa: F401 (re-exported for tests)
from shared.sentinel import query_workspace, LA_SCOPE  # noqa: F401 (re-exported for tests)

LOG = logging.getLogger(__name__)

DEFAULT_HOURS      = 24
DEFAULT_OUTPUT_CSV = "sentinel-alerts.csv"

SECURITY_ALERT_KQL = """\
SecurityAlert
| where TimeGenerated > ago({hours}h)
| project TimeGenerated, AlertName, AlertSeverity, Status, SystemAlertId,
          ProviderName, VendorName, Entities, ExtendedProperties
| order by TimeGenerated desc
"""

SECURITY_INCIDENT_KQL = """\
SecurityIncident
| where TimeGenerated > ago({hours}h)
| project TimeGenerated, IncidentName, Title, Severity, Status, IncidentNumber,
          OwnerAssignedTo, AlertsCount, ClassificationComment, Description
| order by TimeGenerated desc
"""


# ---------------------------------------------------------------------------
# DataFrame helpers (export-specific; query_workspace lives in shared.sentinel)
# ---------------------------------------------------------------------------

def results_to_dataframe(rows: list[dict], table_name: str) -> pd.DataFrame:
    df = pd.DataFrame(rows)
    df.insert(0, "table", table_name)
    df.insert(1, "exported_at_utc", datetime.now(timezone.utc).isoformat())
    return df


def append_to_csv(df: pd.DataFrame, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists() and output_path.stat().st_size > 0:
        existing = pd.read_csv(output_path)
        combined_cols = list(dict.fromkeys(existing.columns.tolist() + df.columns.tolist()))
        combined = pd.concat(
            [existing.reindex(columns=combined_cols), df.reindex(columns=combined_cols)],
            ignore_index=True,
        )
        combined.to_csv(output_path, index=False)
    else:
        df.to_csv(output_path, index=False)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Export Sentinel alert/incident tables to CSV.")
    p.add_argument(
        "--table",
        choices=["SecurityAlert", "SecurityIncident", "both"],
        default="both",
    )
    p.add_argument("--hours", type=int, default=DEFAULT_HOURS)
    p.add_argument("--output-csv", default=DEFAULT_OUTPUT_CSV)
    return p.parse_args()


async def run(ctx, *, table: str = "both", hours: int = DEFAULT_HOURS) -> list[tuple[str, list[dict]]]:
    """Query the selected Sentinel table(s) via the ctx-built client (shared by the CLI
    and the sentinel-alert-export addon).

    Returns a list of (table_name, rows) for each queried table that did NOT raise (a
    per-table query failure is logged and that table is omitted -- same tolerance as
    today's per-table try/except). A missing Sentinel credential raises
    MissingCredentialsError (via ctx.client) -- never an empty list.
    """
    sentinel = ctx.client("sentinel")

    tables_to_run: list[tuple[str, str]] = []
    if table in ("SecurityAlert", "both"):
        tables_to_run.append(("SecurityAlert", SECURITY_ALERT_KQL.format(hours=hours)))
    if table in ("SecurityIncident", "both"):
        tables_to_run.append(("SecurityIncident", SECURITY_INCIDENT_KQL.format(hours=hours)))

    results: list[tuple[str, list[dict]]] = []
    for table_name, kql in tables_to_run:
        LOG.info("Querying %s (last %dh)...", table_name, hours)
        try:
            rows = await sentinel.run_kql(kql)
        except Exception as exc:
            LOG.error("  %s query failed: %s", table_name, exc)
            continue
        results.append((table_name, rows))
    return results


async def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)-7s  %(message)s")
    args = _parse_args()
    await ensure_secrets_loaded()
    cfg = load_config()

    output_path = Path(args.output_csv)

    def _finish(results: list[tuple[str, list[dict]]]) -> int:
        for table_name, rows in results:
            try:
                df = results_to_dataframe(rows, table_name)
                append_to_csv(df, output_path)
                LOG.info("  %s: %d rows -> %s", table_name, len(df), output_path)
            except Exception as exc:
                LOG.error("  %s query failed: %s", table_name, exc)
        print(f"Export complete -> {output_path.resolve()}")
        return 0

    return await execute(
        run,
        tier="ro",
        params={"table": args.table, "hours": args.hours},
        platforms=("sentinel",),
        cfg=cfg,
        finish=_finish,
    )


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped.")
        raise SystemExit(0)
