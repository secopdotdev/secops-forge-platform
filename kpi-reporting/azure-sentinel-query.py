#!/usr/bin/env python3
"""azure-sentinel-query — Execute an arbitrary KQL query against Log Analytics.

Designed to chain with utilities/emailer.py:

    python kpi-reporting/azure-sentinel-query.py \\
        --query "Heartbeat | summarize count() by Computer | top 10 by count_" \\
        --output-csv /tmp/heartbeat.csv

    python utilities/emailer.py \\
        --csv /tmp/heartbeat.csv \\
        --to soc@company.com \\
        --subject "Heartbeat Summary"

Environment variables:
    SENTINEL_WORKSPACE_ID       Required. Log Analytics workspace GUID.
    DEFENDER_TENANT_ID          Required. AAD tenant ID (falls back to AZURE_TENANT_ID).
    SENTINEL_RO_CLIENT_ID       Optional. Read-only app; falls back to DEFENDER_RO_CLIENT_ID / DEFENDER_RW_CLIENT_ID.
    SENTINEL_RO_CLIENT_SECRET   Optional. Falls back to DEFENDER_RO_CLIENT_SECRET / DEFENDER_RW_CLIENT_SECRET.

Usage:
    python azure-sentinel-query.py --query "SecurityAlert | take 10"
    python azure-sentinel-query.py --query-file my_hunt.kql --output-csv results.csv
    python azure-sentinel-query.py --query "... | where TimeGenerated > ago({hours}h)" --hours 8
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

LOG = logging.getLogger(__name__)

DEFAULT_OUTPUT_CSV = "sentinel-query-results.csv"


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Execute an arbitrary KQL query against Sentinel / Log Analytics.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    query_src = p.add_mutually_exclusive_group(required=True)
    query_src.add_argument(
        "--query", "-q",
        metavar="KQL",
        help="KQL query string. Use {hours} as a placeholder for --hours substitution.",
    )
    query_src.add_argument(
        "--query-file",
        metavar="PATH",
        type=Path,
        help="Path to a .kql file containing the query. Same {hours} substitution applies.",
    )
    p.add_argument(
        "--hours",
        type=int,
        default=None,
        help="Substitute {hours} in the query with this value.",
    )
    p.add_argument(
        "--workspace-id",
        default=None,
        help="Override SENTINEL_WORKSPACE_ID env var.",
    )
    p.add_argument(
        "--output-csv",
        default=DEFAULT_OUTPUT_CSV,
        help=f"Output CSV path (default: {DEFAULT_OUTPUT_CSV}).",
    )
    p.add_argument(
        "--timeout",
        type=int,
        default=300,
        help="Query timeout in seconds (default: 300).",
    )
    return p.parse_args()


def _resolve_query(args: argparse.Namespace) -> str:
    if args.query_file:
        path = Path(args.query_file)
        if not path.exists():
            LOG.error("Query file not found: %s", path)
            raise SystemExit(1)
        kql = path.read_text(encoding="utf-8").strip()
    else:
        kql = args.query.strip()

    if args.hours is not None:
        kql = kql.replace("{hours}", str(args.hours))

    return kql


def _write_csv(rows: list[dict], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        LOG.warning("Query returned no rows — writing empty CSV with header only.")
        output_path.write_text("exported_at_utc\n", encoding="utf-8")
        return

    exported_at = datetime.now(timezone.utc).isoformat()
    # exported_at_utc first, then the columns of the first row (extras in later rows
    # dropped — same as the previous csv.DictWriter(extrasaction="ignore")).
    columns = ["exported_at_utc"] + [k for k in rows[0] if k != "exported_at_utc"]
    df = pd.DataFrame(rows, columns=columns)
    df["exported_at_utc"] = exported_at
    df.to_csv(output_path, index=False)


async def run(ctx, *, query: str = "", hours: int | None = None, timeout: int | None = None) -> list[dict]:
    """Execute a KQL query against Sentinel / Log Analytics via the ctx-built client
    (shared by the CLI and the azure-sentinel-query / signin-analytics addons).

    A missing Sentinel credential raises MissingCredentialsError (via ctx.client) --
    never an empty list. An empty query string returns [] (addon convenience; the CLI
    always supplies a resolved, non-empty query via _resolve_query). ``hours``, when
    given, substitutes ``{hours}`` in ``query`` (the addons' own substitution); the CLI
    passes ``hours=None`` since _resolve_query already did its own substitution.
    """
    sentinel = ctx.client("sentinel")
    if timeout is not None:
        sentinel._http().timeout = timeout
    if not query:
        return []
    kql = query if hours is None else query.replace("{hours}", str(hours))
    return await sentinel.run_kql(kql)


async def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)-7s  %(message)s")
    args = _parse_args()
    await ensure_secrets_loaded()
    cfg = load_config()

    kql = _resolve_query(args)
    LOG.info("Query:\n%s", kql)

    output_path = Path(args.output_csv)

    def _finish(rows: list[dict]) -> int:
        _write_csv(rows, output_path)
        LOG.info("%d row(s) → %s", len(rows), output_path.resolve())
        print(output_path.resolve())  # machine-readable path for chaining
        return 0

    try:
        return await execute(
            run,
            tier="ro",
            params={"query": kql, "hours": None, "timeout": args.timeout},
            platforms=("sentinel",),
            cfg=cfg,
            finish=_finish,
        )
    except Exception as exc:
        LOG.error("Query failed: %s", exc)
        return 1


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped.")
        raise SystemExit(0)
