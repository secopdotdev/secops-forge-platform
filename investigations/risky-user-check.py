#!/usr/bin/env python3
"""risky-user-check — Pull Entra Identity Protection risk state and Sentinel sign-in anomalies.

Environment variables:
    DEFENDER_RO_CLIENT_ID       Optional. Read-only app; falls back to DEFENDER_RW_CLIENT_ID.
    DEFENDER_RO_CLIENT_SECRET   Optional. Falls back to DEFENDER_RW_CLIENT_SECRET.
    DEFENDER_TENANT_ID          Required. AAD tenant ID (falls back to AZURE_TENANT_ID)
    SENTINEL_WORKSPACE_ID       Optional. Enables Sentinel sign-in anomaly lookup (--include-sentinel)
    SENTINEL_RO_CLIENT_ID       Optional. Sentinel read-only app; falls back to DEFENDER_RO / DEFENDER_RW.
    SENTINEL_RO_CLIENT_SECRET   Optional. Falls back to DEFENDER_RO_CLIENT_SECRET / DEFENDER_RW_CLIENT_SECRET.

Permissions needed on DEFENDER_RO app registration:
    IdentityRiskyUser.Read.All    Query risky users from Identity Protection

CSV input columns (--input-csv):
    upn    User principal name (e.g. user@domain.com)

Usage:
    python risky-user-check.py --upns alice@corp.com,bob@corp.com
    python risky-user-check.py --all-risky --include-sentinel
    python risky-user-check.py --input-csv suspects.csv --output-csv risky.csv
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from shared.addons.cli import execute
from shared.config import load as load_config, getenv_required, ensure_secrets_loaded
from shared.errors import HTTPStatusError, RequestError
from shared.io import load_csv_column, write_results_csv
from shared.platform.graph import GraphClient  # type-hint only: ctx.graph builds the instance
from shared.platform.sentinel import SentinelClient  # type-hint only: ctx.sentinel builds the instance

LOG = logging.getLogger(__name__)

GRAPH_BASE  = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
_STEM       = "risky-user-check"

_SIGNIN_ANOMALY_KQL = """\
SigninLogs
| where UserPrincipalName =~ '{upn}'
| where RiskLevelDuringSignIn in ('high', 'medium', 'low')
| project TimeGenerated, UserPrincipalName, RiskLevelDuringSignIn, RiskDetail,
          AppDisplayName, IPAddress, Location, ResultType
| order by TimeGenerated desc
| take 20
"""




# ---------------------------------------------------------------------------
# Sentinel sign-in anomalies
# ---------------------------------------------------------------------------

async def get_sentinel_signin_anomalies(sentinel: "SentinelClient", upn: str) -> int:
    """Return count of risky sign-in events in Sentinel for a UPN.

    ``timespan=None`` preserves the old unbounded query exactly (the old code
    never sent a ``timespan`` at all, and ``_SIGNIN_ANOMALY_KQL`` has no
    ``ago()``/time-window filter of its own) -- same precedent as
    threat-hunting/run-hunt.py's Sentinel leg.
    """
    kql = _SIGNIN_ANOMALY_KQL.format(upn=upn.replace("'", "\\'"))
    rows = await sentinel.run_kql(kql, timespan=None)
    return len(rows)


# ---------------------------------------------------------------------------
# Core logic (also called by in-process AddonSpec wrapper)
# ---------------------------------------------------------------------------

async def check_risky_users(
    graph: GraphClient,
    upns: list[str],
    *,
    all_risky: bool = False,
    sentinel: "SentinelClient | None" = None,
    include_sentinel: bool = False,
    cfg=None,
) -> list[dict]:
    """Fetch Identity Protection risk state (and optionally Sentinel sign-in anomalies).

    Parameters
    ----------
    graph:
        A GraphClient instance (with IdentityRiskyUser.Read.All consent).
    upns:
        List of user principal names to check.  Ignored when all_risky=True.
    all_risky:
        When True, pull all medium+ risk users instead of querying by UPN.
    sentinel:
        A SentinelClient instance (already owns its own app + workspace_id).  Required
        when include_sentinel=True; if None and include_sentinel=True the flag is
        silently ignored.
    include_sentinel:
        When True, augment each row with a Sentinel sign-in anomaly count.
    cfg:
        AppConfig.  If None, load_config() is called lazily.
    """
    if cfg is None:
        cfg = load_config()

    rows: list[dict] = []
    timestamp = datetime.now(timezone.utc).isoformat()

    use_sentinel = include_sentinel and sentinel is not None

    # graph is already a GraphClient instance (either from addon context or pre-built)
    # The caller owns its lifecycle; we do not close it here.
    if all_risky:
        risky_records = [u async for u in graph.list_risky_users(min_risk="medium")]
        LOG.info("Found %d risky users.", len(risky_records))
    else:
        risky_records = []
        for upn in upns:
            resp = await graph.get(
                "/identityProtection/riskyUsers",
                params={
                    "$filter": f"userPrincipalName eq '{upn.replace(chr(39), chr(39)*2)}'",
                    "$select": "id,userPrincipalName,riskLevel,riskState,riskLastUpdatedDateTime",
                },
            )
            resp.raise_for_status()
            value = resp.json().get("value", [])
            if value:
                risky_records.append(value[0])
            else:
                risky_records.append({
                    "userPrincipalName": upn, "riskLevel": "none",
                    "riskState": "notRisky", "riskLastUpdatedDateTime": None,
                })

    for rec in risky_records:
        upn_val = rec.get("userPrincipalName", "")
        user_id_val = rec.get("id", "")
        if not upn_val and not user_id_val:
            LOG.warning("risky user record without upn or id skipped: %s", rec)
            continue
        anomaly_count = 0
        if use_sentinel and upn_val:
            try:
                anomaly_count = await get_sentinel_signin_anomalies(sentinel, upn_val)
            except (HTTPStatusError, RequestError) as exc:
                LOG.warning("Sentinel query failed for %s: %s", upn_val, exc)

        rows.append({
            "upn":                  upn_val,
            "user_id":              rec.get("id", ""),
            "risk_level":           rec.get("riskLevel", ""),
            "risk_state":           rec.get("riskState", ""),
            "risk_last_updated":    rec.get("riskLastUpdatedDateTime", ""),
            "sentinel_anomalies":   anomaly_count,
            "timestamp_utc":        timestamp,
        })

    return rows


# ---------------------------------------------------------------------------
# run(ctx, **params) — shared addon/CLI entry point
# ---------------------------------------------------------------------------

async def run(
    ctx,
    *,
    upns: str = "",
    all_risky: bool = False,
    include_sentinel: bool = False,
) -> list[dict]:
    """Run the risky-user check inside an already-authenticated AddonContext.

    ``ctx.graph`` is accessed directly (not ``ctx.client("graph")``) to preserve the
    existing offline/no-creds behaviour: when ``ctx.graph`` is None this returns []
    rather than raising MissingCredentialsError -- unchanged from before the migration.
    """
    if ctx.graph is None:
        return []

    upn_list = [u.strip() for u in upns.split(",") if u.strip()]

    cfg = load_config()

    return await check_risky_users(
        ctx.graph,
        upn_list,
        all_risky=all_risky,
        sentinel=ctx.sentinel,
        include_sentinel=include_sentinel,
        cfg=cfg,
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Check Entra Identity Protection risk state for users.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--upns", help="Comma-separated UPNs")
    src.add_argument("--input-csv", metavar="PATH", help="CSV with upn column")
    src.add_argument("--all-risky", action="store_true", help="Pull all medium+ risk users")
    p.add_argument("--include-sentinel", action="store_true",
                   help="Also query Sentinel SigninLogs for anomalies (requires SENTINEL_WORKSPACE_ID)")
    p.add_argument("--output-csv", metavar="PATH")
    return p.parse_args()


async def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)-7s  %(message)s")
    args = _parse_args()
    await ensure_secrets_loaded()
    cfg = load_config()

    getenv_required("DEFENDER_TENANT_ID", "AZURE_TENANT_ID")

    sentinel_workspace = os.getenv("SENTINEL_WORKSPACE_ID", "")
    if args.include_sentinel and not sentinel_workspace:
        print("Warning: --include-sentinel requires SENTINEL_WORKSPACE_ID; skipping Sentinel.", file=sys.stderr)
        args.include_sentinel = False

    upns_param = args.upns or ""
    if not args.all_risky and not args.upns:
        upn_list = load_csv_column(args.input_csv, "upn")
        upns_param = ",".join(upn_list)

    def _finish(rows: list[dict]) -> int:
        out_path = write_results_csv(
            rows, _STEM,
            output_path=Path(args.output_csv) if args.output_csv else None,
        )
        print(f"Results written to {out_path}")

        high_risk = sum(1 for r in rows if r["risk_level"] in ("high", "medium"))
        print(f"Checked {len(rows)} user(s)  |  High/medium risk: {high_risk}")
        return 0

    return await execute(
        run,
        tier="ro",
        params={
            "upns": upns_param,
            "all_risky": args.all_risky,
            "include_sentinel": args.include_sentinel,
        },
        platforms=("graph", "sentinel"),
        cfg=cfg,
        finish=_finish,
    )


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped.")
        raise SystemExit(0)
