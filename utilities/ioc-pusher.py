#!/usr/bin/env python3
"""ioc-pusher — Push IOC indicators to CrowdStrike Custom IOC API and Defender Indicators API.

Environment variables:
    FALCON_RW_CLIENT_ID         Required. CrowdStrike write-scope client ID
    FALCON_RW_CLIENT_SECRET     Required. CrowdStrike write-scope client secret
    FALCON_CLOUD                Required. us-1 | us-2 | eu-1 | us-gov-1
    DEFENDER_RW_CLIENT_ID       Required. Defender write-scope app registration
    DEFENDER_RW_CLIENT_SECRET   Required.
    DEFENDER_TENANT_ID          Required.

Permissions needed on DEFENDER_RW app registration:
    Ti.ReadWrite.All    Add this to the existing Machine.Isolate app.
                        This is separate from Alert.ReadWrite.All — both may be needed.

CSV input columns (--input-csv):
    ioc_type          hash | ip | domain | url
    ioc_value         SHA-256, MD5, IPv4, domain, or URL
    action            Optional. detect | block (overrides --action for this row)
    expiration_days   Optional. Integer (overrides --expiration-days for this row)

Usage:
    python ioc-pusher.py --value abc123def456... --type hash --action block
    python ioc-pusher.py --input-csv iocs.csv --platforms crowdstrike,defender
    python ioc-pusher.py --input-csv iocs.csv --action detect --expiration-days 30 --dry-run
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import pandas as pd

from shared.addons.cli import execute
from shared.config import load as load_config, ensure_secrets_loaded
from shared.errors import MissingCredentialsError, RequestError
from shared.platform.falcon import FalconClient, IOC
from shared.platform.defender import DefenderClient
from shared.secrets import unlock_rw

LOG = logging.getLogger(__name__)

_STEM = "ioc-pusher"

# Type mapping: our canonical names → platform-specific names
_DEFENDER_TYPE_MAP = {
    "hash":   "FileSha256",
    "ip":     "IpAddress",
    "domain": "DomainName",
    "url":    "Url",
}
_CS_TYPE_MAP = {
    "hash":   "sha256",
    "ip":     "ipv4",
    "domain": "domain",
    "url":    "url",
}
_VALID_TYPES = frozenset(_DEFENDER_TYPE_MAP)


# ---------------------------------------------------------------------------
# CSV helpers
# ---------------------------------------------------------------------------

def _load_iocs_from_csv(path: str, default_action: str, default_expiration_days: int) -> list[dict]:
    """Load IOCs from CSV; validate and normalise column values."""
    df = pd.read_csv(path)
    col_lower = {c.lower(): c for c in df.columns}

    required = ("ioc_type", "ioc_value")
    for col in required:
        if col not in col_lower:
            raise SystemExit(f"CSV missing required column '{col}' (found: {list(df.columns)})")

    type_col  = col_lower["ioc_type"]
    value_col = col_lower["ioc_value"]
    action_col = col_lower.get("action")
    exp_col    = col_lower.get("expiration_days")

    iocs: list[dict] = []
    for _, row in df.iterrows():
        ioc_type = str(row[type_col]).strip().lower()
        ioc_val  = str(row[value_col]).strip()
        # A truly blank cell becomes NaN -> str(nan)=='nan' (truthy), which would
        # bypass the `not ioc_val` guard and push a junk "nan" indicator to live
        # CrowdStrike + Defender. Skip NaN values (and NaN types) explicitly.
        if pd.isna(row[value_col]) or not ioc_val or ioc_type not in _VALID_TYPES:  # type: ignore[reportGeneralTypeIssues]
            LOG.warning("Skipping invalid row: type=%s value=%s", ioc_type, ioc_val)
            continue
        action = str(row[action_col]).strip().lower() if action_col and pd.notna(row[action_col]) else default_action  # type: ignore[reportGeneralTypeIssues]
        exp    = int(row[exp_col]) if exp_col and pd.notna(row[exp_col]) else default_expiration_days  # type: ignore[reportArgumentType, reportGeneralTypeIssues]
        iocs.append({"type": ioc_type, "value": ioc_val, "action": action, "expiration_days": exp})
    return iocs


def _write_results(rows: list[dict]) -> Path:
    if not rows:
        print("No results to write.", file=sys.stderr)
        return Path(f"{_STEM}-results-empty.csv")
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d-%H-%M")
    path = Path(f"{_STEM}-results-{ts}.csv")
    pd.DataFrame(rows).to_csv(path, index=False)
    print(f"Results written to {path}")
    return path


# ---------------------------------------------------------------------------
# CrowdStrike IOC push (synchronous FalconPy)
# ---------------------------------------------------------------------------

async def _push_to_crowdstrike_sync(
    falcon: "FalconClient | None",
    iocs: list[dict],
    dry_run: bool,
) -> list[dict]:
    """Push IOCs to CrowdStrike's Custom IOC API.

    `falcon` is an already-built write-scope FalconClient (ctx.client("falcon",
    write=True)) -- this function never builds its own client. `falcon=None` is
    fine for the dry_run branch, which returns before touching it."""
    ts = datetime.now(timezone.utc).isoformat()

    # PAUSE: dry-run needs no credentials -- return before touching falcon at all.
    if dry_run:
        return [{"ioc_value": ioc["value"], "platform": "crowdstrike",
                 "action": ioc["action"], "status": "dry-run", "detail": "", "timestamp_utc": ts}
                for ioc in iocs]

    rows: list[dict] = []

    for ioc in iocs:
        exp_ts = (datetime.now(timezone.utc) + timedelta(days=ioc["expiration_days"])).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        indicator_body = {
            "indicators": [{
                "type":        _CS_TYPE_MAP[ioc["type"]],
                "value":       ioc["value"],
                "action":      ioc["action"],
                "platforms":   ["windows", "mac", "linux"],
                "severity":    "HIGH",
                "description": f"ioc-pusher {ts}",
                "expiration":  exp_ts,
            }]
        }
        try:
            await falcon.call(IOC, "indicator_create_v1", body=indicator_body)
            rows.append({
                "ioc_value": ioc["value"], "platform": "crowdstrike",
                "action": ioc["action"],
                "status": "ok", "detail": "",
                "timestamp_utc": ts,
            })
        except RuntimeError as exc:
            # FalconClient.call() raises RuntimeError on non-2xx
            rows.append({
                "ioc_value": ioc["value"], "platform": "crowdstrike",
                "action": ioc["action"],
                "status": "error", "detail": str(exc)[:200],
                "timestamp_utc": ts,
            })
    return rows


# ---------------------------------------------------------------------------
# Defender IOC push (async httpx)
# ---------------------------------------------------------------------------

async def _push_to_defender(
    client: DefenderClient,
    iocs: list[dict],
    dry_run: bool,
) -> list[dict]:
    rows: list[dict] = []
    ts = datetime.now(timezone.utc).isoformat()

    for ioc in iocs:
        if dry_run:
            rows.append({"ioc_value": ioc["value"], "platform": "defender",
                         "action": ioc["action"], "status": "dry-run", "detail": "", "timestamp_utc": ts})
            continue
        exp_ts = (datetime.now(timezone.utc) + timedelta(days=ioc["expiration_days"])).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        payload = {
            "indicatorValue":      ioc["value"],
            "indicatorType":       _DEFENDER_TYPE_MAP[ioc["type"]],
            "action":              ioc["action"].capitalize(),  # "Detect" or "Block"
            "title":               f"ioc-pusher: {ioc['value'][:60]}",
            "description":         f"Pushed by ioc-pusher at {ts}",
            "expirationTime":      exp_ts,
            "severity":            "High",
            "recommendedActions":  "Investigate",
        }
        try:
            resp = await client.post("/api/indicators", json=payload)
            ok = resp.status_code in (200, 201)
            rows.append({
                "ioc_value": ioc["value"], "platform": "defender",
                "action": ioc["action"],
                "status": "ok" if ok else "error",
                "detail": resp.text[:200] if not ok else "",
                "timestamp_utc": ts,
            })
        except RequestError as exc:
            rows.append({"ioc_value": ioc["value"], "platform": "defender",
                         "action": ioc["action"], "status": "error", "detail": str(exc), "timestamp_utc": ts})
    return rows


# ---------------------------------------------------------------------------
# AddonContext-shaped core (shared by the CLI's live branch and the addon)
# ---------------------------------------------------------------------------

async def run(
    ctx,
    *,
    iocs: "list[dict] | None" = None,
    platforms: str = "crowdstrike,defender",
    dry_run: bool = False,
) -> list[dict]:
    """Push already-parsed IOC dicts to CrowdStrike and/or Defender (shared by
    main()'s execute() call and the ioc-pusher addon's run()). dry_run=True
    returns preview rows with zero credential/API calls -- main() itself never
    reaches this branch (its own dry-run early-return in main() never calls
    execute()/run() at all), but the addon's STAGE call does. dry_run=False
    unlocks RW (a no-op if the caller already unlocked it, e.g. the FORGE
    server before SUBMIT) and builds each write-scope client via
    ctx.client(name, write=True) -- strict RW-only, never an RO fallback
    (Ti.ReadWrite.All / IOC write are write-scope grants).

    Each requested platform's client build is isolated: a missing RW credential
    pair for one platform does not prevent another requested platform (already
    pushed, or not yet attempted) from running -- mirrors
    ioc_pusher_addon.py's _try_client() isolation, so a partial-credential
    environment degrades per-platform instead of aborting the whole run and
    losing the results of a platform that already pushed. If EVERY requested
    platform is missing credentials, the (last) MissingCredentialsError is
    re-raised rather than swallowed into error rows -- execute() turns that
    into the same fail-closed SystemExit a single missing platform always
    produced (gap-014's test_main_defender_ro_only_creds_fail_closed)."""
    iocs = iocs or []
    platform_set = {p.strip().lower() for p in platforms.split(",")}
    if not dry_run:
        await ctx.ensure_rw()

    def _error_rows(platform: str, exc: Exception) -> list[dict]:
        ts = datetime.now(timezone.utc).isoformat()
        return [{"ioc_value": ioc["value"], "platform": platform, "action": ioc["action"],
                  "status": "error", "detail": str(exc)[:200], "timestamp_utc": ts}
                for ioc in iocs]

    all_rows: list[dict] = []
    missing: dict[str, MissingCredentialsError] = {}

    if "crowdstrike" in platform_set:
        try:
            falcon = None if dry_run else ctx.client("falcon", write=True)
        except MissingCredentialsError as exc:
            missing["crowdstrike"] = exc
        else:
            all_rows.extend(await _push_to_crowdstrike_sync(falcon, iocs, dry_run))
    if "defender" in platform_set:
        try:
            defender = None if dry_run else ctx.client("defender", write=True)
        except MissingCredentialsError as exc:
            missing["defender"] = exc
        else:
            all_rows.extend(await _push_to_defender(defender, iocs, dry_run))

    if len(missing) == len(platform_set) and missing:
        raise next(iter(missing.values()))
    for platform, exc in missing.items():
        all_rows.extend(_error_rows(platform, exc))
    return all_rows


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Push IOC indicators to CrowdStrike and/or Defender.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--value", help="Single IOC value")
    src.add_argument("--input-csv", metavar="PATH", help="CSV with ioc_type and ioc_value columns")
    p.add_argument("--type", choices=list(_VALID_TYPES), help="IOC type (required with --value)")
    p.add_argument(
        "--platforms",
        default="crowdstrike,defender",
        help="Comma-separated list of platforms to push to (default: crowdstrike,defender)",
    )
    p.add_argument("--action", choices=["detect", "block"], default="detect")
    p.add_argument("--expiration-days", type=int, default=30)
    p.add_argument("--title", help="Human-readable label (Defender only)")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--output-csv", metavar="PATH")
    return p.parse_args()


async def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)-7s  %(message)s")
    args = _parse_args()

    platforms = {p.strip().lower() for p in args.platforms.split(",")}

    # Build IOC list
    if args.value:
        if not args.type:
            raise SystemExit("--type is required when using --value")
        iocs = [{"type": args.type, "value": args.value,
                 "action": args.action, "expiration_days": args.expiration_days}]
    else:
        iocs = _load_iocs_from_csv(args.input_csv, args.action, args.expiration_days)

    if not iocs:
        print("No valid IOCs to push.", file=sys.stderr)
        return 1

    print(f"Pushing {len(iocs)} IOC(s) to {args.platforms}  |  Dry-run: {args.dry_run}")

    def _finish(all_rows: list[dict]) -> int:
        out_path = Path(args.output_csv) if args.output_csv else None
        if out_path:
            pd.DataFrame(all_rows).to_csv(out_path, index=False)
            print(f"Results written to {out_path}")
        else:
            _write_results(all_rows)

        errors = sum(1 for r in all_rows if r["status"] == "error")
        if errors:
            print(f"{errors} push(es) failed — check results CSV for details.", file=sys.stderr)
        return 1 if errors else 0

    # PAUSE: dry-run needs no RW unlock, no real client, no network call for
    # either platform -- both push helpers short-circuit on dry_run before
    # touching credentials. Handled entirely here (main() never calls execute()/
    # unlock_rw for this branch) so STAGE's zero-credential property is
    # structural, not just behavioral.
    if args.dry_run:
        all_rows: list[dict] = []
        if "crowdstrike" in platforms:
            all_rows.extend(await _push_to_crowdstrike_sync(None, iocs, True))
        if "defender" in platforms:
            all_rows.extend(await _push_to_defender(None, iocs, True))
        return _finish(all_rows)

    await ensure_secrets_loaded()
    cfg = load_config()

    return await execute(
        run,
        tier="rw",
        unlock=unlock_rw,                  # gate: shared RW passphrase, session-only
        unlock_at="lazy",
        params={"iocs": iocs, "platforms": args.platforms, "dry_run": False},
        platforms=(),
        cfg=cfg,
        finish=_finish,
    )


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped.")
        raise SystemExit(0)
