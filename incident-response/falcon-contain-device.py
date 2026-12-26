#!/usr/bin/env python3
"""falcon-contain-device — Contain or lift containment on CrowdStrike-managed hosts.

Environment variables:
    FALCON_RW_CLIENT_ID       Required. OAuth2 client ID (write-scope app)
    FALCON_RW_CLIENT_SECRET   Required. OAuth2 client secret
    FALCON_CLOUD              Required. us-1 | us-2 | eu-1 | us-gov-1

Permissions needed on FALCON_RW app registration:
    Hosts (write)    contain / lift_containment actions

CSV input columns (--input-csv):
    device_id    CrowdStrike host device ID (hex string)
    hostname     Hostname (looked up to device_id when device_id column is absent)

Usage:
    python falcon-contain-device.py --device-ids ID1,ID2 --action contain
    python falcon-contain-device.py --input-csv devices.csv --action lift
    python falcon-contain-device.py --hostname MACHINE01 --dry-run
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


from shared.addons.context import AddonContext, MissingCredentialsError
from shared.config import load as load_config, getenv_required, ensure_secrets_loaded
from shared.platform.falcon import FalconClient, Hosts
from shared.resolve import (
    ResolvedIdentity,
    ResolveError,
    ResolveResult,
    build_device_providers,
    require_unique,
    resolve_device,
)
from shared.secrets import unlock_rw
from shared.io import load_csv_column, write_results_csv

LOG = logging.getLogger(__name__)

_STEM = "falcon-contain-device"


# ---------------------------------------------------------------------------
# CrowdStrike operations
# ---------------------------------------------------------------------------

async def _resolve_hostnames_via_shared(
    hostnames: list[str], action: str,
) -> tuple[dict[str, str], list[dict]]:
    """Resolve hostnames -> Falcon device_ids -- SUBMIT-only (RES-01), generalizing the
    old inline single-source `_lookup_device_ids` into the shared, RO-only, error-aware
    resolver (RES-07). Filtered to Falcon-platform providers only -- this script acts
    exclusively on Falcon hosts, so a Defender match is never a valid target here.

    Each hostname is resolved and gated independently: `require_unique(destructive=True)`
    refuses loudly (ambiguous / zero-match / partial-failure) and that hostname becomes
    an error row rather than falling through to a destructive contain/lift call (RES-06).
    """
    providers = [p for p in build_device_providers() if getattr(p, "source_name", "").startswith("falcon/")]
    resolved: dict[str, str] = {}
    error_rows: list[dict] = []
    timestamp = datetime.now(timezone.utc).isoformat()
    for hostname in hostnames:
        try:
            result = await resolve_device(hostname, providers=providers)
            ident = require_unique(result, destructive=True)
        except ResolveError as exc:
            LOG.error("Refusing to %s %s: %s", action, hostname, exc)
            error_rows.append({
                "device_id": hostname, "action": action, "status": "error",
                "detail": str(exc), "timestamp_utc": timestamp,
            })
            continue
        LOG.info("Resolved %s -> %s", hostname, ident.confirm_line())
        resolved[hostname] = ident.native_id
    return resolved, error_rows


async def _contain_devices(
    falcon: "FalconClient | None",
    device_ids: list[str],
    action: str,
    dry_run: bool,
) -> list[dict]:
    """Contain or lift containment; return per-device result rows.

    `falcon` is an already-built write-scope FalconClient (ctx.client("falcon",
    write=True)) -- this function never builds its own client. `falcon=None`
    is fine for the dry_run branch, which returns before touching it."""
    falcon_action = "contain" if action == "contain" else "lift_containment"
    timestamp = datetime.now(timezone.utc).isoformat()
    rows: list[dict] = []

    if dry_run:
        for did in device_ids:
            print(f"  [dry-run] Would {falcon_action}: {did}")
            rows.append({
                "device_id": did, "action": action,
                "status": "dry-run", "detail": "", "timestamp_utc": timestamp,
            })
        return rows

    try:
        resources = await falcon.call(
            Hosts, "perform_action",
            ids=device_ids, action_name=falcon_action,
        )
        # call() returns resources on 2xx
        for did in device_ids:
            rows.append({
                "device_id": did, "action": action,
                "status": "ok", "detail": "", "timestamp_utc": timestamp,
            })
    except RuntimeError as exc:
        # FalconClient.call() raises RuntimeError on non-2xx
        for did in device_ids:
            rows.append({
                "device_id": did, "action": action,
                "status": "error", "detail": str(exc), "timestamp_utc": timestamp,
            })

    return rows


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Contain or lift containment on Falcon-managed hosts.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--device-ids", help="Comma-separated Falcon device IDs")
    src.add_argument("--hostname", help="Comma-separated hostnames (resolved to device IDs)")
    src.add_argument("--input-csv", metavar="PATH", help="CSV file with device_id or hostname column")
    p.add_argument("--action", choices=["contain", "lift"], default="contain")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--output-csv", metavar="PATH", help="Override output CSV path")
    return p.parse_args()


async def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)-7s  %(message)s")
    args = _parse_args()

    # STAGE: gather raw identifiers only -- zero credentials, zero lookups (RES-01/D1).
    # Resolving a hostname to a device_id is deferred to SUBMIT below.
    device_ids: list[str] = []
    raw_hostnames: list[str] = []
    if args.device_ids:
        device_ids = [d.strip() for d in args.device_ids.split(",") if d.strip()]
    elif args.hostname:
        raw_hostnames = [h.strip() for h in args.hostname.split(",") if h.strip()]
    elif args.input_csv:
        try:
            device_ids = load_csv_column(args.input_csv, "device_id")
        except ValueError:
            try:
                raw_hostnames = load_csv_column(args.input_csv, "hostname")
            except ValueError:
                raise SystemExit("CSV must have a 'device_id' or 'hostname' column.")

    if not device_ids and not raw_hostnames:
        print("No device IDs to process.", file=sys.stderr)
        return 1

    total = len(device_ids) + len(raw_hostnames)
    print(f"Action: {args.action}  |  Devices: {total}  |  Dry-run: {args.dry_run}")

    if args.dry_run:
        # STAGE preview: raw identifiers as-is, no resolution, no credentials.
        rows = await _contain_devices(None, device_ids + raw_hostnames, args.action, dry_run=True)
        out_path = write_results_csv(
            rows, _STEM, output_path=Path(args.output_csv) if args.output_csv else None,
        )
        print(f"Results written to {out_path}")
        return 0

    # SUBMIT: resolve raw hostnames via shared.resolve (RO-only) BEFORE the RW unlock
    # (least privilege, RES-07) -- an ambiguous/zero/errored resolve becomes an error
    # row for that hostname and is never a destructive contain/lift call (RES-06).
    error_rows: list[dict] = []
    if raw_hostnames:
        await ensure_secrets_loaded()
        resolved, error_rows = await _resolve_hostnames_via_shared(raw_hostnames, args.action)
        device_ids = device_ids + list(resolved.values())

    if not device_ids:
        out_path = write_results_csv(
            error_rows, _STEM, output_path=Path(args.output_csv) if args.output_csv else None,
        )
        print(f"Results written to {out_path}")
        return 1

    await ensure_secrets_loaded()
    cfg = load_config()

    # Build an AddonContext directly -- no execute() dispatch, since this script's
    # STAGE-resolve-then-SUBMIT-build-then-act control flow (hostname resolution
    # must finish before any RW unlock trigger, RES-07) doesn't fit execute()'s
    # one-shot params model (same precedent as defender-machine-action.py).
    # platforms=() means from_env() builds nothing and touches no credential at
    # construction time.
    ctx = await AddonContext.from_env(cfg, tier="rw", platforms=())
    ctx.unlock = unlock_rw

    # Unlock RW credentials (session-only passphrase; refuses non-TTY by design) --
    # ctx.ensure_rw() replaces the old `await unlock_rw()` call site exactly.
    await ctx.ensure_rw()

    try:
        # ctx.client("falcon", write=True) builds the write-scope Falcon client --
        # strict RW-only, never an RO fallback (Hosts write is a write-scope call).
        falcon = ctx.client("falcon", write=True)
        rows = await _contain_devices(falcon, device_ids, args.action, False)
    except MissingCredentialsError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    finally:
        await ctx.aclose()

    rows = rows + error_rows

    out_path = write_results_csv(
        rows, _STEM,
        output_path=Path(args.output_csv) if args.output_csv else None,
    )
    print(f"Results written to {out_path}")

    errors = sum(1 for r in rows if r["status"] == "error")
    return 1 if errors else 0


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped.")
        raise SystemExit(0)
