#!/usr/bin/env python3
"""netbox-ipam-export — Export all IP-related NetBox data to CSV (read-only).

Pulls every record from the IP-related IPAM/DCIM endpoints, flattens the full
(untrimmed) JSON, and writes one CSV per object type plus an optional unified CSV.

Environment variables:
    NETBOX_URL          Required. Base URL, e.g. https://netbox.example.com
                        (/api suffix optional — added automatically).
    NETBOX_RO_API_KEY   Required. Read-only NetBox API token (Token auth header).
    NETBOX_PAGE_SIZE    Optional. Page size for pagination (default: config 100).

NetBox token scope: a read-only token (NetBox: Admin > API Tokens, with write
disabled) is sufficient and recommended (least privilege).

Why no field trimming: NetBox's default (non-brief) serialization already embeds
every related object (site/scope, vrf, tenant, status, role, assigned_object ->
device/interface). We deliberately avoid ?brief=True, ?fields=, and limit=0 so
nothing is dropped or truncated; json_normalize flattens the nested objects and
stringify_complex_columns preserves residual list/dict fields (tags, custom_fields).

Usage:
    python netbox-ipam-export.py
    python netbox-ipam-export.py --endpoints ip-addresses,prefixes --output-dir out
    python netbox-ipam-export.py --no-combined --page-size 250
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd


from shared.config import load as load_config, getenv_required, ensure_secrets_loaded
from shared.http import make_client
from shared.netbox import build_headers, clean_base_url, fetch_all

# Display-name -> API path. Order is the export order.
IPAM_ENDPOINTS: dict[str, str] = {
    "ip-addresses": "ipam/ip-addresses",
    "prefixes":     "ipam/prefixes",
    "aggregates":   "ipam/aggregates",
    "ip-ranges":    "ipam/ip-ranges",
    "vlans":        "ipam/vlans",
    "vrfs":         "ipam/vrfs",
    "roles":        "ipam/roles",
    "sites":        "dcim/sites",
}


def to_dataframe(rows: list[dict[str, Any]]) -> pd.DataFrame:
    """Flatten nested objects with dotted column names; empty rows -> empty frame."""
    if not rows:
        return pd.DataFrame()
    return pd.json_normalize(rows, sep=".")


def stringify_complex_columns(df: pd.DataFrame) -> pd.DataFrame:
    """JSON-stringify any list/dict cells so the CSV keeps their full contents."""
    for column in df.columns:
        if bool(df[column].map(lambda v: isinstance(v, (dict, list))).any()):
            df[column] = df[column].map(
                lambda v: json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v
            )
    return df


def build_unified(frames: dict[str, pd.DataFrame]) -> pd.DataFrame:
    """Outer-join concat all per-type frames, tagged by netbox_object_type."""
    tagged = []
    for name, df in frames.items():
        if df.empty:
            continue
        copy = df.copy()
        copy.insert(0, "netbox_object_type", name)
        tagged.append(copy)
    if not tagged:
        return pd.DataFrame()
    return pd.concat(tagged, ignore_index=True, sort=False)


def write_csv(df: pd.DataFrame, name: str, out_dir: Path, ts: str) -> Path:
    """Write a frame to {out_dir}/netbox-{name}-{ts}.csv and return the path."""
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"netbox-{name}-{ts}.csv"
    df.to_csv(path, index=False)
    return path


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Export all IP-related NetBox data to CSV.")
    p.add_argument("--endpoints",
                   help=f"Comma-separated subset of: {', '.join(IPAM_ENDPOINTS)} (default: all)")
    p.add_argument("--output-dir", default=".", help="Directory for CSV output (default: cwd)")
    p.add_argument("--page-size", type=int, help="Override pagination page size")
    p.add_argument("--url", help="Override NETBOX_URL")
    p.add_argument("--no-combined", action="store_true",
                   help="Skip the unified all-objects CSV")
    return p.parse_args()


async def main() -> int:
    args = _parse_args()
    await ensure_secrets_loaded()
    cfg = load_config()

    base_url = clean_base_url(args.url or getenv_required("NETBOX_URL"))
    token = getenv_required("NETBOX_RO_API_KEY")
    page_size = args.page_size or int(os.environ.get("NETBOX_PAGE_SIZE", str(cfg.netbox.page_size)))

    if args.endpoints:
        wanted = [e.strip() for e in args.endpoints.split(",") if e.strip()]
        if not wanted:
            print(f"--endpoints produced no valid names. "
                  f"Valid: {', '.join(IPAM_ENDPOINTS)}", file=sys.stderr)
            return 2
        unknown = [e for e in wanted if e not in IPAM_ENDPOINTS]
        if unknown:
            print(f"Unknown endpoint(s): {', '.join(unknown)}. "
                  f"Valid: {', '.join(IPAM_ENDPOINTS)}", file=sys.stderr)
            return 2
        endpoints = {e: IPAM_ENDPOINTS[e] for e in wanted}
    else:
        endpoints = dict(IPAM_ENDPOINTS)

    out_dir = Path(args.output_dir)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    headers = build_headers(token)

    frames: dict[str, pd.DataFrame] = {}
    written: list[Path] = []
    async with make_client(cfg) as client:
        for name, api_path in endpoints.items():
            rows = await fetch_all(client, base_url, api_path, headers, page_size)
            df = stringify_complex_columns(to_dataframe(rows))
            frames[name] = df
            if df.empty:
                print(f"{name}: 0 rows — skipping CSV.", file=sys.stderr)
                continue
            path = write_csv(df, name, out_dir, ts)
            written.append(path)
            print(f"Wrote {len(df)} rows x {len(df.columns)} cols -> {path}", file=sys.stderr)

    if not args.no_combined:
        unified = build_unified(frames)
        if not unified.empty:
            path = write_csv(unified, "all-ip-data", out_dir, ts)
            written.append(path)
            print(f"Wrote unified {len(unified)} rows x {len(unified.columns)} cols -> {path}",
                  file=sys.stderr)

    total = sum(len(f) for f in frames.values())
    print(f"Done. {len(written)} CSV file(s), {total} total records.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped by user.")
        raise SystemExit(0)
