#!/usr/bin/env python3
"""Periodically query Microsoft Defender advanced hunting and export to CSV.

Environment variables:
    DEFENDER_TENANT_ID          Required. Microsoft Entra tenant ID.
    DEFENDER_RO_CLIENT_ID       Optional. Read-only app (AdvancedHunting.Read.All); falls back to DEFENDER_RW_CLIENT_ID.
    DEFENDER_RO_CLIENT_SECRET   Optional. Falls back to DEFENDER_RW_CLIENT_SECRET.
    DEFENDER_BASE_URL           Optional. Defaults to https://api-us.security.microsoft.com
    DEFENDER_QUERY              Optional. KQL to run. Defaults to a minimal
                                query because the API rejects a truly empty
                                query string.
    DEFENDER_INTERVAL_SECONDS   Optional. Defaults to 300.
    DEFENDER_OUTPUT_CSV         Optional. Defaults to defender_results.csv
"""

from __future__ import annotations

import asyncio
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from shared.addons.context import AddonContext
from shared.config import load as load_config, ensure_secrets_loaded
from shared.errors import MissingCredentialsError
from shared.platform import registry
from shared.platform.credentials import resolve_client
from shared.platform.defender import DefenderClient  # noqa: F401 (re-exported for tests)


DEFAULT_QUERY = "DeviceInfo | limit 100"
DEFAULT_INTERVAL_SECONDS = 300
DEFAULT_OUTPUT_CSV = "defender_results.csv"


def results_to_dataframe(results: list[dict[str, Any]]) -> pd.DataFrame:
    frame = pd.DataFrame(results)
    frame.insert(0, "polled_at_utc", datetime.now(timezone.utc).isoformat())
    return frame


def append_dataframe_to_csv(frame: pd.DataFrame, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)

    if output_path.exists() and output_path.stat().st_size > 0:
        with output_path.open("r", encoding="utf-8", newline="") as existing_file:
            existing_header = pd.read_csv(existing_file, nrows=0).columns.tolist()

        combined_columns = list(dict.fromkeys(existing_header + frame.columns.tolist()))
        existing_df = pd.read_csv(output_path)
        existing_df = existing_df.reindex(columns=combined_columns)
        updated_frame = frame.reindex(columns=combined_columns)
        combined_df = pd.concat([existing_df, updated_frame], ignore_index=True)
        combined_df.to_csv(output_path, index=False)
        return

    frame.to_csv(output_path, index=False)


async def run(ctx: AddonContext, *, query: str, interval_seconds: int, output_path: Path) -> None:
    """Poll Defender advanced hunting forever, appending each batch to ``output_path``.

    Never returns under normal operation (an infinite polling loop) — the caller's
    process lifetime (or a CancelledError on shutdown) is what ends it, not a return
    value or exit code.
    """
    defender_client = ctx.client("defender")
    while True:
        started_at = datetime.now(timezone.utc).isoformat()
        try:
            results = await defender_client.run_hunting_query(query)
            frame = results_to_dataframe(results)
            append_dataframe_to_csv(frame, output_path)
            print(
                f"[{started_at}] Retrieved {len(frame)} rows and saved to CSV",
                flush=True,
            )
        except Exception as exc:  # noqa: BLE001
            print(f"[{started_at}] Error: {exc}", file=sys.stderr)

        await asyncio.sleep(interval_seconds)


async def main() -> int:
    await ensure_secrets_loaded()
    cfg = load_config()

    raw_query = os.getenv("DEFENDER_QUERY", "").strip()
    if raw_query:
        query = raw_query
    else:
        query = DEFAULT_QUERY
        print(
            f"DEFENDER_QUERY was empty; using fallback query: {DEFAULT_QUERY!r}",
            file=sys.stderr,
        )

    interval_seconds = int(
        os.getenv("DEFENDER_INTERVAL_SECONDS", str(DEFAULT_INTERVAL_SECONDS))
    )
    output_path = Path(os.getenv("DEFENDER_OUTPUT_CSV", DEFAULT_OUTPUT_CSV))

    print(f"Polling Defender every {interval_seconds} seconds")
    print(f"Writing cumulative results to {output_path.resolve()}")

    ctx = await AddonContext.from_env(cfg, tier="ro", platforms=("defender",))
    try:
        try:
            await run(ctx, query=query, interval_seconds=interval_seconds, output_path=output_path)
        except MissingCredentialsError:
            # Replay through the old client-style resolver so a missing credential still
            # exits with today's exact SystemExit text (clean, no traceback) instead of an
            # unhandled MissingCredentialsError dump.
            resolve_client(registry.get("defender"), scope="ro", cfg=cfg)
    finally:
        await ctx.aclose()


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped by user.")
        raise SystemExit(0)
