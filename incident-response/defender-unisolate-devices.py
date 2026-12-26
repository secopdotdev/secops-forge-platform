#!/usr/bin/env python3
"""defender-unisolate-devices — Lift network isolation on Microsoft Defender devices.

Bulk-unisolate devices. If a device has an active *isolate* machine action blocking the
unisolate (HTTP 400), cancel that action and retry the unisolate once.

Environment variables:
    DEFENDER_TENANT_ID        Required (falls back to AZURE_TENANT_ID). AAD tenant.
    DEFENDER_RW_CLIENT_ID     Required. Defender write-scope app.
    DEFENDER_RW_CLIENT_SECRET Required. Client secret for the write app.

Permissions needed on the DEFENDER_RW app registration:
    Machine.Isolate (application)   unisolate + cancel machine action

Input (one of):
    --device-ids ID1,ID2   Comma-separated Defender device IDs.
    --input-csv PATH       CSV with a 'device_id' column.
    (default)              Reads 'defender-device-ids.txt' in the CWD — one ID per line,
                           blank lines and '#' comments ignored.

Usage:
    python defender-unisolate-devices.py --device-ids ID1,ID2
    python defender-unisolate-devices.py --input-csv devices.csv --dry-run
    python defender-unisolate-devices.py                 # reads defender-device-ids.txt
"""
from __future__ import annotations

import argparse
import asyncio
import inspect
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from shared.addons.cli import execute
from shared.config import load as load_config, getenv_required, ensure_secrets_loaded
from shared.secrets import unlock_rw
from shared.platform.defender import DefenderClient  # noqa: F401 (re-exported for tests)
from shared.io import load_csv_column, write_results_csv
from shared.resolve import (
    ResolvedIdentity,
    ResolveError,
    ResolveResult,
    build_device_providers,
    require_unique,
    resolve_device,
)


DEFAULT_DEVICE_IDS_FILE = "defender-device-ids.txt"
_STEM = "defender-unisolate-devices"

# A raw device_id already matching the 40-hex Defender machine-id form is treated as
# already-resolved (see `_resolve_device_ids_at_submit`); shared.resolve's Defender
# provider searches by computerDnsName (hostname), not by machine id.
_DEVICE_ID_RE = re.compile(r"^[0-9a-fA-F]{40}$")

COMMENT = "Bulk unisolate requested by automation"
CANCEL_COMMENT = "Canceled active isolate action to allow automation retry"
DELAY_BETWEEN_REQUESTS_SECONDS = 0.7
ACTIVE_ISOLATE_ERROR = "Cannot unisolate device because Isolate action:"


# ---------------------------------------------------------------------------
# Input / output helpers
# ---------------------------------------------------------------------------

def _load_device_ids_file(path: str) -> list[str]:
    """One device ID per line. A missing file returns [] (the caller exits gracefully) —
    never an uncaught FileNotFoundError."""
    file = Path(path)
    if not file.exists():
        return []
    return [
        line.strip()
        for line in file.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


# ---------------------------------------------------------------------------
# Defender Actions API (unchanged network logic)
# ---------------------------------------------------------------------------

async def unisolate_machine(
    defender,
    device_id: str,
    comment: str,
) -> tuple[int, dict, str]:
    resp = await defender.post(
        f"/machines/{device_id}/unisolate",
        json={"Comment": comment},
    )
    return resp.status_code, dict(resp.headers), resp.text


async def cancel_machine_action(
    defender,
    machine_action_id: str,
    comment: str,
) -> tuple[int, dict, str]:
    resp = await defender.post(
        f"/machineactions/{machine_action_id}/cancel",
        json={"Comment": comment},
    )
    return resp.status_code, dict(resp.headers), resp.text


def extract_machine_action_id(response_body: str) -> str:
    match = re.search(
        r"Cannot unisolate device because Isolate action:\s*([0-9a-fA-F-]{36})",
        response_body,
    )
    return match.group(1) if match else ""


def parse_retry_after(headers: dict) -> int:
    value = headers.get("Retry-After", "60")
    try:
        return max(1, int(value))
    except ValueError:
        return 60


async def process_devices(
    defender,
    device_ids: Iterable[str],
) -> tuple[int, list[dict]]:
    """Unisolate each device; cancel-and-retry on an active isolate action (HTTP 400).

    Returns (failure_count, result_rows). The failure-count semantics are deliberately
    preserved from the original: the else-branch increments once and is never decremented,
    so a *successful* cancel-retry still counts toward `failures` even though its result
    row reflects the true terminal outcome ('ok').
    """
    failures = 0
    rows: list[dict] = []

    for index, device_id in enumerate(device_ids, start=1):
        outcome = {
            "device_id": device_id, "action": "unisolate",
            "status": "error", "detail": "",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }
        print(f"[{index}] Sending unisolate request for device: {device_id}")

        try:
            status_code, resp_headers, response_body = await unisolate_machine(
                defender, device_id, COMMENT
            )
        except Exception as exc:
            failures += 1
            print(f"  ERROR: request failed for {device_id}: {exc}")
            outcome["detail"] = f"request error: {exc}"
            rows.append(outcome)
            await asyncio.sleep(DELAY_BETWEEN_REQUESTS_SECONDS)
            continue

        if status_code == 401:
            print("  Token expired or rejected, fetching a new token and retrying once.")
            status_code, resp_headers, response_body = await unisolate_machine(
                defender, device_id, COMMENT
            )

        if status_code == 201:
            body = json.loads(response_body)
            action_id = body.get("id", "<unknown>")
            status = body.get("status", "<unknown>")
            print(f"  SUCCESS: action_id={action_id} status={status}")
            outcome["status"] = "ok"
            outcome["detail"] = f"action_id={action_id} status={status}"
        elif status_code == 429:
            retry_after = parse_retry_after(resp_headers)
            failures += 1
            print(f"  THROTTLED: retry after {retry_after} seconds for {device_id}")
            outcome["status"] = "throttled"
            outcome["detail"] = f"retry_after={retry_after}"
            await asyncio.sleep(retry_after)
        else:
            failures += 1
            print(f"  FAILED: status={status_code} body={response_body}")
            outcome["detail"] = f"status={status_code}"
            if status_code == 400 and ACTIVE_ISOLATE_ERROR in response_body:
                machine_action_id = extract_machine_action_id(response_body)
                if machine_action_id:
                    print(
                        f"  Detected active isolate action, canceling machine action {machine_action_id}."
                    )
                    cancel_status_code, _, cancel_response_body = await cancel_machine_action(
                        defender, machine_action_id, CANCEL_COMMENT
                    )
                    if cancel_status_code == 200:
                        print(f"  CANCEL SUCCESS: machine_action_id={machine_action_id}")
                        retry_status_code, _, retry_response_body = await unisolate_machine(
                            defender, device_id, COMMENT
                        )
                        if retry_status_code == 201:
                            retry_body = json.loads(retry_response_body)
                            print(
                                f"  RETRY SUCCESS: action_id={retry_body.get('id', '<unknown>')} "
                                f"status={retry_body.get('status', '<unknown>')}"
                            )
                            outcome["status"] = "ok"
                            outcome["detail"] = f"retry action_id={retry_body.get('id', '<unknown>')}"
                        else:
                            print(
                                f"  RETRY FAILED: status={retry_status_code} body={retry_response_body}"
                            )
                            outcome["detail"] = f"retry failed status={retry_status_code}"
                    else:
                        print(
                            f"  CANCEL FAILED: status={cancel_status_code} body={cancel_response_body}"
                        )
                        outcome["detail"] = f"cancel failed status={cancel_status_code}"
                else:
                    print(
                        "  Cancel skipped: could not extract machine action ID "
                        "from the unisolate error."
                    )
                    outcome["detail"] = "cancel skipped: no machine action id"

        rows.append(outcome)
        await asyncio.sleep(DELAY_BETWEEN_REQUESTS_SECONDS)

    return failures, rows


async def _resolve_device_ids_at_submit(device_ids: list[str]) -> tuple[list[str], list[dict]]:
    """Resolve raw device_ids/hostnames to native Defender machine ids -- SUBMIT-only
    (RES-01). This is the fix for the gap this script previously had: no lookup at all,
    so any non-40-hex value (a hostname) was rejected outright by the live API.

    A value already matching the 40-hex form short-circuits (already a native id, and
    the Defender provider searches by hostname, not by id -- see `_DEVICE_ID_RE`).
    Everything else is resolved cross-tenant via shared.resolve (RO-only, RES-07) and
    gated by require_unique(destructive=True) -- ambiguous / zero-match / partial-failure
    searches refuse loudly for that value (RES-06) and are excluded from the resolved
    list rather than falling through to a destructive unisolate call (RES-04).
    """
    providers: list | None = None
    resolved: list[str] = []
    error_rows: list[dict] = []
    timestamp = datetime.now(timezone.utc).isoformat()
    for d in device_ids:
        if _DEVICE_ID_RE.match(d):
            resolved.append(d)
            continue
        if providers is None:
            providers = [p for p in build_device_providers() if getattr(p, "source_name", "").startswith("defender/")]
        try:
            result = await resolve_device(d, providers=providers)
            ident = require_unique(result, destructive=True)
        except ResolveError as exc:
            print(f"  Refused: {exc}", file=sys.stderr)
            error_rows.append({
                "device_id": d, "action": "unisolate", "status": "error",
                "detail": str(exc), "timestamp_utc": timestamp,
            })
            continue
        resolved.append(ident.native_id)
    return resolved, error_rows


# ---------------------------------------------------------------------------
# AddonContext-shaped core (main()'s SUBMIT path; the defender-unisolate-devices
# addon keeps its own independent STAGE/SUBMIT code -- not a delegator to this
# run(),)
# ---------------------------------------------------------------------------

async def run(ctx, *, device_ids: str = "", dry_run: bool = False) -> dict:
    """Unisolate core shared conceptually with main()'s live branch. dry_run=True
    returns a preview row per device with zero credential/API calls -- main()
    calls execute() with unlock_at="lazy" for BOTH branches, so this check is
    what keeps STAGE structurally credential-free (same pattern as
    kpi-reporting/netbox-sentinel-push.py). dry_run=False resolves each device
    at SUBMIT (RO-only, cross-tenant, RES-07) BEFORE ctx.ensure_rw() -- this
    RO-then-RW ordering is load-bearing (least privilege) -- then builds the
    write-scope DefenderClient via ctx.client("defender", write=True), strict
    RW-only, never an RO fallback."""
    ids = [d.strip() for d in device_ids.split(",") if d.strip()]
    if dry_run:
        ts = datetime.now(timezone.utc).isoformat()
        rows = []
        for did in ids:
            print(f"  [dry-run] Would unisolate: {did}")
            rows.append({
                "device_id": did, "action": "unisolate",
                "status": "dry-run", "detail": "", "timestamp_utc": ts,
            })
        return {"rows": rows, "failures": 0, "resolved": True}

    # SUBMIT: RO-only cross-tenant resolution BEFORE the RW unlock (least
    # privilege, RES-07). Each value resolves and is gated independently; an
    # ambiguous/zero/partial-failure search refuses that value loudly (RES-06)
    # rather than reaching the destructive unisolate call (RES-04).
    resolved_ids, resolve_error_rows = await _resolve_device_ids_at_submit(ids)
    if not resolved_ids:
        return {"rows": resolve_error_rows, "failures": len(resolve_error_rows), "resolved": False}

    await ctx.ensure_rw()
    defender = ctx.client("defender", write=True)
    failures, rows = await process_devices(defender, resolved_ids)

    rows = rows + resolve_error_rows
    failures += len(resolve_error_rows)
    return {"rows": rows, "failures": failures, "resolved": True}


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Lift network isolation on Defender devices.")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--device-ids", help="Comma-separated Defender device IDs")
    src.add_argument("--input-csv", metavar="PATH", help="CSV with a 'device_id' column")
    p.add_argument("--dry-run", action="store_true",
                   help="Preview only; never call the Defender unisolate API")
    p.add_argument("--output-csv", metavar="PATH", help="Override results CSV path")
    return p.parse_args()


def _resolve_device_ids(args: argparse.Namespace) -> list[str]:
    if args.device_ids:
        return [d.strip() for d in args.device_ids.split(",") if d.strip()]
    if args.input_csv:
        return load_csv_column(args.input_csv, "device_id")
    return _load_device_ids_file(DEFAULT_DEVICE_IDS_FILE)


async def main() -> int:
    args = _parse_args()

    device_ids = _resolve_device_ids(args)
    if not device_ids:
        print(
            "No device IDs to process. Pass --device-ids / --input-csv, or add IDs to "
            f"{DEFAULT_DEVICE_IDS_FILE} (one per line).",
            file=sys.stderr,
        )
        return 2

    print(f"Action: unisolate  |  Devices: {len(device_ids)}  |  Dry-run: {args.dry_run}")

    def _finish(result: dict) -> int:
        rows = result["rows"]
        out = write_results_csv(rows, _STEM, output_path=Path(args.output_csv) if args.output_csv else None)
        print(f"Results written to {out}")
        if args.dry_run:
            return 0
        if not result["resolved"]:
            print(f"Refused: 0 target(s) resolved to a unique device.")
            return 1
        failures = result["failures"]
        if failures:
            print(f"Completed with {failures} failed request(s).")
            return 1
        print("Completed successfully with no failed requests.")
        return 0

    if args.dry_run:
        # Dry-run preview needs no credentials -- runs even where DEFENDER_RW is
        # unprovisioned. run()'s dry_run branch does zero credential/API work and
        # never touches ctx, so it's safe to call directly with ctx=None, entirely
        # bypassing execute()'s (and this function's own, pre-fix) credential setup.
        result = await run(None, device_ids=",".join(device_ids), dry_run=True)
        code = _finish(result)
        if inspect.isawaitable(code):
            code = await code
        return code

    await ensure_secrets_loaded()
    cfg = load_config()

    # unlock_at="lazy": the RO resolve (inside run()) genuinely happens before any
    # RW unlock trigger -- same pattern as kpi-reporting/netbox-sentinel-push.py.
    return await execute(
        run,
        tier="rw",
        unlock=unlock_rw,                      # gate: shared RW passphrase, session-only
        unlock_at="lazy",
        params={"device_ids": ",".join(device_ids), "dry_run": args.dry_run},
        platforms=(),
        cfg=cfg,
        finish=_finish,
    )


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped by user.")
        raise SystemExit(0)
