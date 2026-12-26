#!/usr/bin/env python3
"""bulk-alert-triage — Bulk-close or bulk-assign Microsoft Defender XDR alerts.

Environment variables:
    DEFENDER_RW_CLIENT_ID       Required. Write-scope app registration client ID
    DEFENDER_RW_CLIENT_SECRET   Required. Write-scope client secret
    DEFENDER_TENANT_ID          Required. AAD tenant ID (falls back to AZURE_TENANT_ID)

Permissions needed on DEFENDER_RW app registration:
    Alert.ReadWrite.All    Add this to the existing Machine.Isolate app registration.

CSV input columns (--input-csv):
    alert_id    Defender alert ID string (e.g. da637123456789000000_-123456789)

Usage:
    python bulk-alert-triage.py --alert-ids ID1,ID2 --action close --classification FalsePositive
    python bulk-alert-triage.py --input-csv alerts.csv --action assign --assigned-to analyst@corp.com
    python bulk-alert-triage.py --input-csv alerts.csv --action close --dry-run
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from shared.addons.cli import execute
from shared.config import load as load_config, getenv_required, ensure_secrets_loaded
from shared.secrets import unlock_rw
from shared.platform.defender import DefenderClient  # noqa: F401 (re-exported for tests)
from shared.io import load_csv_column, write_results_csv
from shared.progress import report

LOG = logging.getLogger(__name__)

_STEM = "bulk-alert-triage"


# ---------------------------------------------------------------------------
# Alert operations
# ---------------------------------------------------------------------------

def _emit_progress(alert_id: str, status: str, detail: str) -> None:
    """Incremental progress signal: one flushed JSON line per
    completed alert, keyed on alert_id -- the exact basis
    api/actions.py:_extract_targets() used to pre-seed this row's job entry.
    Emitted IN ADDITION to (never instead of) the final CSV write in main();
    flush=True so a piped subprocess reader sees it promptly."""
    report(alert_id, status, detail)


async def _patch_alert(
    defender,
    alert_id: str,
    payload: dict,
) -> dict:
    """PATCH a single alert; return a result row dict."""
    timestamp = datetime.now(timezone.utc).isoformat()
    try:
        resp = await defender.patch(
            f"/api/alerts/{alert_id}",
            json=payload,
        )
        if resp.status_code in (200, 204):
            _emit_progress(alert_id, "ok", "")
            return {"alert_id": alert_id, "status": "ok", "detail": "", "timestamp_utc": timestamp}
        detail = f"HTTP {resp.status_code}: {resp.text[:200]}"
        _emit_progress(alert_id, "error", detail)
        return {
            "alert_id": alert_id, "status": "error",
            "detail": detail,
            "timestamp_utc": timestamp,
        }
    except Exception as exc:
        _emit_progress(alert_id, "error", str(exc))
        return {"alert_id": alert_id, "status": "error", "detail": str(exc), "timestamp_utc": timestamp}


async def triage_alerts(
    defender,
    alert_ids: list[str],
    action: str,
    classification: str,
    assigned_to: str,
    dry_run: bool,
) -> list[dict]:
    """Build per-action payload and fan out PATCH requests in parallel."""
    timestamp = datetime.now(timezone.utc).isoformat()

    if action == "close":
        payload = {"status": "Resolved", "classification": classification or "TruePositive"}
        if payload["classification"] == "TruePositive":
            payload["determination"] = "Malware"
    else:  # assign
        if not assigned_to:
            raise SystemExit("--assigned-to is required when --action assign")
        payload = {"assignedTo": assigned_to}

    if dry_run:
        print(f"  [dry-run] Would {action} {len(alert_ids)} alert(s)  payload={payload}")
        return [
            {"alert_id": aid, "action": action, "status": "dry-run",
             "detail": str(payload), "timestamp_utc": timestamp}
            for aid in alert_ids
        ]

    tasks = [_patch_alert(defender, aid, payload) for aid in alert_ids]
    rows = await asyncio.gather(*tasks, return_exceptions=True)
    # NOTE: a BaseException escaping _patch_alert (unexpected bug
    # path -- httpx.RequestError is already caught+emitted inside it) synthesizes
    # an alert_id="?" row here, same as before this plan -- _emit_progress is only
    # called from within _patch_alert's own three return paths, so this branch's
    # target row is left pending until _finalize_job_file's terminal fill. This is
    # the pre-existing baseline (no script emitted progress at all previously);
    # not a regression introduced by this plan. Flagged, not fixed (out of scope --
    # tests/test_bulk_alert_triage.py's alert_id=="?" behavior is intentionally
    # tested and this file's result-assembly shape is outside 09-03's file scope).
    return [
        r if not isinstance(r, BaseException)
        else {"alert_id": "?", "action": action, "status": "error", "detail": str(r), "timestamp_utc": timestamp}
        for r in rows
    ]


# ---------------------------------------------------------------------------
# AddonContext-shaped core (shared by the CLI's live branch and the addon)
# ---------------------------------------------------------------------------

async def run(
    ctx,
    *,
    alert_ids: str = "",
    action: str = "close",
    classification: str = "",
    assigned_to: str = "",
    dry_run: bool = False,
) -> list[dict]:
    """Bulk-close or bulk-assign Defender alerts (shared by main()'s live branch
    and the bulk-alert-triage addon's run()). dry_run=True returns payload-preview
    rows with zero credential/API calls -- main() itself never reaches this branch
    (its own dry-run early-return in main() never calls execute()/run() at all),
    but the addon's STAGE call does. dry_run=False unlocks RW (a no-op if the
    caller already unlocked it, e.g. the FORGE server before SUBMIT) and builds
    the write-scope DefenderClient via ctx.client("defender", write=True) --
    strict RW-only, never an RO fallback (Alert.ReadWrite.All is a write-scope
    grant)."""
    ids = [a.strip() for a in alert_ids.split(",") if a.strip()]
    if dry_run:
        return await triage_alerts(
            None, ids, action, classification or None, assigned_to or None, True,
        )
    await ctx.ensure_rw()
    defender = ctx.client("defender", write=True)
    return await triage_alerts(
        defender, ids, action, classification or None, assigned_to or None, False,
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Bulk-close or bulk-assign Defender alerts.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--alert-ids", help="Comma-separated alert IDs")
    src.add_argument("--input-csv", metavar="PATH", help="CSV with alert_id column")
    p.add_argument("--action", choices=["close", "assign"], required=True)
    p.add_argument(
        "--classification",
        choices=["FalsePositive", "TruePositive", "BenignPositive"],
        default="TruePositive",
    )
    p.add_argument("--assigned-to", metavar="EMAIL", help="Assignee UPN (required for --action assign)")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--output-csv", metavar="PATH")
    return p.parse_args()


async def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)-7s  %(message)s")
    args = _parse_args()

    if args.alert_ids:
        alert_ids = [a.strip() for a in args.alert_ids.split(",") if a.strip()]
    else:
        alert_ids = load_csv_column(args.input_csv, "alert_id")

    if not alert_ids:
        print("No alert IDs to process.", file=sys.stderr)
        return 1

    print(f"Action: {args.action}  |  Alerts: {len(alert_ids)}  |  Dry-run: {args.dry_run}")

    # PAUSE: dry-run needs no credentials -- payload validation only. Handled
    # entirely here (main() never calls execute()/unlock_rw for this branch) so
    # STAGE's zero-credential property is structural, not just behavioral --
    # matches the pre-migration script exactly.
    if args.dry_run:
        rows = await triage_alerts(
            None, alert_ids,  # type: ignore[arg-type]
            args.action, args.classification, args.assigned_to or "", True,
        )
        out = write_results_csv(rows, _STEM, output_path=Path(args.output_csv) if args.output_csv else None)
        print(f"Results written to {out}")
        return 0

    await ensure_secrets_loaded()
    cfg = load_config()

    def _finish(rows: list[dict]) -> int:
        out_path = write_results_csv(
            rows, _STEM,
            output_path=Path(args.output_csv) if args.output_csv else None,
        )
        print(f"Results written to {out_path}")
        errors = sum(1 for r in rows if r["status"] == "error")
        if errors:
            print(f"{errors}/{len(rows)} alert(s) failed — check the CSV for details.", file=sys.stderr)
        return 1 if errors else 0

    return await execute(
        run,
        tier="rw",
        unlock=unlock_rw,                  # gate: shared RW passphrase, session-only
        unlock_at="lazy",
        params={
            "alert_ids": ",".join(alert_ids),
            "action": args.action,
            "classification": args.classification,
            "assigned_to": args.assigned_to or "",
            "dry_run": False,
        },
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
