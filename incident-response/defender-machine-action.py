#!/usr/bin/env python3
# NOTE: live-run status: see "What has and has not been run live" in README.md.
"""defender-machine-action — Unified Microsoft Defender for Endpoint machine-action runner (WRITE-SCOPE).

One --action switch over the async machineAction submit-then-poll model:
  isolate / unisolate / scan / collect-package / restrict / unrestrict / stop-quarantine.
Generalizes defender-unisolate-devices.py (which is kept, not deleted).

SAFETY (STAGE -> PAUSE -> SUBMIT): dry-run is the DEFAULT. Without --execute the script only
prints the plan and emits dry-run rows — a forgotten flag NEVER performs a live action. Live
execution needs --execute (+ an interactive CONFIRM prompt, skippable with --yes/--force).
--comment is required before any live action.

Auth: Microsoft confidential client. Token audience is the LEGACY securitycenter resource
(https://api.securitycenter.microsoft.com/.default — the proven defender-unisolate-devices.py
audience), while the endpoint HOST is https://api.security.microsoft.com/api. This audience-vs-host
split is an AADSTS-class live-verify item (confirm the token's roles claim at first credentialed run).

Environment variables:
    DEFENDER_RW_CLIENT_ID / DEFENDER_RW_CLIENT_SECRET   Required (write-scope app); unlocked via unlock_rw()
    DEFENDER_TENANT_ID    Required (falls back to AZURE_TENANT_ID)
    DEFENDER_VULN_SCOPE   Not used here — this script uses the securitycenter audience directly.

Permissions on the DEFENDER_RW app (application, admin consent):
    Machine.Isolate            isolate / unisolate
    Machine.Scan               scan
    Machine.CollectForensics   collect-package
    Machine.RestrictExecution  restrict / unrestrict
    Machine.StopAndQuarantine  stop-quarantine
    Machine.ReadWrite.All      REQUIRED for the machineaction status poll (poll 403s without it)

CSV columns (MachineActionResultRow):
    timestamp_utc, status, detail, device_id, action, machine_action_id, action_status

Output:
    defender-machine-action-results-{YYYY-MM-DD-HH-MM}.csv  (or --output-csv PATH)

Usage:
    python defender-machine-action.py --action isolate --device-ids d1,d2 --comment "IR-123"  # dry-run
    python defender-machine-action.py --action scan --device-ids d1 --comment "IR-123" --execute --yes
    python defender-machine-action.py --action stop-quarantine --device-ids d1 --sha1 ABC --comment x --execute
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Any

from shared.addons.context import AddonContext
from shared.cli import run_script
from shared.config import ensure_secrets_loaded
from shared.platform.defender import DefenderClient
from shared.io import load_csv_column, write_results_csv
from shared.progress import report
from shared.resolve import (
    ResolvedIdentity,
    ResolveError,
    ResolveResult,
    build_device_providers,
    require_unique,
    resolve_device,
)
from shared.result import MachineActionResultRow
from shared.secrets import unlock_rw

LOG = logging.getLogger(__name__)

_STEM = "defender-machine-action"
_DEVICE_ID_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_POLL_INTERVAL = 5  # seconds
_SUBMIT_DELAY = 0.7  # seconds between submits (rate-limit safety: 100/min, 1500/hr)
_TERMINAL = {"Succeeded", "Failed", "TimeOut", "Cancelled"}


class _Spec:
    """Per-action endpoint spec. A plain class (not @dataclass) so the module loads cleanly
    under importlib spec loaders that don't register it in sys.modules (the test harness)."""
    def __init__(self, path: str, needs_sha1: bool = False) -> None:
        self.path = path                # exact documented casing — do NOT normalize
        self.needs_sha1 = needs_sha1


# EXACT documented path casing per spec §3.3 (StopAndQuarantineFile has a capital S).
_ACTION_SPEC: dict[str, _Spec] = {
    "isolate": _Spec("/isolate"),
    "unisolate": _Spec("/unisolate"),
    "scan": _Spec("/runAntiVirusScan"),
    "collect-package": _Spec("/collectInvestigationPackage"),
    "restrict": _Spec("/restrictCodeExecution"),
    "unrestrict": _Spec("/unrestrictCodeExecution"),
    "stop-quarantine": _Spec("/StopAndQuarantineFile", needs_sha1=True),
}


# ---------------------------------------------------------------------------
# Body construction (pure)
# ---------------------------------------------------------------------------

def _build_body(action: str, comment: str, isolation_type: str, scan_type: str, sha1: str) -> dict[str, Any]:
    body: dict[str, Any] = {"Comment": comment}
    if action == "isolate":
        body["IsolationType"] = isolation_type
    elif action == "scan":
        body["ScanType"] = scan_type
    elif action == "stop-quarantine":
        body["Sha1"] = sha1
    return body


# ---------------------------------------------------------------------------
# Per-device async lifecycle (submit -> poll)
# ---------------------------------------------------------------------------

async def _run_action(
    defender, device_id: str, action: str,
    body: dict[str, Any], poll_timeout: int,
) -> MachineActionResultRow:
    spec = _ACTION_SPEC[action]
    submit = await defender.post(f"/machines/{device_id}{spec.path}", json=body)
    if submit.status_code // 100 != 2:
        # Surface the response verbatim (e.g. a 400 blocking-action message) — no cancel-and-retry.
        return MachineActionResultRow.error(
            device_id=device_id, action=action,
            detail=f"submit HTTP {submit.status_code}: {submit.text[:300]}",
        )
    machine_action_id = str((submit.json() or {}).get("id", "") or "")
    if not machine_action_id:
        return MachineActionResultRow.error(
            device_id=device_id, action=action, detail="submit returned no machineAction id",
        )

    start = time.monotonic()
    last_status = "Pending"
    while True:
        st = await defender.get(f"/machineactions/{machine_action_id}")
        if st.status_code // 100 != 2:
            return MachineActionResultRow.error(
                device_id=device_id, action=action, machine_action_id=machine_action_id,
                detail=f"poll HTTP {st.status_code}: {st.text[:200]}",
            )
        last_status = str((st.json() or {}).get("status", "") or "")
        if last_status in _TERMINAL:
            ok = last_status == "Succeeded"
            row_kwargs = dict(device_id=device_id, action=action,
                              machine_action_id=machine_action_id, action_status=last_status)
            if ok:
                return MachineActionResultRow.ok(**row_kwargs)
            return MachineActionResultRow.error(detail=f"action {last_status}", **row_kwargs)
        if time.monotonic() - start >= poll_timeout:
            return MachineActionResultRow.error(
                device_id=device_id, action=action, machine_action_id=machine_action_id,
                action_status="TimeOut",
                detail=f"poll timeout after {poll_timeout}s; last status {last_status}",
            )
        await asyncio.sleep(_POLL_INTERVAL)


# ---------------------------------------------------------------------------
# Input / output
# ---------------------------------------------------------------------------

def _resolve_targets(args: argparse.Namespace) -> list[tuple[str, str]]:
    """Return (raw_identifier, sha1) pairs at STAGE -- unresolved, format-agnostic
    (device_id / FQDN / hostname). sha1 is '' unless action is stop-quarantine.
    Resolution to a native Defender machine ID happens only at SUBMIT, via
    shared.resolve (RES-01) -- STAGE never filters or drops an identifier."""
    pairs: list[tuple[str, str]] = []
    if args.device_ids:
        ids = [d.strip() for d in args.device_ids.split(",") if d.strip()]
        pairs = [(d, args.sha1 or "") for d in ids]
    elif args.input_csv:
        ids = load_csv_column(args.input_csv, "device_id")
        sha1s: list[str] = []
        if args.action == "stop-quarantine":
            try:
                sha1s = load_csv_column(args.input_csv, "sha1")
            except (ValueError, FileNotFoundError):
                sha1s = []
        for i, d in enumerate(ids):
            row_sha1 = sha1s[i] if i < len(sha1s) else (args.sha1 or "")
            pairs.append((d, row_sha1))
    return pairs


async def _resolve_device_id_at_submit(device_id: str) -> tuple[str, str]:
    """Resolve one raw identifier to (native_device_id, error) -- SUBMIT-only (RES-01).

    A value already matching the 40-hex Defender machine-id form is treated as
    already-resolved: shared.resolve's Defender provider searches by
    computerDnsName (hostname), not by machine id, so a bare id can never satisfy
    that lookup and never needs to. Anything else (hostname/FQDN) is resolved via
    shared.resolve (RO-only, cross-tenant, RES-07) and gated by
    require_unique(destructive=True) -- an ambiguous/zero/partial-failure search
    raises a ResolveError whose message becomes `error`, never an auto-picked
    destructive target (RES-06).
    """
    if _DEVICE_ID_RE.match(device_id):
        return device_id, ""
    providers = [p for p in build_device_providers() if getattr(p, "source_name", "").startswith("defender/")]
    try:
        result = await resolve_device(device_id, providers=providers)
        ident = require_unique(result, destructive=True)
    except ResolveError as exc:
        return "", str(exc)
    return ident.native_id, ""


def _write_rows(rows: list[MachineActionResultRow], output_csv: str | None) -> Path:
    written = write_results_csv(rows, _STEM)
    if output_csv:
        final = Path(output_csv)
        final.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(written), str(final))
        return final
    return written


# ---------------------------------------------------------------------------
# SUBMIT cores — callable in-process (addon) or from main() (CLI)
# ---------------------------------------------------------------------------

async def resolve_machine_targets(
    pairs: list[tuple[str, str]],
    action: str,
) -> tuple[list[tuple[str, str, str]], list[MachineActionResultRow]]:
    """Resolve device identifiers at SUBMIT time (RES-01).

    Returns (resolved_pairs, error_rows) where resolved_pairs is a list of
    (raw_id, native_id, sha1) and error_rows holds MachineActionResultRow.error
    entries for targets that could not be resolved.

    Extracted from main() so the addon can call it in-process. Progress is emitted
    via shared.progress.report() (JSON line for CLI; in-process sink for addon).
    Resolution is RO-only (build_device_providers) and runs BEFORE the RW unlock
    so no write credential is needed at resolve time (RES-07).
    """
    resolved_pairs: list[tuple[str, str, str]] = []
    resolve_error_rows: list[MachineActionResultRow] = []
    for d, sha1 in pairs:
        native_id, err = await _resolve_device_id_at_submit(d)
        if err:
            LOG.error("Refusing %s on %s: %s", action, d, err)
            resolve_error_rows.append(
                MachineActionResultRow.error(device_id=d, action=action, detail=err)
            )
            report(d, "error", err[:200])
            continue
        resolved_pairs.append((d, native_id, sha1))
    return resolved_pairs, resolve_error_rows


async def execute_machine_actions(
    cfg,
    resolved_pairs: list[tuple[str, str, str]],
    action: str,
    comment: str,
    *,
    isolation_type: str | None,
    scan_type: str | None,
    poll_timeout: int,
    concurrency: int,
    app: Any = None,
    defender: "DefenderClient | None" = None,
) -> list[MachineActionResultRow]:
    """Execute machine actions with bounded concurrency + inter-submit delay.

    Shared SUBMIT core for BOTH main() (the CLI path) and the AddonSpec
    (defender_machine_action_addon.py) — extracted so the submit/poll/progress
    loop exists exactly once (a prior version had main() re-implement this
    loop inline, which is exactly the kind of silent-drift risk a shared core
    is meant to prevent).

    Two ways to supply the DefenderClient, matching each caller's credential
    source:
      - `defender=`: an already-open DefenderClient (main()'s
        `async with DefenderClient.from_env(cfg, tiers=["DEFENDER_RW"]) as
        defender:`). The CALLER owns its lifecycle — this function never
        closes an injected client.
      - `app=`: an MSAL confidential-client app (the addon wrapper's
        `ctx.app_for("DEFENDER", write=True)`) — built here into a fresh
        DefenderClient via DefenderClient.from_app(cfg, app), and closed in
        `finally` since this function built it.
    Exactly one of `defender`/`app` must be given; passing both or neither
    raises TypeError.

    Progress is emitted via shared.progress.report() for each target.
    """
    if (defender is None) == (app is None):
        raise TypeError(
            "execute_machine_actions requires exactly one of defender= or app= "
            f"(got defender={'set' if defender is not None else None}, "
            f"app={'set' if app is not None else None})"
        )
    owns_client = defender is None
    if owns_client:
        defender = DefenderClient.from_app(cfg, app)
    sem = asyncio.Semaphore(max(1, concurrency))
    try:
        async def _one(raw_id: str, device_id: str, sha1: str) -> MachineActionResultRow:
            async with sem:
                if _ACTION_SPEC[action].needs_sha1 and not sha1:
                    row = MachineActionResultRow.error(
                        device_id=device_id, action=action, detail="stop-quarantine requires sha1",
                    )
                else:
                    body = _build_body(action, comment,
                                       isolation_type or "Full", scan_type or "Quick", sha1)
                    row = await _run_action(defender, device_id, action, body, poll_timeout)
                    await asyncio.sleep(_SUBMIT_DELAY)
                # Emit progress keyed on raw_id (the same basis
                # api/actions.py:_extract_targets() pre-seeded the job rows with).
                report(raw_id, row.status, (row.detail or "")[:200])
                return row

        raw = await asyncio.gather(
            *[_one(rid, d, s) for rid, d, s in resolved_pairs], return_exceptions=True
        )
        rows: list[MachineActionResultRow] = []
        for i, r in enumerate(raw):
            if isinstance(r, MachineActionResultRow):
                rows.append(r)
            else:
                rid = resolved_pairs[i][0]
                detail = f"unexpected error: {r!r}"
                rows.append(
                    MachineActionResultRow.error(device_id=resolved_pairs[i][1], action=action, detail=detail)
                )
                report(rid, "error", detail[:200])
    finally:
        if owns_client:
            await defender.aclose()

    return rows


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Unified Defender for Endpoint machine-action runner (write-scope; dry-run default).",
    )
    p.add_argument("--action", required=True, choices=list(_ACTION_SPEC))
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--device-ids", help="Comma-separated MDE device (machine) IDs")
    src.add_argument("--input-csv", metavar="PATH", help="CSV with device_id (+ sha1 for stop-quarantine)")
    p.add_argument("--comment", help="Comment recorded on the action (required for --execute)")
    p.add_argument("--isolation-type", choices=["Full", "Selective", "UnManagedDevice"], default="Full")
    p.add_argument("--scan-type", choices=["Quick", "Full"], default="Quick")
    p.add_argument("--sha1", help="Attachment SHA1 (stop-quarantine; or a sha1 CSV column)")
    p.add_argument("--poll-timeout", type=int, default=300, help="machineaction status poll timeout (s)")
    p.add_argument("--concurrency", type=int, default=1, help="Max concurrent submits (default 1)")
    p.add_argument("--execute", action="store_true", help="Perform the live action (default: dry-run)")
    p.add_argument("--yes", "--force", dest="yes", action="store_true", help="Skip the CONFIRM prompt")
    p.add_argument("--output-csv", metavar="PATH", help="Override output CSV path")
    return p.parse_args(argv)


async def main(cfg: Any) -> int:
    args = _parse_args()
    action = args.action
    if args.isolation_type != "Full" and action != "isolate":
        LOG.warning("--isolation-type ignored for action %s", action)
    if args.scan_type != "Quick" and action != "scan":
        LOG.warning("--scan-type ignored for action %s", action)
    comment = args.comment or "automated machine action (dry-run)"

    # STAGE: resolve targets (zero write calls)
    pairs = _resolve_targets(args)
    if not pairs:
        print("No target device IDs resolved.", file=sys.stderr)
        return 1
    device_ids = [d for d, _ in pairs]
    head = ", ".join(device_ids[:5]) + (f" (+{len(device_ids) - 5} more)" if len(device_ids) > 5 else "")
    print(f"MACHINE-ACTION PLAN: action={action} targets={len(device_ids)} [{head}]")

    # PAUSE: dry-run is the DEFAULT — no credentials needed
    if not args.execute:
        rows = [MachineActionResultRow.dry_run(device_id=d, action=action,
                                               detail="dry-run (use --execute to run live)")
                for d in device_ids]
        out = _write_rows(rows, args.output_csv)
        print(f"[dry-run] {len(rows)} target(s) planned, no API call made -> {out}")
        return 0

    # SUBMIT gate: --comment is mandatory for any live action
    if not args.comment:
        print("Refused: --comment is required for --execute.", file=sys.stderr)
        return 2

    # SUBMIT: RO-only cross-tenant resolution BEFORE the RW unlock (least privilege,
    # RES-07). resolve_machine_targets emits progress per refused target (RES-02/06).
    await ensure_secrets_loaded()
    resolved_pairs, resolve_error_rows = await resolve_machine_targets(pairs, action)

    if not resolved_pairs:
        out = _write_rows(resolve_error_rows, args.output_csv)
        print(f"Refused: 0 target(s) resolved to a unique device -> {out}")
        return 1

    # Interactive CONFIRM prompt (skippable with --yes/--force)
    if not args.yes and sys.stdin.isatty():
        if input("Type 'CONFIRM' to proceed: ").strip() != "CONFIRM":
            print("Aborted.", file=sys.stderr)
            return 1
    elif args.yes:
        LOG.warning("CONFIRM prompt skipped via --yes/--force (automation override).")

    # Build an AddonContext directly -- no execute() dispatch, since this script's
    # CONFIRM-prompt / --comment-gate / dry-run-default control flow doesn't fit
    # execute()'s one-shot params model (same precedent as
    # kpi-reporting/defender-poll-to-csv.py). platforms=() means from_env() builds
    # nothing and touches no credential at construction time.
    ctx = await AddonContext.from_env(cfg, tier="rw", platforms=())
    ctx.unlock = unlock_rw

    # Unlock RW credentials (session-only passphrase; refuses non-TTY by design) --
    # ctx.ensure_rw() replaces the old `await unlock_rw()` call site exactly.
    await ctx.ensure_rw()

    # SUBMIT: DEFENDER_RW tier exactly (main commit 7fe12756) — no RO fallback for
    # a write-scope call. ctx.client("defender", write=True) replaces
    # DefenderClient.from_env(cfg, tiers=["DEFENDER_RW"]) -- strict RW-only, never
    # an RO fallback. Delegates the actual submit/poll/progress loop (bounded
    # concurrency + inter-submit delay) to execute_machine_actions() — the SAME
    # function the addon wrapper calls in-process — passing the built client so
    # execute_machine_actions never closes it (ctx.aclose() in finally below owns
    # that lifecycle instead, matching the AddonContext write-client convention).
    try:
        defender = ctx.client("defender", write=True)
        rows = await execute_machine_actions(
            cfg, resolved_pairs, action, comment,
            isolation_type=args.isolation_type, scan_type=args.scan_type,
            poll_timeout=args.poll_timeout, concurrency=args.concurrency,
            defender=defender,
        )
    finally:
        await ctx.aclose()

    rows = rows + resolve_error_rows
    out = _write_rows(rows, args.output_csv)
    ok = sum(1 for r in rows if r.status == "ok")
    errors = sum(1 for r in rows if r.status == "error")
    print(f"Wrote {len(rows)} row(s) ({ok} ok, {errors} error) -> {out}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(run_script(main))
