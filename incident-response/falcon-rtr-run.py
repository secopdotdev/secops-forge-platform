#!/usr/bin/env python3
# NOTE: live-run status: see "What has and has not been run live" in README.md.
"""falcon-rtr-run — Run a CrowdStrike Real Time Response command across hosts (WRITE-SCOPE).

Runs an RTR command on one or more Falcon-managed hosts via the stateful per-host session
lifecycle (init -> execute -> poll -> delete) and collects per-host output to CSV.

SAFETY (STAGE -> PAUSE -> SUBMIT): dry-run is the DEFAULT. Without --execute the script only
prints the plan and emits dry-run rows — a forgotten flag NEVER runs a live command. Live
execution needs --execute (+ an interactive CONFIRM prompt, skippable with --yes/--force).
Admin-tier commands (run arbitrary code) need --admin AND --i-understand-admin on top of --execute.

RTR is three-tier; the base command picks the tier:
  read-only        ls/ps/netstat/cat/env/ipconfig/...  -> RealTimeResponse.execute_command         (RTR Read)
  active-responder get/cp/rm/mv/kill/zip/...           -> .execute_active_responder_command        (RTR Write)
  admin            put/run/runscript/...               -> RealTimeResponseAdmin.execute_admin_command (RTR admin Write)
(NOTE: `get` is active-responder, not read-only.)

Fleet-path optimization (HUNT-01): read-tier commands run through FalconPy's RTR BATCH API
(batch_init_sessions + batch_command) — ONE API round trip for session init and ONE for command
execution across the WHOLE target fleet, instead of the N-per-host init/execute/poll/delete calls
active-responder and admin commands still use (those tiers have no equivalent single-call batch
command execution in FalconPy for the general case).

--persist keeps a session (or batch) open across MULTIPLE --command values (repeatable flag)
instead of tearing down and re-initializing between commands. A keep-alive call
(pulse_session for a per-host session, batch_refresh_sessions for a batch) fires on an interval
during a long persisted run so CrowdStrike's ~10-minute RTR session idle timeout is never hit.

--cancel-blocking aborts a stuck per-host poll loop after --cancel-blocking-after seconds
(default 30) instead of waiting the full --poll-timeout — an escape hatch for a command that
never completes. The session is still torn down (delete_session, unconditionally, as always).

ASSUMPTION (flag for live verification, mirrors the existing FQL-escaping note in shared/kql.py):
batch_init_sessions' per-host resource shape is read defensively from either
body.combined.resources[aid] or the flatter body.resources[aid] — CrowdStrike's public RTR-batch
schema documents combined.resources for batch_command/batch_active_responder_command, but
batch_init_sessions' own per-host resource key has not been confirmed against a live tenant.

Auth: FalconPy (bypasses shared/auth), synchronous (run_in_executor). Uses FALCON_RW_*.
Credentials are unlocked via unlock_rw() (session-only passphrase).

Environment variables:
    FALCON_RW_CLIENT_ID / FALCON_RW_CLIENT_SECRET   Required (write-scope app); unlocked via unlock_rw()
    FALCON_CLOUD              Optional. us-1 | us-2 | eu-1 | us-gov-1 (default us-1)

CrowdStrike API scopes on the FALCON_RW app:
    Real time response - Read            (read-only tier; always)
    Real time response - Write           (active-responder tier)
    Real time response (admin) - Write   (admin tier; --admin only — elevated, least-privilege may omit)
    Hosts - Read                         (hostname -> device_id resolution)

CSV columns (RtrResultRow):
    timestamp_utc, status, detail, device_id, command, session_id, complete, stdout_excerpt

Usage:
    python falcon-rtr-run.py --device-ids d1,d2 --command "ps"            # dry-run (default)
    python falcon-rtr-run.py --device-ids d1 --command "ps" --execute --yes
    python falcon-rtr-run.py --input-csv hosts.csv --command "get C:/x" --execute
    python falcon-rtr-run.py --device-ids d1 --command "runscript -Raw='...'" --admin --i-understand-admin --execute
    # multi-command persisted session (one session/batch, kept alive across commands):
    python falcon-rtr-run.py --device-ids d1,d2 --command "ps" --command "netstat" \\
        --persist --execute --yes
    # abort a stuck command after 15s instead of the full --poll-timeout:
    python falcon-rtr-run.py --device-ids d1 --command "ps" --cancel-blocking \\
        --cancel-blocking-after 15 --execute --yes
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import logging
import os
import shutil
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Optional


from shared.addons.context import AddonContext, MissingCredentialsError
from shared.cli import run_script
from shared.config import ensure_secrets_loaded
from shared.hunt.context import parse_dt
from shared.io import load_csv_column, write_results_csv
from shared.platform.falcon import FalconClient
from shared.resolve import (
    ResolvedIdentity,
    ResolveError,
    ResolveResult,
    build_device_providers,
    require_unique,
    resolve_device,
)
from shared.result import RtrResultRow
from shared.secrets import unlock_rw

LOG = logging.getLogger(__name__)

_STEM = "falcon-rtr-run"
_VALID_CLOUDS = frozenset({"us-1", "us-2", "eu-1", "us-gov-1"})
_POLL_INTERVAL = 2  # seconds
_STDOUT_MAX = 2000
_KEEPALIVE_INTERVAL_S = 240      # RTR sessions expire ~10min idle; refresh well before that
_DEFAULT_CANCEL_BLOCKING_AFTER_S = 30

_READ = ("ls", "ps", "netstat", "cat", "env", "filehash", "getsid", "ipconfig", "mount", "reg")
_ACTIVE = ("get", "cp", "rm", "mv", "mkdir", "kill", "restart", "zip", "encrypt")
_ADMIN = ("put", "run", "runscript", "map", "unmap")
_COMMAND_TIER: dict[str, str] = {
    **{c: "read" for c in _READ},
    **{c: "active_responder" for c in _ACTIVE},
    **{c: "admin" for c in _ADMIN},
}


# ---------------------------------------------------------------------------
# Tier routing (pure)
# ---------------------------------------------------------------------------

def _base_command(command: str) -> str:
    return command.strip().split(maxsplit=1)[0] if command.strip() else ""


def _tier_for(command: str) -> str:
    """Map a command string to its RTR tier. Unknown base commands are REJECTED (fail-fast:
    a write-scope tool must not run an unrecognized command; extend _COMMAND_TIER if legitimate)."""
    base = _base_command(command)
    tier = _COMMAND_TIER.get(base)
    if tier is None:
        raise ValueError(f"unknown RTR base command '{base}' — not in the allowed tier table")
    return tier


# ---------------------------------------------------------------------------
# FalconClient construction — ONE FALCON PATH: every caller (CLI main() below and
# the in-process addon wrapper in falcon_rtr_run_addon.py) builds its write-scope
# FalconClient through ctx.client("falcon", write=True), never its own throwaway
# client. No _build_rtr/FalconClient.create here — see main()'s SUBMIT block.
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Per-host lifecycle (synchronous — run in executor)
# ---------------------------------------------------------------------------

def _first_resource(resp: dict[str, Any]) -> dict[str, Any]:
    return ((resp.get("body") or {}).get("resources") or [{}])[0] or {}


def _errors_msg(resp: dict[str, Any]) -> str:
    errs = (resp.get("body") or {}).get("errors") or []
    return "; ".join(e.get("message", str(e)) for e in errs if isinstance(e, dict))


# ---------------------------------------------------------------------------
# --script-file upload-then-CloudFile admin path (D-02, D-04)
# ---------------------------------------------------------------------------

def _script_sha256(script_body: str) -> str:
    """SHA256 hex digest of a script body -- the ONLY form of the script body that may ever
    appear in a log line, RtrResultRow.detail, or exception message (Pitfall 5)."""
    return hashlib.sha256(script_body.encode("utf-8")).hexdigest()


async def _upload_script(falcon: FalconClient, script_name: str, script_body: str) -> str:
    """create_scripts_v2 ONCE per SUBMIT run (never per-host -- Pitfall 4). permission_type
    is hardcoded to "group" per D-02 (usable by all RTR Admins -- the only population that can
    ever invoke admin-tier runscript in the first place). Returns the created script's id;
    raises RuntimeError (via FalconClient.call) on a non-2xx response or a missing id."""
    script_id = await falcon.call(
        "RealTimeResponseAdmin", "create_scripts_v2",
        name=script_name,
        description="secops-forge fleet-exec upload",
        permission_type="group",
        content=script_body,
        platform=["windows"],
    )
    script_id_str = str(script_id[0].get("id", "") if script_id else "")
    if not script_id_str:
        raise RuntimeError("create_scripts_v2 returned no script id")
    return script_id_str


async def _cleanup_script(falcon: FalconClient, script_id: str) -> None:
    """delete_scripts(ids=<str>) -- singular string, NEVER a list (Pitfall 3). Unconditional,
    non-fatal teardown mirroring _run_on_host's delete_session discipline exactly."""
    try:
        await falcon.call("RealTimeResponseAdmin", "delete_scripts", ids=script_id)
    except Exception as exc:  # never let teardown mask the per-host results
        LOG.warning("delete_scripts failed for %s: %s", script_id, exc)


async def _run_on_host(
    falcon: FalconClient, device_id: str, command: str, tier: str,
    queue_offline: bool, poll_timeout: int,
    *,
    cancel_blocking: bool = False,
    cancel_blocking_after: int = _DEFAULT_CANCEL_BLOCKING_AFTER_S,
) -> RtrResultRow:
    """init -> execute -> poll -> delete (delete ALWAYS, in finally). Returns one row.

    cancel_blocking: when True, the poll loop aborts (and still tears the session down)
    after cancel_blocking_after seconds instead of waiting the full poll_timeout — an
    escape hatch for a command that never completes (HUNT-01 --cancel-blocking).
    """
    session_id = ""
    try:
        try:
            init_resources = await falcon.call(
                "RealTimeResponse", "init_session",
                device_id=device_id, queue_offline=queue_offline,
            )
            session_id = str(init_resources[0].get("session_id", "") or "") if init_resources else ""
            if not session_id:
                return RtrResultRow.error(device_id=device_id, command=command,
                                          detail="init_session returned no session_id")
        except RuntimeError as exc:
            return RtrResultRow.error(device_id=device_id, command=command,
                                      detail=f"init_session failed: {str(exc)}")

        base = _base_command(command)
        try:
            ex_resources = await falcon.call(
                "RealTimeResponse" if tier == "read" else (
                    "RealTimeResponse" if tier == "active_responder" else "RealTimeResponseAdmin"
                ),
                "execute_command" if tier == "read" else (
                    "execute_active_responder_command" if tier == "active_responder" else "execute_admin_command"
                ),
                base_command=base, command_string=command, session_id=session_id,
            )
            ex_res = ex_resources[0] if ex_resources else {}
            cloud_request_id = str(ex_res.get("cloud_request_id", "") or "")
            sequence_id = int(ex_res.get("sequence_id", 0) or 0)
        except RuntimeError as exc:
            return RtrResultRow.error(device_id=device_id, command=command, session_id=session_id,
                                      detail=f"execute failed: {str(exc)}")

        effective_timeout = poll_timeout
        if cancel_blocking:
            effective_timeout = min(poll_timeout, cancel_blocking_after)

        start = time.monotonic()
        while True:
            try:
                st_resources = await falcon.call(
                    "RealTimeResponse" if tier == "read" else (
                        "RealTimeResponse" if tier == "active_responder" else "RealTimeResponseAdmin"
                    ),
                    "check_command_status" if tier == "read" else (
                        "check_active_responder_command_status" if tier == "active_responder" else "check_admin_command_status"
                    ),
                    cloud_request_id=cloud_request_id, sequence_id=sequence_id,
                )
                res = st_resources[0] if st_resources else {}
            except RuntimeError as exc:
                return RtrResultRow.error(device_id=device_id, command=command, session_id=session_id,
                                          complete=False, detail=f"check status failed: {str(exc)}")

            if res.get("complete"):
                stdout = str(res.get("stdout", "") or "")[:_STDOUT_MAX]
                stderr = str(res.get("stderr", "") or "")
                if stderr:
                    return RtrResultRow.error(
                        device_id=device_id, command=command, session_id=session_id,
                        complete=True, stdout_excerpt=stdout,
                        detail=stderr[:500],
                    )
                return RtrResultRow.ok(
                    device_id=device_id, command=command, session_id=session_id,
                    complete=True, stdout_excerpt=stdout,
                )
            if time.monotonic() - start >= effective_timeout:
                detail = (
                    f"canceled: command appeared to be blocking after {effective_timeout}s "
                    f"(--cancel-blocking)"
                    if cancel_blocking and effective_timeout < poll_timeout
                    else f"poll timeout after {poll_timeout}s"
                )
                return RtrResultRow.error(
                    device_id=device_id, command=command, session_id=session_id,
                    complete=False, detail=detail,
                )
            time.sleep(_POLL_INTERVAL)
    finally:
        if session_id:
            try:
                await falcon.call("RealTimeResponse", "delete_session", session_id=session_id)
            except Exception as exc:  # never let teardown mask the result
                LOG.warning("delete_session failed for %s: %s", session_id, exc)


async def _run_persisted_host(
    falcon: FalconClient, device_id: str, commands: list[str], tier: str,
    queue_offline: bool, poll_timeout: int,
    *,
    cancel_blocking: bool = False,
    cancel_blocking_after: int = _DEFAULT_CANCEL_BLOCKING_AFTER_S,
    keepalive_interval: int = _KEEPALIVE_INTERVAL_S,
) -> list[RtrResultRow]:
    """--persist multi-command mode for a SINGLE host: one session, N commands.

    init ONCE -> [pulse_session keep-alive if idle] -> execute -> poll, repeated per
    command -> delete ONCE at the end (finally). Only reached for active-responder/admin
    tiers (the read tier's --persist path goes through the batch fleet path instead).
    """
    session_id = ""
    rows: list[RtrResultRow] = []
    last_pulse = time.monotonic()
    try:
        try:
            init_resources = await falcon.call(
                "RealTimeResponse", "init_session",
                device_id=device_id, queue_offline=queue_offline,
            )
            session_id = str(init_resources[0].get("session_id", "") or "") if init_resources else ""
            if not session_id:
                return [RtrResultRow.error(device_id=device_id, command=c,
                                           detail="init_session returned no session_id")
                        for c in commands]
        except RuntimeError as exc:
            return [RtrResultRow.error(device_id=device_id, command=c,
                                       detail=f"init_session failed: {str(exc)}")
                    for c in commands]

        # Only active_responder/admin reach this function -- read-tier --persist runs
        # go through the batch fleet path (_run_batch_read) instead. A prior version
        # kept a dead "if tier == read" branch here that could never execute (flagged
        # by adversarial review as misleading to a future maintainer); removed.
        service_class = "RealTimeResponse" if tier == "active_responder" else "RealTimeResponseAdmin"
        execute_method = "execute_active_responder_command" if tier == "active_responder" else "execute_admin_command"
        check_method = "check_active_responder_command_status" if tier == "active_responder" else "check_admin_command_status"

        for command in commands:
            if time.monotonic() - last_pulse >= keepalive_interval:
                try:
                    await falcon.call("RealTimeResponse", "pulse_session", device_id=device_id)
                    last_pulse = time.monotonic()
                except Exception as exc:  # keep-alive failure never aborts the run
                    LOG.warning("pulse_session failed for %s: %s", device_id, exc)

            base = _base_command(command)
            try:
                ex_resources = await falcon.call(
                    service_class, execute_method,
                    base_command=base, command_string=command, session_id=session_id,
                )
                ex_res = ex_resources[0] if ex_resources else {}
                cloud_request_id = str(ex_res.get("cloud_request_id", "") or "")
                sequence_id = int(ex_res.get("sequence_id", 0) or 0)
            except RuntimeError as exc:
                rows.append(RtrResultRow.error(
                    device_id=device_id, command=command, session_id=session_id,
                    detail=f"execute failed: {str(exc)}",
                ))
                continue

            effective_timeout = min(poll_timeout, cancel_blocking_after) if cancel_blocking else poll_timeout
            start = time.monotonic()
            while True:
                try:
                    st_resources = await falcon.call(
                        service_class, check_method,
                        cloud_request_id=cloud_request_id, sequence_id=sequence_id,
                    )
                    res = st_resources[0] if st_resources else {}
                except RuntimeError as exc:
                    rows.append(RtrResultRow.error(
                        device_id=device_id, command=command, session_id=session_id,
                        complete=False, detail=f"check status failed: {str(exc)}",
                    ))
                    break

                if res.get("complete"):
                    stdout = str(res.get("stdout", "") or "")[:_STDOUT_MAX]
                    stderr = str(res.get("stderr", "") or "")
                    if stderr:
                        rows.append(RtrResultRow.error(
                            device_id=device_id, command=command, session_id=session_id,
                            complete=True, stdout_excerpt=stdout,
                            detail=stderr[:500],
                        ))
                    else:
                        rows.append(RtrResultRow.ok(
                            device_id=device_id, command=command, session_id=session_id,
                            complete=True, stdout_excerpt=stdout,
                        ))
                    break
                if time.monotonic() - start >= effective_timeout:
                    detail = (
                        f"canceled: command appeared to be blocking after {effective_timeout}s "
                        f"(--cancel-blocking)"
                        if cancel_blocking and effective_timeout < poll_timeout
                        else f"poll timeout after {poll_timeout}s"
                    )
                    rows.append(RtrResultRow.error(
                        device_id=device_id, command=command, session_id=session_id,
                        complete=False, detail=detail,
                    ))
                    break
                time.sleep(_POLL_INTERVAL)
        return rows
    finally:
        if session_id:
            try:
                await falcon.call("RealTimeResponse", "delete_session", session_id=session_id)
            except Exception as exc:  # never let teardown mask the results
                LOG.warning("delete_session failed for %s: %s", session_id, exc)


# ---------------------------------------------------------------------------
# Fleet-path optimization (read tier only): FalconPy RTR batch API
# ---------------------------------------------------------------------------

def _batch_resource(body: dict[str, Any], device_id: str) -> dict[str, Any]:
    """Return one host's resource dict from a batch response body.

    ASSUMPTION (see module docstring): batch_command/batch_active_responder_command
    responses nest per-host resources under body.combined.resources[aid] per CrowdStrike's
    public RTR-batch schema; batch_init_sessions' own shape is read defensively from
    either combined.resources or the flatter top-level resources, since that specific
    call's shape has not been confirmed against a live tenant.
    """
    combined = ((body.get("combined") or {}).get("resources") or {})
    if device_id in combined:
        return combined[device_id] or {}
    flat = body.get("resources") or {}
    val = flat.get(device_id)
    if isinstance(val, dict):
        return val
    if isinstance(val, str):  # batch_init_sessions may return aid -> session_id directly
        return {"session_id": val}
    return {}


async def _run_batch_read(
    falcon: FalconClient, device_ids: list[str], commands: list[str],
    queue_offline: bool, poll_timeout: int,
    *,
    persist: bool = False,
    keepalive_interval: int = _KEEPALIVE_INTERVAL_S,
) -> list[RtrResultRow]:
    """Fleet-path optimization (HUNT-01): ONE batch_init_sessions call for ALL hosts, then
    ONE batch_command call per command for ALL hosts — instead of N per-host
    init/execute/poll/delete round trips. Read tier only (batch_command is documented as
    read-only-command batch execution).

    persist=True keeps the SAME batch_id across multiple commands, refreshing via
    batch_refresh_sessions when the interval between commands exceeds keepalive_interval.

    SESSION LIFETIME (gap-007 fix, 2026-07-07): FalconPy's RealTimeResponse class exposes
    batch_init_sessions/batch_refresh_sessions/batch_command but has NO batch-session-delete
    equivalent (confirmed by introspecting the installed SDK, crowdstrike-falconpy 1.6.3 --
    RealTimeResponse's full batch/session method surface is BatchInitSessions,
    BatchRefreshSessions, BatchCmd, BatchActiveResponderCmd, BatchGetCmd(Status); only the
    SINGULAR RTR_DeleteSession/delete_session exists for teardown). Rather than leave every
    batch session for CrowdStrike to expire on its own, this function now explicitly tears
    down each live host's individual session after all commands complete, reusing the
    per-host session_id already extracted by _batch_resource() (previously used only for
    init_failed detection) and the SAME singular delete_session() API the per-host path
    (_run_on_host/_run_persisted_host) already uses in its own finally block, matching that
    path's non-fatal try/except-and-LOG.warning teardown style exactly.

    WORKING ASSUMPTION (unverified against a live tenant -- mirrors this function's own
    pre-existing _batch_resource() ASSUMPTION docstring immediately above): the per-host
    session_id returned in the batch_init_sessions response body is deletable via the same
    RTR_DeleteSession endpoint used for non-batch sessions. If this proves incorrect live
    (e.g. delete_session consistently errors for a batch-derived session_id), the per-host
    try/except below already logs a WARNING and continues rather than raising, so a live
    tenant surfacing this would show up as observable delete_session failures -- not a
    silent regression -- and would re-open gap-007 with concrete evidence rather than
    leaving the assumption unverified indefinitely.
    """
    LOG.info(
        "Opening a batch RTR session for %d host(s); each host's individual session will "
        "be torn down via delete_session() after all commands complete (gap-007 fix).",
        len(device_ids),
    )
    try:
        body = await falcon.call_raw(
            "RealTimeResponse", "batch_init_sessions",
            host_ids=device_ids, queue_offline=queue_offline,
        )
        # batch_id is a top-level field of the batch_init_sessions response body,
        # not inside resources. call_raw() returns the full body dict.
        batch_id = str(body.get("batch_id", "") or "")
    except RuntimeError as exc:
        err = str(exc)
        return [
            RtrResultRow.error(device_id=d, command=c, detail=f"batch_init_sessions failed: {err}")
            for d in device_ids for c in commands
        ]

    if not batch_id:
        return [
            RtrResultRow.error(device_id=d, command=c, detail="batch_init_sessions returned no batch_id")
            for d in device_ids for c in commands
        ]

    # Per-host init failures/offline hosts: surface as error rows for every command, and
    # exclude from the batch_command optional_hosts set (a host with no session cannot run).
    init_failed: set[str] = set()
    for d in device_ids:
        res = _batch_resource(body, d)
        # A host with no session_id has no live RTR session, full stop -- whether or not
        # CrowdStrike also happened to report complete=False. A host entirely absent from
        # the response (res == {}) must NOT be treated as live via complete's True default;
        # that previously let missing-resource hosts silently fall through and later be
        # reported "ok" with empty output instead of flagged as init-failed.
        if not res.get("session_id"):
            init_failed.add(d)

    rows: list[RtrResultRow] = []
    for d in init_failed:
        rows.extend(RtrResultRow.error(device_id=d, command=c, detail="batch_init_sessions: no session for host")
                     for c in commands)

    live_hosts = [d for d in device_ids if d not in init_failed]
    if not live_hosts:
        return rows

    last_refresh = time.monotonic()
    for command in commands:
        if persist and time.monotonic() - last_refresh >= keepalive_interval:
            try:
                await falcon.call("RealTimeResponse", "batch_refresh_sessions", batch_id=batch_id)
                last_refresh = time.monotonic()
            except Exception as exc:  # keep-alive failure never aborts the run
                LOG.warning("batch_refresh_sessions failed for batch %s: %s", batch_id, exc)

        base = _base_command(command)
        try:
            resp_body = await falcon.call_raw(
                "RealTimeResponse", "batch_command",
                batch_id=batch_id, base_command=base, command_string=command,
                optional_hosts=live_hosts, timeout=poll_timeout,
            )
            # resp_body["combined"]["resources"] is the per-host dict; _batch_resource
            # reads combined first, then falls back to flat resources.
        except RuntimeError as exc:
            err = str(exc)
            rows.extend(RtrResultRow.error(device_id=d, command=command, session_id=batch_id,
                                           detail=f"batch_command failed: {err}")
                        for d in live_hosts)
            continue

        for d in live_hosts:
            res = _batch_resource(resp_body, d)
            stdout = str(res.get("stdout", "") or "")[:_STDOUT_MAX]
            stderr = str(res.get("stderr", "") or "")
            complete = bool(res.get("complete", True))
            errors_field = res.get("errors") or []
            err_msg = "; ".join(
                e.get("message", str(e)) for e in errors_field if isinstance(e, dict)
            )
            if not complete:
                rows.append(RtrResultRow.error(
                    device_id=d, command=command, session_id=batch_id,
                    complete=False, detail=f"batch command did not complete within {poll_timeout}s",
                ))
            elif stderr or err_msg:
                rows.append(RtrResultRow.error(
                    device_id=d, command=command, session_id=batch_id,
                    complete=True, stdout_excerpt=stdout, detail=(stderr or err_msg)[:500],
                ))
            else:
                rows.append(RtrResultRow.ok(
                    device_id=d, command=command, session_id=batch_id,
                    complete=True, stdout_excerpt=stdout,
                ))

    # gap-007 fix: tear down each live host's individual session now that all commands
    # have completed (once per host, not per command -- correct for both the single-command
    # and persist=True multi-command cases since this runs once, after the command loop).
    # init_failed hosts are excluded from live_hosts already, so they never had a session to
    # tear down. Non-fatal per host, matching the per-host path's own teardown style: a
    # failure for one host must never mask results or abort teardown for the others.
    for d in live_hosts:
        host_session_id = str(_batch_resource(body, d).get("session_id", "") or "")
        if not host_session_id:
            continue
        try:
            await falcon.call("RealTimeResponse", "delete_session", session_id=host_session_id)
        except Exception as exc:  # never let teardown mask the results
            LOG.warning("delete_session failed for batch host %s (session %s): %s",
                        d, host_session_id, exc)

    return rows


# ---------------------------------------------------------------------------
# Hostname resolution -- SUBMIT-only via shared.resolve (RES-01, RO-only RES-07)
# ---------------------------------------------------------------------------

async def _resolve_hostnames_via_shared(hostnames: list[str]) -> tuple[list[str], list[RtrResultRow]]:
    """Resolve hostnames -> Falcon device_ids at SUBMIT, generalizing the old inline
    single-source `_resolve_via_hosts` (RW-credentialed Hosts query) into the shared,
    RO-only, error-aware, cross-source resolver (RES-07). Filtered to Falcon-platform
    providers only -- this script only ever acts on Falcon hosts.

    Each hostname is resolved and gated independently: `require_unique(destructive=True)`
    refuses loudly (ambiguous / zero-match / partial-failure) and that hostname becomes
    an error row rather than a target for the live RTR command (RES-06).
    """
    providers = [p for p in build_device_providers() if getattr(p, "source_name", "").startswith("falcon/")]
    device_ids: list[str] = []
    error_rows: list[RtrResultRow] = []
    for hostname in hostnames:
        try:
            result = await resolve_device(hostname, providers=providers)
            ident = require_unique(result, destructive=True)
        except ResolveError as exc:
            LOG.error("Refusing RTR command on %s: %s", hostname, exc)
            error_rows.append(RtrResultRow.error(device_id=hostname, detail=str(exc)))
            continue
        LOG.info("Resolved %s -> %s", hostname, ident.confirm_line())
        device_ids.append(ident.native_id)
    return device_ids, error_rows


# ---------------------------------------------------------------------------
# D-08: most-recent-wins resolver wrapper for the --script-file path ONLY (RES-01
# STAGE-timing shift + a disclosed ambiguous-match auto-pick). A SIBLING of
# _resolve_hostnames_via_shared above -- never calls require_unique, never
# modifies shared/resolve.py. Every OTHER caller of shared/resolve.py (including
# this script's own --command path via _resolve_hostnames_via_shared) is
# untouched and keeps require_unique(destructive=True)'s loud ambiguous-match
# refusal.
# ---------------------------------------------------------------------------

def _most_recent(candidates: list[ResolvedIdentity]) -> Optional[ResolvedIdentity]:
    """Pick the candidate with the max last_seen, excluding any candidate whose
    last_seen is None or fails to parse as a timezone-aware datetime (parse_dt
    returns None on either). Returns None when no candidate survives -- the
    caller must refuse rather than pick arbitrarily (D-08's None-safe tiebreak)."""
    dated = [(c, parse_dt(c.last_seen or "")) for c in candidates]
    dated = [(c, dt) for c, dt in dated if dt is not None]
    if not dated:
        return None
    return max(dated, key=lambda pair: pair[1])[0]


async def _resolve_hostnames_for_script(hostnames: list[str]) -> tuple[list[str], list[RtrResultRow]]:
    """Resolve hostnames -> Falcon device_ids for the --script-file path ONLY (D-08).

    A SIBLING of _resolve_hostnames_via_shared: same falcon-only provider set, same
    per-hostname loop and RtrResultRow error-row shape -- but inspects
    ResolveResult.matched/.errored_sources directly instead of calling
    require_unique, and applies a disclosed, None-safe, timezone-aware
    max-last_seen auto-pick on a genuinely-ambiguous (>1) match instead of
    refusing. Intended to be called at STAGE (before the dry-run gate) so the
    picked device_id + every rejected candidate land in the dry-run preview the
    operator reads before the admin double-ack -- never SUBMIT-only.

    Decision per hostname's ResolveResult:
      - errored_sources present -> refusal row (an incomplete search can't be
        trusted -- the same principle require_unique enforces; the D-08
        deviation is ONLY about the >1-match case, not about tolerating
        errored sources).
      - 0 matches -> refusal row (loud no-op guard, same as today).
      - exactly 1 match -> that candidate's native_id, no disclosure row needed.
      - >1 matches -> auto-pick the max-last_seen candidate (None-safe,
        tz-aware); if no candidate has a usable last_seen, refuse rather than
        pick arbitrarily. On a pick, emit ONE disclosure row per hostname whose
        device_id is the picked native_id and whose detail names every
        candidate via confirm_line() (native_id + last_seen) plus which one was
        auto-selected -- so the STAGE preview shows exactly what was picked and
        what was rejected.
    """
    providers = [p for p in build_device_providers() if getattr(p, "source_name", "").startswith("falcon/")]
    device_ids: list[str] = []
    rows: list[RtrResultRow] = []
    if not providers:
        # RO-absent-at-STAGE handling (D-08): no falcon provider means RO credentials
        # are not available -- refuse cleanly per hostname WITHOUT attempting a live
        # resolve_device call (never hang on a getpass, never defer to SUBMIT).
        LOG.error("Refusing --script-file target(s) %s: no Falcon RO provider available",
                  ", ".join(hostnames))
        for hostname in hostnames:
            rows.append(RtrResultRow.error(
                device_id=hostname,
                detail=(f"No Falcon RO credentials available to resolve {hostname!r} at STAGE. "
                        f"Unlock RO or pass an explicit --device-ids/device_id-column target "
                        f"and retry."),
            ))
        return device_ids, rows
    for hostname in hostnames:
        result = await resolve_device(hostname, providers=providers)
        if result.errored_sources:
            LOG.error("Refusing --script-file target %s: incomplete search (%s)",
                      hostname, ", ".join(result.errored_sources))
            rows.append(RtrResultRow.error(
                device_id=hostname,
                detail=(f"Incomplete search for {hostname!r}: {len(result.errored_sources)} of "
                        f"{len(result.searched)} source(s) errored "
                        f"({', '.join(result.errored_sources)}). Unlock RO or pass an explicit "
                        f"--device-ids/device_id-column target and retry."),
            ))
            continue
        n = len(result.matched)
        if n == 0:
            LOG.error("Refusing --script-file target %s: 0 matches", hostname)
            rows.append(RtrResultRow.error(
                device_id=hostname,
                detail=(f"0 targets matched {hostname!r} across {len(result.searched)} source(s) "
                        f"searched. Unlock RO or pass an explicit --device-ids/device_id-column "
                        f"target and retry."),
            ))
            continue
        if n == 1:
            ident = result.matched[0]
            LOG.info("Resolved %s -> %s", hostname, ident.confirm_line())
            device_ids.append(ident.native_id)
            continue
        # n > 1 -- the D-08 deviation: auto-pick max-last_seen, disclose the pick +
        # every candidate. None-safe: candidates lacking a usable last_seen are
        # excluded from the max; if NONE survive, refuse (a meaningful "most
        # recent" cannot be disclosed).
        picked = _most_recent(result.matched)
        if picked is None:
            LOG.error("Refusing --script-file target %s: %d candidates, none with a usable last_seen",
                      hostname, n)
            rows.append(RtrResultRow.error(
                device_id=hostname,
                detail=(f"{n} targets matched {hostname!r} but none carries a usable last_seen -- "
                        f"cannot determine most-recent. Re-run with an explicit id/AID (or "
                        f"--type). Candidates:\n" +
                        "\n".join(f"  - {m.confirm_line()}" for m in result.matched)),
            ))
            continue
        candidate_lines = "\n".join(f"  - {m.confirm_line()}" for m in result.matched)
        detail = (
            f"{n} targets matched {hostname!r} -- auto-selected most-recently-seen of {n} "
            f"candidates: {picked.confirm_line()}\nAll candidates:\n{candidate_lines}"
        )
        LOG.warning("Ambiguous --script-file target %s: %s", hostname, detail)
        device_ids.append(picked.native_id)
        rows.append(RtrResultRow(status="ok", device_id=picked.native_id, detail=detail))
    return device_ids, rows


# ---------------------------------------------------------------------------
# Plan / output
# ---------------------------------------------------------------------------

def _render_plan(commands: list[str], tier: str, device_ids: list[str], persist: bool = False) -> str:
    head = ", ".join(device_ids[:5])
    more = f" (+{len(device_ids) - 5} more)" if len(device_ids) > 5 else ""
    if len(commands) == 1:
        cmd_desc = repr(commands[0])
    else:
        # "(persisted)" only when --persist is actually set -- previously this label was
        # unconditional on multi-command runs, mislabeling a normal (non-persisted)
        # multi-command run in the STAGE-phase preview an operator reads before --execute.
        cmd_desc = f"{len(commands)} commands" + (" (persisted)" if persist else "")
    return (f"RTR PLAN: command={cmd_desc} tier={tier} targets={len(device_ids)} "
            f"[{head}{more}]")


def _write_rows(rows: list[RtrResultRow], output_csv: str | None) -> Path:
    written = write_results_csv(rows, _STEM)
    if output_csv:
        final = Path(output_csv)
        final.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(written), str(final))
        return final
    return written


# ---------------------------------------------------------------------------
# Extracted RTR execution core — reused by in-process addons (AF-03)
# ---------------------------------------------------------------------------

async def execute_rtr(
    falcon: FalconClient,
    device_ids: list[str],
    commands: list[str],
    tier: str,
    *,
    queue_offline: bool,
    poll_timeout: int,
    persist: bool,
    concurrency: int,
    cancel_blocking: bool = False,
    cancel_blocking_after: int = _DEFAULT_CANCEL_BLOCKING_AFTER_S,
    script_name: str = "",
    script_body: Optional[str] = None,
    on_host_done: Optional[Callable[[str, list[RtrResultRow]], None]] = None,
) -> list[RtrResultRow]:
    """Execute RTR commands across hosts. Extracted from main() for in-process addon reuse
    (AF-03), re-expressed on shared.platform.falcon.FalconClient (MAIN's migration) instead
    of raw FalconPy service objects — falcon.call/call_raw already run FalconPy's synchronous
    calls in a worker thread, so this function needs no run_in_executor of its own.

    on_host_done(device_id, host_rows) is called once per device after its rows are known:
    - read tier: after _run_batch_read completes, rows are grouped by device_id
    - active_responder/admin tiers: after each host's per-host coroutine finishes
    """
    if tier == "read":
        rows = await _run_batch_read(
            falcon, device_ids, commands, queue_offline, poll_timeout, persist=persist,
        )
        if on_host_done:
            for device_id in device_ids:
                host_rows = [r for r in rows if r.device_id == device_id]
                on_host_done(device_id, host_rows)
        return rows

    # active_responder / admin: bounded per-host concurrency, each session torn down
    # in a finally. --persist keeps one session per host across all commands.
    sem = asyncio.Semaphore(max(1, concurrency))

    async def _host(device_id: str) -> list[RtrResultRow]:
        async with sem:
            if persist:
                return await _run_persisted_host(
                    falcon, device_id, commands, tier,
                    queue_offline, poll_timeout,
                    cancel_blocking=cancel_blocking,
                    cancel_blocking_after=cancel_blocking_after,
                )
            # Per-command try/except: a command raising must not discard already-collected
            # successful results for earlier commands on this host.
            host_rows: list[RtrResultRow] = []
            for c in commands:
                try:
                    row = await _run_on_host(
                        falcon, device_id, c, tier,
                        queue_offline, poll_timeout,
                        cancel_blocking=cancel_blocking,
                        cancel_blocking_after=cancel_blocking_after,
                    )
                except Exception as exc:
                    row = RtrResultRow.error(
                        device_id=device_id, command=c, detail=f"unexpected error: {exc!r}",
                    )
                host_rows.append(row)
            return host_rows

    async def _host_with_callback(device_id: str) -> list[RtrResultRow]:
        hr = await _host(device_id)
        if on_host_done:
            on_host_done(device_id, hr)
        return hr

    async def _gather_all() -> list[Any]:
        return await asyncio.gather(*[_host_with_callback(d) for d in device_ids], return_exceptions=True)

    if script_body is not None:
        # D-04: ONE create_scripts_v2 upload before the per-host loop begins (Pitfall 4),
        # reused by every host via the SAME -CloudFile='<name>' reference already baked
        # into `commands`; ONE delete_scripts(ids=<str>) in a finally wrapping the ENTIRE
        # per-host loop -- unconditional, on success AND on a per-host execution exception
        # (mirrors _run_on_host's delete_session discipline, scoped to the whole run).
        try:
            script_id = await _upload_script(falcon, script_name, script_body)
        except RuntimeError as exc:
            # Single unattributed error row -- matches the pre-extraction main() shape:
            # an upload failure never reached the per-host loop, so there is no per-host
            # attribution to give.
            return [RtrResultRow.error(device_id="", detail=f"upload_script failed: {str(exc)}")]
        try:
            raw = await _gather_all()
        finally:
            await _cleanup_script(falcon, script_id)
    else:
        raw = await _gather_all()

    rows = []
    for i, r in enumerate(raw):
        if isinstance(r, list):
            rows.extend(r)
        else:
            rows.extend(
                RtrResultRow.error(device_id=device_ids[i], command=c,
                                   detail=f"unexpected error: {r!r}")
                for c in commands
            )
    return rows


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Run a CrowdStrike RTR command across hosts (write-scope; dry-run default).",
    )
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--device-ids", help="Comma-separated Falcon device IDs")
    src.add_argument("--hostname", help="Comma-separated hostnames (resolved to device IDs)")
    src.add_argument("--input-csv", metavar="PATH", help="CSV with device_id or hostname column")
    p.add_argument("--command", action="append",
                   help="RTR command string (tier inferred from base command). Repeatable — "
                        "with --persist, multiple --command values run over one kept-open "
                        "session/batch instead of one session per command. Mutually exclusive "
                        "with --script-file (exactly one is required).")
    p.add_argument("--script-file", metavar="PATH",
                   help="Path to a PowerShell script uploaded ONCE via create_scripts_v2 and run "
                        "on every target host via 'runscript -CloudFile=<name>' (admin tier only; "
                        "requires --admin). Mutually exclusive with --command.")
    p.add_argument("--admin", action="store_true", help="Unlock the admin command tier")
    p.add_argument("--queue-offline", action="store_true", help="Queue for offline hosts (hazard; default off)")
    p.add_argument("--poll-timeout", type=int, default=60, help="Per-host completion poll timeout (s)")
    p.add_argument("--concurrency", type=int, default=5, help="Max concurrent host sessions")
    p.add_argument("--persist", action="store_true",
                   help="Keep one session (or batch) open across multiple --command values "
                        "instead of re-initializing per command. Keep-alive (pulse_session / "
                        "batch_refresh_sessions) fires on an interval to avoid the ~10min RTR "
                        "session idle timeout.")
    p.add_argument("--cancel-blocking", dest="cancel_blocking", action="store_true",
                   help="Abort a stuck completion poll after --cancel-blocking-after seconds "
                        "instead of waiting the full --poll-timeout (session is still torn down).")
    p.add_argument("--cancel-blocking-after", dest="cancel_blocking_after", type=int,
                   default=_DEFAULT_CANCEL_BLOCKING_AFTER_S,
                   help=f"Seconds to wait before canceling a blocking command when "
                        f"--cancel-blocking is set (default {_DEFAULT_CANCEL_BLOCKING_AFTER_S}).")
    p.add_argument("--execute", action="store_true", help="Perform the live action (default: dry-run)")
    p.add_argument("--yes", "--force", dest="yes", action="store_true", help="Skip the CONFIRM prompt")
    p.add_argument("--i-understand-admin", dest="i_understand_admin", action="store_true",
                   help="Required (with --execute --admin) to run an admin command live")
    p.add_argument("--output-csv", metavar="PATH", help="Override output CSV path")
    return p.parse_args(argv)


async def main(cfg: Any) -> int:
    args = _parse_args()

    # --script-file / --command are mutually exclusive; exactly one is required. Checked
    # FIRST, before any file I/O, credential unlock, or API call (mirrors the existing
    # --device-ids/--hostname/--input-csv mutual-exclusion refusal style).
    if bool(args.script_file) == bool(args.command):
        print("Refused: exactly one of --command or --script-file is required.", file=sys.stderr)
        return 2

    script_name = ""
    script_body: str | None = None
    if args.script_file:
        # --script-file is a single fixed admin-tier operation (D-04): _COMMAND_TIER/
        # _tier_for routing is bypassed entirely -- runscript is already admin-tier, and
        # this path never accepts a user-supplied base command to look up.
        tier = "admin"
        try:
            script_body = Path(args.script_file).read_text(encoding="utf-8")
        except OSError as exc:
            print(f"Refused: could not read --script-file {args.script_file!r}: {exc}", file=sys.stderr)
            return 2
        script_name = str(uuid.uuid4())
        commands: list[str] = [f"runscript -CloudFile='{script_name}'"]
    else:
        commands = args.command  # --command is repeatable (action="append")
        # STAGE: tier resolution + static gating (zero write calls)
        try:
            tiers = {_tier_for(c) for c in commands}
        except ValueError as exc:
            print(f"Refused: {exc}", file=sys.stderr)
            return 2
        if len(tiers) > 1:
            print(f"Refused: all --command values must share one RTR tier (got {sorted(tiers)}).",
                  file=sys.stderr)
            return 2
        tier = tiers.pop()

    if args.persist and len(commands) < 2:
        LOG.warning("--persist given with a single --command; behaves like a normal single run.")
    if args.cancel_blocking and tier == "read":
        # Adversarial-review finding: --cancel-blocking/--cancel-blocking-after are
        # threaded through the active_responder/admin per-host path (_run_on_host,
        # _run_persisted_host) but batch_command (the read-tier fleet path,
        # _run_batch_read) has no per-command cancel primitive to honor them with --
        # the flag was previously silently a no-op for read, the majority tier.
        # Warn loudly instead of pretending the escape hatch applies here too.
        LOG.warning(
            "--cancel-blocking has no effect for read-tier commands (the default fleet "
            "batch path has no per-command cancel primitive) -- it will be ignored."
        )
    if tier == "admin" and not args.admin:
        print("Refused: admin-tier command requires --admin --i-understand-admin.", file=sys.stderr)
        return 2
    if args.admin and tier != "admin":
        print(f"Refused: --admin given but '{_base_command(commands[0])}' is a {tier} command.",
              file=sys.stderr)
        return 2

    # Validate cloud early (before any credential exposure)
    cloud = os.getenv("FALCON_CLOUD", "us-1")
    if cloud not in _VALID_CLOUDS:
        print(f"Refused: FALCON_CLOUD={cloud!r} is not valid. Expected one of {sorted(_VALID_CLOUDS)}.",
              file=sys.stderr)
        return 2

    # Script SHA256 for the render plan / dry-run detail -- NEVER the raw body (Pitfall 5).
    script_sha256 = _script_sha256(script_body) if script_body is not None else None

    def _dry_run_rows(ids: list[str]) -> list[RtrResultRow]:
        detail = f"tier={tier}; dry-run (use --execute to run live)"
        if script_sha256:
            detail += f"; script_sha256={script_sha256}"
        return [
            RtrResultRow.dry_run(device_id=d, command=c, detail=detail)
            for d in ids for c in commands
        ]

    # STAGE: gather raw identifiers only -- zero credentials, zero resolution (RES-01/D1).
    # Resolving a hostname to a device_id is deferred to SUBMIT below (previously the
    # --hostname/--input-csv-hostname paths unlocked RW and ran a live Hosts lookup here,
    # even under --dry-run). EXCEPTION (D-08): for the --script-file branch, hostname
    # resolution happens HERE instead, via _resolve_hostnames_for_script -- RO-only,
    # credential-free by inheritance, never RW -- so an ambiguous-match auto-pick +
    # warning is disclosed in the dry-run rows the operator reads BEFORE --execute /
    # the admin double-ack, never SUBMIT-only. The --command branch's STAGE stays
    # exactly zero-resolution, unchanged.
    device_ids: list[str] = []
    raw_hostnames: list[str] = []
    if args.device_ids:
        device_ids = [d.strip() for d in args.device_ids.split(",") if d.strip()]
    elif args.input_csv:
        try:
            device_ids = load_csv_column(args.input_csv, "device_id")
        except (ValueError, FileNotFoundError):
            device_ids = []
        if not device_ids:
            raw_hostnames = load_csv_column(args.input_csv, "hostname")
    elif args.hostname:
        raw_hostnames = [h.strip() for h in args.hostname.split(",") if h.strip()]

    if not device_ids and not raw_hostnames:
        print("No target device IDs resolved.", file=sys.stderr)
        return 1

    # D-08 STAGE-timing shift, --script-file branch ONLY: resolve raw hostnames now
    # (RO-only, credential-free by inheritance -- never unlock_rw, never a getpass
    # hang) so the auto-pick + ambiguity disclosure land in the dry-run preview.
    # SUBMIT below reuses these SAME picked device_ids unchanged -- resolution never
    # runs twice with different logic, since the whole point is the operator
    # authorizes the pick they saw at STAGE.
    script_disclosure_rows: list[RtrResultRow] = []
    if script_body is not None and raw_hostnames:
        await ensure_secrets_loaded()
        resolved_ids, script_disclosure_rows = await _resolve_hostnames_for_script(raw_hostnames)
        device_ids = device_ids + resolved_ids
        raw_hostnames = []   # already resolved; SUBMIT below must not re-resolve these

    plan_line = _render_plan(commands, tier, device_ids + raw_hostnames, persist=args.persist)
    if script_sha256:
        plan_line += f" script_sha256={script_sha256}"
    print(plan_line)

    # PAUSE: dry-run stays credential-free & unresolved for ANY input shape (RES-01/D1),
    # EXCEPT the --script-file branch's hostname resolution above (D-08 -- intentionally
    # RO-only and disclosed here, not a violation of the credential-free invariant since
    # no RW credential is ever touched).
    if not args.execute:
        rows = _dry_run_rows(device_ids if script_body is not None else device_ids + raw_hostnames)
        rows = rows + script_disclosure_rows
        out = _write_rows(rows, args.output_csv)
        print(f"[dry-run] {len(rows)} target/command pair(s) planned, no API call made -> {out}")
        return 0

    # SUBMIT: RO-only cross-source hostname resolution BEFORE the RW unlock (least
    # privilege, RES-07). An ambiguous/zero/errored resolve becomes an error row for
    # that hostname and is never a target for the live RTR command (RES-06).
    # --script-file: raw_hostnames was already cleared above (resolved at STAGE) --
    # this block only ever fires for the unchanged --command path. Only the REFUSAL
    # rows from the STAGE-time script resolve carry forward here (the "ok"-status
    # disclosure rows already served their purpose in the dry-run preview and must
    # not be re-emitted as spurious "ok" rows alongside real RTR command results).
    await ensure_secrets_loaded()
    error_rows: list[RtrResultRow] = [r for r in script_disclosure_rows if r.status == "error"]
    if raw_hostnames:
        resolved_ids, cmd_error_rows = await _resolve_hostnames_via_shared(raw_hostnames)
        device_ids = device_ids + resolved_ids
        error_rows = error_rows + cmd_error_rows

    if not device_ids:
        out = _write_rows(error_rows, args.output_csv)
        print(f"Refused: 0 of {len(raw_hostnames)} hostname(s) resolved to a unique target -> {out}")
        return 1

    # Build an AddonContext directly -- no execute() dispatch (same precedent as
    # falcon-contain-device.py / disable-entra-user.py / defender-machine-action.py).
    # platforms=() means from_env() builds nothing and touches no credential at
    # construction time -- Falcon is write-only here, never a prebuilt RO client.
    ctx = await AddonContext.from_env(cfg, tier="rw", platforms=())
    ctx.unlock = unlock_rw

    # ctx.ensure_rw() replaces the old `await unlock_rw()` call site EXACTLY --
    # same point: after RO hostname resolution (RES-07), before the CONFIRM prompt.
    await ctx.ensure_rw()

    try:
        # ONE FALCON PATH: the write-scope RTR client is built through
        # ctx.client("falcon", write=True) -- never FalconClient.create()/_build_rtr.
        falcon = ctx.client("falcon", write=True)

        # SUBMIT gate: admin live requires explicit second acknowledgement flag
        if tier == "admin" and not args.i_understand_admin:
            print("Refused: admin live command requires --i-understand-admin.", file=sys.stderr)
            return 2

        # Interactive CONFIRM prompt (skippable with --yes/--force)
        if not args.yes and sys.stdin.isatty():
            if input("Type 'CONFIRM' to proceed: ").strip() != "CONFIRM":
                print("Aborted.", file=sys.stderr)
                return 1
        elif args.yes:
            LOG.warning("CONFIRM prompt skipped via --yes/--force (automation override).")

        # SUBMIT — delegate to the extracted execute_rtr core (AF-03), re-expressed on
        # FalconClient (MAIN's migration).
        rows = await execute_rtr(
            falcon, device_ids, commands, tier,
            queue_offline=args.queue_offline, poll_timeout=args.poll_timeout,
            persist=args.persist, concurrency=args.concurrency,
            cancel_blocking=args.cancel_blocking, cancel_blocking_after=args.cancel_blocking_after,
            script_name=script_name, script_body=script_body,
        )
    except MissingCredentialsError as exc:
        out = _write_rows(error_rows, args.output_csv)
        print(str(exc), file=sys.stderr)
        return 1
    finally:
        await ctx.aclose()

    rows = rows + error_rows
    out = _write_rows(rows, args.output_csv)
    ok = sum(1 for r in rows if r.status == "ok")
    errors = sum(1 for r in rows if r.status == "error")
    print(f"Wrote {len(rows)} row(s) ({ok} ok, {errors} error) -> {out}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(run_script(main))
