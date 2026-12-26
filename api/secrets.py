"""api/secrets.py -- web RW-unlock session control (Wave 2, Tier-B foundation).

Implements the ACCEPTED ADR (2026-06-23, Option 1): the operator unlocks the RW credential
bundle once per session over loopback; the decrypted values live in the server process
os.environ ONLY (never disk/keyring/logs/responses). An idle timeout auto-locks. Every
live SUBMIT (in api/actions) additionally requires RW unlocked + an explicit confirm.

Security: the passphrase transits one loopback request, is used once to decrypt, and is
never logged, echoed, cached, or returned. Responses expose key NAMES only, never values.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any, AsyncIterator, Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from shared import secrets as _secrets

LOG = logging.getLogger(__name__)
router = APIRouter()

_SPN_TASKS: set = set()


def _schedule_spn_discovery(tier: str) -> None:
    """Fire-and-forget SPN x tenant discovery after a successful ``tier`` ("ro" | "rw") unlock.
    Own scheduler: it never starts, enqueues or waits for a health check. Never raises."""
    try:
        from shared.platform import spn_discovery
        task = asyncio.get_running_loop().create_task(spn_discovery.run_after_unlock(tier))
        _SPN_TASKS.add(task)
        task.add_done_callback(_SPN_TASKS.discard)
    except Exception as exc:  # noqa: BLE001
        LOG.warning("spn discovery not scheduled: %s. Fix: none needed; it runs at the next unlock.",
                    type(exc).__name__)

# ---------------------------------------------------------------------------
# Idle-timeout ceilings.
#
# Two independent, flat constants -- deliberately NOT sourced from a Windows Group
# Policy or screen-saver inactivity registry value. The 2026-07-02 ADR's entire
# purpose was to end the 15min/9h/900s ambiguity; honoring a host registry override
# would silently re-introduce it (a short-timeout host policy would drop either
# ratified ceiling with no operator visibility).
#
# RO and RW now share the SAME 9h value (parity), but stay TWO independent symbols
# with independent expiry checks -- collapsing them to one shared constant is the
# accidental-collapse footgun ARCH-03/TD-9 already caught once (RW reading RO/keyring
# state). The widened RW ceiling is compensated by the IMMEDIATE Windows session-lock
# trigger in shared/session_lock.py, which is the load-bearing control (not the numeric
# ceiling).
# ---------------------------------------------------------------------------
_RO_IDLE_S = 32400   # 9 hours
_RW_IDLE_S = 32400   # 9 hours (parity with RO; ADR 2026-07-12 -- was 4h under the 07-03 split)

_unlocked_at: Optional[float] = None   # monotonic stamp of the last unlock / write activity


# ---------------------------------------------------------------------------
# SEC-02: in-memory brute-force throttling for /unlock-rw and /unlock-ro-password.
#
# Both endpoints take an operator passphrase and, prior to this, had no limiter --
# a local process (or a booby-trapped file:// page, absent the SEC-01 CORS fix)
# could hammer either endpoint with unlimited guesses. Deliberately FOUR module
# scalars (two counters + two cooldown deadlines), never a dict keyed by any
# caller-controlled value -- memory usage is bounded by construction, and the
# limiter itself cannot become a DoS surface. RO and RW are independent trust
# boundaries (mirrors the independent idle-timeout ceilings above) and get
# independent counters. Per-process, unpersisted -- resets on server restart,
# which is acceptable for a loopback-only local tool (the goal is to blunt
# automated guessing, not to survive a process restart).
# ---------------------------------------------------------------------------
_THROTTLE_MAX_ATTEMPTS = 5          # free attempts before any cooldown kicks in
_THROTTLE_BASE_COOLDOWN_S = 30.0    # cooldown after the first attempt past the threshold
_THROTTLE_MAX_COOLDOWN_S = 900.0    # cap (15 min) -- backoff, never a permanent lockout

_rw_fail_count = 0
_rw_locked_until: Optional[float] = None
_ro_fail_count = 0
_ro_locked_until: Optional[float] = None


def _throttle_cooldown_s(fail_count: int) -> float:
    """Exponential backoff (doubling per failure past the free-attempt threshold), capped."""
    over = fail_count - _THROTTLE_MAX_ATTEMPTS
    return min(_THROTTLE_BASE_COOLDOWN_S * (2 ** max(over - 1, 0)), _THROTTLE_MAX_COOLDOWN_S)


def _check_throttle(locked_until: Optional[float], tier: str) -> None:
    """Raise HTTPException(429) if *tier* is currently in a cooldown window.

    Called BEFORE the (expensive) bundle decrypt so a locked-out caller never
    burns a py7zr decrypt attempt.
    """
    if locked_until is not None:
        remaining = locked_until - time.monotonic()
        if remaining > 0:
            retry_after = int(remaining) + 1
            raise HTTPException(
                status_code=429,
                detail=f"Too many failed {tier} unlock attempts -- retry in {retry_after}s.",
                headers={"Retry-After": str(retry_after)},
            )


def _record_failure(fail_count: int) -> tuple[int, Optional[float]]:
    """Increment a wrong-passphrase failure counter; return (new_count, new_locked_until).

    Only called on a WRONG passphrase (RuntimeError/400) -- an empty passphrase
    (422) can't brute-force anything and must not burn the attempt budget.
    """
    new_count = fail_count + 1
    locked_until = (
        time.monotonic() + _throttle_cooldown_s(new_count)
        if new_count > _THROTTLE_MAX_ATTEMPTS
        else None
    )
    return new_count, locked_until


def recorded_unlocked_bundles() -> tuple:
    """The unlock state as RECORDED, without the idle-expiry check that ro_is_unlocked()/rw_is_unlocked() make.
    The health-check lock hooks use this: they run inside a lock, and an enforcing read there re-enters it."""
    return tuple(b for b, ts in (("ro", _ro_unlocked_at), ("rw", _unlocked_at)) if ts is not None)


def _after_lock_clear_health(bundle: str) -> None:
    """Health-check results of a locked bundle are dropped from memory (OD-22), and a run in flight is stopped.
    Never raises."""
    try:
        from api import tools as _tools
        _tools.clear_last_health_check(bundle)
    except Exception:  # noqa: BLE001
        pass


def _expired() -> bool:
    return _unlocked_at is not None and (time.monotonic() - _unlocked_at) > _RW_IDLE_S


def _after_lock_clear_claims() -> None:
    """Drop observed permission names on a lock route or idle path. shared.secrets.lock_ro()/lock_rw() clear them
    too; this call keeps every api lock site explicit. Never raises."""
    try:
        from shared import token_claims
        token_claims.clear()
    except Exception:  # noqa: BLE001
        pass


def _enforce_expiry() -> None:
    """Lazy auto-lock: if the idle window elapsed, clear RW now."""
    global _unlocked_at
    if _expired():
        n = len(_secrets.rw_injected_keys())
        _secrets.lock_rw()
        _unlocked_at = None              # cleared BEFORE the health hook: the hook must never see RW as unlocked
        _after_lock_clear_health("rw")
        _after_lock_clear_claims()
        LOG.info("RW credentials auto-locked (idle timeout, %d key(s) cleared).", n)


def touch_rw_activity() -> None:
    """Refresh the idle timer on write activity (called by api/actions on SUBMIT)."""
    global _unlocked_at
    if _unlocked_at is not None:
        _unlocked_at = time.monotonic()


def rw_is_unlocked() -> bool:
    """True iff RW is currently unlocked (after enforcing idle expiry). For api/actions."""
    _enforce_expiry()
    return _unlocked_at is not None


def _rw_artifact_mechanism() -> Optional[str]:
    """Best-effort mechanism of the primed RW artifact.

    Lets the UI branch on ``rwState.mechanism`` without
    showing a picker -- an armed RW bundle has exactly ONE
    mechanism per D-06. Returns the RW back-compat default "password" when
    the artifact FILE ITSELF is absent (today's flat secrets-rw.7z, no
    artifact) -- a DIFFERENT back-compat shape from RO's
    ``_ro_artifact_mechanism()`` (which defaults via a FIELD being absent
    inside a present artifact). Never raises: any other read failure reports
    None, same as an unrecognized/unreadable artifact.
    """
    try:
        root = _secrets._resolve_secrets_dir()
        data = _secrets._load_rw_artifact(root)
        return _secrets._rw_artifact_mechanism(data)
    except FileNotFoundError:
        return "password"
    except Exception:
        return None


def _status() -> dict[str, Any]:
    _enforce_expiry()
    mechanism = _rw_artifact_mechanism()
    if _unlocked_at is None:
        return {
            "unlocked": False,
            "keys": [],
            "locks_in_s": None,
            "idle_timeout_secs": _RW_IDLE_S,
            "mechanism": mechanism,
        }
    remaining = int(_RW_IDLE_S - (time.monotonic() - _unlocked_at))
    return {
        "unlocked": True,
        "keys": _secrets.rw_injected_keys(),
        "locks_in_s": max(0, remaining),
        "idle_timeout_secs": _RW_IDLE_S,
        "mechanism": mechanism,
    }


class UnlockBody(BaseModel):
    passphrase: str


@router.post("/unlock-rw")
async def unlock_rw(body: UnlockBody) -> dict[str, Any]:
    """Unlock the RW bundle into server session memory. Passphrase is never stored/logged.

    Already-unlocked guard (fix-084): when RW is already unlocked, this returns the
    current status WITHOUT re-running the unlock -- chosen over re-running the unlock and
    relying on shared/secrets.py's lock-first ordering, because a repeat call (e.g. an
    accidental double-submit) should not require re-verifying the passphrase, should not
    risk tripping the brute-force throttle for an operator who is already unlocked, and
    must not append a second `unlock` audit event that would misrepresent the session as
    having been re-authenticated when it was not.
    """
    global _unlocked_at, _rw_fail_count, _rw_locked_until
    if rw_is_unlocked():
        return _status()
    _check_throttle(_rw_locked_until, "RW")
    try:
        await _secrets.unlock_rw_via_web(body.passphrase)
    except ValueError as exc:                 # empty passphrase -- not a brute-force attempt
        raise HTTPException(status_code=422, detail=str(exc))
    except RuntimeError as exc:                # wrong passphrase / missing bundle
        _rw_fail_count, _rw_locked_until = _record_failure(_rw_fail_count)
        raise HTTPException(status_code=400, detail=str(exc))
    _rw_fail_count = 0
    _rw_locked_until = None
    _unlocked_at = time.monotonic()
    keys = _secrets.rw_injected_keys()
    LOG.info("RW credentials unlocked via web (%d key(s)).", len(keys))
    try:
        from api import tools as _tools   # lazy: api.tools imports api.secrets lazily too
        _tools.on_rw_unlocked()           # one automatic RW health check per server session (OD-19, OD-22)
    except Exception as exc:  # noqa: BLE001 - the unlock already happened: a hook never fails it
        LOG.warning("automatic health check not started: %s. Fix: click Run all in the Tools view.",
                    type(exc).__name__)
    _schedule_spn_discovery("rw")
    from shared.audit import AuditEvent, append_audit_event, current_actor
    from datetime import datetime, timezone
    append_audit_event(AuditEvent(
        event_type="unlock",
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        tier="rw",
        mechanism="password",
        actor=current_actor(),
        key_count=len(keys),
    ))
    return _status()


@router.post("/unlock-rw-group")
async def unlock_rw_group() -> StreamingResponse:
    """SSE-stream the RW group-mechanism unlock flow (silent-MSAL -> Graph
    drive fetch -> decrypt -> load env). No request body -- the group
    artifact already carries tenant_id/drive_id/drive_item_path, and
    ``shared.secrets.unlock_rw_via_web()`` dispatches on its ``mechanism``.

    Each event: {"type":"code","msg":"..."} (cold-start device-code fallback
    only, D-07 -- rare) then {"type":"done","keys":N} on success, or
    {"type":"failed","msg":"..."}. Structural clone of ``/unlock-ro``, with
    one deliberate addition: this route shares ``/unlock-rw``'s throttle
    counters (``_rw_fail_count``/``_rw_locked_until``) -- ``/unlock-ro``'s own
    device-code stream has no throttle integration, but the RW tier's brute-
    force protection must cover both RW unlock routes uniformly.

    Already-unlocked guard (fix-084): when RW is already unlocked, streams a
    single `done` event immediately using the current key count, without
    re-running the fetch, and without appending a second `unlock` audit event
    that would misrepresent the session as having been re-authenticated --
    same reasoning as /unlock-rw's and /unlock-ro's guards.
    """
    global _unlocked_at, _rw_fail_count, _rw_locked_until

    if rw_is_unlocked():
        async def _already_unlocked_stream() -> AsyncIterator[str]:
            keys = _secrets.rw_injected_keys()
            yield "data: " + json.dumps({"type": "done", "keys": len(keys)}) + "\n\n"

        return StreamingResponse(
            _already_unlocked_stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    _check_throttle(_rw_locked_until, "RW")

    async def _stream() -> AsyncIterator[str]:
        global _unlocked_at, _rw_fail_count, _rw_locked_until
        loop = asyncio.get_running_loop()
        queue: "asyncio.Queue[str]" = asyncio.Queue()

        def _on_message(msg: str) -> None:
            loop.call_soon_threadsafe(
                queue.put_nowait,
                "data: " + json.dumps({"type": "code", "msg": msg}) + "\n\n",
            )

        async def _run() -> None:
            await _secrets.unlock_rw_via_web(None, cfg=None, on_message=_on_message)

        task = asyncio.ensure_future(_run())
        try:
            try:
                while not task.done():
                    try:
                        item = await asyncio.wait_for(queue.get(), timeout=0.25)
                        yield item
                    except asyncio.TimeoutError:
                        continue
                # Drain any remaining queued messages emitted just before completion.
                while not queue.empty():
                    yield queue.get_nowait()
                task.result()  # re-raise if _run() failed
            except Exception as exc:
                from shared.auth import AuthError
                if isinstance(exc, AuthError):
                    # Only an auth/membership-class failure counts toward the
                    # shared RW throttle -- a config/bundle problem (missing
                    # artifact, missing bundle, non-200 Graph error) is not a
                    # brute-force guess and must not burn the attempt budget.
                    _rw_fail_count, _rw_locked_until = _record_failure(_rw_fail_count)
                LOG.warning("RW group web unlock failed: %s: %s", type(exc).__name__, exc)
                yield "data: " + json.dumps({"type": "failed", "msg": str(exc)}) + "\n\n"
                return

            _rw_fail_count = 0
            _rw_locked_until = None
            _unlocked_at = time.monotonic()
            keys = _secrets.rw_injected_keys()
            LOG.info("RW credentials unlocked via web (group mechanism, %d key(s)).", len(keys))
            try:
                from api import tools as _tools   # lazy: api.tools imports api.secrets lazily too
                _tools.on_rw_unlocked()           # one automatic RW health check per server session (OD-19, OD-22)
            except Exception as exc:  # noqa: BLE001 - the unlock already happened: a hook never fails it
                LOG.warning("automatic health check not started: %s. Fix: click Run all in the Tools view.",
                            type(exc).__name__)
            _schedule_spn_discovery("rw")
            from shared.audit import AuditEvent, append_audit_event, current_actor
            from datetime import datetime, timezone
            append_audit_event(AuditEvent(
                event_type="unlock",
                timestamp_utc=datetime.now(timezone.utc).isoformat(),
                tier="rw",
                mechanism="group",
                actor=current_actor(),
                key_count=len(keys),
            ))
            yield "data: " + json.dumps({"type": "done", "keys": len(keys)}) + "\n\n"
        finally:
            # Client disconnect (browser tab closed mid-stream) raises
            # GeneratorExit here, which the except Exception above does NOT
            # catch. Without this, the detached _run() coroutine keeps running
            # unattended and can inject RW credentials into process env for a
            # session nobody is tracking.
            if not task.done():
                task.cancel()

    return StreamingResponse(
        _stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/lock-rw")
async def lock_rw() -> dict[str, Any]:
    """Clear RW credentials from server memory immediately."""
    global _unlocked_at
    n = len(_secrets.rw_injected_keys())
    _secrets.lock_rw()
    _unlocked_at = None
    _after_lock_clear_health("rw")
    _after_lock_clear_claims()
    LOG.info("RW credentials locked via web (%d key(s) cleared).", n)
    return _status()


@router.get("/rw-status")
async def rw_status() -> dict[str, Any]:
    """Current RW session state (names only); enforces the idle auto-lock."""
    return _status()


# ---------------------------------------------------------------------------
# RO (v2 Key Vault / group-bound) unlock session control.
#
# Mirrors the RW state machine above but tracks its own idle timer -- RO and RW are
# independent sessions that can be locked/unlocked separately, each enforcing its own
# idle-timeout ceiling (_RO_IDLE_S vs _RW_IDLE_S -- see the split-timeout ADR above).
# ---------------------------------------------------------------------------

_ro_unlocked_at: Optional[float] = None   # monotonic stamp of the last RO unlock


def _ro_expired() -> bool:
    return _ro_unlocked_at is not None and (time.monotonic() - _ro_unlocked_at) > _RO_IDLE_S


def _after_ro_lock() -> None:
    """Restore the plaintext NON-SECRET identity an RO lock just popped (OD-15). Never raises.

    Identity only (app-packager.env allowlist): never re-reads .env, so a credential sitting
    there cannot come back and undo the lock.
    """
    try:
        from shared.config import restore_identity
        restore_identity()
    except Exception as exc:  # noqa: BLE001
        LOG.warning("identity not restored after RO lock: %s. Fix: restart FORGE.", type(exc).__name__)


def _enforce_ro_expiry() -> None:
    """Lazy auto-lock: if the idle window elapsed, clear RO now."""
    global _ro_unlocked_at
    if _ro_expired():
        n = len(_secrets.ro_injected_keys())
        _secrets.lock_ro()
        _ro_unlocked_at = None           # cleared BEFORE the health hook (see _enforce_expiry)
        _after_lock_clear_health("ro")
        _after_lock_clear_claims()
        _after_ro_lock()
        LOG.info("RO credentials auto-locked (idle timeout, %d key(s) cleared).", n)


def ro_is_unlocked() -> bool:
    """True iff RO is currently unlocked (after enforcing idle expiry)."""
    _enforce_ro_expiry()
    return _ro_unlocked_at is not None


def _ro_artifact_mechanism() -> Optional[str]:
    """Best-effort mechanism of the primed RO artifact, or None if unreadable.

    Lets the UI gate which unlock button(s) it offers (fix-059) -- an artifact
    armed for "password" only has no working Entra/device-code path, and
    showing that button anyway just routes into fix-058's fail-fast error.
    Never raises: an absent/malformed artifact reports None, same as an
    unprimed session -- the UI falls back to showing both buttons.
    """
    try:
        root = _secrets._resolve_secrets_dir(require_ro_pair=True)
        data = _secrets._load_ro_artifact(root)
        return _secrets._artifact_mechanism(data)
    except Exception:
        return None


def _ro_status() -> dict[str, Any]:
    _enforce_ro_expiry()
    mechanism = _ro_artifact_mechanism()
    if _ro_unlocked_at is None:
        return {
            "unlocked": False,
            "keys": [],
            "locks_in_s": None,
            "idle_timeout_secs": _RO_IDLE_S,
            "mechanism": mechanism,
        }
    remaining = int(_RO_IDLE_S - (time.monotonic() - _ro_unlocked_at))
    return {
        "unlocked": True,
        "keys": _secrets.ro_injected_keys(),
        "locks_in_s": max(0, remaining),
        "idle_timeout_secs": _RO_IDLE_S,
        "mechanism": mechanism,
    }


@router.post("/unlock-ro")
async def unlock_ro() -> StreamingResponse:
    """SSE-stream the RO unlock flow (device-code auth -> decrypt -> load env).

    Each event: {"type":"code","msg":"..."} then {"type":"done","keys":N} on
    success, or {"type":"failed","msg":"..."}. No request body -- the v2 artifact
    already carries tenant_id/keyvault_uri/secret_name (or group_id), and
    shared.secrets.unlock_ro_via_web() dispatches on its ``mechanism``.

    For a "code" event, ``msg`` is itself a JSON string of
    {"message": "<full MSAL text>", "verification_uri": "...", "user_code": "..."}
    -- the device-code auth path packs verification_uri/user_code separately so
    a web consumer can render independent copy-buttons for the URL and the code
    instead of one unsplittable text blob. Consumers that only want the plain
    text should ``JSON.parse(msg).message``.

    Already-unlocked guard (fix-084): when RO is already unlocked, streams a single
    `done` event immediately using the current key count, without re-running device-code
    auth / the Key Vault or group fetch, and without appending a second `unlock` audit
    event that would misrepresent the session as having been re-authenticated -- same
    reasoning as /unlock-rw's guard.
    """
    global _ro_unlocked_at

    if ro_is_unlocked():
        async def _already_unlocked_stream() -> AsyncIterator[str]:
            keys = _secrets.ro_injected_keys()
            yield "data: " + json.dumps({"type": "done", "keys": len(keys)}) + "\n\n"

        return StreamingResponse(
            _already_unlocked_stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    async def _stream() -> AsyncIterator[str]:
        global _ro_unlocked_at
        loop = asyncio.get_running_loop()
        queue: "asyncio.Queue[str]" = asyncio.Queue()

        def _on_message(msg: str) -> None:
            loop.call_soon_threadsafe(
                queue.put_nowait,
                "data: " + json.dumps({"type": "code", "msg": msg}) + "\n\n",
            )

        async def _run() -> None:
            await _secrets.unlock_ro_via_web(on_message=_on_message)

        task = asyncio.ensure_future(_run())
        try:
            try:
                while not task.done():
                    try:
                        item = await asyncio.wait_for(queue.get(), timeout=0.25)
                        yield item
                    except asyncio.TimeoutError:
                        continue
                # Drain any remaining queued messages emitted just before completion.
                while not queue.empty():
                    yield queue.get_nowait()
                task.result()  # re-raise if _run() failed
            except Exception as exc:
                LOG.warning("RO web unlock failed: %s: %s", type(exc).__name__, exc)
                yield "data: " + json.dumps({"type": "failed", "msg": str(exc)}) + "\n\n"
                return

            _ro_unlocked_at = time.monotonic()
            keys = _secrets.ro_injected_keys()
            LOG.info("RO credentials unlocked via web (%d key(s)).", len(keys))
            try:
                from api import tools as _tools   # lazy: api.tools imports api.secrets lazily too
                _tools.on_ro_unlocked()           # one automatic RO health check per server session (OD-19, OD-22)
            except Exception as exc:  # noqa: BLE001 - the unlock already happened: a hook never fails it
                LOG.warning("automatic health check not started: %s. Fix: click Run all in the Tools view.",
                            type(exc).__name__)
            _schedule_spn_discovery("ro")
            from shared.audit import AuditEvent, append_audit_event, current_actor
            from datetime import datetime, timezone
            try:
                mechanism = _secrets._artifact_mechanism(_secrets._load_ro_artifact(_secrets._repo_root()))
            except Exception as exc:
                LOG.warning(
                    "Could not determine RO artifact mechanism for audit event "
                    "(event will record mechanism=None): %s: %s",
                    type(exc).__name__, exc,
                )
                mechanism = None
            append_audit_event(AuditEvent(
                event_type="unlock",
                timestamp_utc=datetime.now(timezone.utc).isoformat(),
                tier="ro",
                mechanism=mechanism,
                actor=current_actor(),
                key_count=len(keys),
            ))
            yield "data: " + json.dumps({"type": "done", "keys": len(keys)}) + "\n\n"
        finally:
            # Client disconnect (browser tab closed mid-stream) raises GeneratorExit here,
            # which the except Exception above does NOT catch. Without this, the detached
            # _run() coroutine (device-code polling + decrypt) keeps running unattended and
            # can inject RO credentials into process env for a session nobody is tracking.
            if not task.done():
                task.cancel()

    return StreamingResponse(
        _stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/unlock-ro-password")
async def unlock_ro_password(body: UnlockBody) -> dict[str, Any]:
    """Unlock the RO bundle using a password mechanism. Passphrase is never stored/logged.

    Already-unlocked guard (fix-084): see /unlock-rw's docstring -- same reasoning, same
    choice (return current status, do not re-run the unlock or append a duplicate `unlock`
    audit event).
    """
    global _ro_unlocked_at, _ro_fail_count, _ro_locked_until
    if ro_is_unlocked():
        return _ro_status()
    _check_throttle(_ro_locked_until, "RO")
    try:
        await _secrets.unlock_ro_password(body.passphrase)
    except ValueError as exc:                 # empty passphrase -- not a brute-force attempt
        raise HTTPException(status_code=422, detail=str(exc))
    except RuntimeError as exc:                # wrong passphrase / missing bundle
        _ro_fail_count, _ro_locked_until = _record_failure(_ro_fail_count)
        raise HTTPException(status_code=400, detail=str(exc))
    _ro_fail_count = 0
    _ro_locked_until = None
    _ro_unlocked_at = time.monotonic()
    keys = _secrets.ro_injected_keys()
    LOG.info("RO credentials unlocked via password (%d key(s)).", len(keys))
    try:
        from api import tools as _tools   # lazy: api.tools imports api.secrets lazily too
        _tools.on_ro_unlocked()           # one automatic RO health check per server session (OD-19, OD-22)
    except Exception as exc:  # noqa: BLE001 - the unlock already happened: a hook never fails it
        LOG.warning("automatic health check not started: %s. Fix: click Run all in the Tools view.",
                    type(exc).__name__)
    _schedule_spn_discovery("ro")
    from shared.audit import AuditEvent, append_audit_event, current_actor
    from datetime import datetime, timezone
    append_audit_event(AuditEvent(
        event_type="unlock",
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        tier="ro",
        mechanism="password",
        actor=current_actor(),
        key_count=len(keys),
    ))
    return _ro_status()


@router.post("/lock-ro")
async def lock_ro() -> dict[str, Any]:
    """Clear RO credentials from server memory immediately."""
    global _ro_unlocked_at
    n = len(_secrets.ro_injected_keys())
    _secrets.lock_ro()
    _ro_unlocked_at = None
    _after_lock_clear_health("ro")
    _after_lock_clear_claims()
    _after_ro_lock()
    LOG.info("RO credentials locked via web (%d key(s) cleared).", n)
    return _ro_status()


@router.get("/ro-status")
async def ro_status() -> dict[str, Any]:
    """Current RO session state (names only); enforces the idle auto-lock."""
    return _ro_status()


# ---------------------------------------------------------------------------
# ARCH-02 compensating control: Windows session-lock/sign-out immediately clears BOTH
# tiers, independent of the 9h idle ceiling above (both controls are
# required together). shared/session_lock.py's detector invokes this callback -- via
# loop.call_soon_threadsafe on the event-pump thread, or directly from its own asyncio
# polling task -- on a WTS_SESSION_LOCK event. Unlock/sign-back-in never re-arms
# credentials; this is a one-way clear, the same one _enforce_expiry/_enforce_ro_expiry
# already perform on idle, just fired by a different cause.
# ---------------------------------------------------------------------------


def lock_both_tiers() -> None:
    """Clear RO and RW session state immediately (session-lock trigger, not idle timeout).

    Reuses the same idempotent lock_ro()/lock_rw() clears the /lock-ro and /lock-rw routes
    already call -- never reimplements env-var clearing (one clearing path).
    """
    global _unlocked_at, _ro_unlocked_at
    _secrets.lock_rw()
    _unlocked_at = None
    _after_lock_clear_health("rw")
    _after_lock_clear_claims()
    _secrets.lock_ro()
    _ro_unlocked_at = None
    _after_lock_clear_health("ro")
    _after_lock_clear_claims()
    _after_ro_lock()
    LOG.info("RO and RW credentials locked (Windows session-lock/sign-out detected).")
