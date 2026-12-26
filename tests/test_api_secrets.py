"""api/secrets.py -- web RW-unlock and RO-unlock session endpoints (Wave 2 + v2 RO web-unlock).

Hermetic: the actual bundle decrypt (shared.secrets.unlock_rw_via_web /
unlock_ro_via_web) and the clock are mocked. Asserts the session state machine,
idle auto-lock, and that NO passphrase, device-code secret, or credential VALUE
ever appears in a response.

RO coverage: POST /api/secrets/unlock-ro is an SSE stream mirroring
/api/vault/arm's event shape (code -> done, or failed); POST /lock-ro and
GET /ro-status mirror the RW equivalents but track an independent idle timer.
"""
from __future__ import annotations

import json as _json
from unittest import mock

import pytest

import api.secrets as sec


@pytest.fixture(autouse=True)
def _reset_state():
    sec._unlocked_at = None
    sec._ro_unlocked_at = None
    sec._rw_fail_count = 0
    sec._rw_locked_until = None
    sec._ro_fail_count = 0
    sec._ro_locked_until = None
    yield
    sec._unlocked_at = None
    sec._ro_unlocked_at = None
    sec._rw_fail_count = 0
    sec._rw_locked_until = None
    sec._ro_fail_count = 0
    sec._ro_locked_until = None


async def _collect_sse(response) -> list[dict]:
    """Drain an SSE StreamingResponse's body_iterator into a list of parsed events."""
    events: list[dict] = []
    async for chunk in response.body_iterator:
        if isinstance(chunk, bytes):
            chunk = chunk.decode("utf-8")
        for line in chunk.splitlines():
            if line.startswith("data: "):
                events.append(_json.loads(line[len("data: "):]))
    return events


def _clock(t):
    return mock.patch.object(sec.time, "monotonic", return_value=t)


@pytest.mark.asyncio
async def test_unlock_then_status_reports_unlocked_names_only():
    with mock.patch.object(sec._secrets, "unlock_rw_via_web",
                           mock.AsyncMock(return_value=["FALCON_RW_CLIENT_ID"])), \
         mock.patch.object(sec._secrets, "rw_injected_keys", return_value=["FALCON_RW_CLIENT_ID"]), \
         _clock(100.0):
        out = await sec.unlock_rw(sec.UnlockBody(passphrase="pw"))
    assert out["unlocked"] is True
    assert out["keys"] == ["FALCON_RW_CLIENT_ID"]       # NAMES only
    assert "pw" not in str(out) and "passphrase" not in out
    assert out["locks_in_s"] == sec._RW_IDLE_S


@pytest.mark.asyncio
async def test_wrong_passphrase_maps_to_400():
    with mock.patch.object(sec._secrets, "unlock_rw_via_web",
                           mock.AsyncMock(side_effect=RuntimeError("RW passphrase incorrect"))):
        with pytest.raises(sec.HTTPException) as ei:
            await sec.unlock_rw(sec.UnlockBody(passphrase="bad"))
    assert ei.value.status_code == 400


@pytest.mark.asyncio
async def test_empty_passphrase_maps_to_422():
    with mock.patch.object(sec._secrets, "unlock_rw_via_web",
                           mock.AsyncMock(side_effect=ValueError("empty"))):
        with pytest.raises(sec.HTTPException) as ei:
            await sec.unlock_rw(sec.UnlockBody(passphrase=""))
    assert ei.value.status_code == 422


@pytest.mark.asyncio
async def test_idle_timeout_auto_locks():
    with mock.patch.object(sec._secrets, "unlock_rw_via_web", mock.AsyncMock(return_value=["K"])), \
         mock.patch.object(sec._secrets, "rw_injected_keys", return_value=["K"]), \
         mock.patch.object(sec._secrets, "lock_rw") as lock, _clock(0.0):
        await sec.unlock_rw(sec.UnlockBody(passphrase="pw"))
    # advance past the idle window -> status must auto-lock
    with mock.patch.object(sec._secrets, "lock_rw") as lock2, _clock(sec._RW_IDLE_S + 1):
        out = await sec.rw_status()
    assert out["unlocked"] is False
    lock2.assert_called_once()
    assert sec._unlocked_at is None


@pytest.mark.asyncio
async def test_rw_is_unlocked_helper_and_touch_refreshes():
    with mock.patch.object(sec._secrets, "unlock_rw_via_web", mock.AsyncMock(return_value=["K"])), \
         mock.patch.object(sec._secrets, "rw_injected_keys", return_value=["K"]), _clock(10.0):
        await sec.unlock_rw(sec.UnlockBody(passphrase="pw"))
    with _clock(20.0):
        assert sec.rw_is_unlocked() is True
        sec.touch_rw_activity()
        assert sec._unlocked_at == 20.0           # activity refreshed the idle timer


@pytest.mark.asyncio
async def test_lock_clears_session():
    with mock.patch.object(sec._secrets, "unlock_rw_via_web", mock.AsyncMock(return_value=["K"])), \
         mock.patch.object(sec._secrets, "rw_injected_keys", return_value=[]), \
         mock.patch.object(sec._secrets, "lock_rw"), _clock(5.0):
        await sec.unlock_rw(sec.UnlockBody(passphrase="pw"))
        out = await sec.lock_rw()
    assert out["unlocked"] is False
    assert sec._unlocked_at is None


# ---------------------------------------------------------------------------
# RO (v2 Key Vault / group-bound) web-unlock — SSE stream + lock/status.
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_unlock_ro_sse_streams_code_then_done():
    """POST /unlock-ro yields a 'code' event (device-code instructions) then 'done'."""
    async def _fake_unlock_ro_via_web(root=None, cfg=None, on_message=None):
        if on_message is not None:
            on_message("To sign in, use a web browser to open the page and enter the code.")

    with mock.patch.object(sec._secrets, "unlock_ro_via_web", _fake_unlock_ro_via_web), \
         mock.patch.object(sec._secrets, "ro_injected_keys", return_value=["SENTINEL_RO_CLIENT_ID"]), \
         _clock(100.0):
        response = await sec.unlock_ro()
        events = await _collect_sse(response)

    assert events[0]["type"] == "code"
    assert "web browser" in events[0]["msg"]
    assert events[-1] == {"type": "done", "keys": 1}
    assert sec._ro_unlocked_at == 100.0


@pytest.mark.asyncio
async def test_unlock_ro_sse_yields_failed_on_exception():
    """POST /unlock-ro yields a 'failed' event when unlock_ro_via_web raises
    (e.g. wrong tenant / Key Vault RBAC denial), and never a 'done' event."""
    async def _boom(root=None, cfg=None, on_message=None):
        raise RuntimeError("Key Vault Secrets User RBAC denied")

    with mock.patch.object(sec._secrets, "unlock_ro_via_web", _boom):
        response = await sec.unlock_ro()
        events = await _collect_sse(response)

    assert events[-1]["type"] == "failed"
    assert "RBAC denied" in events[-1]["msg"]
    assert all(e["type"] != "done" for e in events)
    assert sec._ro_unlocked_at is None


@pytest.mark.asyncio
async def test_ro_unlock_then_status_reports_unlocked_names_only():
    """NOTE: time.monotonic must NOT be frozen while the SSE stream is being
    driven — api/secrets.py's `_stream()` uses a real `asyncio.wait_for(...,
    timeout=0.25)` internally, and freezing the real `time` module (the same
    object asyncio's own event loop uses for timer deadlines) stalls that
    poll forever. Let the unlock run on the real clock, then pin
    `_ro_unlocked_at` directly and freeze the clock only for the status read.
    """
    async def _fake_unlock_ro_via_web(root=None, cfg=None, on_message=None):
        pass

    with mock.patch.object(sec._secrets, "unlock_ro_via_web", _fake_unlock_ro_via_web), \
         mock.patch.object(sec._secrets, "ro_injected_keys", return_value=["SENTINEL_RO_CLIENT_ID"]):
        response = await sec.unlock_ro()
        await _collect_sse(response)

    sec._ro_unlocked_at = 100.0
    with mock.patch.object(sec._secrets, "ro_injected_keys", return_value=["SENTINEL_RO_CLIENT_ID"]), \
         _clock(100.0):
        out = await sec.ro_status()
    assert out["unlocked"] is True
    assert out["keys"] == ["SENTINEL_RO_CLIENT_ID"]     # NAMES only, never values
    assert out["locks_in_s"] == sec._RO_IDLE_S           # RO has its own independent idle ceiling (9h)


@pytest.mark.asyncio
async def test_ro_status_reports_artifact_mechanism():
    """fix-059: /ro-status exposes the armed artifact's mechanism so the UI can
    hide unlock buttons the artifact can't satisfy (e.g. an Entra button when
    only password is armed) instead of routing into fix-058's fail-fast error."""
    with mock.patch.object(sec._secrets, "_resolve_secrets_dir", return_value="ROOT"), \
         mock.patch.object(sec._secrets, "_load_ro_artifact", return_value={"version": 2, "mechanism": "password"}):
        out = await sec.ro_status()
    assert out["unlocked"] is False
    assert out["mechanism"] == "password"


@pytest.mark.asyncio
async def test_ro_status_mechanism_none_when_artifact_unreadable():
    """No primed artifact (fresh install, not yet armed) must not crash the
    status endpoint -- mechanism reports None and the UI falls back to
    offering both unlock buttons."""
    with mock.patch.object(sec._secrets, "_resolve_secrets_dir", side_effect=FileNotFoundError("no artifact")):
        out = await sec.ro_status()
    assert out["mechanism"] is None


@pytest.mark.asyncio
async def test_ro_idle_timeout_auto_locks():
    """See test_ro_unlock_then_status_reports_unlocked_names_only's note on why
    the clock is not frozen during the SSE drain."""
    async def _fake_unlock_ro_via_web(root=None, cfg=None, on_message=None):
        pass

    with mock.patch.object(sec._secrets, "unlock_ro_via_web", _fake_unlock_ro_via_web), \
         mock.patch.object(sec._secrets, "ro_injected_keys", return_value=["K"]):
        response = await sec.unlock_ro()
        await _collect_sse(response)

    sec._ro_unlocked_at = 0.0
    # advance past the idle window -> status must auto-lock
    with mock.patch.object(sec._secrets, "lock_ro") as lock2, _clock(sec._RO_IDLE_S + 1):
        out = await sec.ro_status()
    assert out["unlocked"] is False
    lock2.assert_called_once()
    assert sec._ro_unlocked_at is None


@pytest.mark.asyncio
async def test_lock_ro_clears_session():
    """See test_ro_unlock_then_status_reports_unlocked_names_only's note on why
    the clock is not frozen during the SSE drain."""
    async def _fake_unlock_ro_via_web(root=None, cfg=None, on_message=None):
        pass

    with mock.patch.object(sec._secrets, "unlock_ro_via_web", _fake_unlock_ro_via_web), \
         mock.patch.object(sec._secrets, "ro_injected_keys", return_value=[]):
        response = await sec.unlock_ro()
        await _collect_sse(response)

    with mock.patch.object(sec._secrets, "lock_ro"):
        out = await sec.lock_ro()

    assert out["unlocked"] is False
    assert sec._ro_unlocked_at is None


# ---------------------------------------------------------------------------
# RO password-based unlock — plain POST (not SSE), mirrors /unlock-rw shape.
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_unlock_ro_password_then_status_reports_unlocked_names_only():
    """POST /unlock-ro-password via password mechanism; returns RO status (names only)."""
    with mock.patch.object(sec._secrets, "unlock_ro_password",
                           mock.AsyncMock(return_value=["SENTINEL_RO_CLIENT_ID"])), \
         mock.patch.object(sec._secrets, "ro_injected_keys", return_value=["SENTINEL_RO_CLIENT_ID"]), \
         _clock(100.0):
        out = await sec.unlock_ro_password(sec.UnlockBody(passphrase="pw"))
    assert out["unlocked"] is True
    assert out["keys"] == ["SENTINEL_RO_CLIENT_ID"]       # NAMES only
    assert "pw" not in str(out) and "passphrase" not in out
    assert out["locks_in_s"] == sec._RO_IDLE_S


@pytest.mark.asyncio
async def test_unlock_ro_password_wrong_passphrase_maps_to_400():
    """Wrong passphrase for password-mechanism RO bundle -> 400."""
    with mock.patch.object(sec._secrets, "unlock_ro_password",
                           mock.AsyncMock(side_effect=RuntimeError("RO passphrase incorrect"))):
        with pytest.raises(sec.HTTPException) as ei:
            await sec.unlock_ro_password(sec.UnlockBody(passphrase="bad"))
    assert ei.value.status_code == 400


@pytest.mark.asyncio
async def test_unlock_ro_password_empty_passphrase_maps_to_422():
    """Empty passphrase for password-mechanism RO -> 422."""
    with mock.patch.object(sec._secrets, "unlock_ro_password",
                           mock.AsyncMock(side_effect=ValueError("empty passphrase"))):
        with pytest.raises(sec.HTTPException) as ei:
            await sec.unlock_ro_password(sec.UnlockBody(passphrase=""))
    assert ei.value.status_code == 422


# ---------------------------------------------------------------------------
# ARCH-02 (ceiling half): two independent idle-timeout constants. Per ADR
# 2026-07-12 RO and RW now share the SAME 9h value (parity), but remain two
# distinct module-level symbols with independent expiry checks -- NOT one shared
# constant (the ARCH-03/TD-9 accidental-collapse guard).
# ---------------------------------------------------------------------------

def test_ro_and_rw_idle_constants_are_independent():
    """RO and RW are both 32400 (9h) but stay distinct symbols, not one shared name."""
    assert sec._RO_IDLE_S == 32400
    assert sec._RW_IDLE_S == 32400
    # Two distinct module-level names (independent-symbol invariant), even at equal value.
    assert "_RO_IDLE_S" in vars(sec) and "_RW_IDLE_S" in vars(sec)


@pytest.mark.asyncio
async def test_rw_and_ro_idle_enforced_independently():
    """RW and RO expiry are enforced by independent per-tier stamps against their own
    ceiling -- a session past the 9h ceiling locks; one below it stays unlocked. Proves
    the two ceilings are independently enforced, not conflated across tiers."""
    # RW aged past the 9h ceiling (33000s > 32400s) -> locked.
    with mock.patch.object(sec._secrets, "unlock_rw_via_web", mock.AsyncMock(return_value=["K"])), \
         mock.patch.object(sec._secrets, "rw_injected_keys", return_value=["K"]), _clock(0.0):
        await sec.unlock_rw(sec.UnlockBody(passphrase="pw"))
    with mock.patch.object(sec._secrets, "lock_rw") as rw_lock, _clock(33000.0):
        rw_out = await sec.rw_status()
    assert rw_out["unlocked"] is False
    rw_lock.assert_called_once()

    # An RO session below its own 9h ceiling (20000s < 32400s) stays unlocked -- proving
    # the RW expiry above did not lock RO (independent stamps, not a shared timer).
    async def _fake_unlock_ro_via_web(root=None, cfg=None, on_message=None):
        pass

    with mock.patch.object(sec._secrets, "unlock_ro_via_web", _fake_unlock_ro_via_web), \
         mock.patch.object(sec._secrets, "ro_injected_keys", return_value=["K"]):
        response = await sec.unlock_ro()
        await _collect_sse(response)
    sec._ro_unlocked_at = 0.0
    with mock.patch.object(sec._secrets, "lock_ro") as ro_lock, _clock(20000.0):
        ro_out = await sec.ro_status()
    assert ro_out["unlocked"] is True          # 20000s < 32400s RO ceiling -- still unlocked
    ro_lock.assert_not_called()


def test_no_registry_override_symbols_remain():
    """The 2026-07-02/07-03 ADRs retire GP/screen-saver registry sourcing entirely --
    neither idle ceiling may be shortened by a host registry value."""
    assert not hasattr(sec, "_read_windows_idle_timeout")
    assert not hasattr(sec, "_winreg")


# ---------------------------------------------------------------------------
# SEC-02: brute-force throttling on /unlock-rw and /unlock-ro-password.
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_rw_wrong_passphrase_below_threshold_does_not_lock():
    """Fewer than the free-attempt threshold of wrong guesses must not throttle."""
    with mock.patch.object(sec._secrets, "unlock_rw_via_web",
                           mock.AsyncMock(side_effect=RuntimeError("bad"))), _clock(0.0):
        for _ in range(sec._THROTTLE_MAX_ATTEMPTS):
            with pytest.raises(sec.HTTPException) as ei:
                await sec.unlock_rw(sec.UnlockBody(passphrase="bad"))
            assert ei.value.status_code == 400
    assert sec._rw_locked_until is None


@pytest.mark.asyncio
async def test_rw_wrong_passphrase_past_threshold_locks_out_429():
    """One more wrong guess past the free-attempt threshold triggers a 429 cooldown,
    and the decrypt path is never invoked again while locked out (checked BEFORE
    the mocked unlock is awaited)."""
    unlock_mock = mock.AsyncMock(side_effect=RuntimeError("bad"))
    with mock.patch.object(sec._secrets, "unlock_rw_via_web", unlock_mock), _clock(0.0):
        for _ in range(sec._THROTTLE_MAX_ATTEMPTS + 1):
            with pytest.raises(sec.HTTPException):
                await sec.unlock_rw(sec.UnlockBody(passphrase="bad"))
    assert sec._rw_locked_until is not None
    calls_before = unlock_mock.call_count

    with _clock(0.0):
        with pytest.raises(sec.HTTPException) as ei:
            await sec.unlock_rw(sec.UnlockBody(passphrase="bad"))
    assert ei.value.status_code == 429
    assert ei.value.headers is not None and "Retry-After" in ei.value.headers
    assert unlock_mock.call_count == calls_before, "locked-out caller must never reach the decrypt path"


@pytest.mark.asyncio
async def test_rw_lockout_expires_after_cooldown_window():
    """Advancing the clock past the cooldown deadline allows another attempt."""
    with mock.patch.object(sec._secrets, "unlock_rw_via_web",
                           mock.AsyncMock(side_effect=RuntimeError("bad"))), _clock(0.0):
        for _ in range(sec._THROTTLE_MAX_ATTEMPTS + 1):
            with pytest.raises(sec.HTTPException):
                await sec.unlock_rw(sec.UnlockBody(passphrase="bad"))
    locked_until = sec._rw_locked_until
    assert locked_until is not None

    with mock.patch.object(sec._secrets, "unlock_rw_via_web", mock.AsyncMock(return_value=["K"])), \
         mock.patch.object(sec._secrets, "rw_injected_keys", return_value=["K"]), \
         _clock(locked_until + 1.0):
        out = await sec.unlock_rw(sec.UnlockBody(passphrase="correct"))
    assert out["unlocked"] is True
    assert sec._rw_fail_count == 0
    assert sec._rw_locked_until is None


@pytest.mark.asyncio
async def test_rw_successful_unlock_resets_fail_counter():
    with mock.patch.object(sec._secrets, "unlock_rw_via_web",
                           mock.AsyncMock(side_effect=RuntimeError("bad"))), _clock(0.0):
        for _ in range(3):
            with pytest.raises(sec.HTTPException):
                await sec.unlock_rw(sec.UnlockBody(passphrase="bad"))
    assert sec._rw_fail_count == 3

    with mock.patch.object(sec._secrets, "unlock_rw_via_web", mock.AsyncMock(return_value=["K"])), \
         mock.patch.object(sec._secrets, "rw_injected_keys", return_value=["K"]), _clock(0.0):
        await sec.unlock_rw(sec.UnlockBody(passphrase="correct"))
    assert sec._rw_fail_count == 0
    assert sec._rw_locked_until is None


@pytest.mark.asyncio
async def test_rw_empty_passphrase_does_not_count_toward_throttle():
    """A 422 (empty passphrase) is not a brute-force guess and must not consume budget."""
    with mock.patch.object(sec._secrets, "unlock_rw_via_web",
                           mock.AsyncMock(side_effect=ValueError("empty"))), _clock(0.0):
        for _ in range(sec._THROTTLE_MAX_ATTEMPTS + 5):
            with pytest.raises(sec.HTTPException) as ei:
                await sec.unlock_rw(sec.UnlockBody(passphrase=""))
            assert ei.value.status_code == 422
    assert sec._rw_fail_count == 0
    assert sec._rw_locked_until is None


@pytest.mark.asyncio
async def test_ro_password_throttle_is_independent_of_rw():
    """RO and RW are independent trust boundaries -- exhausting RW's attempt budget
    must not affect RO's counter, and vice versa."""
    with mock.patch.object(sec._secrets, "unlock_rw_via_web",
                           mock.AsyncMock(side_effect=RuntimeError("bad"))), _clock(0.0):
        for _ in range(sec._THROTTLE_MAX_ATTEMPTS + 1):
            with pytest.raises(sec.HTTPException):
                await sec.unlock_rw(sec.UnlockBody(passphrase="bad"))
    assert sec._rw_locked_until is not None
    assert sec._ro_locked_until is None

    with mock.patch.object(sec._secrets, "unlock_ro_password",
                           mock.AsyncMock(return_value=["K"])), \
         mock.patch.object(sec._secrets, "ro_injected_keys", return_value=["K"]), _clock(0.0):
        out = await sec.unlock_ro_password(sec.UnlockBody(passphrase="correct"))
    assert out["unlocked"] is True, "RO must remain usable while RW is throttled"


@pytest.mark.asyncio
async def test_ro_password_wrong_passphrase_past_threshold_locks_out_429():
    unlock_mock = mock.AsyncMock(side_effect=RuntimeError("bad"))
    with mock.patch.object(sec._secrets, "unlock_ro_password", unlock_mock), _clock(0.0):
        for _ in range(sec._THROTTLE_MAX_ATTEMPTS + 1):
            with pytest.raises(sec.HTTPException):
                await sec.unlock_ro_password(sec.UnlockBody(passphrase="bad"))
    with _clock(0.0):
        with pytest.raises(sec.HTTPException) as ei:
            await sec.unlock_ro_password(sec.UnlockBody(passphrase="bad"))
    assert ei.value.status_code == 429
    assert ei.value.headers is not None and "Retry-After" in ei.value.headers


# ---------------------------------------------------------------------------
# fix-084 — already-unlocked guards on /unlock-rw, /unlock-ro-password, /unlock-ro.
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_unlock_rw_already_unlocked_does_not_reunlock_or_duplicate_audit():
    """A repeat /unlock-rw call while already unlocked must not re-decrypt or
    append a second `unlock` audit event that would misrepresent the session
    history."""
    unlock_mock = mock.AsyncMock(return_value=["K"])
    with mock.patch.object(sec._secrets, "unlock_rw_via_web", unlock_mock), \
         mock.patch.object(sec._secrets, "rw_injected_keys", return_value=["K"]), \
         mock.patch("shared.audit.append_audit_event") as audit_mock, \
         _clock(100.0):
        out1 = await sec.unlock_rw(sec.UnlockBody(passphrase="pw"))
        assert audit_mock.call_count == 1

        out2 = await sec.unlock_rw(sec.UnlockBody(passphrase="pw"))

    assert unlock_mock.call_count == 1, "the decrypt path must not run a second time"
    assert audit_mock.call_count == 1, "no second `unlock` audit event"
    assert out2 == out1


@pytest.mark.asyncio
async def test_unlock_ro_password_already_unlocked_does_not_reunlock_or_duplicate_audit():
    unlock_mock = mock.AsyncMock(return_value=["K"])
    with mock.patch.object(sec._secrets, "unlock_ro_password", unlock_mock), \
         mock.patch.object(sec._secrets, "ro_injected_keys", return_value=["K"]), \
         mock.patch("shared.audit.append_audit_event") as audit_mock, \
         _clock(100.0):
        out1 = await sec.unlock_ro_password(sec.UnlockBody(passphrase="pw"))
        assert audit_mock.call_count == 1

        out2 = await sec.unlock_ro_password(sec.UnlockBody(passphrase="pw"))

    assert unlock_mock.call_count == 1
    assert audit_mock.call_count == 1
    assert out2 == out1


@pytest.mark.asyncio
async def test_unlock_ro_sse_already_unlocked_streams_done_without_reauth():
    """A repeat /unlock-ro call while already unlocked streams a single `done`
    event immediately -- no device-code/Key-Vault/group fetch re-run, no second
    audit event."""
    calls: list[str] = []

    async def _fake_unlock_ro_via_web(root=None, cfg=None, on_message=None):
        calls.append("unlocked")

    with mock.patch.object(sec._secrets, "unlock_ro_via_web", _fake_unlock_ro_via_web), \
         mock.patch.object(sec._secrets, "ro_injected_keys", return_value=["K"]), \
         mock.patch("shared.audit.append_audit_event") as audit_mock:
        response1 = await sec.unlock_ro()
        events1 = await _collect_sse(response1)
    assert calls == ["unlocked"]
    assert audit_mock.call_count == 1

    with mock.patch.object(sec._secrets, "unlock_ro_via_web", _fake_unlock_ro_via_web), \
         mock.patch.object(sec._secrets, "ro_injected_keys", return_value=["K"]), \
         mock.patch("shared.audit.append_audit_event") as audit_mock2:
        response2 = await sec.unlock_ro()
        events2 = await _collect_sse(response2)

    assert calls == ["unlocked"], "unlock_ro_via_web must not run again while already unlocked"
    assert audit_mock2.call_count == 0, "no second `unlock` audit event"
    assert events2 == [{"type": "done", "keys": 1}]
    assert events1[-1] == events2[-1]


# ---------------------------------------------------------------------------
# RW group mechanism: /unlock-rw-group SSE route + mechanism on
# /rw-status.
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_unlock_rw_group_sse_streams_done_and_injects_keys(tmp_path, monkeypatch):
    """Tracer: a mechanism:"group" RW artifact + bundle unlocks RW through
    POST /api/secrets/unlock-rw-group with no passphrase and no new sign-in
    (silent MSAL acquisition), and GET /api/secrets/rw-status then reports
    mechanism:"group" and the injected key NAMES only -- no values anywhere
    in the response."""
    import base64
    import io
    import json as _json2

    import py7zr

    from shared import secrets as S

    monkeypatch.setattr(S, "_RW_LOADED", False)
    monkeypatch.setattr(S, "_RW_INJECTED_KEYS", [])

    tenant_id = "22222222-2222-2222-2222-222222222222"
    drive_id = "b!rw-group-drive-id"
    drive_item_path = "content-key.txt"
    content_key = b"0123456789abcdef0123456789abcdef"

    (tmp_path / S.RW_KEY_ARTIFACT).write_text(_json2.dumps({
        "version": 2,
        "mechanism": "group",
        "tenant_id": tenant_id,
        "drive_id": drive_id,
        "drive_item_path": drive_item_path,
        "client_id": "arm-app-client-id",
    }), encoding="utf-8")

    password = S._derive_v2_password(content_key)
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)
        arc.writestr("RW_GROUP_TRACER_VAR=member_ok\n", ".env")
    (tmp_path / S.RW_BUNDLE).write_bytes(buf.getvalue())

    monkeypatch.delenv("RW_GROUP_TRACER_VAR", raising=False)

    class _FakeGraphResponse:
        def __init__(self, status_code, content=b""):
            self.status_code = status_code
            self.content = content
            self.text = ""

    class _FakeAsyncClient:
        def __init__(self, response):
            self._response = response
            self.requested_urls: list[str] = []

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc_info):
            return False

        async def get(self, url, headers=None, follow_redirects=False):
            self.requested_urls.append(url)
            return self._response

    encoded_key = base64.b64encode(content_key)
    fake_client = _FakeAsyncClient(_FakeGraphResponse(200, content=encoded_key))

    def _fake_make_client(cfg, timeout=None):
        return fake_client

    mock_app = mock.MagicMock()
    mock_app.get_accounts.return_value = [mock.MagicMock()]
    mock_app.acquire_token_silent.return_value = {"access_token": "fake-token"}

    with mock.patch.object(S, "_resolve_secrets_dir", return_value=tmp_path), \
         mock.patch("shared.auth.get_public_app", return_value=mock_app), \
         mock.patch("shared.http.make_client", _fake_make_client):
        # Pre-assert the LOCKED-state shape also carries `mechanism` (must_have).
        locked = await sec.rw_status()
        assert locked["unlocked"] is False
        assert locked["mechanism"] == "group"

        response = await sec.unlock_rw_group()
        events = await _collect_sse(response)

        status = await sec.rw_status()

    assert events[-1]["type"] == "done"
    assert status["unlocked"] is True
    assert status["mechanism"] == "group"
    assert status["keys"] == ["RW_GROUP_TRACER_VAR"]
    assert "member_ok" not in str(status)
    assert fake_client.requested_urls == [
        f"https://graph.microsoft.com/v1.0/drives/{drive_id}/root:/{drive_item_path}:/content"
    ]

    monkeypatch.delenv("RW_GROUP_TRACER_VAR", raising=False)


@pytest.mark.asyncio
async def test_unlock_rw_group_already_unlocked_streams_done_without_duplicate_audit():
    """A repeat /unlock-rw-group call while already unlocked must not re-fetch
    or append a second `unlock` audit event.

    NOTE: time.monotonic must NOT be frozen while the SSE stream is being
    driven -- see test_unlock_ro_sse_already_unlocked_streams_done_without_reauth's
    docstring for why (`_stream()`'s internal `asyncio.wait_for(..., timeout=0.25)`
    stalls forever if the real `time` module the event loop's own clock reads
    is frozen)."""
    unlock_mock = mock.AsyncMock(return_value=["K"])
    with mock.patch.object(sec._secrets, "unlock_rw_via_web", unlock_mock), \
         mock.patch.object(sec._secrets, "rw_injected_keys", return_value=["K"]), \
         mock.patch("shared.audit.append_audit_event") as audit_mock:
        response1 = await sec.unlock_rw_group()
        events1 = await _collect_sse(response1)
        assert audit_mock.call_count == 1

        response2 = await sec.unlock_rw_group()
        events2 = await _collect_sse(response2)

    assert unlock_mock.call_count == 1, "the fetch path must not run a second time"
    assert audit_mock.call_count == 1, "no second `unlock` audit event"
    assert events2 == [{"type": "done", "keys": 1}]
    assert events1[-1] == events2[-1]


@pytest.mark.asyncio
async def test_unlock_rw_group_failure_shares_rw_throttle_counter():
    """AuthError failures on /unlock-rw-group increment the SAME throttle
    counter as /unlock-rw, and a past-threshold caller gets 429.

    NOTE: time.monotonic must NOT be frozen while an SSE stream is being
    driven (see the sibling already-unlocked test's docstring) -- the throttle
    cooldown math itself doesn't need a frozen clock for this assertion, only
    that `_rw_locked_until` ends up non-None and a subsequent call 429s."""
    from shared.auth import AuthError

    async def _fail(*args, **kwargs):
        raise AuthError("not a member of the RW decrypt admin group")

    with mock.patch.object(sec._secrets, "unlock_rw_via_web", _fail):
        for _ in range(sec._THROTTLE_MAX_ATTEMPTS + 1):
            response = await sec.unlock_rw_group()
            events = await _collect_sse(response)
            assert events[-1]["type"] == "failed"

    assert sec._rw_locked_until is not None

    with pytest.raises(sec.HTTPException) as ei:
        await sec.unlock_rw_group()
    assert ei.value.status_code == 429
    assert ei.value.headers is not None and "Retry-After" in ei.value.headers


def test_throttle_cooldown_grows_and_is_capped():
    """Backoff increases with repeated failures but never exceeds the cap --
    a lockout is always temporary, never permanent."""
    c1 = sec._throttle_cooldown_s(sec._THROTTLE_MAX_ATTEMPTS + 1)
    c2 = sec._throttle_cooldown_s(sec._THROTTLE_MAX_ATTEMPTS + 2)
    c_far = sec._throttle_cooldown_s(sec._THROTTLE_MAX_ATTEMPTS + 50)
    assert c1 == sec._THROTTLE_BASE_COOLDOWN_S
    assert c2 > c1
    assert c_far == sec._THROTTLE_MAX_COOLDOWN_S
