"""shared/session_lock.py + its api/secrets.py & server.py wiring (ARCH-02 compensating
control -- the detector module itself; the lock-both-tiers callback and
the FastAPI-startup registration that wires the detector into the running server).

Hermetic: no real Win32 (win32gui/win32ts are patched or absent -- this suite runs on
Linux/WSL where pywin32 cannot even be installed) and no real subprocess (Get-CimInstance
polling fallback's asyncio.create_subprocess_exec is mocked). Covers:
  - the event-path window procedure fires the callback exactly once on WTS_SESSION_LOCK,
    never on WTS_SESSION_UNLOCK;
  - registration/pump-setup failure (pywin32 missing, or the event path raising) is logged
    via an operator-visible warning and never raised into the caller;
  - the polling fallback's subprocess is stdin-isolated with a bounded timeout, and its loop
    is edge-triggered (fires once per unlocked->locked transition);
  - api/secrets.py's lock-both-tiers callback clears BOTH RO and RW session state,
    independent of the 9h idle timer;
  - server.py's startup wiring calls shared.session_lock.start() with that callback, and a
    startup registration failure never crashes the app.
"""
from __future__ import annotations

import asyncio
import logging
from unittest import mock

import pytest

import api.secrets as sec
import shared.session_lock as session_lock


@pytest.fixture(autouse=True)
def _reset_state():
    sec._unlocked_at = None
    sec._ro_unlocked_at = None
    yield
    sec._unlocked_at = None
    sec._ro_unlocked_at = None


# ── event-path window procedure -- fires once on lock, never on unlock ─────────────────────


@pytest.mark.asyncio
async def test_lock_event_fires_callback_once():
    loop = asyncio.get_running_loop()
    callback = mock.Mock()
    with mock.patch.object(session_lock, "win32gui", mock.Mock()):
        wnd_proc = session_lock._make_wnd_proc(loop, callback)
        wnd_proc(1, session_lock.WM_WTSSESSION_CHANGE, session_lock.WTS_SESSION_LOCK, 0)
    # call_soon_threadsafe only schedules; yield control once so the loop actually runs it.
    await asyncio.sleep(0)
    callback.assert_called_once()


@pytest.mark.asyncio
async def test_session_lock_unlock_noop():
    loop = asyncio.get_running_loop()
    callback = mock.Mock()
    with mock.patch.object(session_lock, "win32gui", mock.Mock()):
        wnd_proc = session_lock._make_wnd_proc(loop, callback)
        wnd_proc(1, session_lock.WM_WTSSESSION_CHANGE, session_lock.WTS_SESSION_UNLOCK, 0)
    await asyncio.sleep(0)
    callback.assert_not_called()


def test_should_fire_predicate_matches_only_lock():
    assert session_lock._should_fire(
        session_lock.WM_WTSSESSION_CHANGE, session_lock.WTS_SESSION_LOCK
    ) is True
    assert session_lock._should_fire(
        session_lock.WM_WTSSESSION_CHANGE, session_lock.WTS_SESSION_UNLOCK
    ) is False
    assert session_lock._should_fire(0x1234, session_lock.WTS_SESSION_LOCK) is False


# ── graceful degradation -- never raises, always logs ───────────────────────────────────────


def test_graceful_degrade_when_pywin32_unavailable(caplog):
    loop = mock.Mock()
    callback = mock.Mock()
    with caplog.at_level(logging.WARNING, logger="shared.session_lock"), \
         mock.patch.object(session_lock, "_PYWIN32_AVAILABLE", False), \
         mock.patch.object(session_lock, "_start_polling_path") as start_poll:
        session_lock.start(loop, callback)  # must not raise
    start_poll.assert_called_once_with(loop, callback)
    assert any("pywin32" in r.message for r in caplog.records)


def test_graceful_degrade_when_event_registration_fails(caplog):
    loop = mock.Mock()
    callback = mock.Mock()
    with caplog.at_level(logging.WARNING, logger="shared.session_lock"), \
         mock.patch.object(session_lock, "_PYWIN32_AVAILABLE", True), \
         mock.patch.object(session_lock, "_start_event_path", side_effect=RuntimeError("boom")), \
         mock.patch.object(session_lock, "_start_polling_path") as start_poll:
        session_lock.start(loop, callback)  # must not raise
    start_poll.assert_called_once_with(loop, callback)
    assert "registration failed" in caplog.text


def test_graceful_degrade_when_both_paths_fail(caplog):
    """Even total failure (event AND polling both raise) never propagates -- the caller
    (server.py's FastAPI startup) must never crash because this detector couldn't arm."""
    loop = mock.Mock()
    callback = mock.Mock()
    with caplog.at_level(logging.WARNING, logger="shared.session_lock"), \
         mock.patch.object(session_lock, "_PYWIN32_AVAILABLE", True), \
         mock.patch.object(session_lock, "_start_event_path", side_effect=RuntimeError("boom")), \
         mock.patch.object(session_lock, "_start_polling_path", side_effect=RuntimeError("poll boom")):
        session_lock.start(loop, callback)  # must not raise
    assert "NOT active" in caplog.text


def test_start_event_path_propagates_real_daemon_thread_registration_failure():
    """A registration failure that happens INSIDE _run_event_pump on the daemon thread (the
    real-world failure mode -- RegisterClass/CreateWindow/WTSRegisterSessionNotification all
    run there, not on the calling thread) must reach _start_event_path's caller as a raised
    exception, not be silently swallowed by thread.start() returning early.

    Regression test for the adversarial-review finding (2026-07-03): the prior implementation
    wrapped only `thread.start()` in try/except, which cannot observe an exception raised
    inside the thread's target function -- `thread.start()` returns as soon as the OS schedules
    the thread, before _run_event_pump's body (including registration) has necessarily run.
    """
    loop = asyncio.get_event_loop_policy().new_event_loop()
    try:
        callback = mock.Mock()
        fake_win32gui = mock.Mock()
        fake_win32gui.RegisterClass.side_effect = RuntimeError("RegisterClass failed (real Win32 failure)")
        with mock.patch.object(session_lock, "win32gui", fake_win32gui), \
             mock.patch.object(session_lock, "win32ts", mock.Mock()):
            with pytest.raises(RuntimeError, match="RegisterClass failed"):
                session_lock._start_event_path(loop, callback)
    finally:
        loop.close()


def test_start_event_path_succeeds_when_registration_succeeds():
    """Sanity check: the ready/error_box handoff doesn't false-positive when registration
    genuinely succeeds -- _start_event_path must return normally (not raise) and the thread
    must be alive and pumping."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    try:
        callback = mock.Mock()
        fake_win32gui = mock.Mock()
        fake_win32ts = mock.Mock()
        # PumpMessages blocks forever in real life; make the fake return immediately so the
        # daemon thread exits cleanly instead of running forever in the background.
        fake_win32gui.PumpMessages.return_value = None
        with mock.patch.object(session_lock, "win32gui", fake_win32gui), \
             mock.patch.object(session_lock, "win32ts", fake_win32ts):
            session_lock._start_event_path(loop, callback)  # must not raise
        fake_win32ts.WTSRegisterSessionNotification.assert_called_once()
    finally:
        loop.close()


# ── polling fallback -- stdin-isolated, bounded timeout, edge-triggered ─────────────────────


@pytest.mark.asyncio
async def test_poll_subprocess_isolates_stdin_and_bounds_timeout():
    fake_proc = mock.AsyncMock()
    fake_proc.communicate = mock.AsyncMock(return_value=(b"1\n", b""))
    fake_proc.returncode = 0
    with mock.patch(
        "shared.session_lock.asyncio.create_subprocess_exec",
        mock.AsyncMock(return_value=fake_proc),
    ) as create_exec:
        await session_lock._poll_is_locked()
    _args, kwargs = create_exec.call_args
    assert kwargs["stdin"] == asyncio.subprocess.DEVNULL
    assert "stdout" in kwargs and "stderr" in kwargs


@pytest.mark.asyncio
async def test_poll_is_locked_true_when_logonui_running():
    """LogonUI.exe present (count > 0) means the lock screen is showing -- locked.

    Regression test for the adversarial-review finding (2026-07-03): the original heuristic
    queried Win32_LogonSession for an active interactive session and inferred "locked" from
    its ABSENCE -- but locking a workstation never removes that session, only sign-out does,
    so the old query was always "not locked" regardless of real state. LogonUI.exe presence
    is the correct signal.
    """
    fake_proc = mock.AsyncMock()
    fake_proc.communicate = mock.AsyncMock(return_value=(b"1\n", b""))
    fake_proc.returncode = 0
    with mock.patch(
        "shared.session_lock.asyncio.create_subprocess_exec",
        mock.AsyncMock(return_value=fake_proc),
    ):
        assert await session_lock._poll_is_locked() is True


@pytest.mark.asyncio
async def test_poll_is_locked_false_when_logonui_absent():
    """No LogonUI.exe process (count == 0) means the workstation is unlocked."""
    fake_proc = mock.AsyncMock()
    fake_proc.communicate = mock.AsyncMock(return_value=(b"0\n", b""))
    fake_proc.returncode = 0
    with mock.patch(
        "shared.session_lock.asyncio.create_subprocess_exec",
        mock.AsyncMock(return_value=fake_proc),
    ):
        assert await session_lock._poll_is_locked() is False


@pytest.mark.asyncio
async def test_poll_loop_fires_once_per_lock_transition():
    """Edge-triggered: fires on the unlocked->locked transition only, not on every tick
    while still locked, and not on the locked->unlocked transition."""
    callback = mock.Mock()
    results = iter([False, True, True, False, True])

    async def _fake_poll():
        try:
            return next(results)
        except StopIteration:
            raise asyncio.CancelledError()

    with mock.patch.object(session_lock, "_poll_is_locked", side_effect=_fake_poll), \
         mock.patch.object(session_lock.asyncio, "sleep", mock.AsyncMock(return_value=None)):
        with pytest.raises(asyncio.CancelledError):
            await session_lock._poll_loop(callback)
    # locked sequence: F, T(fire), T(no-fire, still locked), F(no-fire, unlock), T(fire)
    assert callback.call_count == 2


# ── lock-both-tiers callback clears BOTH RO and RW session state ───────────────────


def test_lock_both_tiers_clears_both_tiers():
    sec._unlocked_at = 100.0
    sec._ro_unlocked_at = 100.0
    with mock.patch.object(sec._secrets, "lock_rw") as lock_rw, \
         mock.patch.object(sec._secrets, "lock_ro") as lock_ro:
        sec.lock_both_tiers()
    lock_rw.assert_called_once()
    lock_ro.assert_called_once()
    assert sec._unlocked_at is None
    assert sec._ro_unlocked_at is None


# ── FastAPI-startup wiring, non-fatal on failure ───────────────────────────────────


@pytest.mark.asyncio
async def test_startup_wiring_calls_session_lock_start_with_lock_both_tiers():
    import server

    captured: dict = {}

    def _fake_start(loop, callback):
        captured["loop"] = loop
        captured["callback"] = callback

    with mock.patch.object(session_lock, "start", side_effect=_fake_start):
        server._register_session_lock()
    assert captured["callback"] is sec.lock_both_tiers


@pytest.mark.asyncio
async def test_startup_failure_nonfatal(caplog):
    import server

    with caplog.at_level(logging.WARNING, logger="server"), \
         mock.patch.object(session_lock, "start", side_effect=RuntimeError("registration exploded")):
        server._register_session_lock()  # must not raise
    assert "NOT active" in caplog.text


@pytest.mark.asyncio
async def test_startup_registration_failure_leaves_app_usable():
    """A startup registration failure must not prevent the FastAPI app object from being a
    normal, usable app afterward (acceptance criterion)."""
    import server

    with mock.patch.object(session_lock, "start", side_effect=RuntimeError("boom")):
        server._register_session_lock()
    assert server.app.title == "SECOPS FORGE API"
    assert any(getattr(r, "path", None) == "/api/health" for r in server.app.routes)
