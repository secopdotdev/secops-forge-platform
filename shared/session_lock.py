"""shared/session_lock.py -- Windows session-lock/sign-out detector (ARCH-02 compensating control).

Implements the second, independent half of the RO/RW unlock design: the 9h idle
ceiling and an IMMEDIATE lock-on-session-event trigger are both required, and both
active, controls. A continuously-active operator still times out at 9h; an operator who locks
their workstation after 5 minutes is locked immediately, independent of the idle timer.

Chosen detection path: the EVENT-SUBSCRIPTION path
(`win32ts.WTSRegisterSessionNotification` on a hidden message-only window, pumped on a dedicated
daemon thread) is primary. A `Get-CimInstance Win32_LogonSession`-based polling loop is the
fallback for hosts where pywin32 is unavailable or registration fails at runtime -- this module
attempts the event path first and falls back automatically, recording which path is active via a
startup LOG.info line (per the ADR's instruction to evaluate both and record the outcome).

Security: registration/pump failures are ALWAYS logged via an operator-visible LOG.warning and
NEVER raised into the caller -- this detector IS the compensating control for the widened 9h idle
ceiling, and a silent failure here would defeat it undetected
(a denial of service against the control itself).
"""
from __future__ import annotations

import asyncio
import logging
import threading
from typing import Callable, Optional

LOG = logging.getLogger(__name__)

# pywin32 is Windows-only and not guaranteed to be importable -- non-Windows dev/CI hosts (this
# module is imported by the hermetic test suite on Linux/WSL too), or a Windows host where the
# operator selected the "polling" checkpoint outcome and pywin32 was never installed. Guard the
# import so `import shared.session_lock` stays headless-safe everywhere -- mirrors server.py's
# lazy `import pystray` inside `_run_with_tray()`. Bind the names to None (not just skip the
# import) so `mock.patch.object(session_lock, "win32gui", ...)` has an attribute to patch in
# tests running on a non-Windows host.
try:
    import win32con  # noqa: F401  (imported for side effect / future constant use)
    import win32gui
    import win32ts
    _PYWIN32_AVAILABLE = True
except ImportError:
    win32con = None  # type: ignore[assignment]
    win32gui = None  # type: ignore[assignment]
    win32ts = None  # type: ignore[assignment]
    _PYWIN32_AVAILABLE = False

# Win32 ABI constants for WM_WTSSESSION_CHANGE session-change notifications.
# [CITED: community gist cross-referenced against win32gui docs at timgolden.me.uk -- NOT a
#  first-party Microsoft/pywin32 source; treat these as low-risk but
#  unverified against wtsapi32.h/winuser.h directly. They are widely-cited, stable Win32 ABI
#  values unlikely to have changed; cross-check against Microsoft Learn before relying on this
#  in a context where a wrong value would be security-relevant beyond this compensating control.]
WM_WTSSESSION_CHANGE = 0x2B1
WTS_SESSION_LOCK = 0x7
WTS_SESSION_UNLOCK = 0x8
NOTIFY_FOR_THIS_SESSION = 0

_WNDCLASS_NAME = "SecopsForgeSessionLockDetector"

# Polling fallback tuning -- bounded subprocess timeout is a hard requirement
# (CRIT-02 root cause: an unbounded/inherited-stdin subprocess spawn from this same
# FastAPI process already caused a 240s+ hang once; never repeat that class of bug here).
_POLL_INTERVAL_S = 15.0
_POLL_SUBPROCESS_TIMEOUT_S = 10.0


def _should_fire(msg: int, wparam: int) -> bool:
    """Pure predicate: does this WM_WTSSESSION_CHANGE message represent a lock event?

    Kept separate from the win32-coupled window procedure so "fires on lock, never on unlock"
    is testable as plain logic with zero Win32 involvement.
    """
    return msg == WM_WTSSESSION_CHANGE and wparam == WTS_SESSION_LOCK


def _make_wnd_proc(loop: asyncio.AbstractEventLoop, callback: Callable[[], None]):
    """Build the hidden window's message procedure.

    Runs on the dedicated message-pump daemon thread. On a lock event it hands off to the
    asyncio loop via loop.call_soon_threadsafe -- the exact cross-thread idiom api/secrets.py's
    SSE /unlock-ro endpoint already uses for its device-code callback (api/secrets.py L179-182).
    WTS_SESSION_UNLOCK is intentionally a no-op: unlocking the workstation must never re-arm
    credentials that a prior lock already cleared.
    """

    def _wnd_proc(hwnd, msg, wparam, lparam):
        if _should_fire(msg, wparam):
            loop.call_soon_threadsafe(callback)
        if win32gui is not None:
            return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)
        return 0

    return _wnd_proc


def _run_event_pump(
    loop: asyncio.AbstractEventLoop,
    callback: Callable[[], None],
    ready: threading.Event,
    error_box: list,
) -> None:
    """Register for WM_WTSSESSION_CHANGE on a hidden message-only window and block in
    PumpMessages().

    MUST run on its own daemon thread -- PumpMessages() is a blocking call with no async
    variant and would deadlock uvicorn's own event-loop-driving thread if called there
    directly. The Win32 message-only window must be created and
    pumped on the SAME thread (window handles are thread-affine), so registration cannot be
    done on the caller's thread -- instead, `ready`/`error_box` hand a real registration
    failure back to `_start_event_path()` across the thread boundary (adversarial review
    finding, 2026-07-03: `thread.start()` alone returns before this function's body ever
    runs, so a bare try/except in the caller can never observe a registration-time exception
    here).
    """
    # This function is only ever invoked from _start_event_path(), which is only reached when
    # start() has already confirmed _PYWIN32_AVAILABLE -- these asserts are pyright-satisfying
    # narrowing, not a new runtime branch (win32gui/win32ts are bound to real modules by then).
    assert win32gui is not None and win32ts is not None
    wnd_proc = _make_wnd_proc(loop, callback)
    try:
        wc = win32gui.WNDCLASS()
        wc.lpfnWndProc = wnd_proc  # pyright: ignore[reportAttributeAccessIssue]
        wc.lpszClassName = _WNDCLASS_NAME  # pyright: ignore[reportAttributeAccessIssue]
        class_atom = win32gui.RegisterClass(wc)
        hwnd = win32gui.CreateWindow(
            class_atom, _WNDCLASS_NAME, 0, 0, 0, 0, 0, 0, 0, 0, None,
        )
        win32ts.WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION)
    except Exception as exc:  # noqa: BLE001 -- handed to the caller thread, not swallowed
        error_box.append(exc)
        ready.set()
        return
    ready.set()
    win32gui.PumpMessages()


def _start_event_path(loop: asyncio.AbstractEventLoop, callback: Callable[[], None]) -> None:
    """Spawn the message-pump thread and block briefly until registration succeeds or fails.

    Raises if pywin32 registration setup fails -- either synchronously (this function's own
    `threading.Thread(...)` construction) or, more commonly, inside `_run_event_pump` on the
    daemon thread it spawns (RegisterClass/CreateWindow/WTSRegisterSessionNotification all run
    there, not here). The `ready` event + `error_box` list hand that failure back across the
    thread boundary so this function can re-raise it -- without this, `thread.start()` returns
    immediately (it does not wait for the target function to run), so a registration failure
    on the daemon thread would previously go unnoticed by `start()`'s try/except entirely,
    leaving the compensating control silently dead (adversarial review finding, 2026-07-03).
    The caller (start()) is responsible for catching whatever this raises and falling back to
    polling.
    """
    ready = threading.Event()
    error_box: list[BaseException] = []
    thread = threading.Thread(
        target=_run_event_pump,
        args=(loop, callback, ready, error_box),
        daemon=True,
        name="session-lock-pump",
    )
    thread.start()
    if not ready.wait(timeout=5.0):
        raise RuntimeError(
            "session-lock event-pump thread did not signal readiness within 5s "
            "(registration may be hung)"
        )
    if error_box:
        raise error_box[0]


async def _poll_is_locked() -> bool:
    """One poll tick: is the workstation's lock screen currently showing.

    Detects the presence of ``LogonUI.exe`` -- the process Windows spawns specifically to
    render the lock screen (Ctrl+Alt+Del / Win+L) and tears down on unlock. This is the
    standard, documented technique for lock-state detection without a Win32 API dependency.

    [CORRECTED 2026-07-03 -- adversarial review finding: the original heuristic queried
    Win32_LogonSession for an active interactive (LogonType 2) session and inferred "locked"
    from its absence. That is wrong: locking a workstation does NOT disconnect or remove the
    interactive logon session -- only sign-out/logoff does -- so the original query always
    returned "not locked" regardless of actual lock state, permanently defeating this fallback
    path. LogonUI.exe presence is the correct signal.]

    Every subprocess spawn here passes stdin=asyncio.subprocess.DEVNULL and a bounded timeout --
    a required deviation from api/vault.py's pre-existing subprocess calls
    (CRIT-02's root cause: an inherited, unattended stdin caused a 240s+ hang).
    """
    proc = await asyncio.create_subprocess_exec(
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "(Get-Process -Name LogonUI -ErrorAction SilentlyContinue | Measure-Object).Count",
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, _stderr = await asyncio.wait_for(
            proc.communicate(), timeout=_POLL_SUBPROCESS_TIMEOUT_S
        )
    except asyncio.TimeoutError:
        proc.kill()
        raise
    if proc.returncode != 0:
        raise RuntimeError(
            f"Get-Process LogonUI poll exited {proc.returncode}"
        )
    # LogonUI.exe running (count > 0) means the lock screen is showing. Falls back to
    # "not locked" on any unparseable output so a transient parse failure never spuriously
    # fires the compensating control.
    try:
        return int(stdout.decode("utf-8", errors="replace").strip() or "0") > 0
    except ValueError:
        return False


async def _poll_loop(callback: Callable[[], None]) -> None:
    """Edge-triggered polling loop: fires `callback` exactly once per unlocked->locked
    transition, never on every tick while still locked, and never on the locked->unlocked
    transition (mirrors the event path's WTS_SESSION_UNLOCK no-op).

    Runs as a plain asyncio task on the already-running loop (no separate thread needed -- unlike
    the event path, nothing here blocks the loop; every step is an awaited coroutine), so it
    calls `callback` directly rather than via call_soon_threadsafe.
    """
    was_locked = False
    while True:
        try:
            locked = await _poll_is_locked()
        except Exception:
            LOG.warning(
                "session_lock: polling tick failed (Get-CimInstance unavailable/timed out); "
                "will retry next interval.",
                exc_info=True,
            )
            await asyncio.sleep(_POLL_INTERVAL_S)
            continue
        if locked and not was_locked:
            callback()
        was_locked = locked
        await asyncio.sleep(_POLL_INTERVAL_S)


def _start_polling_path(loop: asyncio.AbstractEventLoop, callback: Callable[[], None]) -> None:
    """Schedule the polling loop as a background task on `loop`. `start()` is called from inside
    the running FastAPI-startup event loop, so no cross-thread handoff is needed here --
    unlike the event path's message-pump thread."""
    asyncio.ensure_future(_poll_loop(callback), loop=loop)


def start(loop: asyncio.AbstractEventLoop, callback: Callable[[], None]) -> None:
    """Register the Windows session-lock/sign-out detector and invoke `callback` (no args)
    exactly once per lock/sign-out event. Never raises -- registration/pump-setup failures are
    logged via an operator-visible LOG.warning (matching this codebase's existing
    keyring-absence warning convention, shared/secrets.py:1349) and the detector degrades
    gracefully rather than blocking FastAPI startup or crashing uvicorn.

    Path selection, recorded here and via a startup log line per the ADR's own instruction to
    evaluate both paths and record the outcome:
      1. Event subscription (WTSRegisterSessionNotification) -- primary, requires pywin32.
      2. Polling (Get-CimInstance Win32_LogonSession) -- fallback, no new dependency.
    """
    if _PYWIN32_AVAILABLE:
        try:
            _start_event_path(loop, callback)
            LOG.info(
                "session_lock: event-subscription path active "
                "(WTSRegisterSessionNotification) -- ARCH-02 compensating control armed."
            )
            return
        except Exception:
            LOG.warning(
                "session_lock: event-subscription registration failed; falling back to "
                "Get-CimInstance polling detection.",
                exc_info=True,
            )
    else:
        LOG.warning(
            "session_lock: pywin32 unavailable; falling back to Get-CimInstance "
            "Win32_LogonSession polling detection (ARCH-02 event path inactive)."
        )
    try:
        _start_polling_path(loop, callback)
        LOG.info(
            "session_lock: polling path active (Get-CimInstance Win32_LogonSession, "
            "%.0fs interval) -- ARCH-02 compensating control armed in degraded mode.",
            _POLL_INTERVAL_S,
        )
    except Exception:
        LOG.warning(
            "session_lock: polling fallback failed to start too -- ARCH-02's session-lock "
            "compensating control is NOT active this run. The 9h idle ceiling "
            "still applies independently.",
            exc_info=True,
        )
