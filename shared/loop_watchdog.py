"""Event-loop stall watchdog and the Proactor peer-reset log filter (stdlib only).

Watchdog. The server's asyncio loop stamps a heartbeat every `tick_s`. A daemon thread
(`forge-loop-watchdog`) reads the stamp; when the loop has not beaten for more than
`threshold_s` (2 s, the UI health timeout) it samples the loop thread's stack once and logs
it. When the loop recovers the beat logs ONE operator line naming the blocking frame, with
no traceback and no absolute path. Reports are rate-limited by a `FailBackSchedule` (10 min,
doubling to 6 h); a suppressed stall still writes its stack to server.log at DEBUG.

A gap longer than `max_plausible_s` is a pause (system sleep or a suspended process), not a
stall: nothing is reported at WARNING and the fail-back schedule is not touched.

Limits. (a) A loop thread holding the GIL in pure CPU work delays the watchdog thread's
sample; the beat still reports, with frame None ("in an unknown place"). (b) On Windows,
whether `time.monotonic` counts suspended time is a hypothesis. A suspend of 3-300 s can
still read as a stall, and only longer gaps are recognised as pauses.

Proactor filter. A `ConnectionResetError` raised from
`_ProactorBasePipeTransport._call_connection_lost` (the peer closed first; Windows error
10054) is harmless. `install_exception_filter` routes only that case to a DEBUG line kept out
of the Activity Log; every other asyncio error goes to the previous handler, else to
`loop.default_exception_handler`. Nothing in asyncio is monkeypatched.
"""
from __future__ import annotations

import asyncio
import logging
import re
import sys
import threading
import time
import traceback
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

from shared.fail_back import FailBackSchedule

LOG = logging.getLogger(__name__)

STALL_KEY = "server-loop-stall"
_REPO_ROOT = Path(__file__).resolve().parents[1]
_PROACTOR_CALLBACK = "_ProactorBasePipeTransport._call_connection_lost"
_SPLIT = re.compile(r"[\\/]+")


def _under_repo(filename: str) -> Optional[Path]:
    """The path relative to the repo root, or None when the file is outside it."""
    try:
        p = Path(filename)
        if not p.is_absolute():
            return None
        try:
            return p.relative_to(_REPO_ROOT)
        except ValueError:
            return p.resolve().relative_to(_REPO_ROOT)
    except Exception:
        return None


def display_path(filename: str) -> str:
    """Repo-relative POSIX path inside the repo, else the last two components (`pkg/file.py`)."""
    rel = _under_repo(filename)
    if rel is not None:
        return rel.as_posix()
    parts = [p for p in _SPLIT.split(filename) if p]
    return "/".join(parts[-2:]) if parts else "?"


def blocking_frame(frames: "list[traceback.FrameSummary]") -> Optional[traceback.FrameSummary]:
    """The frame most likely to be the cause: the innermost repo frame (not library, not this
    module); else the innermost frame. `frames` is in traceback order (outermost first)."""
    if not frames:
        return None
    for fr in reversed(frames):
        low = fr.filename.lower()
        if "site-packages" in low or "lib/python" in low or "lib\\" in low:
            continue
        if Path(fr.filename.replace("\\", "/")).name == "loop_watchdog.py":
            continue
        if _under_repo(fr.filename) is not None:
            return fr
    return frames[-1]


def recovery_message(duration_s: float, frame: Optional[traceback.FrameSummary], stack_at: str) -> str:
    where = (
        f"in {frame.name} ({display_path(frame.filename)}:{frame.lineno})"
        if frame is not None else "in an unknown place"
    )
    return (
        f"Server event loop was blocked for {duration_s:.1f} s: {where}. "
        f"Fix: none needed if rare; if it repeats, send server.log to the maintainers "
        f"(stack logged at {stack_at})."
    )


class LoopWatchdog:
    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        *,
        threshold_s: float = 2.0,
        tick_s: float = 0.25,
        backoff: Optional[FailBackSchedule] = None,
        quiet_reset_s: float = 3600.0,
        max_plausible_s: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
        start_thread: bool = True,
    ) -> None:
        self._loop = loop
        self.threshold_s = threshold_s
        self.tick_s = tick_s
        self.backoff = backoff if backoff is not None else FailBackSchedule()
        self.quiet_reset_s = quiet_reset_s
        self.max_plausible_s = max_plausible_s
        self._clock = clock
        self._start_thread = start_thread
        self._lock = threading.Lock()
        self._stamp = clock()
        self._stall_flagged = False
        self._stall_report: Optional[bool] = None
        self._stall_frame: Optional[traceback.FrameSummary] = None
        self._stall_at: Optional[str] = None
        self._last_stall_end: Optional[float] = None
        self._reports = 0
        self._loop_thread_id: Optional[int] = None
        self._task: Optional["asyncio.Task"] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()

    @property
    def reports(self) -> int:
        with self._lock:
            return self._reports

    # -- lifecycle -------------------------------------------------------------------------
    def _begin(self) -> None:
        """Called on the loop thread: record its id, schedule the beat, start the sampler."""
        self._loop_thread_id = threading.get_ident()
        with self._lock:
            self._stamp = self._clock()
        self._task = self._loop.create_task(self._beat_forever())
        if self._start_thread:
            self._thread = threading.Thread(target=self._watch_forever, name="forge-loop-watchdog", daemon=True)
            self._thread.start()

    def stop(self, timeout_s: float = 2.0) -> None:
        self._stop.set()
        task = self._task
        if task is not None and not task.done():
            try:
                self._loop.call_soon_threadsafe(task.cancel)
            except RuntimeError:  # loop already closed
                pass
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout_s)

    # -- loop side -------------------------------------------------------------------------
    async def _beat_forever(self) -> None:
        while True:
            await asyncio.sleep(self.tick_s)
            try:
                self._beat()
            except Exception:
                pass

    def _clear_stall_locked(self) -> None:
        self._stall_flagged = False
        self._stall_report = None
        self._stall_frame = None
        self._stall_at = None

    def _beat(self) -> None:
        line: Optional[str] = None
        pause_gap: Optional[float] = None
        with self._lock:
            now = self._clock()
            gap = now - self._stamp
            self._stamp = now
            if gap > self.max_plausible_s:
                pause_gap = gap
                self._clear_stall_locked()
            elif gap > self.threshold_s:
                report = self._stall_report if self._stall_report is not None else self.backoff.allow(STALL_KEY)
                if report:
                    self._reports += 1
                    line = recovery_message(gap, self._stall_frame, self._stall_at or "-")
                self._clear_stall_locked()
                self._last_stall_end = now
            elif self._stall_flagged:
                self._clear_stall_locked()
        if pause_gap is not None:
            LOG.debug("event loop paused %.0f s (system sleep or a suspended process); not reported", pause_gap)
        if line is not None:
            LOG.warning(line)

    # -- watchdog thread -------------------------------------------------------------------
    def _watch_forever(self) -> None:
        while not self._stop.wait(self.tick_s / 2):
            try:
                self._watch_once()
            except Exception:
                pass

    def _watch_once(self) -> None:
        with self._lock:
            age = self._clock() - self._stamp
            flagged = self._stall_flagged
            if age <= self.threshold_s:
                if (
                    self._last_stall_end is not None
                    and self._clock() - self._last_stall_end > self.quiet_reset_s
                ):
                    self.backoff.reset(STALL_KEY)
                    self._last_stall_end = None
                return
        if age > self.max_plausible_s or flagged:
            return  # a pause (sleep or resume), or this stall is already sampled
        frames: "list[traceback.FrameSummary]" = []
        frame: Optional[traceback.FrameSummary] = None
        top = sys._current_frames().get(self._loop_thread_id) if self._loop_thread_id is not None else None
        if top is not None:  # never extract_stack(None): that is the watchdog thread's own stack
            frames = traceback.extract_stack(top)
            frame = blocking_frame(frames)
        stack_at = datetime.now().strftime("%H:%M:%S")
        with self._lock:
            age = self._clock() - self._stamp
            if self._stall_flagged or not self.threshold_s < age <= self.max_plausible_s:
                return  # the loop beat meanwhile, or paused
            self._stall_flagged = True
            self._stall_frame = frame
            self._stall_at = stack_at
            self._stall_report = report = self.backoff.allow(STALL_KEY)
            wait_s = 0.0 if report else self.backoff.next_allowed_in(STALL_KEY)
        text = "".join(traceback.format_list(frames))
        if report:
            LOG.warning(
                "event loop blocked for over %.1f s (loop thread stack follows):\n%s",
                self.threshold_s, text, extra={"ui_status": "suppress"},
            )
        else:
            LOG.debug(
                "event loop blocked for over %.1f s; report suppressed by fail-back "
                "(next report allowed in %.0f s); loop thread stack follows:\n%s",
                self.threshold_s, wait_s, text, extra={"ui_status": "suppress"},
            )


def start(loop: asyncio.AbstractEventLoop, **kwargs) -> LoopWatchdog:
    """Create and start a watchdog. Call on the loop thread."""
    wd = LoopWatchdog(loop, **kwargs)
    wd._begin()
    return wd


# -- Proactor peer-reset filter ------------------------------------------------------------

def is_benign_reset(context: dict) -> bool:
    """True for a ConnectionResetError raised by the Proactor transport's connection-lost callback."""
    exc = context.get("exception")
    if not isinstance(exc, ConnectionResetError):
        return False
    try:
        return _PROACTOR_CALLBACK in repr(context.get("handle"))
    except Exception:
        return False


def install_exception_filter(loop: asyncio.AbstractEventLoop) -> Optional[Callable]:
    """Install the filter on `loop`; returns the previous handler (None when it was the default)."""
    previous = loop.get_exception_handler()

    def handler(lp: asyncio.AbstractEventLoop, context: dict) -> None:
        if is_benign_reset(context):
            LOG.debug(
                "socket close after the peer reset the connection (%s); harmless",
                type(context["exception"]).__name__, extra={"ui_status": "suppress"},
            )
        elif previous is not None:
            previous(lp, context)
        else:
            lp.default_exception_handler(context)

    loop.set_exception_handler(handler)
    return previous
