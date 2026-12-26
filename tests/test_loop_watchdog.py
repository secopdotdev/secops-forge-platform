"""Loop watchdog and Proactor reset filter: fake clocks / injected hooks, short real timings only."""
from __future__ import annotations

import asyncio
import logging
import sys
import threading
import time
import traceback
from pathlib import Path

import pytest

from shared import log_ring, loop_watchdog
from shared.fail_back import FailBackSchedule
from shared.loop_watchdog import (
    STALL_KEY, LoopWatchdog, blocking_frame, display_path, install_exception_filter, is_benign_reset, recovery_message, start,
)

REPO = Path(loop_watchdog.__file__).resolve().parents[1]
pytestmark = pytest.mark.usefixtures("_debug_logs")


@pytest.fixture
def _debug_logs(caplog):
    with caplog.at_level(logging.DEBUG, logger="shared.loop_watchdog"):
        yield


def _deliberate_block(s):
    time.sleep(s)


async def _run(wd_kwargs, body):
    wd = start(asyncio.get_running_loop(), **wd_kwargs)
    try:
        await body()
    finally:
        wd.stop()


def _stacks(caplog, level=None):
    return [r for r in caplog.records if "loop thread stack" in r.getMessage() and (level is None or r.levelno == level)]


def _recoveries(caplog):
    return [r for r in caplog.records if r.getMessage().startswith("Server event loop was blocked for")]


FAST = dict(threshold_s=0.2, tick_s=0.02)


def test_block_logs_one_stack_and_one_recovery_line(caplog):
    async def body():
        await asyncio.sleep(0.1)
        _deliberate_block(0.6)
        await asyncio.sleep(0.2)
    asyncio.run(_run(dict(FAST, backoff=FailBackSchedule(first_s=0)), body))
    stacks, rec = _stacks(caplog), _recoveries(caplog)
    assert len(stacks) == 1 and "_deliberate_block" in stacks[0].getMessage()
    assert len(rec) == 1 and "Fix:" in rec[0].getMessage() and "_deliberate_block" in rec[0].getMessage()
    assert float(rec[0].getMessage().split("for ")[1].split(" s")[0]) >= 0.5
    assert rec[0].levelno == logging.WARNING and not hasattr(rec[0], "ui_status")
    assert stacks[0].ui_status == "suppress"


def test_idle_loop_logs_nothing(caplog):
    async def body():
        await asyncio.sleep(1.0)
    asyncio.run(_run(FAST, body))
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []


def test_second_stall_inside_backoff_is_suppressed_to_debug(caplog):
    async def body():
        await asyncio.sleep(0.1)
        _deliberate_block(0.6)
        await asyncio.sleep(0.1)
        _deliberate_block(0.6)
        await asyncio.sleep(0.2)
    asyncio.run(_run(FAST, body))
    assert len(_stacks(caplog, logging.WARNING)) == 1 and len(_recoveries(caplog)) == 1
    quiet = [r for r in caplog.records if r.levelno == logging.DEBUG and "suppressed by fail-back" in r.getMessage()]
    assert len(quiet) == 1 and "_deliberate_block" in quiet[0].getMessage()


def test_two_stalls_with_zero_backoff_give_two_reports(caplog):
    holder = {}

    async def body():
        await asyncio.sleep(0.1)
        _deliberate_block(0.6)
        await asyncio.sleep(0.1)
        _deliberate_block(0.6)
        await asyncio.sleep(0.2)
        holder["reports"] = holder["wd"].reports

    async def go():
        wd = start(asyncio.get_running_loop(), **FAST, backoff=FailBackSchedule(first_s=0))
        holder["wd"] = wd
        try:
            await body()
        finally:
            wd.stop()
    asyncio.run(go())
    assert len(_stacks(caplog, logging.WARNING)) == 2 and len(_recoveries(caplog)) == 2 and holder["reports"] == 2


def test_quiet_period_resets_backoff(caplog):
    async def body():
        await asyncio.sleep(0.1)
        _deliberate_block(0.6)
        await asyncio.sleep(1.2)
        _deliberate_block(0.6)
        await asyncio.sleep(0.2)
    asyncio.run(_run(dict(FAST, quiet_reset_s=0.8), body))
    assert len(_recoveries(caplog)) == 2 and len(_stacks(caplog, logging.WARNING)) == 2


def test_first_stall_after_long_uptime_still_arms_the_backoff(caplog):
    async def body():
        await asyncio.sleep(1.2)
        _deliberate_block(0.6)
        await asyncio.sleep(0.05)
        _deliberate_block(0.6)
        await asyncio.sleep(0.2)
    asyncio.run(_run(dict(FAST, quiet_reset_s=0.8), body))
    assert len(_recoveries(caplog)) == 1 and len(_stacks(caplog, logging.WARNING)) == 1


def _pause_run(start_thread):
    offset = [0.0]
    backoff = FailBackSchedule()

    async def body():
        await asyncio.sleep(0.15)
        offset[0] += 400.0
        await asyncio.sleep(0.3)

    kwargs = dict(FAST, backoff=backoff, max_plausible_s=1.0, start_thread=start_thread,
                  clock=lambda: time.monotonic() + offset[0])
    asyncio.run(_run(kwargs, body))
    return backoff


@pytest.mark.parametrize("start_thread", [True, False])
def test_a_pause_gap_is_ignored(caplog, start_thread):
    backoff = _pause_run(start_thread)
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []
    assert len([r for r in caplog.records if r.levelno == logging.DEBUG and "paused" in r.getMessage()]) == 1
    assert backoff.fires(STALL_KEY) == 0


def test_thread_ignores_a_pause_gap_with_the_thread_running(caplog):
    # the thread polls while the offset is already +400 s; it must neither flag nor call allow()
    backoff = _pause_run(True)
    assert backoff.fires(STALL_KEY) == 0
    assert _stacks(caplog) == []


def test_beat_ignores_a_pause_gap(caplog):
    backoff = _pause_run(False)
    assert backoff.fires(STALL_KEY) == 0 and _recoveries(caplog) == []


def test_missing_loop_frame_never_reports_the_watchdogs_own_stack(caplog, monkeypatch):
    monkeypatch.setattr(sys, "_current_frames", lambda: {})

    async def body():
        await asyncio.sleep(0.1)
        _deliberate_block(0.6)
        await asyncio.sleep(0.2)
    asyncio.run(_run(dict(FAST, backoff=FailBackSchedule(first_s=0)), body))
    for r in _stacks(caplog):
        assert "loop_watchdog.py" not in r.getMessage() and "_watch" not in r.getMessage()
    rec = _recoveries(caplog)
    assert len(rec) == 1 and "in an unknown place" in rec[0].getMessage()


async def test_lifespan_survives_a_failing_watchdog_start(caplog, monkeypatch):
    import server
    from api import pim
    monkeypatch.setattr(pim, "has_cached_account", lambda: False)
    monkeypatch.delenv("FORGE_CACHE_URL", raising=False)

    def boom(*_a, **_k):
        raise RuntimeError("no thread")
    monkeypatch.setattr(loop_watchdog, "start", boom)
    async with server._lifespan(server.app):
        pass
    warn = [r for r in caplog.records if r.getMessage().startswith("loop watchdog not started: RuntimeError")]
    assert len(warn) == 1 and warn[0].levelno == logging.WARNING and "Fix:" in warn[0].getMessage()


def test_watchdog_survives_a_logging_failure(caplog, monkeypatch):
    class Broken:
        def warning(self, *_a, **_k):
            raise OSError("disk full")

        def debug(self, *_a, **_k):
            pass

    async def body():
        await asyncio.sleep(0.1)
        monkeypatch.setattr(loop_watchdog, "LOG", Broken())
        _deliberate_block(0.6)
        await asyncio.sleep(0.2)
        monkeypatch.undo()
        _deliberate_block(0.6)  # the watchdog and beat are still alive: this stall is reported
        await asyncio.sleep(0.2)
    with caplog.at_level(logging.DEBUG, logger="shared.loop_watchdog"):
        asyncio.run(_run(dict(FAST, backoff=FailBackSchedule(first_s=0)), body))
    assert len(_recoveries(caplog)) == 1 and len(_stacks(caplog, logging.WARNING)) == 1


def test_stop_joins_the_thread():
    async def go():
        wd = start(asyncio.get_running_loop(), **FAST)
        assert any(t.name == "forge-loop-watchdog" and t.is_alive() for t in threading.enumerate())
        wd.stop()
        assert not any(t.name == "forge-loop-watchdog" for t in threading.enumerate())
        await asyncio.sleep(0.05)
        assert wd._task.done()
    asyncio.run(go())


def test_negative_control_no_thread_no_stack(caplog):
    async def body():
        await asyncio.sleep(0.1)
        _deliberate_block(0.6)
        await asyncio.sleep(0.2)
    asyncio.run(_run(dict(FAST, start_thread=False), body))
    assert _stacks(caplog) == []
    rec = _recoveries(caplog)
    assert len(rec) == 1 and "in an unknown place" in rec[0].getMessage()


def _fs(name, lineno=1, fn="f"):
    return traceback.FrameSummary(name, lineno, fn)


def test_blocking_frame_prefers_repo_frame_and_skips_site_packages():
    std = _fs("/usr/lib/python3.14/asyncio/base_events.py", fn="run")
    lib = _fs(str(REPO / ".venv" / "lib" / "python3.14" / "site-packages" / "httpx" / "x.py"), fn="get")
    mine = _fs(str(REPO / "api" / "thing.py"), 7, "do_work")
    wd = _fs(str(REPO / "shared" / "loop_watchdog.py"), fn="_beat")
    # traceback order: outermost first, innermost last
    assert blocking_frame([std, mine, lib, wd]) is mine
    assert blocking_frame([std, lib]) is lib
    assert blocking_frame([]) is None


def test_display_path_outside_the_repo_is_two_components():
    BS = chr(92)
    WIN = BS.join(["C:", "Users", "someone", "site", "pkg", "mod.py"])
    assert display_path(WIN) == "pkg/mod.py"
    assert display_path("/opt/x/pkg/mod.py") == "pkg/mod.py"
    assert display_path(str(REPO / "api" / "thing.py")) == "api/thing.py"
    assert display_path("<string>") == "<string>"


def test_recovery_message_is_exact():
    fr = _fs(str(REPO / "api" / "thing.py"), 7, "do_work")
    assert recovery_message(3.14, fr, "20:26:16") == (
        "Server event loop was blocked for 3.1 s: in do_work (api/thing.py:7). Fix: none needed if rare; "
        "if it repeats, send server.log to the maintainers (stack logged at 20:26:16).")
    assert "in an unknown place." in recovery_message(3.0, None, "-")


def _reset_ctx(handle_text):
    class H:
        def __repr__(self):
            return handle_text
    return {"message": "Exception in callback", "exception": ConnectionResetError(10054, "reset"), "handle": H()}


async def test_benign_proactor_reset_is_filtered_to_debug(caplog):
    ring = log_ring.RingBufferHandler()
    logging.getLogger().addHandler(ring)
    loop = asyncio.get_running_loop()
    prev = install_exception_filter(loop)
    try:
        loop.call_exception_handler(_reset_ctx("<Handle _ProactorBasePipeTransport._call_connection_lost(None)>"))
    finally:
        loop.set_exception_handler(prev)
        logging.getLogger().removeHandler(ring)
    assert ring.since(0) == []
    dbg = [r for r in caplog.records if "peer reset the connection" in r.getMessage()]
    assert len(dbg) == 1 and dbg[0].levelno == logging.DEBUG and dbg[0].ui_status == "suppress"
    assert "ConnectionResetError" in dbg[0].getMessage()


async def test_unrelated_exception_still_reaches_default_handler(monkeypatch):
    loop = asyncio.get_running_loop()
    seen = []
    monkeypatch.setattr(loop, "default_exception_handler", lambda ctx: seen.append(ctx))
    prev = install_exception_filter(loop)
    try:
        ctx = {"message": "boom", "exception": ValueError("x")}
        loop.call_exception_handler(ctx)
    finally:
        loop.set_exception_handler(prev)
    assert seen == [ctx]


async def test_reset_from_a_different_callback_is_delegated(monkeypatch):
    loop = asyncio.get_running_loop()
    got = []
    loop.set_exception_handler(lambda lp, ctx: got.append(ctx))
    prev = install_exception_filter(loop)
    try:
        ctx = _reset_ctx("<Handle SomethingElse._data_received(b'')>")
        loop.call_exception_handler(ctx)
        assert is_benign_reset(ctx) is False and got == [ctx]
        assert is_benign_reset({"exception": OSError("x"), "handle": "_ProactorBasePipeTransport._call_connection_lost"}) is False
        assert is_benign_reset({}) is False
    finally:
        loop.set_exception_handler(prev)
        loop.set_exception_handler(None)


async def test_lifespan_starts_and_stops_watchdog(monkeypatch):
    import server
    from api import pim
    monkeypatch.setattr(pim, "has_cached_account", lambda: False)
    monkeypatch.delenv("FORGE_CACHE_URL", raising=False)
    loop = asyncio.get_running_loop()

    def sentinel(lp, ctx):
        pass
    loop.set_exception_handler(sentinel)
    try:
        async with server._lifespan(server.app):
            assert any(t.name == "forge-loop-watchdog" and t.is_alive() for t in threading.enumerate())
            assert loop.get_exception_handler() is not sentinel
        assert not any(t.name == "forge-loop-watchdog" for t in threading.enumerate())
        assert loop.get_exception_handler() is sentinel
    finally:
        loop.set_exception_handler(None)


def test_class_is_constructible_without_a_loop_thread():
    wd = LoopWatchdog(asyncio.new_event_loop(), start_thread=False)
    assert wd.reports == 0
    wd.stop()
