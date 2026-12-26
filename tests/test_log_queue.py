"""shared/log_queue.py: disk logging and stdout/stderr leave the event-loop thread.

Root cause of the 2026-10-25 freeze: a synchronous RotatingFileHandler (and sys.stderr, redirected into a file
by the launcher) was written on the loop thread, so one slow disk write froze every request. These tests prove the
logging call returns while the target stalls, the output is unchanged, and every wait is bounded.
"""
from __future__ import annotations

import ast
import asyncio
import io
import logging
import logging.handlers
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest

import shared.log_queue
from shared.log_queue import (
    PassThroughQueueHandler,
    QueuedTextStream,
    StdStreamWriter,
    defer_handler,
    deferred_targets,
    detach_deferred,
    flush_deferred,
    stop_all,
)

ROOT = Path(__file__).resolve().parent.parent


class _Stalled(logging.Handler):
    def __init__(self, delay):
        super().__init__()
        self.delay, self.got = delay, []

    def emit(self, record):
        time.sleep(self.delay)
        self.got.append(self.format(record))


def _logger():
    lg = logging.getLogger(f"t.{uuid.uuid4().hex}")
    lg.propagate = False
    lg.setLevel(logging.INFO)
    return lg


def _qh(lg):
    return next(h for h in lg.handlers if isinstance(h, PassThroughQueueHandler))


def _isolate(monkeypatch):
    """Only the listeners this test creates are visible to it; the server.log listener is never touched."""
    monkeypatch.setattr(shared.log_queue, "_LISTENERS", [])
    monkeypatch.setattr(shared.log_queue, "_ATEXIT_REGISTERED", True)


def test_logging_call_returns_fast_while_the_target_stalls():
    lg = _logger()
    h = _Stalled(1.0)
    listener = defer_handler(lg, h)
    try:
        t = time.perf_counter()
        lg.warning("x")
        assert time.perf_counter() - t < 0.05
        assert listener.flush(3.0) and h.got == ["x"]
    finally:
        detach_deferred(lg, lg.handlers[0])


def _emit_three(lg):
    lg.info("plain")
    lg.info("args %s %d", "a", 3)
    try:
        raise ValueError("boom")
    except ValueError:
        lg.error("with exc", exc_info=True)


def test_output_identical_direct_vs_deferred():
    fmt = logging.Formatter("%(levelname)s %(message)s")
    direct_buf, deferred_buf = io.StringIO(), io.StringIO()
    direct_lg, deferred_lg = _logger(), _logger()
    direct = logging.StreamHandler(direct_buf)
    direct.setFormatter(fmt)
    direct_lg.addHandler(direct)
    target = logging.StreamHandler(deferred_buf)
    target.setFormatter(fmt)
    listener = defer_handler(deferred_lg, target)
    try:
        _emit_three(direct_lg)
        _emit_three(deferred_lg)
        assert listener.flush(3.0)
        assert deferred_buf.getvalue() == direct_buf.getvalue()
        assert "Traceback" in deferred_buf.getvalue() and "args a 3" in deferred_buf.getvalue()
    finally:
        detach_deferred(deferred_lg, _qh(deferred_lg))


def test_redacting_filter_runs_on_a_copy():
    from shared.log_redact import RedactingFilter

    secret_line = "client_secret=" + "x" * 12
    lg = _logger()
    seen = []

    class _Capture(logging.Handler):
        def emit(self, record):
            seen.append(record)

    lg.addHandler(_Capture())          # a direct handler holding the ORIGINAL record, like the ring handler
    target = _Stalled(0.0)
    target.addFilter(RedactingFilter())
    listener = defer_handler(lg, target)
    try:
        lg.warning("login failed %s", secret_line)
        assert listener.flush(3.0)
        assert target.got and "x" * 12 not in target.got[0] and "[REDACTED]" in target.got[0]
        assert seen[0].args == (secret_line,) and secret_line in seen[0].getMessage()
    finally:
        detach_deferred(lg, _qh(lg))


async def _max_lag(work, duration):
    lags, stop = [], False

    async def beat():
        last = time.perf_counter()
        while not stop:
            await asyncio.sleep(0.01)
            now = time.perf_counter()
            lags.append(now - last - 0.01)
            last = now

    task = asyncio.create_task(beat())
    await asyncio.sleep(0.05)
    work()
    await asyncio.sleep(duration)
    stop = True
    await task
    return max(lags)


def test_loop_lag_stays_low_with_a_stalled_deferred_handler():
    lg = _logger()
    defer_handler(lg, _Stalled(2.0))
    try:
        lag = asyncio.run(_max_lag(lambda: lg.warning("x"), 0.5))
        assert lag < 0.1
    finally:
        detach_deferred(lg, _qh(lg), timeout_s=0.1)


def test_negative_control_direct_stalled_handler_blocks_the_loop():
    lg = _logger()
    lg.addHandler(_Stalled(2.0))
    lag = asyncio.run(_max_lag(lambda: lg.warning("x"), 0.1))
    assert lag >= 1.5


def test_stop_all_and_flush_return_within_timeout_when_target_hangs(monkeypatch):
    _isolate(monkeypatch)
    release = threading.Event()

    class _Hang(logging.Handler):
        def emit(self, record):
            release.wait()

    lg = _logger()
    try:
        defer_handler(lg, _Hang())
        lg.warning("x")
        t = time.perf_counter()
        assert flush_deferred(0.3) is False
        assert time.perf_counter() - t < 0.6
        t = time.perf_counter()
        stop_all(timeout_s=0.3)
        assert time.perf_counter() - t < 0.6
        assert shared.log_queue._LISTENERS == []
        assert not any(isinstance(h, PassThroughQueueHandler) for h in lg.handlers)
    finally:
        release.set()


def test_flush_on_a_stopped_listener_returns_false_at_once(monkeypatch):
    _isolate(monkeypatch)
    lg = _logger()
    listener = defer_handler(lg, _Stalled(0.0))
    try:
        assert listener.stop(1.0) is True
        t = time.perf_counter()
        assert listener.flush(2.0) is False
        assert time.perf_counter() - t < 0.05
        assert listener.stop(1.0) is True            # idempotent
    finally:
        detach_deferred(lg, _qh(lg))


def test_deferred_targets_lists_only_attached_listeners(monkeypatch):
    _isolate(monkeypatch)
    lg = _logger()
    target = _Stalled(0.0)
    defer_handler(lg, target)
    assert deferred_targets(lg) == [target]
    detach_deferred(lg, _qh(lg))
    assert deferred_targets(lg) == []


def test_defer_handler_twice_returns_the_same_listener(monkeypatch):
    _isolate(monkeypatch)
    lg = _logger()
    target = _Stalled(0.0)
    first = defer_handler(lg, target)
    try:
        assert defer_handler(lg, target) is first
        assert len([h for h in lg.handlers if isinstance(h, PassThroughQueueHandler)]) == 1
    finally:
        detach_deferred(lg, _qh(lg))


def test_a_raising_target_does_not_kill_the_listener():
    class _RaiseOnce(logging.Handler):
        def __init__(self):
            super().__init__()
            self.calls, self.got = 0, []

        def emit(self, record):
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("disk gone")
            self.got.append(record.getMessage())

    lg = _logger()
    target = _RaiseOnce()
    listener = defer_handler(lg, target)
    try:
        lg.warning("first")
        lg.warning("second")
        assert listener.flush(3.0)
        assert target.got == ["second"] and listener.errors == 1
    finally:
        detach_deferred(lg, _qh(lg))


class _SlowWrite(io.StringIO):
    def __init__(self, delay=0.0):
        super().__init__()
        self.delay = delay

    def write(self, s):
        time.sleep(self.delay)
        return super().write(s)


def test_queued_stream_write_does_not_block():
    target = _SlowWrite(1.0)
    writer = StdStreamWriter()
    stream = QueuedTextStream(target, writer)
    try:
        t = time.perf_counter()
        assert stream.write("a") == 1
        assert time.perf_counter() - t < 0.05
        assert writer.drain(3) is True
        assert target.getvalue() == "a"
    finally:
        writer.shutdown(1)


def test_queued_streams_preserve_order_across_stdout_and_stderr():
    order = []

    class _Rec(io.StringIO):
        def __init__(self, tag):
            super().__init__()
            self.tag = tag

        def write(self, s):
            order.append(s)
            return super().write(s)

    writer = StdStreamWriter()
    out, err = QueuedTextStream(_Rec("o"), writer), QueuedTextStream(_Rec("e"), writer)
    try:
        out.write("o1")
        err.write("e1")
        out.write("o2")
        assert writer.drain(3)
        assert order == ["o1", "e1", "o2"]
    finally:
        writer.shutdown(1)


def test_std_writer_drain_returns_within_timeout_when_target_hangs():
    release = threading.Event()

    class _Hang(io.StringIO):
        def write(self, s):
            release.wait()
            return len(s)

    writer = StdStreamWriter()
    try:
        QueuedTextStream(_Hang(), writer).write("x")
        t = time.perf_counter()
        assert writer.drain(0.3) is False
        assert time.perf_counter() - t < 0.6
    finally:
        release.set()
        writer.shutdown(1)


def test_queued_stream_delegates_the_file_surface_to_its_target():
    target = io.StringIO()
    writer = StdStreamWriter()
    try:
        stream = QueuedTextStream(target, writer)
        assert stream.writable() is True
        assert stream.isatty() is False
        assert stream.encoding == getattr(target, "encoding", None)
        with pytest.raises(io.UnsupportedOperation):
            stream.fileno()                      # StringIO has no fileno: the target's own error comes through
    finally:
        writer.shutdown(1)


@pytest.fixture
def queued_std(monkeypatch):
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    monkeypatch.setattr(shared.log_queue, "_INSTALLED", False)
    monkeypatch.setattr(shared.log_queue, "_STREAM_WRITER", None)
    calls = []
    monkeypatch.setattr(shared.log_queue.atexit, "register", lambda *a, **k: calls.append(a))
    yield calls
    writer = shared.log_queue._STREAM_WRITER
    if writer is not None:
        writer.shutdown(1)


def test_install_queued_std_streams_is_idempotent(queued_std):
    assert shared.log_queue.install_queued_std_streams() is True
    assert shared.log_queue.install_queued_std_streams() is False
    assert len(queued_std) == 1
    assert isinstance(sys.stdout, QueuedTextStream) and isinstance(sys.stderr, QueuedTextStream)


def test_uvicorn_handlers_bind_to_the_queued_streams(queued_std):
    import uvicorn
    from fastapi import FastAPI

    names = ("uvicorn", "uvicorn.error", "uvicorn.access")
    snap = {n: (list(logging.getLogger(n).handlers), logging.getLogger(n).level, logging.getLogger(n).propagate)
            for n in names}
    try:
        assert shared.log_queue.install_queued_std_streams() is True
        uvicorn.Config(FastAPI(), log_level="info")
        assert isinstance(logging.getLogger("uvicorn").handlers[0].stream, QueuedTextStream)
    finally:
        for n, (handlers, level, propagate) in snap.items():
            lg = logging.getLogger(n)
            lg.handlers[:] = handlers
            lg.setLevel(level)
            lg.propagate = propagate


@pytest.mark.repo_guard
def test_main_installs_queued_streams_before_uvicorn_runs():
    tree = ast.parse((ROOT / "server.py").read_text(encoding="utf-8"))
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_main")
    lines: dict[str, list[int]] = {}
    for node in ast.walk(main):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            lines.setdefault(node.func.id, []).append(node.lineno)
    assert "install_queued_std_streams" in lines, "server._main never installs the queued streams. Fix: call it after _publish_port"
    first_run = min(lines.get("_run_with_tray", []) + lines.get("_run_server_blocking", []))
    assert min(lines["install_queued_std_streams"]) < first_run, \
        "server._main installs the queued streams after uvicorn starts. Fix: call install_queued_std_streams earlier"


def test_server_root_logger_has_no_direct_file_handler():
    import server  # noqa: F401
    from shared.log_ring import get_ring_handler

    root = logging.getLogger()
    # Other test modules import run.py / the PIM requestor, which add their own direct handlers (bootstrap.log, the PIM
    # log) to the root: only the server.log handler is this task's concern.
    assert not any(isinstance(h, logging.handlers.RotatingFileHandler)
                   and str(h.baseFilename).endswith("server.log") for h in root.handlers)
    files = [t for t in deferred_targets(root) if str(getattr(t, "baseFilename", "")).endswith("server.log")]
    assert len(files) == 1
    assert get_ring_handler() in root.handlers


def test_health_does_no_file_read_per_request(monkeypatch):
    import server

    def _boom():
        raise AssertionError("health() re-read build-info.json")

    monkeypatch.setattr(server, "_build_info", _boom)
    assert (asyncio.run(server.health()))["status"] == "ok"


@pytest.mark.repo_guard
def test_every_rotating_file_handler_in_server_code_is_deferred():
    files = [ROOT / "server.py", *sorted((ROOT / "shared").rglob("*.py"))]
    bad = []
    for path in files:
        if path.name == "log_queue.py" or "__pycache__" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        if "RotatingFileHandler(" in text and "defer_handler(" not in text:
            bad.append(path.relative_to(ROOT).as_posix())
    assert not bad, f"{bad} build a RotatingFileHandler that is not deferred. Fix: pass the handler to shared.log_queue.defer_handler"


_EXIT_CHILD = """
import logging, logging.handlers, sys, threading
sys.path.insert(0, sys.argv[1])
from shared.log_queue import defer_handler
mode, log_file = sys.argv[2], sys.argv[3]
started, release = threading.Event(), threading.Event()

class Target(logging.handlers.RotatingFileHandler):
    def emit(self, record):
        started.set()
        if mode == "hang":
            release.wait()          # never set: a wedged disk write that holds the handler lock
        else:
            super().emit(record)

lg = logging.getLogger("exit.probe")
lg.setLevel(logging.INFO)
defer_handler(lg, Target(log_file))
lg.warning("x")
assert started.wait(5), "the listener never reached emit"
print("main done; exiting", flush=True)
"""


def _run_exit_child(mode, tmp_path):
    import subprocess

    t = time.perf_counter()
    try:
        done = subprocess.run([sys.executable, "-I", "-c", _EXIT_CHILD, str(ROOT), mode, str(tmp_path / "x.log")],
                              capture_output=True, text=True, timeout=10)
    except subprocess.TimeoutExpired as exc:
        pytest.fail(f"a child with a {mode} log target did not exit within 10 s (logging.shutdown blocked on the handler "
                    f"lock). Fix: remove the abandoned target from logging's shutdown list in stop_all: {exc.stdout!r}")
    return done, time.perf_counter() - t


def test_process_exit_is_bounded_when_the_deferred_target_hangs(tmp_path):
    done, took = _run_exit_child("hang", tmp_path)
    assert done.returncode == 0 and "main done; exiting" in done.stdout, (done.returncode, done.stdout, done.stderr)
    assert took < 10


def test_process_exit_control_with_a_healthy_target(tmp_path):
    done, took = _run_exit_child("ok", tmp_path)
    assert done.returncode == 0 and "main done; exiting" in done.stdout, (done.returncode, done.stdout, done.stderr)
    assert (tmp_path / "x.log").read_text(encoding="utf-8").strip() == "x"      # the record reached the file before exit
    assert took < 5


def test_server_log_listener_survives_this_module():
    """Runs LAST in this file: no test above may have stopped the process-wide server.log listener."""
    import server  # noqa: F401

    assert flush_deferred(2.0) is True
    assert any(str(getattr(t, "baseFilename", "")).endswith("server.log") for t in deferred_targets(logging.getLogger()))
