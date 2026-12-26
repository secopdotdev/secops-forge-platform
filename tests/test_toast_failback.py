"""The process-wide toast escalator: one shared schedule, worker-thread delivery, fail-back windows, clamped knobs.

Root cause covered (RC1/RC4/RC5 of the 2026-10-25 stall guards): every PIM engine built its own ToastEscalator with its
own per-instance 10 minute throttle, the toast ran `subprocess.run` ON the event loop, and the interval never grew.
Clocks are fake and delivery is a `subprocess.run` spy; the only real process exit is `test_cli_exit_delivers_a_queued_toast`.
"""
from __future__ import annotations

import asyncio
import atexit
import io
import json
import logging
import os
import subprocess
import sys
import threading
import time
import types
import uuid
from pathlib import Path
from unittest.mock import Mock

import pytest

from shared import log_queue
from shared import secrets as secrets_mod
from shared import troubleshooter as T
from shared.fail_back import FailBackSchedule
from shared.troubleshooter import (
    ErrorClass,
    Escalation,
    EscalatorConfig,
    HttpTroubleshooter,
    IntervalRegulator,
    ToastEscalator,
    TroubleshooterConfig,
    TroubleshooterWorker,
    path_family,
    reset_toast_state,
    toast_guard,
    toast_key,
    troubleshooter_worker,
)

REPO = Path(__file__).resolve().parent.parent
WORKER_NAME = "forge-toast-worker"
URL = "https://graph.microsoft.com/v1.0/roleManagement/x"
BODY_403 = '{"error":{"code":"Authorization_RequestDenied"}}'


class Clock:
    """A fake wall clock: calling it returns `t`; `at(s)` jumps to `start + s`."""

    def __init__(self, start: float = 1_000_000.0) -> None:
        self.start = start
        self.t = start

    def __call__(self) -> float:
        return self.t

    def at(self, seconds: float) -> None:
        self.t = self.start + seconds


@pytest.fixture
def T1() -> str:
    return str(uuid.uuid4())


@pytest.fixture
def clock() -> Clock:
    c = Clock()
    reset_toast_state(None, clock=c)
    return c


@pytest.fixture
def spy(monkeypatch):
    """subprocess.run spy: every toast attempt succeeds as a BurntToast delivery."""
    run = Mock(return_value=Mock(returncode=0, stdout="BURNT_TOAST_FIRED"))
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(ToastEscalator, "_is_interactive_session", staticmethod(lambda: True))
    return run


@pytest.fixture
def paths(tmp_path):
    return types.SimpleNamespace(env=tmp_path / "pim.env.bat", state=tmp_path / "state.json", log=tmp_path / "t.log")


@pytest.fixture
def make_ts(paths):
    def _ts(**kw):
        return HttpTroubleshooter(TroubleshooterConfig(env_file=paths.env, state_file=paths.state, log_file=paths.log, **kw))
    return _ts


@pytest.fixture
def resp403(fake_response_factory):
    return fake_response_factory(403, text=BODY_403)


@pytest.fixture
def ctx(T1):
    return {"url": URL, "tenant_id": T1}


def records(paths) -> list:
    return [json.loads(line) for line in paths.log.read_text(encoding="utf-8").splitlines()]


def channels(paths) -> list:
    return [r["delivery_channel"] for r in records(paths)]


def _esc(tenant_id=None, url=URL, cls=ErrorClass.SCOPE_MISSING, value=None, one_line="it failed") -> Escalation:
    return Escalation(cls, one_line, "fix it", suspect_value=value, request_url=url, tenant_id=tenant_id)


def _warnings(caplog) -> list:
    return [r for r in caplog.records if r.name == T.LOG.name and r.levelno == logging.WARNING]


# --------------------------------------------------------------------------------------------- the shared schedule

def test_two_troubleshooter_instances_share_one_schedule(clock, spy, make_ts, resp403, ctx, paths):   # RC1 regression
    a, b = make_ts(), make_ts()
    a.observe(resp403, ctx)
    b.observe(resp403, ctx)
    assert spy.call_count == 1
    assert channels(paths) == ["burnt_toast", "backoff"]


def test_autouse_hook_installs_an_in_memory_guard():
    assert toast_guard().persist_path is None


def test_first_escalation_fires_toast_inline_in_cli_mode(clock, spy, make_ts, resp403, ctx, paths):
    make_ts().observe(resp403, ctx)
    assert spy.call_count == 1
    (rec,) = records(paths)
    assert rec["delivery_channel"] == "burnt_toast" and rec["toast_delivered"] is True
    assert rec["thread"] == threading.current_thread().name


def test_repeat_inside_window_is_suppressed_with_backoff_channel(clock, spy, make_ts, resp403, ctx, paths):
    ts = make_ts()
    ts.observe(resp403, ctx)
    clock.at(5 * 60)
    ts.observe(resp403, ctx)
    assert spy.call_count == 1
    assert channels(paths) == ["burnt_toast", "backoff"]
    assert records(paths)[1]["toast_delivered"] is False


def test_window_grows_10_20_40_minutes(clock, spy, make_ts, resp403, ctx):
    ts = make_ts()
    fired = []
    for s, expect in [(0, True), (599, False), (600, True), (600 + 1199, False), (1800, True), (1800 + 2399, False),
                      (4200, True)]:
        clock.at(s)
        before = spy.call_count
        ts.observe(resp403, ctx)
        assert (spy.call_count - before == 1) is expect, f"t={s}s"
        if expect:
            fired.append(s)
    assert fired == [0, 600, 1800, 4200]       # 0, 10:00, 30:00, 70:00


def test_window_caps_at_max_hours(monkeypatch, spy, make_ts, resp403, ctx):
    monkeypatch.setenv("PIM_TROUBLESHOOTER_TOAST_MAX_HOURS", "1")
    c = Clock()
    reset_toast_state(None, clock=c)
    ts = make_ts()
    fire_times, t = [], 0
    for gap_min in (0, 10, 20, 40, 60, 60):
        t += gap_min * 60
        c.at(t)
        before = spy.call_count
        ts.observe(resp403, ctx)
        assert spy.call_count - before == 1, f"gap {gap_min} min should fire"
        fire_times.append(t)
    gaps = [(b - a) // 60 for a, b in zip(fire_times, fire_times[1:])]
    assert gaps == [10, 20, 40, 60, 60]
    c.at(t + 59 * 60)
    ts.observe(resp403, ctx)
    assert spy.call_count == len(fire_times)    # still suppressed one minute before the cap


def test_toast_disabled_never_spawns_a_subprocess_or_consumes_the_window(clock, spy, make_ts, resp403, ctx, paths):
    ts = make_ts(enable_toast=False)
    ts.observe(resp403, ctx)
    assert spy.call_count == 0
    assert channels(paths) == ["log_only"]
    esc = _esc(tenant_id=ctx["tenant_id"])
    assert toast_guard().fires(toast_key(esc)) == 0


def test_toast_disabled_escalator_direct_never_spawns(clock, spy, tmp_path):
    ToastEscalator(EscalatorConfig(log_file=tmp_path / "e.log", enable_toast=False)).escalate(_esc())
    assert spy.call_count == 0


@pytest.mark.parametrize("var", ["PIM_TROUBLESHOOTER_NO_TOAST", "PIM_TROUBLESHOOTER_DRYRUN"])
def test_no_toast_env_keeps_its_meaning(monkeypatch, clock, spy, resp403, ctx, paths, tmp_path, var):
    monkeypatch.setenv(var, "1")
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(T, "configure_module_logging", lambda *a, **k: None)   # from_env's log path is in the repo
    ts = HttpTroubleshooter.from_env()
    ts._escalator.cfg.log_file = paths.log
    ts.observe(resp403, ctx)
    assert spy.call_count == 0
    assert channels(paths) == ["log_only"]


def test_no_session_does_not_consume_the_window(clock, monkeypatch, spy, make_ts, resp403, ctx, paths):
    monkeypatch.setattr(ToastEscalator, "_is_interactive_session", staticmethod(lambda: False))
    ts = make_ts()
    ts.observe(resp403, ctx)
    assert spy.call_count == 0 and channels(paths) == ["no_session"]
    monkeypatch.setattr(ToastEscalator, "_is_interactive_session", staticmethod(lambda: True))
    ts.observe(resp403, ctx)             # the same instant: the window was not used up
    assert spy.call_count == 1
    assert channels(paths) == ["no_session", "burnt_toast"]


# ------------------------------------------------------------------------------------------------ the clamped knobs

def test_toast_schedule_params_defaults(monkeypatch):
    for var in (T.TOAST_FIRST_MINUTES_ENV, T.TOAST_MAX_HOURS_ENV):
        monkeypatch.delenv(var, raising=False)
    assert T._toast_schedule_params() == (600.0, 21600.0)
    monkeypatch.setenv(T.TOAST_FIRST_MINUTES_ENV, "  ")
    assert T._toast_schedule_params() == (600.0, 21600.0)       # an empty value means the default


def test_first_window_above_cap_is_clamped_not_fatal(monkeypatch, spy, make_ts, resp403, ctx):
    monkeypatch.setenv(T.TOAST_FIRST_MINUTES_ENV, "60")
    monkeypatch.setenv(T.TOAST_MAX_HOURS_ENV, "1")
    first_s, cap_s = T._toast_schedule_params()
    assert cap_s >= first_s
    reset_toast_state(None, clock=Clock())
    make_ts().observe(resp403, ctx)
    assert spy.call_count == 1


@pytest.mark.parametrize("var,value", [
    ("FIRST_MINUTES", "0"), ("FIRST_MINUTES", "inf"), ("FIRST_MINUTES", "nan"), ("FIRST_MINUTES", "-5"),
    ("FIRST_MINUTES", "1e9"), ("MAX_HOURS", "1e9"), ("MAX_HOURS", "abc"),
])
def test_knobs_are_clamped(monkeypatch, caplog, spy, make_ts, resp403, ctx, var, value):
    monkeypatch.setenv(f"PIM_TROUBLESHOOTER_TOAST_{var}", value)
    with caplog.at_level(logging.WARNING, logger=T.LOG.name):
        reset_toast_state(None, clock=Clock())
    warns = _warnings(caplog)
    assert len(warns) == 1, [w.getMessage() for w in warns]
    msg = warns[0].getMessage()
    assert f"PIM_TROUBLESHOOTER_TOAST_{var}={value}" in msg and "Fix:" in msg and "\n" not in msg
    first_s, cap_s = T._toast_schedule_params()
    assert 1 * 60 <= first_s <= 60 * 60
    assert 3600 <= cap_s <= 24 * 3600
    make_ts().observe(resp403, ctx)
    assert spy.call_count == 1                    # a bad knob never switches toasts off


def test_knob_warning_wording(monkeypatch, caplog):
    monkeypatch.setenv(T.TOAST_FIRST_MINUTES_ENV, "abc")
    with caplog.at_level(logging.WARNING, logger=T.LOG.name):
        T._toast_schedule_params()
    assert _warnings(caplog)[0].getMessage() == (
        "PIM_TROUBLESHOOTER_TOAST_FIRST_MINUTES=abc is not a usable number; using 10. "
        "Fix: set a number in the allowed range or clear it")
    caplog.clear()
    monkeypatch.setenv(T.TOAST_FIRST_MINUTES_ENV, "999")
    with caplog.at_level(logging.WARNING, logger=T.LOG.name):
        assert T._toast_schedule_params()[0] == 3600.0
    assert _warnings(caplog)[0].getMessage() == (
        "PIM_TROUBLESHOOTER_TOAST_FIRST_MINUTES=999 is out of range; using 60. Fix: set a value between 1 and 60")


# ----------------------------------------------------------------------------------- shared(), threads, the worker

def test_shared_returns_one_instance_and_builds_once(monkeypatch):
    calls = []
    sentinel = object()
    monkeypatch.setattr(HttpTroubleshooter, "from_env", classmethod(lambda cls: calls.append(1) or sentinel))
    T.reset_shared_troubleshooter()
    assert HttpTroubleshooter.shared() is sentinel
    assert HttpTroubleshooter.shared() is sentinel
    assert len(calls) == 1
    T.reset_shared_troubleshooter()
    monkeypatch.setattr(HttpTroubleshooter, "from_env", classmethod(lambda cls: calls.append(1) or None))
    assert HttpTroubleshooter.shared() is None and HttpTroubleshooter.shared() is None
    assert len(calls) == 2                        # None is cached too


def test_shared_does_not_block_the_loop_while_the_prime_holds_the_lock(monkeypatch):
    sentinel = object()
    monkeypatch.setattr(HttpTroubleshooter, "from_env", classmethod(lambda cls: sentinel))
    T.reset_shared_troubleshooter()
    held, release = threading.Event(), threading.Event()

    def holder():
        with T._SHARED_LOCK:
            held.set()
            release.wait(5)

    th = threading.Thread(target=holder)
    th.start()
    assert held.wait(5)

    async def main():
        t0 = time.perf_counter()
        got = HttpTroubleshooter.shared()
        return got, time.perf_counter() - t0

    try:
        got, took = asyncio.run(main())
    finally:
        release.set()
        th.join(5)
    assert got is None and took < 0.05
    assert HttpTroubleshooter.shared() is sentinel          # not cached as None: the next call builds
    assert HttpTroubleshooter.shared() is sentinel


def test_shared_never_builds_on_the_loop_thread(monkeypatch):
    """A prime that never built it (it only logs at DEBUG) must not leave the first on-loop caller running
    ``from_env()`` (config.toml read, log-dir mkdir) on the loop: shared() answers None at once and the build runs on a
    worker thread, so the next call gets the instance."""
    sentinel, built_on = object(), []

    def slow_from_env(cls):
        built_on.append(threading.current_thread())
        time.sleep(0.5)                          # a stalled disk
        return sentinel

    monkeypatch.setattr(HttpTroubleshooter, "from_env", classmethod(slow_from_env))
    T.reset_shared_troubleshooter()

    async def main():
        t0 = time.perf_counter()
        first = HttpTroubleshooter.shared()
        return first, time.perf_counter() - t0, threading.current_thread()

    first, took, loop_thread = asyncio.run(main())
    assert first is None and took < 0.2, (first, took)
    deadline = time.monotonic() + 5
    while HttpTroubleshooter.shared() is None and time.monotonic() < deadline:
        time.sleep(0.05)
    assert HttpTroubleshooter.shared() is sentinel
    assert len(built_on) == 1 and built_on[0] is not loop_thread


def test_concurrent_escalations_from_threads_toast_once(clock, spy, make_ts, resp403, ctx, paths):
    ts = make_ts()
    barrier = threading.Barrier(8)

    def go():
        barrier.wait(5)
        ts.observe(resp403, ctx)

    threads = [threading.Thread(target=go) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert spy.call_count == 1
    assert sorted(channels(paths)) == ["backoff"] * 7 + ["burnt_toast"]


def test_escalate_inside_running_loop_returns_fast_and_runs_on_worker(clock, monkeypatch, make_ts, resp403, ctx, paths):
    monkeypatch.setattr(ToastEscalator, "_is_interactive_session", staticmethod(lambda: True))

    def slow(*a, **k):
        time.sleep(1.0)
        return Mock(returncode=0, stdout="BURNT_TOAST_FIRED")

    monkeypatch.setattr(subprocess, "run", slow)
    ts = make_ts()

    async def main():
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
        t0 = time.perf_counter()
        ts.observe(resp403, ctx)
        took = time.perf_counter() - t0
        await asyncio.sleep(0.3)
        stop = True
        await task
        return took, max(lags)

    took, worst_lag = asyncio.run(main())
    assert took < 0.05
    assert worst_lag < 0.1
    assert troubleshooter_worker().drain(5)
    (rec,) = records(paths)
    assert rec["thread"] == WORKER_NAME and rec["delivery_channel"] == "burnt_toast"


def test_worker_thread_is_a_daemon():
    w = troubleshooter_worker()
    w.submit(lambda: None)
    assert w.drain(5)
    (th,) = [t for t in threading.enumerate() if t.name == WORKER_NAME]
    assert th.daemon is True


def test_lifespan_primes_the_shared_troubleshooter_off_loop(monkeypatch):
    import server
    seen = []
    monkeypatch.setattr(HttpTroubleshooter, "from_env",
                        classmethod(lambda cls: seen.append(threading.current_thread().name) or None))
    T.reset_shared_troubleshooter()

    async def main():
        loop_thread = threading.current_thread().name
        async with server._lifespan(server.app):
            pass
        return loop_thread

    loop_thread = asyncio.run(main())
    assert len(seen) == 1 and seen[0] != loop_thread


def test_loop_path_never_builds_or_loads_the_guard(monkeypatch, tmp_path, spy, make_ts, resp403, ctx):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(T, "_TOAST_GUARD", None)
    seen = []
    real_load = FailBackSchedule.load

    def load(self):
        seen.append(threading.current_thread().name)
        return real_load(self)

    monkeypatch.setattr(FailBackSchedule, "load", load)
    ts = make_ts()

    async def main():
        ts.observe(resp403, ctx)
        await asyncio.sleep(0)

    asyncio.run(main())
    assert troubleshooter_worker().drain(5)
    assert seen == [WORKER_NAME]
    assert toast_guard().persist_path == tmp_path / ".secops-forge" / "toast-backoff.json"


def test_headless_server_mode_uses_worker_even_without_loop(monkeypatch, clock, spy, make_ts, resp403, ctx, paths):
    monkeypatch.setattr(secrets_mod, "_HEADLESS_SERVER_MODE", True)
    assert T._use_worker() is True
    make_ts().observe(resp403, ctx)              # no running loop on this thread
    assert troubleshooter_worker().drain(5)
    (rec,) = records(paths)
    assert rec["thread"] == WORKER_NAME


def test_use_worker_is_false_without_loop_or_headless_mode():
    assert T._use_worker() is False


def test_queue_overflow_drops_and_logs_one_line(caplog):
    w = TroubleshooterWorker(maxsize=2, name="forge-toast-worker-test")
    started, release = threading.Event(), threading.Event()
    try:
        assert w.submit(lambda: (started.set(), release.wait(5)))
        assert started.wait(5)
        assert w.submit(lambda: None) and w.submit(lambda: None)      # the queue is full now
        with caplog.at_level(logging.WARNING, logger=T.LOG.name):
            assert w.submit(lambda: None) is False
            assert w.submit(lambda: None) is False
        assert w.dropped == 2
        warns = _warnings(caplog)
        assert [x.getMessage() for x in warns] == [
            "troubleshooter queue full: dropping notifications until it drains. "
            "Fix: none needed unless this repeats"]
        assert getattr(warns[0], "ui_status", None) == "suppress"
        release.set()
        assert w.drain(5)
        started.clear()
        release.clear()
        caplog.clear()
        # a new overflow episode logs again
        assert w.submit(lambda: (started.set(), release.wait(5)))
        assert started.wait(5)
        assert w.submit(lambda: None) and w.submit(lambda: None)
        with caplog.at_level(logging.WARNING, logger=T.LOG.name):
            assert w.submit(lambda: None) is False
        assert len(_warnings(caplog)) == 1
    finally:
        release.set()
        assert w.shutdown(5)


def test_worker_job_exception_does_not_kill_the_thread():
    w = TroubleshooterWorker(name="forge-toast-worker-test")
    done = threading.Event()
    try:
        w.submit(lambda: 1 / 0)
        w.submit(done.set)
        assert done.wait(5)
    finally:
        assert w.shutdown(5)


def test_worker_shutdown_stops_the_thread_and_refuses_new_jobs():
    w = TroubleshooterWorker(name="forge-toast-worker-test")
    ran = []
    w.submit(lambda: ran.append(1))
    assert w.shutdown(5) is True
    assert ran == [1]
    assert not [t for t in threading.enumerate() if t.name == "forge-toast-worker-test"]
    assert w.submit(lambda: ran.append(2)) is False
    assert w.drain(1) is True


def test_reset_toast_state_shuts_the_worker_down():
    w = troubleshooter_worker()
    w.submit(lambda: None)
    reset_toast_state(None)
    assert T._WORKER is None
    assert not [t for t in threading.enumerate() if t.name == WORKER_NAME and t.is_alive()]


def test_worker_drain_runs_before_the_log_shutdown_hooks(monkeypatch):
    registered = []
    monkeypatch.setattr(atexit, "register", lambda fn, *a, **k: registered.append(fn) or fn)
    # defer_handler / install_queued_std_streams run for real, but against isolated state and a throwaway logger
    monkeypatch.setattr(log_queue, "_LISTENERS", [])
    monkeypatch.setattr(log_queue, "_ATEXIT_REGISTERED", False)
    monkeypatch.setattr(log_queue, "_INSTALLED", False)
    monkeypatch.setattr(log_queue, "_STREAM_WRITER", None)
    monkeypatch.setattr(log_queue, "StdStreamWriter", lambda: types.SimpleNamespace(drain=lambda t=5.0: True))
    monkeypatch.setattr(log_queue, "QueuedTextStream", lambda target, writer: target)
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    monkeypatch.setattr(T, "_WORKER_ATEXIT", False)
    reset_toast_state(None)                       # no live worker: the next submit creates one
    lg = logging.getLogger("t4.atexit.order")
    log_queue.defer_handler(lg, logging.NullHandler())
    log_queue.install_queued_std_streams()
    assert registered == [log_queue.stop_all, log_queue.drain_std_streams]
    try:
        troubleshooter_worker().submit(lambda: None)
        assert registered[-1] is T._drain_current_worker
        assert registered.index(T._drain_current_worker) > registered.index(log_queue.stop_all)
        assert registered.index(T._drain_current_worker) > registered.index(log_queue.drain_std_streams)
        troubleshooter_worker().submit(lambda: None)
        assert registered.count(T._drain_current_worker) == 1          # registered once, not per worker
    finally:
        for _lg, qh, _l in list(log_queue._LISTENERS):
            log_queue.detach_deferred(lg, qh)


def test_drain_current_worker_tolerates_a_missing_worker():
    reset_toast_state(None)
    T._drain_current_worker(1.0)                  # no worker: nothing to do, no error


def test_cli_exit_delivers_a_queued_toast(tmp_path):
    script = "\n".join([
        "import asyncio, sys, time",
        "from pathlib import Path",
        "from shared import troubleshooter as T",
        "tmp = Path(sys.argv[1])",
        "T.reset_toast_state(None)",
        "T.ToastEscalator._is_interactive_session = staticmethod(lambda: True)",
        "def slow(self, esc):",
        "    time.sleep(0.5)",
        "    return True, 'burnt_toast'",
        "T.ToastEscalator._fire_toast = slow",
        "ts = T.HttpTroubleshooter(T.TroubleshooterConfig(env_file=tmp / 'e.bat', state_file=tmp / 's.json', log_file=tmp / 't.log'))",
        "class R:",
        "    status_code = 403",
        "    text = " + repr(BODY_403),
        "    headers = {}",
        "    url = " + repr(URL),
        "async def main():",
        "    ts.observe(R(), {'url': " + repr(URL) + ", 'tenant_id': 'tenant-one'})",
        "asyncio.run(main())",
    ])
    env = {**os.environ, "PYTHONPATH": str(REPO), "USERPROFILE": str(tmp_path), "HOME": str(tmp_path)}
    done = subprocess.run([sys.executable, "-c", script, str(tmp_path)], cwd=REPO, env=env, timeout=60,
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stderr[-600:]
    recs = [json.loads(line) for line in (tmp_path / "t.log").read_text(encoding="utf-8").splitlines()]
    assert [r["delivery_channel"] for r in recs] == ["burnt_toast"]
    assert recs[0]["thread"] == WORKER_NAME


# ------------------------------------------------------------------------ persistence, the JSONL record, the text

def test_persisted_last_fire_suppresses_toast_after_restart(tmp_path, spy, make_ts, resp403, ctx, paths):
    c = Clock()
    store = tmp_path / "b" / "toast-backoff.json"
    reset_toast_state(store, clock=c)
    make_ts().observe(resp403, ctx)
    assert spy.call_count == 1 and store.exists()
    reset_toast_state(store, clock=c)             # a "restart": a fresh guard loads the file
    make_ts().observe(resp403, ctx)
    assert spy.call_count == 1
    assert channels(paths) == ["burnt_toast", "backoff"]
    c.at(10 * 60)
    make_ts().observe(resp403, ctx)
    assert spy.call_count == 2


def test_jsonl_record_has_fail_back_key_hash_and_no_raw_key(clock, spy, make_ts, resp403, ctx, paths):
    make_ts().observe(resp403, ctx)
    esc = _esc(tenant_id=ctx["tenant_id"], value=ctx["tenant_id"])
    key = toast_key(esc)
    (rec,) = records(paths)
    assert rec["fail_back_key"] == FailBackSchedule.key_hash(key)
    assert len(rec["fail_back_key"]) == 16
    assert key not in paths.log.read_text(encoding="utf-8")
    assert rec["thread"] == threading.current_thread().name


def test_rate_limited_regulator_runs_on_worker_inside_loop(clock, monkeypatch, spy, make_ts, fake_response_factory, ctx, paths):
    seen = []
    real = IntervalRegulator._save_state

    def save(self):
        seen.append(threading.current_thread().name)
        return real(self)

    monkeypatch.setattr(IntervalRegulator, "_save_state", save)
    resp429 = fake_response_factory(429, text="slow down")
    ts = make_ts()

    async def main():
        t0 = time.perf_counter()
        ts.observe(resp429, ctx)
        return time.perf_counter() - t0

    asyncio.run(main())
    assert troubleshooter_worker().drain(5)
    assert seen and set(seen) == {WORKER_NAME}
    assert paths.state.exists() and paths.env.exists()


def test_rate_limited_regulator_runs_inline_in_cli_mode(clock, spy, make_ts, fake_response_factory, ctx, paths):
    make_ts().observe(fake_response_factory(429, text="slow down"), ctx)
    assert paths.state.exists()
    assert records(paths)[0]["error_class"] == "rate_limited"


def test_toast_text_hides_a_truncated_guid(tmp_path):
    guid = str(uuid.uuid4())
    esc = Escalation(ErrorClass.SCOPE_MISSING, f"Tenant {guid[:20]}", f"Check {guid} now", tenant_id=guid)
    title, body = ToastEscalator(EscalatorConfig(log_file=tmp_path / "e.log")).toast_text(esc)
    assert title == "PIM Troubleshooter: scope_missing"
    assert "(id hidden)" in body
    for text in (title, body):
        assert guid[:8] not in text and guid[:20] not in text and guid not in text
    assert body.splitlines()[0] == "Tenant (id hidden)"


def test_toast_text_keeps_plain_prose(tmp_path):
    esc = Escalation(ErrorClass.UPSTREAM_DOWN, "Upstream 503 -- retry will recover", "Check Azure Service Health.")
    assert ToastEscalator(EscalatorConfig(log_file=tmp_path / "e.log")).toast_text(esc) == (
        "PIM Troubleshooter: upstream_down", "Upstream 503 -- retry will recover\nCheck Azure Service Health.")


def test_fired_toast_uses_the_hidden_id_text(clock, spy, make_ts, ctx):
    esc = Escalation(ErrorClass.SCOPE_MISSING, f"Tenant {ctx['tenant_id']}", "fix", tenant_id=ctx["tenant_id"])
    ToastEscalator(EscalatorConfig(log_file=Path(os.devnull))).escalate(esc)
    script = spy.call_args[0][0][-1]
    assert ctx["tenant_id"] not in script and ctx["tenant_id"][:8] not in script and "(id hidden)" in script


# -------------------------------------------------------------------------------------- path_family and toast_key

@pytest.mark.parametrize("url,expected", [
    (None, ("", "")),
    ("", ("", "")),
    ("https://Graph.Microsoft.com/v1.0/roleManagement/x/?a=1", ("graph.microsoft.com", "/v1.0/roleManagement/x")),
    ("https://h.example/a/12345/b", ("h.example", "/a/{id}/b")),
    ("https://h.example/a/deadbeef01/b", ("h.example", "/a/{id}/b")),
    ("https://h.example/a/deadbee/b", ("h.example", "/a/deadbee/b")),         # 7 hex chars: a word, not an id
    ("https://h.example", ("h.example", "")),
])
def test_path_family(url, expected):
    assert path_family(url) == expected


def test_path_family_replaces_a_guid_segment():
    g = str(uuid.uuid4())
    assert path_family(f"https://h.example/users/{g}/roles") == ("h.example", "/users/{id}/roles")


def test_toast_key_shape():
    assert toast_key(_esc(tenant_id="tn", value="v")) == "scope_missing|v|tn|/v1.0/roleManagement/x"
    assert toast_key(_esc(value=None)) == "scope_missing||graph.microsoft.com|/v1.0/roleManagement/x"
    net = _esc(tenant_id=None, cls=ErrorClass.NETWORK_BROKEN, url="https://h.example/some/path")
    assert toast_key(net) == "network_broken||h.example|*"


def test_toast_key_is_stable_across_ids_in_the_path():
    a = _esc(tenant_id="tn", url="https://h.example/r/12345")
    b = _esc(tenant_id="tn", url="https://h.example/r/67890")
    assert toast_key(a) == toast_key(b)
