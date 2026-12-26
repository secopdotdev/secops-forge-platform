"""Toast recovery: a failure's backoff resets only after consecutive successes on the same slot, with a global ceiling.

Root causes covered: a single 200 on a flapping endpoint must not re-arm an immediate toast (hysteresis); several
failure classes can share one slot (the slot holds a SET of keys); a reset that lands between `escalate` and the worker
cancels the stale toast (generation counter); many failing endpoints are bounded by a global per-hour ceiling that reads
the schedule's own clock; and none of it touches disk on the event loop.
Clocks are fake and delivery is a `subprocess.run` spy; no long real sleeps.
"""
from __future__ import annotations

import asyncio
import json
import logging
import subprocess
import threading
import types
from unittest.mock import Mock

import pytest

from shared import secrets as secrets_mod
from shared import troubleshooter as T
from shared.fail_back import FailBackSchedule
from shared.troubleshooter import (
    ErrorClass,
    Escalation,
    EscalatorConfig,
    HttpTroubleshooter,
    ToastEscalator,
    TroubleshooterConfig,
    path_family,
    reset_toast_state,
    toast_guard,
    toast_key,
    troubleshooter_worker,
)

WORKER_NAME = "forge-toast-worker"
URL = "https://graph.microsoft.com/v1.0/roleManagement/x"
BODY_403 = '{"error":{"code":"Authorization_RequestDenied"}}'


class ConnectTimeout(Exception):
    """Classified as a network failure by its name."""


class Clock:
    def __init__(self, start: float = 1_000_000.0) -> None:
        self.start = start
        self.t = start

    def __call__(self) -> float:
        return self.t

    def at(self, seconds: float) -> None:
        self.t = self.start + seconds


@pytest.fixture
def clock() -> Clock:
    c = Clock()
    reset_toast_state(None, clock=c)
    return c


@pytest.fixture
def spy(monkeypatch):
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
def r403(fake_response_factory):
    return fake_response_factory(403, text=BODY_403)


@pytest.fixture
def r503(fake_response_factory):
    return fake_response_factory(503)


@pytest.fixture
def r200(fake_response_factory):
    return fake_response_factory(200)


def tenant(n: int = 1) -> str:
    return f"tenant-{n}"


def ctx_for(n: int = 1, url: str = URL) -> dict:
    return {"url": url, "tenant_id": tenant(n)}


def recs(paths) -> list:
    return [json.loads(line) for line in paths.log.read_text(encoding="utf-8").splitlines()]


def channels(paths) -> list:
    """The delivery channel of every escalation record (reset events carry no channel and are skipped)."""
    return [r["delivery_channel"] for r in recs(paths) if "delivery_channel" in r]


def events(paths) -> list:
    return [r for r in recs(paths) if r.get("event") == "reset"]


def _esc(n: int = 1, url: str = URL, cls=ErrorClass.SCOPE_MISSING) -> Escalation:
    """Mirrors what HttpTroubleshooter builds for a SCOPE_MISSING response (the suspect value is the tenant)."""
    return Escalation(cls, "it failed", "fix it", suspect_value=tenant(n), request_url=url, tenant_id=tenant(n))


def _block_worker():
    """Occupy the worker with a job that waits on an Event; returns the Event to release it."""
    gate = threading.Event()
    started = threading.Event()

    def job():
        started.set()
        gate.wait(10)

    assert troubleshooter_worker().submit(job)
    assert started.wait(5)
    return gate


# ---------------------------------------------------------------------------------------------------- hysteresis

def test_three_successes_on_the_same_endpoint_reset_the_backoff(clock, spy, make_ts, r403, r200, paths):
    ts, ctx = make_ts(), ctx_for()
    ts.observe(r403, ctx)
    for _ in range(3):
        ts.observe(r200, ctx)
    ts.observe(r403, ctx)
    assert spy.call_count == 2
    assert channels(paths) == ["burnt_toast", "burnt_toast"]


def test_fewer_than_three_successes_do_not_reset(clock, spy, make_ts, r403, r200, paths):
    ts, ctx = make_ts(), ctx_for()
    ts.observe(r403, ctx)
    ts.observe(r200, ctx)
    ts.observe(r200, ctx)
    ts.observe(r403, ctx)
    assert spy.call_count == 1
    assert channels(paths) == ["burnt_toast", "backoff"]


def test_a_failure_between_successes_restarts_the_streak(clock, spy, make_ts, r403, r200, paths):
    ts, ctx = make_ts(), ctx_for()
    ts.observe(r403, ctx)
    ts.observe(r200, ctx)
    ts.observe(r200, ctx)
    ts.observe(r403, ctx)           # backoff, and the streak restarts
    ts.observe(r200, ctx)
    ts.observe(r200, ctx)
    ts.observe(r403, ctx)           # only 2 successes since the failure: still backoff
    assert spy.call_count == 1
    assert channels(paths) == ["burnt_toast", "backoff", "backoff"]


def test_success_on_another_endpoint_does_not_reset(clock, spy, make_ts, r403, r200, paths):
    ts = make_ts()
    ts.observe(r403, ctx_for())
    for _ in range(3):
        ts.observe(r200, ctx_for(url="https://graph.microsoft.com/v1.0/other/thing"))
    for _ in range(3):
        ts.observe(r200, ctx_for(2))
    ts.observe(r403, ctx_for())
    assert spy.call_count == 1
    assert channels(paths) == ["burnt_toast", "backoff"]


def test_keys_sharing_a_slot_are_all_reset(clock, spy, make_ts, r403, r503, r200, paths):
    ts, ctx = make_ts(), ctx_for()
    ts.observe(r403, ctx)
    ts.observe(r503, ctx)
    assert channels(paths) == ["burnt_toast", "burnt_toast"]
    for _ in range(3):
        ts.observe(r200, ctx)
    ts.observe(r403, ctx)
    ts.observe(r503, ctx)
    assert channels(paths) == ["burnt_toast"] * 4
    assert len(events(paths)) == 2


def test_network_failure_resets_on_three_successes_from_the_host(clock, spy, make_ts, r200, paths):
    ts = make_ts()
    ctx = {"url": "https://graph.microsoft.com/v1.0/a/b", "tenant_id": None}
    exc = ConnectTimeout("x")
    ts.observe_exception(exc, ctx)
    ts.observe_exception(exc, ctx)
    assert channels(paths) == ["burnt_toast", "backoff"]
    for i in range(3):
        ts.observe(r200, {"url": f"https://graph.microsoft.com/v1.0/different/{i}x", "tenant_id": None})
    ts.observe_exception(exc, ctx)
    assert channels(paths) == ["burnt_toast", "backoff", "burnt_toast"]


# ------------------------------------------------------------------------------------------------ race and events

def test_success_between_escalate_and_worker_cancels_the_toast(clock, monkeypatch, spy, paths):
    monkeypatch.setattr(secrets_mod, "_HEADLESS_SERVER_MODE", True)
    esc_obj = ToastEscalator(EscalatorConfig(log_file=paths.log))
    gate = _block_worker()
    esc_obj.escalate(_esc())
    url, tid = URL, tenant()
    resets = sum(esc_obj.note_success(url, tid) for _ in range(3))
    assert resets == 1
    gate.set()
    assert troubleshooter_worker().drain(5)
    assert channels(paths) == ["recovered"]
    assert spy.call_count == 0
    assert len(events(paths)) == 1


def test_reset_writes_a_reset_event_with_the_key_hash(clock, spy, make_ts, r403, r200, paths):
    ts, ctx = make_ts(), ctx_for()
    ts.observe(r403, ctx)
    for _ in range(3):
        ts.observe(r200, ctx)
    (ev,) = events(paths)
    assert ev["fail_back_key"] == FailBackSchedule.key_hash(toast_key(_esc()))
    assert ev["event"] == "reset" and ev["timestamp"] and ev["thread"] == threading.current_thread().name


# ------------------------------------------------------------------------------------------------ global ceiling

def test_global_ceiling_caps_toasts_at_six_per_hour(clock, spy, make_ts, r403, paths):
    ts = make_ts()
    for n in range(10):
        ts.observe(r403, ctx_for(n))
    assert channels(paths) == ["burnt_toast"] * 6 + ["global_cap"] * 4
    assert spy.call_count == 6
    clock.at(3601)
    ts.observe(r403, ctx_for(99))
    assert channels(paths)[-1] == "burnt_toast"


def test_global_cap_does_not_consume_the_key_window(clock, spy, make_ts, r403, paths):
    ts = make_ts()
    for n in range(6):
        ts.observe(r403, ctx_for(n))
    ts.observe(r403, ctx_for(50))
    assert channels(paths)[-1] == "global_cap"
    assert toast_guard().fires(toast_key(_esc(50))) == 0
    clock.at(3601)
    ts.observe(r403, ctx_for(50))
    assert channels(paths)[-1] == "burnt_toast"
    assert toast_guard().fires(toast_key(_esc(50))) == 1


def test_global_ceiling_uses_the_guard_clock(spy, make_ts, r403, paths):
    c = Clock(start=0.0)
    reset_toast_state(None, clock=c)
    ts = make_ts()
    for n in range(6):
        ts.observe(r403, ctx_for(n))
    c.t = 3599
    ts.observe(r403, ctx_for(7))
    assert channels(paths)[-1] == "global_cap"
    c.t = 3601
    ts.observe(r403, ctx_for(7))
    assert channels(paths)[-1] == "burnt_toast"


# -------------------------------------------------------------------------------------------- family and index

def test_management_group_names_share_one_family():
    base = "https://management.azure.com/providers/Microsoft.Management/managementGroups/{}/providers/Microsoft.Authorization/x"
    assert path_family(base.format("Contoso-Root")) == path_family(base.format("Other-MG"))
    assert "{id}" in path_family(base.format("Contoso-Root"))[1]
    rg = "https://management.azure.com/subscriptions/mysub/resourceGroups/{}/providers/x"
    assert path_family(rg.format("rg-one")) == path_family(rg.format("rg-two"))
    ten = "https://management.azure.com/TENANTS/{}/x"
    assert path_family(ten.format("a")) == path_family(ten.format("b"))


def test_recovery_index_is_bounded(monkeypatch, tmp_path):
    monkeypatch.setattr(T, "_run_side_effect", lambda fn: None)
    e = ToastEscalator(EscalatorConfig(log_file=tmp_path / "e.log"))
    for n in range(1100):
        e.escalate(_esc(n))
    assert len(T._RECOVERY) <= T.RECOVERY_MAX_SLOTS == 1024
    assert (tenant(1099), path_family(URL)[1]) in T._RECOVERY      # the newest survives, the oldest is evicted
    assert (tenant(0), path_family(URL)[1]) not in T._RECOVERY


def test_successes_never_create_slots(monkeypatch, tmp_path):
    monkeypatch.setattr(T, "_run_side_effect", lambda fn: None)
    e = ToastEscalator(EscalatorConfig(log_file=tmp_path / "e.log"))
    for n in range(1100):
        assert e.note_success(f"https://graph.microsoft.com/v1.0/r{n}x/y", tenant(n)) == 0
    assert len(T._RECOVERY) == 0


def test_evicted_slot_does_not_raise_in_process(clock, monkeypatch, spy, paths, caplog):
    monkeypatch.setattr(secrets_mod, "_HEADLESS_SERVER_MODE", True)
    e = ToastEscalator(EscalatorConfig(log_file=paths.log))
    gate = _block_worker()
    e.escalate(_esc(0))                              # slot A, queued behind the blocker
    for n in range(1, 1100):
        e.escalate(_esc(n))                          # fills the index; A is evicted (the queue drops the overflow)
    assert (tenant(0), path_family(URL)[1]) not in T._RECOVERY
    with caplog.at_level(logging.DEBUG, logger=T.LOG.name):
        gate.set()
        assert troubleshooter_worker().drain(10)
    assert channels(paths)[0] == "burnt_toast"
    assert not [r for r in caplog.records if "troubleshooter job failed" in r.getMessage()]


# ------------------------------------------------------------------------------------------------- no loop disk IO

def test_note_success_does_no_disk_io_on_the_loop(clock, monkeypatch, spy, make_ts, r403, r200):
    seen = []
    monkeypatch.setattr(FailBackSchedule, "save", lambda self: seen.append(("save", threading.current_thread().name)))
    monkeypatch.setattr(FailBackSchedule, "reset",
                        lambda self, key: seen.append(("reset", threading.current_thread().name)) or True)
    ts, ctx = make_ts(), ctx_for()

    async def main():
        ts.observe(r403, ctx)
        for _ in range(3):
            ts.observe(r200, ctx)
        await asyncio.sleep(0)

    asyncio.run(main())
    assert troubleshooter_worker().drain(5)
    assert ("reset", WORKER_NAME) in seen
    assert {name for _, name in seen} == {WORKER_NAME}
