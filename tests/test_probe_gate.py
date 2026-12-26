"""ProbeGate: memo, failure backoff, single-flight, force; issue accounting, invalidation. Hermetic."""
from __future__ import annotations

import asyncio
import gc
import logging
import weakref

import pytest

from shared import probe_gate
from shared.probe_gate import GATE, INTERVAL_S, ProbeGate


class _Boom(Exception):
    pass


class _Fatal(BaseException):
    pass


@pytest.fixture(autouse=True)
def _fake_ring(monkeypatch):
    monkeypatch.setattr(probe_gate, "_ring", lambda: object())


def _gate(t):
    return ProbeGate(clock=lambda: t[0])


def _counter(result="ok", exc=None, delay=0.0):
    calls = []

    async def fn():
        calls.append(1)
        if delay:
            await asyncio.sleep(delay)
        if exc is not None:
            raise exc
        return result

    return fn, calls


async def test_cold_call_runs_once_and_n_calls_inside_interval_run_zero_more():
    t = [0.0]
    g, (fn, calls) = _gate(t), _counter("v")
    assert [await g.call("k", fn) for _ in range(6)] == ["v"] * 6
    assert len(calls) == 1


async def test_call_after_interval_runs_again():
    t = [0.0]
    g, (fn, calls) = _gate(t), _counter()
    await g.call("k", fn)
    t[0] = INTERVAL_S - 1
    await g.call("k", fn)
    assert len(calls) == 1
    t[0] = INTERVAL_S
    await g.call("k", fn)
    assert len(calls) == 2


async def test_five_concurrent_callers_share_one_run():
    g, (fn, calls) = _gate([0.0]), _counter("v", delay=0.05)
    assert await asyncio.gather(*[g.call("k", fn) for _ in range(5)]) == ["v"] * 5
    assert len(calls) == 1


async def test_failure_is_remembered_and_reraised_without_calling_fn():
    g, (fn, calls) = _gate([0.0]), _counter(exc=_Boom("nope"))
    for _ in range(3):
        with pytest.raises(_Boom, match="nope"):
            await g.call("k", fn)
    assert len(calls) == 1
    assert g.state("k")["failures"] == 1


async def test_backoff_steps_are_900_1800_3600_and_cap_at_3600():
    t = [0.0]
    g, (fn, calls) = _gate(t), _counter(exc=_Boom("x"))
    ran_at = []
    for now in range(0, 10000, 60):
        t[0] = float(now)
        before = len(calls)
        with pytest.raises(_Boom):
            await g.call("k", fn)
        if len(calls) > before:
            ran_at.append(now)
    assert ran_at == [0, 900, 2700, 6300, 9900]


async def test_fail_if_returns_result_but_backs_off():
    t = [0.0]
    g, (fn, calls) = _gate(t), _counter({"notes": ["bad"]})
    bad = lambda r: bool(r["notes"])  # noqa: E731
    assert await g.call("k", fn, fail_if=bad) == {"notes": ["bad"]}
    t[0] = 899.0
    assert await g.call("k", fn, fail_if=bad) == {"notes": ["bad"]}
    assert len(calls) == 1 and g.state("k")["ok"] is False
    t[0] = 900.0
    await g.call("k", fn, fail_if=bad)
    assert len(calls) == 2 and g.state("k")["failures"] == 2


async def test_force_bypasses_memo_but_is_single_flight():
    g, (fn, calls) = _gate([0.0]), _counter("v", delay=0.05)
    await g.call("k", fn)
    await g.call("k", fn, force=True)
    assert len(calls) == 2
    await asyncio.gather(*[g.call("k", fn, force=True) for _ in range(4)])
    assert len(calls) == 3


async def test_force_bypasses_a_remembered_failure_and_its_backoff():
    t = [0.0]
    g = _gate(t)
    bad, bad_calls = _counter(exc=_Boom("x"))
    good, good_calls = _counter("fine")
    with pytest.raises(_Boom):
        await g.call("k", bad)
    t[0] = 10.0
    with pytest.raises(_Boom):
        await g.call("k", good)
    assert not good_calls
    assert await g.call("k", good, force=True) == "fine"
    assert g.state("k") == {**g.state("k"), "ok": True, "failures": 0}
    assert await g.call("k", bad) == "fine"


async def test_cancelled_run_is_not_stored_as_failure():
    g = _gate([0.0])

    async def cancelled():
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await g.call("k", cancelled)
    assert g.state("k")["known"] is False
    fn, calls = _counter("v")
    assert await g.call("k", fn) == "v" and len(calls) == 1


def test_bad_inputs_raise_valueerror():
    for bad in (0, -1, -0.5):
        with pytest.raises(ValueError):
            ProbeGate(interval_s=bad)
    g = ProbeGate()
    fn, _ = _counter()
    for key in ("", None, 5):
        with pytest.raises(ValueError):
            asyncio.run(g.call(key, fn))


async def test_state_reports_next_try_in_s():
    t = [0.0]
    g, (fn, _c) = _gate(t), _counter()
    assert g.state("k") == {"known": False, "ok": None, "age_s": None, "next_try_in_s": 0.0, "failures": 0}
    await g.call("k", fn)
    t[0] = 100.0
    s = g.state("k")
    assert (s["known"], s["ok"], s["age_s"], s["next_try_in_s"], s["failures"]) == (True, True, 100.0, 800.0, 0)
    bad, _b = _counter(exc=_Boom("x"))
    with pytest.raises(_Boom):
        await g.call("f", bad)
    t[0] = 400.0
    assert g.state("f")["next_try_in_s"] == 600.0 and g.state("f")["ok"] is False


# --- attacks ---

async def test_exception_type_preserved_and_traceback_does_not_grow():
    g, (fn, _c) = _gate([0.0]), _counter(exc=_Boom("x"))
    depths = []
    for _ in range(4):
        with pytest.raises(_Boom) as ei:
            await g.call("k", fn)
        n, tb = 0, ei.value.__traceback__
        while tb:
            n, tb = n + 1, tb.tb_next
        depths.append(n)
    assert len(set(depths[1:])) == 1


async def test_base_exception_from_fn_is_not_stored():
    g = _gate([0.0])

    async def fn():
        raise _Fatal

    with pytest.raises(_Fatal):
        await g.call("k", fn)
    assert g.state("k")["known"] is False


async def test_reentrant_call_for_same_key_raises_instead_of_deadlocking():
    g = _gate([0.0])

    async def fn():
        return await g.call("k", fn)

    with pytest.raises(RuntimeError, match="reentrant"):
        await asyncio.wait_for(g.call("k", fn), 2)


async def test_prefix_keys_do_not_collide_and_invalidate_matches_prefix():
    g = _gate([0.0])
    a, ac = _counter("a")
    ab, abc = _counter("ab")
    assert (await g.call("pim:a", a), await g.call("pim:ab", ab)) == ("a", "ab")
    assert g.invalidate("pim:ab") == 1
    assert g.state("pim:a")["known"] and not g.state("pim:ab")["known"]
    assert g.invalidate() == 1 and not g.state("pim:a")["known"]


async def test_clock_going_backwards_reruns_instead_of_sticking():
    t = [1000.0]
    g, (fn, calls) = _gate(t), _counter()
    await g.call("k", fn)
    t[0] = 5.0
    await g.call("k", fn)
    assert len(calls) == 2


async def test_module_gate_and_hooks_exist():
    assert isinstance(GATE, ProbeGate) and isinstance(probe_gate.RESET_HOOKS, list)
    assert probe_gate.BACKOFF_STEPS_S == (900.0, 1800.0, 3600.0)


# --- part 2: issue accounting, invalidation, request-count log ---

class _Ring:
    def __init__(self):
        self.cleared = []

    def clear_issue(self, key):
        self.cleared.append(key)
        return True


@pytest.fixture
def ring(monkeypatch):
    r = _Ring()
    monkeypatch.setattr(probe_gate, "_ring", lambda: r)
    return r


async def _fail(g, key, issue="I", t=None, force=False):
    bad, _c = _counter(exc=_Boom("x"))
    with pytest.raises(_Boom):
        await g.call(key, bad, issue=issue, force=force)


async def test_success_after_failure_clears_the_issue_only_when_its_failing_set_empties(ring):
    g, (ok, _c) = _gate([0.0]), _counter()
    await _fail(g, "a")
    assert ring.cleared == []
    await g.call("a", ok, force=True)
    assert ring.cleared == ["I"]
    await g.call("a", ok, force=True)
    assert ring.cleared == ["I"]  # set already gone: nothing more to clear


async def test_success_on_another_key_does_not_clear_the_issue(ring):
    g, (ok, _c) = _gate([0.0]), _counter()
    await _fail(g, "a")
    await g.call("b", ok, issue="I")
    assert ring.cleared == []


async def test_two_failing_keys_one_recovers_issue_stays(ring):
    g, (ok, _c) = _gate([0.0]), _counter()
    await _fail(g, "a")
    await _fail(g, "b")
    await g.call("b", ok, force=True)
    assert ring.cleared == []
    await g.call("a", ok, force=True)
    assert ring.cleared == ["I"]


async def test_key_failing_under_two_issues_clears_both_on_recovery(ring):
    g, (ok, _c) = _gate([0.0]), _counter()
    await _fail(g, "a", issue="I")
    await _fail(g, "a", issue="J", force=True)
    await _fail(g, "b", issue="J", force=True)
    await g.call("a", ok, force=True)
    assert ring.cleared == ["I"]  # J still has b failing
    await g.call("b", ok, force=True)
    assert ring.cleared == ["I", "J"]


async def test_invalidate_prefix_clears_only_matching_keys_and_failing_sets(ring):
    g, (ok, _c) = _gate([0.0]), _counter()
    await _fail(g, "pim:a:1")
    await _fail(g, "pim:b:1")
    await g.call("pim:a:2", ok)
    assert g.invalidate("pim:a:") == 2
    assert ring.cleared == []  # pim:b:1 still fails under I
    assert g.state("pim:b:1")["known"] and not g.state("pim:a:1")["known"]
    assert g.invalidate("pim:b:") == 1
    assert ring.cleared == ["I"]
    await g.call("pim:b:1", ok, force=True)  # no stale set entry left behind
    assert ring.cleared == ["I"]


async def test_invalidate_without_clearing_issues_drops_the_memo_only_and_a_real_success_clears(ring):
    g, (ok, _c) = _gate([0.0]), _counter()
    await _fail(g, "pim:active")
    assert g.invalidate("pim:active", clear_issues=False) == 1
    assert not g.state("pim:active")["known"] and ring.cleared == []  # memo gone, issue kept
    await _fail(g, "pim:active")
    assert ring.cleared == []
    await g.call("pim:active", ok, force=True)
    assert ring.cleared == ["I"]  # only a real success clears it
    await _fail(g, "pim:active", force=True)
    assert g.invalidate("pim:active") == 1 and ring.cleared == ["I", "I"]  # the default still clears (sign-in/reset/401)


async def test_invalidate_during_inflight_run_discards_its_result(ring):
    g = _gate([0.0])
    gate, started = asyncio.Event(), asyncio.Event()

    async def slow():
        started.set()
        await gate.wait()
        raise _Boom("late")

    task = asyncio.ensure_future(g.call("k", slow, issue="I"))
    await started.wait()
    g.invalidate("k")
    gate.set()
    with pytest.raises(_Boom):
        await task
    assert not g.state("k")["known"]
    assert g._failing == {}  # the discarded failure must not poison the issue set
    fn, calls = _counter("fresh")
    assert await g.call("k", fn) == "fresh" and len(calls) == 1


async def test_each_real_run_logs_one_info_line(caplog):
    t = [0.0]
    g, (ok, _c) = _gate(t), _counter()
    bad, _b = _counter(exc=_Boom("x"))
    caplog.set_level(logging.INFO, logger="shared.probe_gate")
    await g.call("k", ok)
    await g.call("k", ok)  # memo hit: no line
    t[0] = 900.0
    await g.call("k", ok)
    await g.call("k", ok, force=True)
    with pytest.raises(_Boom):
        await g.call("f", bad)
    t[0] = 1800.0
    with pytest.raises(_Boom):
        await g.call("f", bad)
    recs = [r for r in caplog.records if r.name == "shared.probe_gate"]
    assert [r.getMessage() for r in recs] == [
        "probe-gate: ran k reason=cold ok=True", "probe-gate: ran k reason=interval ok=True",
        "probe-gate: ran k reason=force ok=True", "probe-gate: ran f reason=cold ok=False",
        "probe-gate: ran f reason=backoff ok=False"]
    assert all(r.levelno == logging.INFO and not hasattr(r, "ui_status") for r in recs)


@pytest.mark.parametrize("key,family", [
    ("pim:auth:TEN-ANT:CLI-ENT:TID-X", "pim:auth"), ("pim:session:TEN-ANT:CLI-ENT", "pim:session"),
    ("pim:enum:ACCT-PART", "pim:enum"), ("pim:scopes:TID-X", "pim:scopes")])
async def test_the_log_line_carries_the_key_family_and_a_short_tag_never_the_key_suffix(caplog, key, family):
    g, (ok, _c) = _gate([0.0]), _counter()
    caplog.set_level(logging.INFO, logger="shared.probe_gate")
    await g.call(key, ok)
    msg = [r.getMessage() for r in caplog.records if r.name == "shared.probe_gate"][0]
    assert msg.startswith(f"probe-gate: ran {family}#") and " reason=cold ok=True" in msg
    assert not any(part in msg for part in key.split(":")[2:])
    tag = msg.split("#", 1)[1].split(" ", 1)[0]
    assert len(tag) == 6 and all(c in "0123456789abcdef" for c in tag)
    caplog.clear()
    await g.call(key, ok, force=True)
    assert [r.getMessage() for r in caplog.records][0].split(" reason=")[0] == msg.split(" reason=")[0]  # stable tag


async def test_a_key_without_a_suffix_is_logged_as_is(caplog):
    g, (ok, _c) = _gate([0.0]), _counter()
    caplog.set_level(logging.INFO, logger="shared.probe_gate")
    await g.call("pim:active", ok)
    assert [r.getMessage() for r in caplog.records] == ["probe-gate: ran pim:active reason=cold ok=True"]


async def test_failed_forced_runs_do_not_increment_failures_but_refresh_the_timestamp():
    t = [0.0]
    g = _gate(t)
    await _fail(g, "k", issue=None)
    for now in (10.0, 20.0, 30.0):
        t[0] = now
        await _fail(g, "k", issue=None, force=True)
    assert g.state("k")["failures"] == 1 and g.state("k")["next_try_in_s"] == 900.0
    t[0] = 929.0
    fn, calls = _counter()
    with pytest.raises(_Boom):
        await g.call("k", fn)
    assert not calls
    t[0] = 930.0
    await g.call("k", fn)
    assert len(calls) == 1
    t[0] = 0.0
    await _fail(g, "c", issue=None, force=True)  # cold forced failure still backs off 900 s, not 3600 s
    assert g.state("c")["failures"] == 0 and g.state("c")["next_try_in_s"] == 900.0


async def test_eager_task_factory_does_not_leave_a_done_task_in_inflight():
    loop = asyncio.get_running_loop()
    loop.set_task_factory(asyncio.eager_task_factory)
    g, (fn, calls) = _gate([0.0]), _counter()
    try:
        await g.call("k", fn, force=True)
        await g.call("k", fn, force=True)
    finally:
        loop.set_task_factory(None)
    assert len(calls) == 2 and g._inflight == {}


def test_nan_and_non_positive_settings_raise_valueerror():
    nan = float("nan")
    for kw in ({"interval_s": nan}, {"backoff_steps_s": (900.0, nan)}, {"backoff_steps_s": (nan,)},
               {"backoff_steps_s": (900.0, 0.0)}, {"backoff_steps_s": ()}):
        with pytest.raises(ValueError):
            ProbeGate(**kw)


async def test_force_joins_a_non_force_run_in_flight_and_the_reverse():
    for first, second in ((False, True), (True, False)):
        g, (fn, calls) = _gate([0.0]), _counter("v", delay=0.05)
        res = await asyncio.gather(g.call("k", fn, force=first), g.call("k", fn, force=second))
        assert res == ["v", "v"] and len(calls) == 1


async def test_invalidate_is_a_raw_string_prefix_so_pim_a_also_drops_pim_ab():
    g, (fn, _c) = _gate([0.0]), _counter()
    await g.call("pim:a:1", fn)
    await g.call("pim:ab:1", fn)
    assert g.invalidate("pim:a") == 2
    assert "fn must not call the gate" in probe_gate.__doc__ and "raw string prefix" in probe_gate.__doc__


# --- invalidate detaches only matching in-flight runs; ring errors do not escape ---

async def test_call_after_invalidate_of_an_inflight_key_starts_a_fresh_run():
    g = _gate([0.0])
    gate, started = asyncio.Event(), asyncio.Event()
    calls = []

    async def fn():
        calls.append(1)
        n = len(calls)
        started.set()
        if n == 1:
            await gate.wait()
        return f"run{n}"

    first = asyncio.ensure_future(g.call("pim:session:T:C", fn))
    await started.wait()
    g.invalidate("pim:session:")
    try:
        assert await asyncio.wait_for(g.call("pim:session:T:C", fn), 1) == "run2" and len(calls) == 2
    finally:
        gate.set()  # never leave run1 hanging, even when the assertion above fails
    assert await first == "run1"  # its own caller still gets the old result ...
    assert g.state("pim:session:T:C")["known"] and await g.call("pim:session:T:C", fn) == "run2"  # ... but it is not stored
    assert len(calls) == 2


async def test_invalidate_leaves_an_unrelated_inflight_run_and_its_issue_accounting_intact(ring):
    g, (ok, _c) = _gate([0.0]), _counter()
    gate, started = asyncio.Event(), asyncio.Event()

    async def slow_fail():
        started.set()
        await gate.wait()
        raise _Boom("z")

    task = asyncio.ensure_future(g.call("pim:enum:z", slow_fail, issue="I"))
    await started.wait()
    g.invalidate("pim:session:")
    gate.set()
    with pytest.raises(_Boom):
        await task
    assert g.state("pim:enum:z")["known"] and g._failing == {"I": {"pim:enum:z"}}
    await g.call("pim:enum:z", ok, force=True)
    assert ring.cleared == ["I"]


async def test_a_raising_ring_does_not_escape_or_undo_a_stored_success(ring, caplog):
    def boom(key):
        raise RuntimeError("ring")

    ring.clear_issue = boom
    g, (ok, _c) = _gate([0.0]), _counter("v")
    await _fail(g, "a")
    assert await g.call("a", ok, force=True) == "v"
    assert g.state("a")["ok"] is True and g._failing == {}
    assert any("could not clear issue" in r.getMessage() for r in caplog.records)


async def test_a_stored_failure_does_not_pin_the_frames_that_raised_it():
    class Big:
        pass

    refs = []

    async def fn():
        big = Big()  # stands for the request client / activator held by the failing probe
        refs.append(weakref.ref(big))
        raise _Boom("x")

    g = _gate([0.0])
    with pytest.raises(_Boom):
        await g.call("k", fn)
    await asyncio.sleep(0)  # let the finished task and its callbacks go
    await asyncio.sleep(0)
    gc.collect()
    assert refs[0]() is None, "the stored failure keeps the raising frames (and their client) alive"
    e = g._entries["k"]
    assert e.exc.__traceback__ is None and e.tb is None
    with pytest.raises(_Boom):
        await g.call("k", fn)  # replayed without calling fn
    assert len(refs) == 1


async def test_default_invalidate_also_finds_a_key_whose_memo_was_dropped_with_clear_issues_false(ring):
    g, (ok, _c) = _gate([0.0]), _counter()
    await _fail(g, "pim:active")
    await _fail(g, "pim:other")
    g.invalidate("pim:active", clear_issues=False)
    g.invalidate("pim:ac")  # prefix matches only the failing-set member now
    assert ring.cleared == [] and g._failing == {"I": {"pim:other"}}  # not the last member: the issue stays
    g.invalidate("pim:")
    assert ring.cleared == ["I"] and g._failing == {}
