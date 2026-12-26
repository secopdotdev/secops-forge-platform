"""Tests for shared/api_throttle.py -- the D-13/D-14/D-17 shared API pacing helper.

Hermetic -- no network. ``ConcurrencyRegulator``'s sidecar tests monkeypatch
``USERPROFILE`` to redirect its state file into ``tmp_path``. ``RateGovernor``'s
pacing tests inject a fake clock/sleep so no test actually sleeps.
"""
from __future__ import annotations

from shared.api_throttle import (
    DEFAULT_BUDGETS,
    ConcurrencyRegulator,
    EndpointBudget,
    EndpointClass,
    RateGovernor,
    ThrottleOutcome,
    classify_live_response_error,
)


# ---------------------------------------------------------------------------
# classify_live_response_error (D-17)
# ---------------------------------------------------------------------------


def test_classify_device_busy_on_400_with_active_request_marker():
    outcome = classify_live_response_error(400, '{"error":{"code":"ActiveRequestAlreadyExists"}}')
    assert outcome is ThrottleOutcome.DEVICE_BUSY


def test_classify_plain_400_is_other_error_not_device_busy():
    outcome = classify_live_response_error(400, '{"error":{"code":"BadRequest"}}')
    assert outcome is ThrottleOutcome.OTHER_ERROR


def test_classify_429_is_rate_limited():
    outcome = classify_live_response_error(429, "Too many requests")
    assert outcome is ThrottleOutcome.RATE_LIMITED


def test_classify_unclassified_4xx_during_ramp_is_session_limit():
    outcome = classify_live_response_error(403, "Forbidden", ramping=True)
    assert outcome is ThrottleOutcome.SESSION_LIMIT


def test_classify_unclassified_4xx_outside_ramp_is_other_error():
    outcome = classify_live_response_error(403, "Forbidden", ramping=False)
    assert outcome is ThrottleOutcome.OTHER_ERROR


# ---------------------------------------------------------------------------
# DEFAULT_BUDGETS (D-13 -- per-endpoint-class figures, Pitfall 3)
# ---------------------------------------------------------------------------


def test_default_budgets_run_live_response_is_10_per_minute():
    assert DEFAULT_BUDGETS[EndpointClass.RUN_LIVE_RESPONSE].calls_per_minute == 10


def test_default_budgets_library_is_100_per_minute():
    assert DEFAULT_BUDGETS[EndpointClass.LIBRARY].calls_per_minute == 100


def test_default_budgets_results_matches_library_figures():
    assert DEFAULT_BUDGETS[EndpointClass.RESULTS].calls_per_minute == 100
    assert DEFAULT_BUDGETS[EndpointClass.RESULTS].calls_per_hour == 1500


# ---------------------------------------------------------------------------
# ConcurrencyRegulator (D-14)
# ---------------------------------------------------------------------------


def test_concurrency_regulator_starts_every_tenant_at_the_floor(monkeypatch, tmp_path):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    reg = ConcurrencyRegulator()
    assert reg.current("tenant-a") == reg.budget.min_concurrency


def test_concurrency_regulator_ratchets_up_after_consecutive_successes(monkeypatch, tmp_path):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    reg = ConcurrencyRegulator()
    floor = reg.current("tenant-a")
    for _ in range(5):
        reg.record_success("tenant-a")
    assert reg.current("tenant-a") > floor


def test_concurrency_regulator_device_busy_never_changes_ceiling(monkeypatch, tmp_path):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    reg = ConcurrencyRegulator()
    for _ in range(5):
        reg.record_success("tenant-a")
    raised = reg.current("tenant-a")
    reg.record_rejection("tenant-a", ThrottleOutcome.DEVICE_BUSY)
    assert reg.current("tenant-a") == raised


def test_concurrency_regulator_rate_limited_halves_a_raised_ceiling(monkeypatch, tmp_path):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    reg = ConcurrencyRegulator()
    for _ in range(5):
        reg.record_success("tenant-a")
    raised = reg.current("tenant-a")
    reg.record_rejection("tenant-a", ThrottleOutcome.RATE_LIMITED)
    assert reg.current("tenant-a") < raised
    assert reg.current("tenant-a") == max(raised // 2, reg.budget.min_concurrency)


def test_concurrency_regulator_ceiling_persists_and_restores_across_construction(monkeypatch, tmp_path):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    reg1 = ConcurrencyRegulator()
    for _ in range(5):
        reg1.record_success("tenant-a")
    raised = reg1.current("tenant-a")

    # A fresh construction, same monkeypatched USERPROFILE -> restores tenant-a's
    # persisted ceiling; tenant-b (never touched) stays at the floor.
    reg2 = ConcurrencyRegulator()
    assert reg2.current("tenant-a") == raised
    assert reg2.current("tenant-b") == reg2.budget.min_concurrency


def test_concurrency_regulator_corrupt_sidecar_archives_and_yields_floor(monkeypatch, tmp_path):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    state_file = tmp_path / ".secops-forge" / "api-throttle-state.json"
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text("not valid json {{{", encoding="utf-8")

    reg = ConcurrencyRegulator()
    assert reg.current("tenant-a") == reg.budget.min_concurrency
    bak_files = list(state_file.parent.glob("*.bak.*"))
    assert len(bak_files) == 1


def test_concurrency_regulator_anti_thrash_window_suppresses_repeated_halving(monkeypatch, tmp_path):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    reg = ConcurrencyRegulator()
    for _ in range(5):
        reg.record_success("tenant-a")
    reg.record_rejection("tenant-a", ThrottleOutcome.RATE_LIMITED)
    once = reg.current("tenant-a")
    # A second rejection immediately after -- inside the anti-thrash window --
    # must be a no-op, not a further halving.
    reg.record_rejection("tenant-a", ThrottleOutcome.RATE_LIMITED)
    assert reg.current("tenant-a") == once


def test_concurrency_regulator_semaphore_sized_to_current_ceiling(monkeypatch, tmp_path):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    reg = ConcurrencyRegulator()
    sem = reg.semaphore("tenant-a")
    assert sem._value == reg.current("tenant-a")  # noqa: SLF001 -- asyncio.Semaphore exposes no public reader


# ---------------------------------------------------------------------------
# RateGovernor (D-13)
# ---------------------------------------------------------------------------


class _FakeClock:
    def __init__(self, start: float = 0.0) -> None:
        self.t = start

    def __call__(self) -> float:
        return self.t


def _make_fake_sleep(clock: _FakeClock):
    sleeps: list[float] = []

    async def _sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock.t += seconds

    return _sleep, sleeps


async def test_rate_governor_paces_within_a_single_class():
    clock = _FakeClock(start=1000.0)
    sleep, sleeps = _make_fake_sleep(clock)
    budgets = {
        EndpointClass.RUN_LIVE_RESPONSE: EndpointBudget(
            calls_per_minute=2, calls_per_hour=None, max_concurrency=5, min_concurrency=1,
        ),
    }
    gov = RateGovernor(budgets, clock=clock, sleep=sleep)

    for _ in range(3):
        await gov.acquire(EndpointClass.RUN_LIVE_RESPONSE)

    assert sleeps, "the 3rd call within the same minute must have paced (slept)"


async def test_rate_governor_paces_two_classes_independently():
    clock = _FakeClock(start=2000.0)
    sleep, sleeps = _make_fake_sleep(clock)
    budgets = {
        EndpointClass.RUN_LIVE_RESPONSE: EndpointBudget(
            calls_per_minute=1, calls_per_hour=None, max_concurrency=5, min_concurrency=1,
        ),
        EndpointClass.LIBRARY: EndpointBudget(
            calls_per_minute=100, calls_per_hour=None, max_concurrency=5, min_concurrency=1,
        ),
    }
    gov = RateGovernor(budgets, clock=clock, sleep=sleep)

    # Exhaust RUN_LIVE_RESPONSE's tiny 1/min budget -- must have to pace.
    await gov.acquire(EndpointClass.RUN_LIVE_RESPONSE)
    await gov.acquire(EndpointClass.RUN_LIVE_RESPONSE)
    assert sleeps, "RUN_LIVE_RESPONSE's 1/min budget must have paced the 2nd call"

    sleeps_after_rlr = len(sleeps)
    # LIBRARY's much larger budget is untouched by RUN_LIVE_RESPONSE's pacing --
    # several LIBRARY calls in a row must NOT need to sleep.
    for _ in range(5):
        await gov.acquire(EndpointClass.LIBRARY)
    assert len(sleeps) == sleeps_after_rlr, "LIBRARY's own budget must be tracked independently"


async def test_rate_governor_record_does_not_raise():
    gov = RateGovernor()
    gov.record(EndpointClass.RUN_LIVE_RESPONSE, ThrottleOutcome.OK)
    gov.record(EndpointClass.RUN_LIVE_RESPONSE, ThrottleOutcome.RATE_LIMITED)
