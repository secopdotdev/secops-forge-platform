"""shared.proxy caches the PAC/WPAD lookup process-wide so make_client never blocks the loop on discovery."""
from __future__ import annotations

import asyncio
import logging
import threading
import time

import pytest

from shared import proxy as proxy_mod


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(proxy_mod, "_clock", c)
    return c


def _count(monkeypatch, value="http://pac:8080"):
    calls = []

    def fake():
        calls.append(1)
        return value

    monkeypatch.setattr(proxy_mod, "_resolve_pac_proxy", fake)
    return calls


def _join_refresh():
    for t in threading.enumerate():
        if t.name == "forge-pac-refresh":
            t.join(5)


def _cfg(proxy=""):
    from shared.config import AppConfig, ProxyConfig
    cfg = AppConfig()
    cfg.proxy = ProxyConfig(https_proxy=proxy, ca_bundle="")
    return cfg


def test_two_calls_inside_ttl_discover_once(monkeypatch, clock):
    calls = _count(monkeypatch)
    assert proxy_mod._cached_pac_proxy() == "http://pac:8080"
    clock.now += 100
    assert proxy_mod._cached_pac_proxy() == "http://pac:8080"
    assert len(calls) == 1


def test_none_result_is_negative_cached_for_600_s(monkeypatch, clock):
    calls = _count(monkeypatch, "")
    assert proxy_mod._cached_pac_proxy() == ""
    clock.now += 599
    assert proxy_mod._cached_pac_proxy() == ""
    assert len(calls) == 1
    clock.now += 2
    assert proxy_mod._cached_pac_proxy() == ""
    _join_refresh()
    assert len(calls) == 2


def test_found_proxy_is_cached_for_900_s(monkeypatch, clock):
    calls = _count(monkeypatch)
    proxy_mod._cached_pac_proxy()
    clock.now += 899
    proxy_mod._cached_pac_proxy()
    _join_refresh()
    assert len(calls) == 1
    clock.now += 2
    assert proxy_mod._cached_pac_proxy() == "http://pac:8080"
    _join_refresh()
    assert len(calls) == 2


def test_expiry_returns_stale_and_refreshes_exactly_once(monkeypatch, clock):
    calls = []
    release = threading.Event()
    values = iter(["http://old:1", "http://new:2"])

    def fake():
        calls.append(1)
        if len(calls) > 1:
            release.wait(5)
        return next(values)

    monkeypatch.setattr(proxy_mod, "_resolve_pac_proxy", fake)
    assert proxy_mod._cached_pac_proxy() == "http://old:1"
    clock.now += 901
    results = []
    threads = [threading.Thread(target=lambda: results.append(proxy_mod._cached_pac_proxy())) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(5)
    assert results == ["http://old:1"] * 5
    assert proxy_mod.pac_cache_state()["refreshing"] is True
    release.set()
    _join_refresh()
    assert len(calls) == 2
    assert proxy_mod._cached_pac_proxy() == "http://new:2"


def test_invalidate_marks_stale_without_blocking(monkeypatch, clock):
    calls = _count(monkeypatch)
    proxy_mod._cached_pac_proxy()
    t0 = time.monotonic()
    assert proxy_mod.invalidate_pac_cache() is True
    assert time.monotonic() - t0 < 0.05
    assert proxy_mod._cached_pac_proxy() == "http://pac:8080"
    _join_refresh()
    assert len(calls) == 2


def test_invalidate_is_rate_limited_to_once_per_60_s(monkeypatch, clock):
    _count(monkeypatch)
    proxy_mod._cached_pac_proxy()
    assert proxy_mod.invalidate_pac_cache() is True
    clock.now += 10
    assert proxy_mod.invalidate_pac_cache() is False
    clock.now += 51
    assert proxy_mod.invalidate_pac_cache() is True


def test_invalidate_during_a_refresh_is_a_no_op(monkeypatch, clock):
    release = threading.Event()
    n = []

    def fake():
        n.append(1)
        if len(n) > 1:
            release.wait(5)
        return "http://pac:8080"

    monkeypatch.setattr(proxy_mod, "_resolve_pac_proxy", fake)
    proxy_mod._cached_pac_proxy()
    clock.now += 901
    proxy_mod._cached_pac_proxy()
    assert proxy_mod.pac_cache_state()["refreshing"] is True
    assert proxy_mod.invalidate_pac_cache() is False
    release.set()
    _join_refresh()


def test_explicit_proxy_bypasses_pac(monkeypatch, clock):
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    calls = _count(monkeypatch)
    assert proxy_mod.resolve_proxy(_cfg("http://explicit:1")) == "http://explicit:1"
    assert calls == []
    assert proxy_mod.pac_cache_state()["known"] is False


def test_cold_concurrent_callers_share_one_discovery(monkeypatch, clock):
    calls = []
    gate = threading.Event()

    def fake():
        calls.append(1)
        gate.wait(5)
        return "http://pac:8080"

    monkeypatch.setattr(proxy_mod, "_resolve_pac_proxy", fake)
    results = []
    threads = [threading.Thread(target=lambda: results.append(proxy_mod._cached_pac_proxy())) for _ in range(5)]
    for t in threads:
        t.start()
    time.sleep(0.1)
    gate.set()
    for t in threads:
        t.join(5)
    assert results == ["http://pac:8080"] * 5
    assert len(calls) == 1


def test_make_client_after_warmup_does_not_block_the_loop(monkeypatch, clock):
    from shared.http import make_client
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    slow = threading.Event()
    n = []

    def fake():
        n.append(1)
        if len(n) > 1:
            slow.wait(1)
        return ""

    monkeypatch.setattr(proxy_mod, "_resolve_pac_proxy", fake)
    cfg = _cfg()
    proxy_mod.resolve_proxy(cfg)
    clock.now += 601

    async def main():
        worst = 0.0
        stop = False

        async def ticker():
            nonlocal worst
            last = time.monotonic()
            while not stop:
                await asyncio.sleep(0.005)
                now = time.monotonic()
                worst = max(worst, now - last - 0.005)
                last = now

        task = asyncio.create_task(ticker())
        await asyncio.sleep(0.02)
        client = make_client(cfg)
        await client.aclose()
        await asyncio.sleep(0.02)
        stop = True
        await task
        return worst

    assert asyncio.run(main()) < 0.05
    slow.set()
    _join_refresh()


def test_each_real_discovery_logs_one_line(monkeypatch, clock, caplog):
    _count(monkeypatch)
    with caplog.at_level(logging.INFO, logger="shared.proxy"):
        proxy_mod._cached_pac_proxy()
        proxy_mod._cached_pac_proxy()
    lines = [r for r in caplog.records if "proxy: PAC discovery took" in r.getMessage()]
    assert len(lines) == 1
    assert "proxy found" in lines[0].getMessage()
    assert lines[0].ui_status == "suppress"


def test_reset_discards_a_refresh_still_running(monkeypatch, clock, caplog):
    release = threading.Event()
    n = []

    def fake():
        n.append(1)
        if len(n) > 1:
            release.wait(5)
        return "http://pac:8080"

    monkeypatch.setattr(proxy_mod, "_resolve_pac_proxy", fake)
    proxy_mod._cached_pac_proxy()
    clock.now += 901
    proxy_mod._cached_pac_proxy()
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="shared.proxy"):
        proxy_mod.reset_pac_cache()
        release.set()
        _join_refresh()
    assert proxy_mod.pac_cache_state()["known"] is False
    assert not any("proxy: PAC discovery took" in r.getMessage() for r in caplog.records)


def test_failed_refresh_keeps_the_good_value_and_retries_after_60_s(monkeypatch, clock):
    n = []

    def fake():
        n.append(1)
        if len(n) == 1:
            return "http://good:1"
        raise RuntimeError("wpad down")

    monkeypatch.setattr(proxy_mod, "_resolve_pac_proxy", fake)
    assert proxy_mod._cached_pac_proxy() == "http://good:1"
    clock.now += 901
    assert proxy_mod._cached_pac_proxy() == "http://good:1"
    _join_refresh()
    assert len(n) == 2
    clock.now += 59
    assert proxy_mod._cached_pac_proxy() == "http://good:1"
    _join_refresh()
    assert len(n) == 2
    clock.now += 2
    assert proxy_mod._cached_pac_proxy() == "http://good:1"
    _join_refresh()
    assert len(n) == 3
    assert proxy_mod.pac_cache_state()["value"] == "http://good:1"


def test_found_to_none_is_uncertain_and_keeps_the_proxy_for_60_s(monkeypatch, clock):
    """pypac.get_pac returns None (does not raise) on a PAC-host timeout/DNS failure, so a found -> "" refresh
    cannot be told from a genuine "no PAC now": keep the previous proxy and retry after 60 s, not 600 s.
    (A first-ever "" is still a plain negative cache: test_none_result_is_negative_cached_for_600_s.)"""
    answers = iter(["http://good:1", "", "http://good:1"])
    n = []

    def fake():
        n.append(1)
        return next(answers)

    monkeypatch.setattr(proxy_mod, "_resolve_pac_proxy", fake)
    proxy_mod._cached_pac_proxy()
    clock.now += 901
    assert proxy_mod._cached_pac_proxy() == "http://good:1"
    _join_refresh()
    assert len(n) == 2
    assert proxy_mod._cached_pac_proxy() == "http://good:1"  # not "" for 600 s
    assert proxy_mod._PAC.ttl == proxy_mod.PAC_TTL_FAILED_S
    clock.now += 59
    assert proxy_mod._cached_pac_proxy() == "http://good:1"
    _join_refresh()
    assert len(n) == 2  # still inside the 60 s window: no new discovery
    clock.now += 2
    proxy_mod._cached_pac_proxy()
    _join_refresh()
    assert len(n) == 3 and proxy_mod._cached_pac_proxy() == "http://good:1"  # PAC is back: normal 900 s again
    assert proxy_mod._PAC.ttl == proxy_mod.PAC_TTL_FOUND_S


def test_pypac_returning_none_after_a_pac_was_found_keeps_the_proxy(monkeypatch, clock):
    """End to end through _resolve_pac_proxy with pypac stubbed as download_pac behaves on a timeout (None)."""
    import sys
    import types

    class PAC:
        def find_proxy_for_url(self, url, host):
            return "PROXY corp:8080"

    got = iter([PAC(), None, None])
    monkeypatch.setitem(sys.modules, "pypac", types.SimpleNamespace(get_pac=lambda timeout=2: next(got)))
    assert proxy_mod._cached_pac_proxy() == "http://corp:8080"
    clock.now += 901
    assert proxy_mod._cached_pac_proxy() == "http://corp:8080"
    _join_refresh()
    assert proxy_mod._cached_pac_proxy() == "http://corp:8080"
    assert proxy_mod._PAC.ttl == proxy_mod.PAC_TTL_FAILED_S


def test_found_to_none_that_persists_is_accepted_after_the_hold_limit(monkeypatch, clock):
    """A genuine change to "no proxy" is not held forever: after PAC_UNCERTAIN_MAX_S of consecutive "" answers it wins."""
    answers = iter(["http://good:1"] + [""] * 50)
    monkeypatch.setattr(proxy_mod, "_resolve_pac_proxy", lambda: next(answers))
    proxy_mod._cached_pac_proxy()
    clock.now += 901
    for _ in range(int(proxy_mod.PAC_UNCERTAIN_MAX_S // 61) + 3):
        proxy_mod._cached_pac_proxy()
        _join_refresh()
        clock.now += 61
    assert proxy_mod._cached_pac_proxy() == ""
    _join_refresh()
    assert proxy_mod._PAC.ttl == proxy_mod.PAC_TTL_NONE_S


def test_thread_start_failure_resets_refreshing_and_keeps_the_previous_proxy(monkeypatch, clock):
    monkeypatch.setattr(proxy_mod, "_resolve_pac_proxy", lambda: "http://good:1")
    proxy_mod._cached_pac_proxy()
    clock.now += 901
    real_start = threading.Thread.start

    def boom(self):
        if self.name == "forge-pac-refresh":
            raise RuntimeError("can't start new thread")
        return real_start(self)

    monkeypatch.setattr(threading.Thread, "start", boom)
    assert proxy_mod._cached_pac_proxy() == "http://good:1"  # never raises
    assert proxy_mod.pac_cache_state()["refreshing"] is False
    monkeypatch.setattr(threading.Thread, "start", real_start)
    assert proxy_mod._cached_pac_proxy() == "http://good:1"
    _join_refresh()
    assert proxy_mod.pac_cache_state()["refreshing"] is False
    assert proxy_mod._PAC.stamp == clock.now  # the next call really refreshed


def test_cold_miss_with_a_raising_resolver_does_not_raise(monkeypatch, clock):
    def fake():
        raise RuntimeError("boom")

    monkeypatch.setattr(proxy_mod, "_resolve_pac_proxy", fake)
    assert proxy_mod._cached_pac_proxy() == ""
    assert proxy_mod.pac_cache_state()["known"] is True


# ---- a hung / dead refresh thread must not pin the stale proxy forever (review R3) ----

def _hung_second_resolver(monkeypatch, answers):
    """First call returns answers[0] at once; every later call blocks on the returned Event, then returns its answer."""
    release = threading.Event()
    calls = []

    def fake():
        calls.append(1)
        if len(calls) == 1:
            return answers[0]
        release.wait(10)
        return answers[min(len(calls) - 1, len(answers) - 1)]

    monkeypatch.setattr(proxy_mod, "_resolve_pac_proxy", fake)
    return release, calls


def _wait_calls(calls, n, timeout=5.0):
    end = time.monotonic() + timeout
    while len(calls) < n and time.monotonic() < end:
        time.sleep(0.01)
    return len(calls) >= n


def test_hung_refresh_is_abandoned_after_the_timeout_and_a_new_one_starts(monkeypatch, clock):
    release, calls = _hung_second_resolver(monkeypatch, ["http://old:1", "http://hung:9", "http://new:2"])
    try:
        assert proxy_mod._cached_pac_proxy() == "http://old:1"
        clock.now += 901
        assert proxy_mod._cached_pac_proxy() == "http://old:1"  # stale served at once, refresh #1 hangs
        assert _wait_calls(calls, 2)
        clock.now += proxy_mod.PAC_REFRESH_TIMEOUT_S - 1  # still inside the deadline: never a second concurrent refresh
        assert proxy_mod._cached_pac_proxy() == "http://old:1"
        time.sleep(0.2)
        assert len(calls) == 2
        clock.now += 2  # past the deadline: the hung refresh is abandoned
        assert proxy_mod._cached_pac_proxy() == "http://old:1"  # still never blocks
        assert _wait_calls(calls, 3), "a refresh that never finishes must not block new refreshes forever"
    finally:
        release.set()
        _join_refresh()


def test_late_answer_of_an_abandoned_refresh_is_discarded(monkeypatch, clock):
    gates = [threading.Event(), threading.Event()]
    calls = []

    def fake():
        calls.append(1)
        n = len(calls)
        if n == 1:
            return "http://old:1"
        gates[n - 2].wait(10)
        return "http://hung:9" if n == 2 else "http://new:2"

    monkeypatch.setattr(proxy_mod, "_resolve_pac_proxy", fake)
    try:
        proxy_mod._cached_pac_proxy()
        clock.now += 901
        proxy_mod._cached_pac_proxy()
        assert _wait_calls(calls, 2)
        clock.now += proxy_mod.PAC_REFRESH_TIMEOUT_S + 1
        proxy_mod._cached_pac_proxy()
        assert _wait_calls(calls, 3)
        gates[1].set()  # refresh #2 (the live one) answers
        end = time.monotonic() + 5
        while proxy_mod._PAC.value != "http://new:2" and time.monotonic() < end:
            time.sleep(0.01)
        assert proxy_mod._PAC.value == "http://new:2"
        gates[0].set()  # the abandoned refresh finally answers: it must not overwrite, nor clear `refreshing`
        time.sleep(0.2)
        assert proxy_mod._PAC.value == "http://new:2"
    finally:
        for g in gates:
            g.set()
        _join_refresh()


def test_invalidate_works_again_once_a_hung_refresh_is_abandoned(monkeypatch, clock):
    release, calls = _hung_second_resolver(monkeypatch, ["http://old:1", "http://hung:9"])
    try:
        proxy_mod._cached_pac_proxy()
        clock.now += 901
        proxy_mod._cached_pac_proxy()
        assert _wait_calls(calls, 2)
        assert proxy_mod.invalidate_pac_cache() is False  # a live refresh: no-op, as before
        clock.now += proxy_mod.PAC_REFRESH_TIMEOUT_S + 1
        assert proxy_mod.invalidate_pac_cache() is True  # the hung one no longer pins the cache
    finally:
        release.set()
        _join_refresh()


def test_hung_refreshes_are_bounded(monkeypatch, clock):
    release, calls = _hung_second_resolver(monkeypatch, ["http://old:1", "http://x:1"])
    try:
        proxy_mod._cached_pac_proxy()
        clock.now += 901
        for _ in range(proxy_mod.PAC_MAX_ABANDONED_REFRESHES + 3):
            proxy_mod._cached_pac_proxy()
            time.sleep(0.05)
            clock.now += proxy_mod.PAC_REFRESH_TIMEOUT_S + 1
        time.sleep(0.2)
        # one initial + at most (abandoned cap + the one still counted live) hung refresh threads, never one per call
        assert len(calls) <= 1 + proxy_mod.PAC_MAX_ABANDONED_REFRESHES + 1
        assert proxy_mod._cached_pac_proxy() == "http://old:1"  # the stale value keeps serving
    finally:
        release.set()
        _join_refresh()


# ---- the PAC failure warning follows the one-line error standard (review R7) ----

def test_pac_failure_warning_is_one_line_with_cause_and_fix(monkeypatch, clock, caplog):
    def boom():
        raise TimeoutError("wpad dns")

    monkeypatch.setattr(proxy_mod, "_resolve_pac_proxy", boom)
    with caplog.at_level(logging.WARNING, logger="shared.proxy"):
        proxy_mod._cached_pac_proxy()
    recs = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(recs) == 1
    msg = recs[0].getMessage()
    assert "\n" not in msg
    assert msg.startswith("PAC lookup failed: TimeoutError. Fix: "), msg
    assert "wpad dns" not in msg  # the cause is the exception type; the detail stays in exc_info on the disk log
    assert getattr(recs[0], "ui_dedup_s", None) == 900
