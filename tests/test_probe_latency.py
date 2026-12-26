"""G1: a health-probe row's latency_ms is the real request time, prefetched or direct (never 0 ms)."""
from __future__ import annotations

import asyncio

from shared.platform import health_probes as hp
from tests.test_health_probes import (SIX, _Client, _dro, _graph_env, fb, net, specs)  # noqa: F401 (fixtures)

SLEEP_S = 0.06
FLOOR_MS = 50


class _SlowClient(_Client):
    async def get(self, url, headers=None):
        await asyncio.sleep(SLEEP_S)
        return await super().get(url, headers=headers)

    async def post(self, url, headers=None, json=None):
        await asyncio.sleep(SLEEP_S)
        return await super().post(url, headers=headers, json=json)


async def test_prefetched_graph_read_reports_real_latency(fb, net, monkeypatch):  # noqa: F811
    by_key, calls, _ = net
    monkeypatch.setattr(hp, "make_client", lambda cfg: _SlowClient(by_key, calls))
    rows = await _dro(_graph_env("GRAPH_RO"))
    graph = [r for r in rows if r.product == "graph"]
    assert graph and all(r.latency_ms >= FLOOR_MS for r in graph), [(r.product, r.latency_ms) for r in rows]


async def test_direct_defender_read_reports_real_latency(fb, net, monkeypatch):  # noqa: F811
    by_key, calls, _ = net
    monkeypatch.setattr(hp, "make_client", lambda cfg: _SlowClient(by_key, calls))
    rows = await _dro(_graph_env("GRAPH_RO"), products=("defender",))
    assert rows and all(r.latency_ms >= FLOOR_MS for r in rows), [(r.product, r.latency_ms) for r in rows]


class _FailingClient(_Client):
    def __init__(self, by_key, calls, exc):
        super().__init__(by_key, calls)
        self.exc = exc

    async def get(self, url, headers=None):
        await asyncio.sleep(0.2)
        raise self.exc


class _HangingClient(_Client):
    async def get(self, url, headers=None):
        await asyncio.sleep(30)


async def test_prefetched_graph_read_that_fails_reports_real_latency(fb, net, monkeypatch):  # noqa: F811
    import httpx
    by_key, calls, _ = net
    monkeypatch.setattr(hp, "make_client", lambda cfg: _FailingClient(by_key, calls, httpx.ConnectError("x")))
    rows = await _dro(_graph_env("GRAPH_RO"))
    assert rows and all(r.status == "transient" and r.latency_ms >= 180 for r in rows), [(r.product, r.status, r.latency_ms) for r in rows]


async def test_direct_failing_read_reports_real_latency(fb, net, monkeypatch):  # noqa: F811
    by_key, calls, _ = net
    monkeypatch.setattr(hp, "make_client", lambda cfg: _FailingClient(by_key, calls, OSError("x")))
    rows = await _dro(_graph_env("GRAPH_RO"), products=("defender",))
    assert rows and all(r.latency_ms >= 180 for r in rows), [(r.product, r.latency_ms) for r in rows]


async def test_prefetched_graph_read_that_times_out_reports_real_latency(fb, net, monkeypatch):  # noqa: F811
    by_key, calls, _ = net
    monkeypatch.setattr(hp, "PROBE_TIMEOUT_S", 0.3)
    monkeypatch.setattr(hp, "make_client", lambda cfg: _HangingClient(by_key, calls))
    rows = await _dro(_graph_env("GRAPH_RO"))
    graph = [r for r in rows if r.product == "graph"]
    assert graph and all("no answer within" in r.detail and r.latency_ms >= 250 for r in graph), [(r.product, r.detail, r.latency_ms) for r in rows]
