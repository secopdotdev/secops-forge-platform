"""Smart-search behavior and golden queries on async AddonContext clients."""
import pandas as pd
import pytest

from shared.addons.context import AddonContext
from shared.hunt.context import HuntContext
from shared.hunt.smart import resolve_primary_host_for_upn, smart_search


WINDOW = "Timestamp between (datetime(2026-09-01T00:00:00Z) .. datetime(2026-09-02T00:00:00Z))"
TIMESPAN = "2026-09-01T00:00:00Z/2026-09-02T00:00:00Z"


def _ctx(**pivots):
    return HuntContext.from_globals(
        window_start="2026-09-01", window_end="2026-09-02", **pivots
    )


class _Graph:
    def __init__(self, host="WS-9.corp", *, empty_tables=(), fail_tables=()):
        self.host = host
        self.empty_tables = set(empty_tables)
        self.fail_tables = set(fail_tables)
        self.calls = []

    async def run_hunting_query(self, query, *, timespan):
        self.calls.append((query, timespan))
        table = query.split("\n", 1)[0]
        if table in self.fail_tables:
            raise RuntimeError(f"{table} unavailable")
        if table in self.empty_tables:
            return []
        if "summarize n=count() by DeviceName" in query:
            return [{"DeviceName": self.host, "n": 3}]
        return [{"EventId": table}]


@pytest.mark.asyncio
async def test_primary_host_uses_graph_rows_and_hostname_normalization():
    graph = _Graph()
    actx = AddonContext(graph=graph, hunt_ctx=_ctx(upn="a@x.com"))
    assert await resolve_primary_host_for_upn(actx, "a@x.com") == "ws-9.corp"
    assert graph.calls == [(
        "DeviceLogonEvents\n"
        f"| where {WINDOW}\n"
        '| where AccountUpn =~ "a@x.com"\n'
        "| summarize n=count() by DeviceName\n"
        "| top 1 by n desc",
        TIMESPAN,
    )]


@pytest.mark.asyncio
async def test_enriched_queries_keep_golden_kql_fql_order_and_merge(monkeypatch):
    from shared.hunt import smart as smart_module

    graph = _Graph()
    fqls = []

    async def alerts(_actx, fql):
        fqls.append(fql)
        return pd.DataFrame([{"id": "a1"}])

    monkeypatch.setattr(smart_module, "falcon_alerts_df", alerts, raising=False)
    prior = pd.DataFrame([{"id": "prior"}])
    results = {"Prior": prior}
    actx = AddonContext(graph=graph, falcon=object(), hunt_ctx=_ctx(upn="a@x.com"), env={"HUNT_ROW_LIMIT": "25"})
    found = await smart_search(actx, results=results)

    expected = [
        ("DeviceLogonEvents\n"
         f"| where {WINDOW}\n"
         '| where AccountUpn =~ "a@x.com"\n'
         "| summarize n=count() by DeviceName\n"
         "| top 1 by n desc"),
        ("DeviceProcessEvents\n"
         f"| where {WINDOW}\n"
         '| where DeviceName =~ "ws-9.corp" or AccountUpn =~ "a@x.com"\n'
         "| limit 25\n"
         '| extend Platform="Defender", HuntSource="DeviceProcessEvents"'),
        ("DeviceNetworkEvents\n"
         f"| where {WINDOW}\n"
         '| where DeviceName =~ "ws-9.corp"\n'
         "| limit 25\n"
         '| extend Platform="Defender", HuntSource="DeviceNetworkEvents"'),
        ("DeviceLogonEvents\n"
         f"| where {WINDOW}\n"
         '| where DeviceName =~ "ws-9.corp" or AccountUpn =~ "a@x.com"\n'
         "| limit 25\n"
         '| extend Platform="Defender", HuntSource="DeviceLogonEvents"'),
        ("DeviceFileEvents\n"
         f"| where {WINDOW}\n"
         '| where DeviceName =~ "ws-9.corp"\n'
         "| limit 25\n"
         '| extend Platform="Defender", HuntSource="DeviceFileEvents"'),
    ]
    assert graph.calls == [(query, TIMESPAN) for query in expected]
    assert fqls == [
        "device.hostname:'ws-9.corp'+created_timestamp:>'2026-09-01T00:00:00Z'"
        "+created_timestamp:<'2026-09-02T00:00:00Z'"
    ]
    assert list(found) == [
        "smart:defender:processes", "smart:defender:network",
        "smart:defender:logons", "smart:defender:files", "smart:crowdstrike:alerts",
    ]
    assert results["Prior"] is prior
    assert all(results[key] is frame for key, frame in found.items())
    assert found["smart:crowdstrike:alerts"]["Platform"].tolist() == ["CrowdStrike"]
    assert found["smart:crowdstrike:alerts"]["HuntSource"].tolist() == ["Alerts"]


@pytest.mark.asyncio
async def test_unresolved_host_runs_only_upn_fallback_queries():
    graph = _Graph(empty_tables={"DeviceLogonEvents", "IdentityLogonEvents"})
    actx = AddonContext(graph=graph, hunt_ctx=_ctx(upn="a@x.com"))
    assert await smart_search(actx, results={}) == {}
    assert [q.split("\n", 1)[0] for q, _ in graph.calls] == [
        "DeviceLogonEvents", "DeviceLogonEvents", "IdentityLogonEvents"
    ]
    assert all(timespan == TIMESPAN for _, timespan in graph.calls)


@pytest.mark.asyncio
async def test_offline_and_multi_pivot_make_no_calls_and_preserve_results(capsys):
    prior = object()
    results = {"Prior": prior}
    assert await smart_search(AddonContext(hunt_ctx=_ctx(upn="a@x.com")), results=results) == {}
    graph = _Graph()
    assert await smart_search(
        AddonContext(graph=graph, hunt_ctx=_ctx(upn="a@x.com", hostname="ws-1")),
        results=results,
    ) == {}
    assert graph.calls == [] and results == {"Prior": prior}
    assert "Multi-pivot" in capsys.readouterr().out


@pytest.mark.asyncio
async def test_stage3_sanitizes_graph_supplied_host_and_upn():
    graph = _Graph(host='ws";drop')
    await smart_search(AddonContext(graph=graph, hunt_ctx=_ctx(upn='evil"upn')), results={})
    stage3 = "\n".join(query for query, _ in graph.calls[1:])
    assert "wsdrop" in stage3 and "evilupn" in stage3
    assert 'ws";drop' not in stage3 and 'evil"upn' not in stage3


@pytest.mark.asyncio
async def test_failed_graph_source_does_not_discard_other_results(caplog):
    graph = _Graph(fail_tables={"DeviceNetworkEvents"})
    results = {}
    found = await smart_search(AddonContext(graph=graph, hunt_ctx=_ctx(upn="a@x.com")), results=results)
    assert list(found) == ["smart:defender:processes", "smart:defender:logons", "smart:defender:files"]
    assert set(results) == set(found)
    assert "smart:defender:network failed" in caplog.text
