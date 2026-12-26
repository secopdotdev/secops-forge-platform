"""Analyst-visible hunt behavior on async AddonContext clients."""
import httpx
import pytest

from shared.addons.context import AddonContext
from shared.hunt.context import HuntContext
from shared.hunt.hunts import HUNTS, hunt_alerts_rollup, hunt_host, hunt_identity


class _Graph:
    def __init__(self, rows=None, fail_tables=(), status=400):
        self.rows = rows if rows is not None else []
        self.fail = set(fail_tables)
        self.status = status
        self.queries = []

    async def run_hunting_query(self, query, *, timespan):
        self.queries.append(query)
        table = query.split("\n", 1)[0]
        if table in self.fail:
            request = httpx.Request("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery")
            response = httpx.Response(
                self.status, request=request, json={"error": {"message": "bad table"}}
            )
            raise httpx.HTTPStatusError("bad table", request=request, response=response)
        return self.rows


def test_registry_has_seven_hunts_in_order():
    assert [hunt._hunt_name for hunt in HUNTS] == [
        "Identity / UPN", "Host", "URL / Domain", "IP Address", "File Hash",
        "Alerts Rollup", "Lateral Movement",
    ]


@pytest.mark.asyncio
async def test_identity_skipped_without_upn_makes_no_calls(capsys):
    graph = _Graph()
    out = await hunt_identity(AddonContext(graph=graph, hunt_ctx=HuntContext.from_globals()))
    assert out.empty and graph.queries == [] and "[SKIP]" in capsys.readouterr().out


@pytest.mark.asyncio
async def test_host_hunt_tags_defender_frames_in_source_order_and_stores_result(capsys):
    results = {}
    actx = AddonContext(
        graph=_Graph([{"DeviceName": "ws-1"}]),
        hunt_ctx=HuntContext.from_globals(hostname="ws-1"),
    )
    out = await hunt_host(actx, results=results)
    assert out["Platform"].tolist() == ["Defender"] * 5
    assert out["HuntSource"].tolist() == [
        "DeviceInfo", "DeviceProcessEvents", "DeviceNetworkEvents",
        "DeviceLogonEvents", "DeviceFileEvents",
    ]
    assert results["Host"] is out
    assert "[OK]   Host: 5 row(s)" in capsys.readouterr().out


@pytest.mark.asyncio
async def test_host_hunt_http_400_skips_only_failed_source(capsys):
    actx = AddonContext(
        graph=_Graph([{"DeviceName": "ws-1"}], fail_tables={"DeviceFileEvents"}),
        hunt_ctx=HuntContext.from_globals(hostname="ws-1"),
    )
    out = await hunt_host(actx)
    printed = capsys.readouterr().out
    assert "[SKIP] DeviceFileEvents" in printed and "[ERROR]" not in printed
    assert out["HuntSource"].tolist() == [
        "DeviceInfo", "DeviceProcessEvents", "DeviceNetworkEvents", "DeviceLogonEvents",
    ]


@pytest.mark.asyncio
async def test_host_hunt_http_500_reports_error_and_returns_empty(capsys):
    actx = AddonContext(
        graph=_Graph([{"DeviceName": "ws-1"}], fail_tables={"DeviceFileEvents"}, status=500),
        hunt_ctx=HuntContext.from_globals(hostname="ws-1"),
    )
    out = await hunt_host(actx)
    assert out.empty and "[ERROR] Host" in capsys.readouterr().out


@pytest.mark.asyncio
async def test_alerts_rollup_stores_result():
    results = {}
    actx = AddonContext(
        graph=_Graph([{"DeviceName": "ws-1"}]),
        hunt_ctx=HuntContext.from_globals(hostname="ws-1"),
    )
    out = await hunt_alerts_rollup(actx, results=results)
    assert results["Alerts Rollup"] is out
    assert out["Platform"].tolist() == ["Defender"]
