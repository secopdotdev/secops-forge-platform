from datetime import datetime, timedelta, timezone

import httpx
import pandas as pd
import pytest

from shared.addons.context import AddonContext
from shared.config import AppConfig
from shared.hunt.context import HuntContext
from shared.hunt.engine import falcon_alerts_df, falcon_devices_df, hunt, hunt_row_limit, run_kql


class _Graph:
    def __init__(self, rows=None, status=200):
        self.rows = rows if rows is not None else [{"DeviceName": "ws-1"}]
        self.status = status
        self.queries = []
        self.timespans = []

    async def run_hunting_query(self, kql, timespan="P30D"):
        self.queries.append(kql)
        self.timespans.append(timespan)
        if self.status != 200:
            request = httpx.Request("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery")
            response = httpx.Response(
                self.status,
                request=request,
                json={"error": {"message": "Query failed: bad column"}},
            )
            raise httpx.HTTPStatusError("bad", request=request, response=response)
        return self.rows


class _DefenderTrap:
    async def run_hunting_query(self, kql):
        raise AssertionError("Hunt engine contacted the Defender endpoint")

    async def run_advanced_hunting(self, kql):
        raise AssertionError("Hunt engine contacted the Defender endpoint")


class _Sentinel:
    def __init__(self):
        self.calls = []

    async def run_kql(self, kql, timespan="PT24H"):
        self.calls.append((kql, timespan))
        return [{"TimeGenerated": "2026-01-01", "Computer": "ws-1"}]


@pytest.mark.asyncio
async def test_defender_label_reads_graph_rows_without_calling_defender():
    graph = _Graph()
    platform, source, frame = await run_kql(
        AddonContext(
            graph=graph, defender=_DefenderTrap(), hunt_ctx=HuntContext.from_globals()
        ), "Defender", "Q", "DeviceInfo"
    )
    assert (platform, source, frame.to_dict("records")) == (
        "Defender", "DeviceInfo", [{"DeviceName": "ws-1"}]
    )
    assert graph.queries == ["Q"]


@pytest.mark.asyncio
async def test_graph_hunt_uses_explicit_older_window_instead_of_30_day_default():
    graph = _Graph()
    ctx = HuntContext.from_globals(
        window_start="2025-01-01T01:02:03Z", window_end="2025-02-15T04:05:06Z"
    )
    await run_kql(AddonContext(graph=graph, hunt_ctx=ctx), "Defender", "Q", "DeviceInfo")
    assert graph.timespans == ["2025-01-01T01:02:03Z/2025-02-15T04:05:06Z"]


@pytest.mark.asyncio
async def test_graph_hunt_normalizes_offset_window_to_utc():
    graph = _Graph()
    chicago = timezone(timedelta(hours=-6))
    ctx = HuntContext(
        window_start=datetime(2025, 1, 1, 18, 0, tzinfo=chicago),
        window_end=datetime(2025, 1, 2, 18, 0, tzinfo=chicago),
    )
    await run_kql(AddonContext(graph=graph, hunt_ctx=ctx), "Defender", "Q", "DeviceInfo")
    assert graph.timespans == ["2025-01-02T00:00:00Z/2025-01-03T00:00:00Z"]


@pytest.mark.asyncio
async def test_graph_hunt_without_window_does_not_fall_back_to_30_days():
    graph = _Graph()
    with pytest.raises(ValueError, match="hunt window"):
        await run_kql(AddonContext(graph=graph), "Defender", "Q", "DeviceInfo")
    assert graph.queries == []


@pytest.mark.asyncio
async def test_graph_hunt_rejects_naive_window_instead_of_using_local_timezone():
    graph = _Graph()
    ctx = HuntContext(
        window_start=datetime(2025, 1, 1),
        window_end=datetime(2025, 2, 15),
    )
    with pytest.raises(ValueError, match="timezone-aware"):
        await run_kql(AddonContext(graph=graph, hunt_ctx=ctx), "Defender", "Q", "DeviceInfo")
    assert graph.queries == []


@pytest.mark.asyncio
async def test_defender_label_with_only_defender_client_has_no_hunting_client():
    assert await run_kql(AddonContext(defender=_DefenderTrap()), "Defender", "Q", "T") is None


@pytest.mark.asyncio
async def test_graph_http_400_skips_source(capsys):
    assert await run_kql(
        AddonContext(graph=_Graph(status=400), hunt_ctx=HuntContext.from_globals()),
        "Defender", "Q", "T",
    ) is None
    assert "[SKIP] T: Query failed: bad column" in capsys.readouterr().out


@pytest.mark.asyncio
async def test_graph_http_500_propagates():
    with pytest.raises(httpx.HTTPStatusError):
        await run_kql(
            AddonContext(graph=_Graph(status=500), hunt_ctx=HuntContext.from_globals()),
            "Defender", "Q", "T",
        )


@pytest.mark.asyncio
async def test_sentinel_query_omits_additional_timespan():
    sentinel = _Sentinel()
    platform, _, frame = await run_kql(
        AddonContext(sentinel=sentinel), "Sentinel", "Q", "SecurityEvent"
    )
    assert sentinel.calls == [("Q", None)]
    assert platform == "Sentinel" and frame.to_dict("records") == [
        {"TimeGenerated": "2026-01-01", "Computer": "ws-1"}
    ]


@pytest.mark.asyncio
async def test_missing_sentinel_client_returns_none():
    assert await run_kql(AddonContext(), "Sentinel", "Q", "T") is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "query", "detail", "id_field"),
    [
        (falcon_alerts_df, "query_alerts_v2", "get_alerts_v2", "composite_ids"),
        (falcon_devices_df, "query_devices_by_filter", "get_device_details_v2", "ids"),
    ],
)
async def test_falcon_details_are_batched_at_100(method, query, detail, id_field):
    calls = []

    class Falcon:
        async def call(self, service, name, **kwargs):
            calls.append((name, kwargs))
            if name == query:
                return [f"id{i}" for i in range(150)]
            return [{"id": value} for value in kwargs[id_field]]

    frame = await method(AddonContext(falcon=Falcon(), env={"HUNT_ROW_LIMIT": "150"}), "f")
    assert len(frame) == 150
    assert [name for name, _ in calls] == [query, detail, detail]
    assert calls[0][1] == {"filter": "f", "limit": 150}
    assert len(calls[1][1][id_field]) == 100
    assert len(calls[2][1][id_field]) == 50


def test_row_limit_precedence():
    assert hunt_row_limit(AddonContext(env={"HUNT_ROW_LIMIT": "7"}, cfg=AppConfig())) == 7
    assert hunt_row_limit(AddonContext(cfg=AppConfig())) == AppConfig().hunt.row_limit
    assert hunt_row_limit(AddonContext()) == 200


@pytest.mark.asyncio
async def test_decorator_skip_success_and_error(capsys):
    @hunt("Demo", primary="upn")
    async def demo(actx):
        if actx.hunt_ctx.upn == "boom@x":
            raise RuntimeError("kaput")
        return pd.DataFrame({"a": [1]})

    results = {}
    output = await demo(AddonContext(hunt_ctx=HuntContext.from_globals()), results=results)
    assert output.empty and "[SKIP] Demo" in capsys.readouterr().out
    assert results["Demo"].empty

    output = await demo(
        AddonContext(hunt_ctx=HuntContext.from_globals(upn="a@x")), results=results
    )
    assert output.to_dict("records") == [{"a": 1}]
    assert "[OK]   Demo: 1 row(s)" in capsys.readouterr().out

    output = await demo(AddonContext(hunt_ctx=HuntContext.from_globals(upn="boom@x")))
    assert output.empty and "[ERROR] Demo: kaput" in capsys.readouterr().out
    assert demo._hunt_name == "Demo" and demo._hunt_primary == "upn"


@pytest.mark.asyncio
async def test_decorator_addon_mode_reports_then_propagates_error(capsys):
    @hunt("Demo", primary="upn")
    async def demo(actx):
        raise RuntimeError("query refused")

    results = {}
    with pytest.raises(RuntimeError, match="query refused"):
        await demo(
            AddonContext(hunt_ctx=HuntContext.from_globals(upn="a@x")),
            results=results, raise_errors=True,
        )
    assert results["Demo"].empty
    assert "[ERROR] Demo: query refused" in capsys.readouterr().out


class _Sentinel400:
    async def run_kql(self, kql, timespan=None):
        request = httpx.Request("POST", "https://api.loganalytics.io/v1/query")
        response = httpx.Response(400, request=request, json={"error": {"message": "bad table"}})
        raise httpx.HTTPStatusError("bad", request=request, response=response)


def _two_source_hunt():
    @hunt("Two", primary="upn")
    async def two(actx):
        frames = []
        for platform, source in (("Defender", "G1"), ("Sentinel", "S1")):
            f = await run_kql(actx, platform, "T | limit 1", source)
            if f:
                frames.append(f)
        from shared.hunt.results import tag_and_concat
        return tag_and_concat(frames)

    return two


@pytest.mark.asyncio
async def test_addon_mode_raises_when_every_attempted_source_skipped_on_400(capsys):
    from shared.addons.dispatch import AddonExecutionError

    actx = AddonContext(graph=_Graph(status=400), sentinel=_Sentinel400(),
                        hunt_ctx=HuntContext.from_globals(upn="a@x"))
    with pytest.raises(AddonExecutionError) as err:
        await _two_source_hunt()(actx, raise_errors=True)
    msg = str(err.value)
    assert "G1" in msg and "S1" in msg and "Query failed: bad column" in msg and "bad table" in msg


@pytest.mark.asyncio
async def test_addon_mode_mixed_400_and_success_returns_success_rows(capsys):
    actx = AddonContext(graph=_Graph(), sentinel=_Sentinel400(),
                        hunt_ctx=HuntContext.from_globals(upn="a@x"))
    out = await _two_source_hunt()(actx, raise_errors=True)
    assert len(out) == 1
    assert "[SKIP] S1: bad table" in capsys.readouterr().out


@pytest.mark.asyncio
async def test_notebook_mode_all_400_still_skips_and_continues(capsys):
    actx = AddonContext(graph=_Graph(status=400), sentinel=_Sentinel400(),
                        hunt_ctx=HuntContext.from_globals(upn="a@x"))
    out = await _two_source_hunt()(actx)
    assert out.empty
    printed = capsys.readouterr().out
    assert "[SKIP] G1" in printed and "[SKIP] S1" in printed
