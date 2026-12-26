"""Hunt queries use a 120 s read timeout; other calls on the same client keep cfg's."""
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from shared.addons.context import AddonContext
from shared.config import AppConfig
from shared.hunt.context import HuntContext
from shared.hunt.engine import run_kql
from shared.platform.graph import GraphClient
from shared.platform.sentinel import SentinelClient


def _recording_client(seen):
    def handler(request):
        seen.append(request.extensions["timeout"]["read"])
        return httpx.Response(200, json={"results": [], "tables": []})

    return httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        timeout=httpx.Timeout(float(AppConfig().http.read_timeout_seconds)),
    )


def _ctx(graph=None, sentinel=None):
    return AddonContext(graph=graph, sentinel=sentinel,
                        hunt_ctx=HuntContext.from_globals(upn="a@x"))


@pytest.mark.asyncio
async def test_graph_hunting_query_uses_120s_read_timeout_other_calls_keep_cfg():
    seen = []
    g = GraphClient(AppConfig())
    g._client = _recording_client(seen)
    with patch.object(g, "_token", new=AsyncMock(return_value="t")):
        await run_kql(_ctx(graph=g), "Defender", "T | limit 1", "T")
        await g.get("/security/alerts_v2")
    assert seen == [120.0, float(AppConfig().http.read_timeout_seconds)]


@pytest.mark.asyncio
async def test_sentinel_hunting_query_uses_120s_read_timeout_direct_call_keeps_cfg():
    seen = []
    s = SentinelClient(AppConfig())
    s._workspace_id = "ws"
    s._client = _recording_client(seen)
    with patch.object(s, "_token", new=AsyncMock(return_value="t")):
        await run_kql(_ctx(sentinel=s), "Sentinel", "T | limit 1", "T")
        await s.run_kql("T | limit 1")
    assert seen == [120.0, float(AppConfig().http.read_timeout_seconds)]
