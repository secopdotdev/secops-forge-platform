from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from shared.pagination import PaginationError, paginate_graph, paginate_arm


def _resp(body: dict) -> MagicMock:
    r = MagicMock()
    r.raise_for_status = MagicMock()
    r.json = MagicMock(return_value=body)
    return r


class TestPaginateGraph:
    async def test_single_page_yields_all_items(self):
        client = MagicMock()
        client.get = AsyncMock(return_value=_resp({"value": [{"id": 1}, {"id": 2}]}))
        items = [i async for i in paginate_graph(client, "tok", "https://graph/x")]
        assert items == [{"id": 1}, {"id": 2}]
        client.get.assert_awaited_once()

    async def test_follows_odata_nextlink_across_two_pages(self):
        client = MagicMock()
        page1 = _resp({"value": [{"id": 1}], "@odata.nextLink": "https://graph/x?skip=1"})
        page2 = _resp({"value": [{"id": 2}]})
        client.get = AsyncMock(side_effect=[page1, page2])
        items = [i async for i in paginate_graph(client, "tok", "https://graph/x")]
        assert items == [{"id": 1}, {"id": 2}]
        assert client.get.await_count == 2
        # second call must hit the opaque nextLink URL verbatim, with no params
        _, kwargs = client.get.await_args_list[1]
        assert kwargs["params"] is None

    async def test_custom_result_key(self):
        client = MagicMock()
        client.get = AsyncMock(return_value=_resp({"items": [{"id": 9}]}))
        items = [i async for i in paginate_graph(client, "tok", "https://graph/x", result_key="items")]
        assert items == [{"id": 9}]


class TestPaginateArm:
    async def test_follows_bare_nextlink_key(self):
        client = MagicMock()
        page1 = _resp({"value": [{"id": "a"}], "nextLink": "https://mgmt/x?skip=1"})
        page2 = _resp({"value": [{"id": "b"}]})
        client.get = AsyncMock(side_effect=[page1, page2])
        items = [i async for i in paginate_arm(client, "tok", "https://mgmt/x")]
        assert items == [{"id": "a"}, {"id": "b"}]

    async def test_missing_nextlink_stops(self):
        client = MagicMock()
        client.get = AsyncMock(return_value=_resp({"value": [{"id": "z"}]}))
        items = [i async for i in paginate_arm(client, "tok", "https://mgmt/x")]
        assert items == [{"id": "z"}]
        assert client.get.await_count == 1


class TestPaginateFalcon:
    async def test_offset_style_two_pages(self):
        from shared.pagination import paginate_falcon

        calls = []

        def fake_query(**kwargs):
            calls.append(kwargs)
            offset = kwargs.get("offset", 0)
            if offset == 0:
                return {
                    "status_code": 200,
                    "body": {"resources": ["a", "b"], "meta": {"pagination": {"total": 3, "offset": 0, "limit": 2}}},
                }
            return {
                "status_code": 200,
                "body": {"resources": ["c"], "meta": {"pagination": {"total": 3, "offset": 2, "limit": 2}}},
            }

        ids = [
            i async for i in paginate_falcon(fake_query, style="offset", page_size=2)
        ]
        assert ids == ["a", "b", "c"]
        assert len(calls) == 2

    async def test_offset_style_empty_page_terminates(self):
        from shared.pagination import paginate_falcon

        calls = []

        def fake_query(**kwargs):
            calls.append(kwargs)
            offset = kwargs.get("offset", 0)
            if offset == 0:
                return {
                    "status_code": 200,
                    "body": {"resources": ["a", "b"], "meta": {"pagination": {"total": 5, "offset": 0, "limit": 2}}},
                }
            # Simulate FalconPy returning empty resources before reaching total
            return {
                "status_code": 200,
                "body": {"resources": [], "meta": {"pagination": {"total": 5, "offset": 2, "limit": 2}}},
            }

        ids = [
            i async for i in paginate_falcon(fake_query, style="offset", page_size=2)
        ]
        assert ids == ["a", "b"]
        assert len(calls) == 2  # Should not loop infinitely; terminates on empty page


# New tests for AF-04 pagination security and bounds
def _client(pages: dict[str, dict]) -> tuple[httpx.AsyncClient, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, json=pages[str(req.url).split("?")[0]])

    return httpx.AsyncClient(transport=httpx.MockTransport(handler)), seen


@pytest.mark.asyncio
async def test_graph_refuses_foreign_host_next_link():
    client, seen = _client({
        "https://graph.microsoft.com/v1.0/x": {"value": [1], "@odata.nextLink": "https://evil.example/steal"},
    })
    with pytest.raises(PaginationError, match="origin"):
        [i async for i in paginate_graph(client, "tok", "https://graph.microsoft.com/v1.0/x")]
    assert all(r.url.host == "graph.microsoft.com" for r in seen)  # token never sent off-origin


@pytest.mark.asyncio
async def test_graph_refuses_repeated_next_link():
    url = "https://graph.microsoft.com/v1.0/x"
    client, _ = _client({url: {"value": [1], "@odata.nextLink": url}})
    with pytest.raises(PaginationError, match="repeat"):
        [i async for i in paginate_graph(client, "tok", url)]


@pytest.mark.asyncio
async def test_arm_page_cap():
    base = "https://management.azure.com/p"
    pages = {f"{base}{n}": {"value": [n], "nextLink": f"{base}{n + 1}"} for n in range(10)}
    client, _ = _client(pages)
    with pytest.raises(PaginationError, match="max_pages"):
        [i async for i in paginate_arm(client, "tok", f"{base}0", max_pages=3)]


@pytest.mark.asyncio
async def test_graph_happy_path_same_origin_still_works():
    a, b = "https://graph.microsoft.com/v1.0/x", "https://graph.microsoft.com/v1.0/x2"
    client, _ = _client({a: {"value": [1], "@odata.nextLink": b}, b: {"value": [2]}})
    assert [i async for i in paginate_graph(client, "tok", a)] == [1, 2]


# ---------------------------------------------------------------------------
# AF-25: retry inside the shared paginators, next_link helper
# ---------------------------------------------------------------------------
from unittest.mock import patch  # noqa: E402

import shared.pagination as _pg  # noqa: E402


def _http_resp(status: int, body: dict | None = None, headers: dict | None = None) -> httpx.Response:
    return httpx.Response(
        status, json=body if body is not None else {}, headers=headers or {},
        request=httpx.Request("GET", "https://x.test/"),
    )


class TestPaginatorsRetry429:
    async def test_paginate_graph_retries_429_on_page_two(self):
        client = MagicMock()
        client.get = AsyncMock(side_effect=[
            _http_resp(200, {"value": [{"id": 1}], "@odata.nextLink": "https://graph/x?skip=1"}),
            _http_resp(429, headers={"Retry-After": "0"}),
            _http_resp(200, {"value": [{"id": 2}]}),
        ])
        with patch("shared.http.asyncio.sleep", new=AsyncMock()):
            items = [i async for i in paginate_graph(client, "tok", "https://graph/x")]
        assert items == [{"id": 1}, {"id": 2}]
        assert client.get.await_count == 3
        assert client.get.await_args_list[2].args[0] == "https://graph/x?skip=1"

    async def test_paginate_arm_retries_429_on_page_two(self):
        client = MagicMock()
        client.get = AsyncMock(side_effect=[
            _http_resp(200, {"value": [{"id": "a"}], "nextLink": "https://mgmt/x?skip=1"}),
            _http_resp(429, headers={"Retry-After": "0"}),
            _http_resp(200, {"value": [{"id": "b"}]}),
        ])
        with patch("shared.http.asyncio.sleep", new=AsyncMock()):
            items = [i async for i in paginate_arm(client, "tok", "https://mgmt/x")]
        assert items == [{"id": "a"}, {"id": "b"}]
        assert client.get.await_count == 3
        assert client.get.await_args_list[2].args[0] == "https://mgmt/x?skip=1"


class TestNextLink:
    def test_odata_own_link(self):
        assert _pg.next_link({"@odata.nextLink": "https://g/n"}) == "https://g/n"

    def test_odata_relation_link(self):
        body = {"@odata.nextLink": "https://g/own", "alerts@odata.nextLink": "https://g/alerts"}
        assert _pg.next_link(body, relation="alerts") == "https://g/alerts"

    def test_arm_link(self):
        body = {"nextLink": "https://m/n", "@odata.nextLink": "https://g/ignored"}
        assert _pg.next_link(body, arm=True) == "https://m/n"

    def test_absent_returns_none(self):
        assert _pg.next_link({"value": []}) is None
        assert _pg.next_link({"value": []}, arm=True) is None
