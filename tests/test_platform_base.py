from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from shared.config import AppConfig
from shared.platform.base import PlatformClient


class _FakeClient(PlatformClient):
    _base = "https://example.test"

    async def _token(self) -> str:
        return "fake-token"


class TestPlatformClientGetPostPatch:
    async def test_get_calls_retry_send_with_bearer_and_joined_url(self):
        cfg = AppConfig()
        client = _FakeClient(cfg)
        client._client = MagicMock()  # substitute the real httpx.AsyncClient
        with patch("shared.platform.base.retry_send", new=AsyncMock()) as mock_retry:
            mock_retry.return_value = MagicMock(status_code=200)
            resp = await client.get("/foo", params={"a": 1})
            mock_retry.assert_awaited_once()
            args, kwargs = mock_retry.call_args
            assert args[1] == "get"
            assert args[2] == "https://example.test/foo"
            assert kwargs["headers"]["Authorization"] == "Bearer fake-token"
            assert kwargs["params"] == {"a": 1}
            assert resp.status_code == 200

    async def test_post_sends_json_body(self):
        cfg = AppConfig()
        client = _FakeClient(cfg)
        client._client = MagicMock()
        with patch("shared.platform.base.retry_send", new=AsyncMock()) as mock_retry:
            mock_retry.return_value = MagicMock(status_code=201)
            await client.post("/bar", json={"x": 1})
            _, kwargs = mock_retry.call_args
            assert kwargs["json"] == {"x": 1}

    async def test_patch_sends_json_body(self):
        cfg = AppConfig()
        client = _FakeClient(cfg)
        client._client = MagicMock()
        with patch("shared.platform.base.retry_send", new=AsyncMock()) as mock_retry:
            mock_retry.return_value = MagicMock(status_code=200)
            await client.patch("/baz", json={"y": 2})
            _, kwargs = mock_retry.call_args
            assert kwargs["json"] == {"y": 2}


class TestPlatformClientContextManager:
    async def test_aenter_returns_self_and_builds_httpx_client(self):
        cfg = AppConfig()
        with patch("shared.platform.base.make_client") as mock_make:
            mock_client = MagicMock()
            mock_client.aclose = AsyncMock()
            mock_make.return_value = mock_client
            async with _FakeClient(cfg) as client:
                assert isinstance(client, _FakeClient)
                mock_make.assert_called_once_with(cfg)
            mock_client.aclose.assert_awaited_once()
            assert client._client is None


class TestPlatformClientIsAbstract:
    def test_cannot_instantiate_without_token_method(self):
        cfg = AppConfig()
        with pytest.raises(TypeError):
            PlatformClient(cfg)  # abstract _token not implemented


# New tests for lazy HTTP client opening and idempotent aclose
import httpx


class _P(PlatformClient):
    _base = "https://api.example"

    async def _token(self) -> str:
        return "t"


@pytest.mark.asyncio
async def test_get_without_async_with_opens_lazily(monkeypatch):
    calls = []

    def handler(req):
        calls.append(str(req.url))
        return httpx.Response(200, json={})

    monkeypatch.setattr("shared.platform.base.make_client",
                        lambda cfg: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    p = _P(AppConfig())
    resp = await p.get("/x")
    assert resp.status_code == 200 and calls == ["https://api.example/x"]
    await p.aclose()
    await p.aclose()  # idempotent
    assert p._client is None


# ---------------------------------------------------------------------------
# AF-25: guarded base paginate
# ---------------------------------------------------------------------------
import httpx  # noqa: E402

from shared.pagination import PaginationError  # noqa: E402


def _paged_client(handler):
    client = _FakeClient(AppConfig())
    seen: list[httpx.Request] = []

    def _h(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    client._client = httpx.AsyncClient(transport=httpx.MockTransport(_h))
    return client, seen


class TestBasePaginateGuards:
    async def test_foreign_host_nextlink_raises_and_is_not_followed(self):
        def h(req):
            return httpx.Response(200, json={"value": [{"id": 1}], "@odata.nextLink": "https://evil.test/steal"})

        client, seen = _paged_client(h)
        with pytest.raises(PaginationError, match="origin"):
            await client.paginate("/items")
        assert [r.url.host for r in seen] == ["example.test"]
        await client.aclose()

    async def test_repeated_link_raises(self):
        def h(req):
            return httpx.Response(200, json={"value": [{"id": 1}], "@odata.nextLink": "https://example.test/items?p=2"})

        client, seen = _paged_client(h)
        with pytest.raises(PaginationError, match="repeats"):
            await client.paginate("/items")
        assert len(seen) == 2
        await client.aclose()

    async def test_max_pages_exhaustion_raises_not_truncates(self):
        def h(req):
            n = int(req.url.params.get("p", "1"))
            return httpx.Response(200, json={"value": [{"id": n}], "@odata.nextLink": f"https://example.test/items?p={n + 1}"})

        client, seen = _paged_client(h)
        with pytest.raises(PaginationError, match="max_pages=3"):
            await client.paginate("/items", max_pages=3)
        assert len(seen) == 3
        await client.aclose()

    async def test_three_pages_in_order_select_filter_only_on_first(self):
        def h(req):
            p = req.url.params.get("p")
            if p is None:
                return httpx.Response(200, json={"value": [{"id": 1}], "@odata.nextLink": "https://example.test/items?p=2"})
            if p == "2":
                return httpx.Response(200, json={"value": [{"id": 2}, {"id": 3}], "@odata.nextLink": "https://example.test/items?p=3"})
            return httpx.Response(200, json={"value": [{"id": 4}]})

        client, seen = _paged_client(h)
        rows = await client.paginate("/items", select="id", odata_filter="x eq 1")
        assert rows == [{"id": 1}, {"id": 2}, {"id": 3}, {"id": 4}]
        assert len(seen) == 3
        assert seen[0].url.params["$select"] == "id"
        assert seen[0].url.params["$filter"] == "x eq 1"
        for r in seen[1:]:
            assert "$select" not in r.url.params and "$filter" not in r.url.params
        assert all(r.headers["Authorization"] == "Bearer fake-token" for r in seen)
        await client.aclose()


class TestPlatformClientDelete:
    async def test_delete_goes_through_retry_send_with_bearer(self):
        client = _FakeClient(AppConfig())
        client._client = MagicMock()
        with patch("shared.platform.base.retry_send", new=AsyncMock()) as mock_retry:
            mock_retry.return_value = MagicMock(status_code=204)
            resp = await client.delete("/gone")
            mock_retry.assert_awaited_once()
            args, kwargs = mock_retry.call_args
            assert args[1] == "delete"
            assert args[2] == "https://example.test/gone"
            assert kwargs["headers"]["Authorization"] == "Bearer fake-token"
            assert resp.status_code == 204

    async def test_delete_forwards_params(self):
        client = _FakeClient(AppConfig())
        client._client = MagicMock()
        with patch("shared.platform.base.retry_send", new=AsyncMock()) as mock_retry:
            mock_retry.return_value = MagicMock(status_code=204)
            await client.delete("/gone", params={"a": 1})
            assert mock_retry.call_args.kwargs["params"] == {"a": 1}

    async def test_delete_without_params_sends_none(self):
        client = _FakeClient(AppConfig())
        client._client = MagicMock()
        with patch("shared.platform.base.retry_send", new=AsyncMock()) as mock_retry:
            mock_retry.return_value = MagicMock(status_code=204)
            await client.delete("/gone")
            assert mock_retry.call_args.kwargs["params"] is None
