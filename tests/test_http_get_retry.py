"""A dropped connection retries an idempotent GET once, in the shared HTTP layer only.

Safety boundary: POST/PUT/PATCH/DELETE (and HEAD/OPTIONS) are never replayed, a GET with a
non-replayable (streamed) body is never replayed, there is exactly one retry, and only a
connection-level error triggers it (never a timeout, never an HTTP status).
"""
from __future__ import annotations

import importlib.util
import logging
import pathlib
import sys as _sys
from unittest.mock import MagicMock, patch

import httpx
import pytest

import shared.http
from shared.http import _RetryingAsyncClient, _RetryingClient

URL = "https://graph.microsoft.com/v1.0/x"


@pytest.fixture(autouse=True)
def _no_delay(monkeypatch):
    monkeypatch.setattr(shared.http, "_RETRY_DELAY_RANGE_S", (0.0, 0.0))


def _ok(req):
    return httpx.Response(200, json={"ok": True}, request=req)


# ── async client ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
async def test_non_idempotent_request_is_never_retried(method, monkeypatch):
    calls = []

    def handler(req):
        calls.append(req.method)
        raise httpx.ReadError("dropped", request=req)

    async with _RetryingAsyncClient(transport=httpx.MockTransport(handler)) as c:
        with pytest.raises(httpx.ReadError):
            await c.request(method, URL, json={"a": 1})
    assert calls == [method]


async def test_get_is_retried_once_after_read_error():
    calls = []

    def handler(req):
        calls.append(req.method)
        if len(calls) == 1:
            raise httpx.ReadError("dropped", request=req)
        return _ok(req)

    async with _RetryingAsyncClient(transport=httpx.MockTransport(handler)) as c:
        resp = await c.get(URL)
    assert resp.status_code == 200
    assert calls == ["GET", "GET"]


async def test_get_is_not_retried_twice():
    calls = []

    def handler(req):
        calls.append(req.method)
        raise httpx.ReadError("dropped", request=req)

    async with _RetryingAsyncClient(transport=httpx.MockTransport(handler)) as c:
        with pytest.raises(httpx.ReadError):
            await c.get(URL)
    assert calls == ["GET", "GET"]


@pytest.mark.parametrize("method", ["HEAD", "OPTIONS"])
async def test_head_and_options_are_not_retried(method):
    calls = []

    def handler(req):
        calls.append(req.method)
        raise httpx.ReadError("dropped", request=req)

    async with _RetryingAsyncClient(transport=httpx.MockTransport(handler)) as c:
        with pytest.raises(httpx.ReadError):
            await c.request(method, URL)
    assert calls == [method]


async def test_remote_protocol_error_is_retried_for_get():
    calls = []

    def handler(req):
        calls.append(req.method)
        if len(calls) == 1:
            raise httpx.RemoteProtocolError("server disconnected", request=req)
        return _ok(req)

    async with _RetryingAsyncClient(transport=httpx.MockTransport(handler)) as c:
        resp = await c.get(URL)
    assert resp.status_code == 200
    assert len(calls) == 2


async def test_timeout_is_not_retried():
    calls = []

    def handler(req):
        calls.append(req.method)
        raise httpx.ReadTimeout("slow", request=req)

    async with _RetryingAsyncClient(transport=httpx.MockTransport(handler)) as c:
        with pytest.raises(httpx.ReadTimeout):
            await c.get(URL)
    assert calls == ["GET"]


async def test_connect_error_is_not_retried_and_invalidates_pac_cache():
    calls = []

    def handler(req):
        calls.append(req.method)
        raise httpx.ConnectError("no route", request=req)

    with patch("shared.http.invalidate_pac_cache") as inv:
        async with _RetryingAsyncClient(transport=httpx.MockTransport(handler)) as c:
            with pytest.raises(httpx.ConnectError):
                await c.get(URL)
    assert calls == ["GET"]
    inv.assert_called_once_with()


async def test_proxy_error_invalidates_pac_cache_and_is_not_retried():
    calls = []

    def handler(req):
        calls.append(req.method)
        raise httpx.ProxyError("proxy gone", request=req)

    with patch("shared.http.invalidate_pac_cache") as inv:
        async with _RetryingAsyncClient(transport=httpx.MockTransport(handler)) as c:
            with pytest.raises(httpx.ProxyError):
                await c.get(URL)
    assert calls == ["GET"]
    inv.assert_called_once_with()


async def test_get_with_a_generator_body_is_never_retried():
    # httpx.MockTransport reads the body into memory (replacing request.stream with a ByteStream),
    # which a real transport does not do. Use a transport that consumes the stream in place.
    calls = []

    class _DropAfterReadingBody(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            calls.append(request.method)
            async for _ in request.stream:
                pass
            raise httpx.ReadError("dropped", request=request)

    async def body():
        yield b"chunk"

    request = httpx.Request("GET", URL, content=body())
    assert not isinstance(request.stream, httpx.ByteStream)
    async with _RetryingAsyncClient(transport=_DropAfterReadingBody()) as c:
        with pytest.raises(httpx.ReadError):
            await c.send(request)
    assert calls == ["GET"]


def test_retry_once_allowed_only_for_a_replayable_get():
    from shared.http import _retry_once_allowed

    err = httpx.ReadError("dropped")
    assert _retry_once_allowed(httpx.Request("GET", URL), err)
    assert _retry_once_allowed(httpx.Request("GET", URL, json={"a": 1}), err)
    assert not _retry_once_allowed(httpx.Request("POST", URL), err)
    assert not _retry_once_allowed(httpx.Request("GET", URL), httpx.ReadTimeout("slow"))
    assert not _retry_once_allowed(httpx.Request("GET", URL), httpx.ConnectError("no route"))

    def gen():
        yield b"x"

    assert not _retry_once_allowed(httpx.Request("GET", URL, content=gen()), err)


async def test_http_status_response_is_never_retried():
    calls = []

    def handler(req):
        calls.append(req.method)
        return httpx.Response(502, request=req)

    async with _RetryingAsyncClient(transport=httpx.MockTransport(handler)) as c:
        resp = await c.get(URL)
    assert resp.status_code == 502
    assert calls == ["GET"]


async def test_retry_waits_the_jittered_delay(monkeypatch):
    slept = []

    async def fake_sleep(s):
        slept.append(s)

    monkeypatch.setattr(shared.http.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(shared.http, "_RETRY_DELAY_RANGE_S", (0.2, 0.6))
    calls = []

    def handler(req):
        calls.append(1)
        if len(calls) == 1:
            raise httpx.ReadError("dropped", request=req)
        return _ok(req)

    async with _RetryingAsyncClient(transport=httpx.MockTransport(handler)) as c:
        await c.get(URL)
    assert len(slept) == 1
    assert 0.2 <= slept[0] <= 0.6


# ── sync client ───────────────────────────────────────────────────────────────

def test_sync_client_get_retried_once_and_post_never():
    get_calls, post_calls = [], []

    def handler(req):
        if req.method == "GET":
            get_calls.append(1)
            if len(get_calls) == 1:
                raise httpx.ReadError("dropped", request=req)
            return _ok(req)
        post_calls.append(1)
        raise httpx.ReadError("dropped", request=req)

    with _RetryingClient(transport=httpx.MockTransport(handler)) as c:
        assert c.get(URL).status_code == 200
        with pytest.raises(httpx.ReadError):
            c.post(URL, json={"a": 1})
    assert len(get_calls) == 2
    assert len(post_calls) == 1


# ── factories ─────────────────────────────────────────────────────────────────

def test_make_client_returns_a_retrying_client():
    from shared.config import AppConfig
    from shared.http import make_client, make_local_client

    assert isinstance(make_client(AppConfig()), _RetryingAsyncClient)
    assert not isinstance(make_local_client(2.0), _RetryingAsyncClient)


# ── requestor transport branch ────────────────────────────────────────────────

_SCRIPT = pathlib.Path(__file__).parent.parent / "utilities" / "azure-pim-requestor.py"
_spec = importlib.util.spec_from_file_location("azure_pim_requestor_get_retry", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_req_mod = importlib.util.module_from_spec(_spec)
_sys.modules.setdefault("azure_pim_requestor_get_retry", _req_mod)
_spec.loader.exec_module(_req_mod)


async def test_requestor_post_through_send_with_retry_is_not_retried(caplog):
    calls = []

    def handler(req):
        calls.append(req.method)
        raise httpx.ReadError("dropped", request=req)

    async with _RetryingAsyncClient(transport=httpx.MockTransport(handler)) as client:
        with patch("shared.troubleshooter.HttpTroubleshooter.from_env", return_value=None):
            pim = _req_mod.PIMActivator.__new__(_req_mod.PIMActivator)
            _req_mod.PIMActivator.__init__(
                pim, credential=MagicMock(), justification="test", client=client,
                dry_run=False, tenant_id="test-tenant", request_delay_seconds=0,
            )
        with caplog.at_level(logging.WARNING, logger="azure_pim_requestor_get_retry"):
            with pytest.raises(httpx.ReadError):
                await pim._send_with_retry("post", URL, json={"a": 1})
    assert calls == ["POST"]
    failed = [r.getMessage() for r in caplog.records if "Request failed" in r.getMessage()]
    assert len(failed) == 1
    assert "attempt" not in failed[0]
    assert "method=POST" in failed[0]
