"""S1-7: the request guard is wired into server.py inside CORS and refuses every state-changing route.

Safety rule for this file: no test sends a non-safe request except through the `stub_router` fixture (which
swaps the app's router for a recorder and proves the swap with a GET canary first) or to a path proven harmless
(`test_real_app_refuses_without_running_handlers`).
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

import httpx
import pytest
from httpx import ASGITransport
from starlette.responses import Response
from starlette.routing import Mount

import server
from shared.request_guard import HEADER_NAME, HEADER_VALUE, MSG_HEADER, MSG_NO_ORIGIN, MSG_ORIGIN, REFUSAL_CODE
from tests.forge_client import forge_headers

ROOT = Path(__file__).resolve().parent.parent
A = server._ALLOWED_ORIGINS[0]
SAFE = {"GET", "HEAD", "OPTIONS"}
_PARAM = re.compile(r"\{[^}]*\}")
_STUB_BROKEN = False


def _norm(path: str) -> str:
    return _PARAM.sub("x", path)


def _operations() -> list[tuple[str, str]]:
    ops = []
    for path, item in server.app.openapi()["paths"].items():
        for method in ("post", "put", "delete", "patch"):
            if method in item:
                ops.append((method.upper(), _norm(path)))
    return ops


def walk_routes(routes, prefix=""):
    """Yield (METHOD, path) for every non-safe route, ("MOUNT", path) for a mount; unknown shapes fail loudly."""
    for route in routes:
        if isinstance(route, Mount):
            yield ("MOUNT", prefix + route.path)
        elif hasattr(route, "original_router"):
            yield from walk_routes(route.original_router.routes, prefix + route.include_context.prefix)
        elif hasattr(route, "methods") and hasattr(route, "path"):
            for m in route.methods:
                if m not in SAFE:
                    yield (m, _norm(prefix + route.path))
        else:
            raise AssertionError(f"unknown route type {type(route).__name__}. Fix: extend walk_routes")


OPS = _operations()
OP_IDS = [f"{m} {p}" for m, p in OPS]


class StubRouter:
    """Innermost app of the stubbed stack: records (method, path) and answers 204."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.routes: list = []

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "http":
            self.calls.append((scope["method"], scope["path"]))
            await Response(status_code=204)(scope, receive, send)


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=ASGITransport(app=server.app), base_url="http://test")


@pytest.fixture
async def stub_router(monkeypatch):
    global _STUB_BROKEN
    if _STUB_BROKEN:
        pytest.fail("stub router not in effect earlier in this run; refusing to send state-changing requests")
    stub = StubRouter()
    monkeypatch.setattr(server.app, "router", stub)
    monkeypatch.setattr(server.app, "middleware_stack", None)
    assert isinstance(server.app.router, StubRouter)
    async with _client() as client:
        resp = await client.get("/__stub_canary__")
    if resp.status_code != 204 or stub.calls != [("GET", "/__stub_canary__")]:
        _STUB_BROKEN = True
        pytest.fail("stub router not in effect; refusing to send state-changing requests")
    stub.calls.clear()
    yield stub.calls


# --- tests that need no stub -------------------------------------------------------------------


async def test_real_app_refuses_without_running_handlers():
    paths = server.app.openapi()["paths"]
    assert set(paths["/api/health"]) == {"get"} and set(paths["/api/logs"]) == {"get"}
    cases = [
        ("POST", "/api/health", 405),
        ("DELETE", "/api/logs", 405),
        ("PATCH", "/api/health", 405),
        ("POST", "/no/such/path", 404),
        ("PUT", "/api/health", 405),
        ("POST", "/vendor/monaco-kusto/x", 405),
    ]
    async with _client() as client:
        for method, path, passthrough in cases:
            bare = await client.request(method, path)
            assert bare.status_code == 403, (method, path, bare.status_code)
            assert bare.json()["code"] == REFUSAL_CODE
            ok = await client.request(method, path, headers=forge_headers())
            assert ok.status_code == passthrough, (method, path, ok.status_code)


def test_ops_list_is_not_vacuous():
    assert len(OPS) >= 39
    assert {"POST", "PUT"} <= {m for m, _ in OPS}


def test_walk_covers_every_non_safe_route():
    walked = sorted(e for e in walk_routes(server.app.routes) if e[0] != "MOUNT")
    assert walked == sorted(OPS)
    assert [e for e in walk_routes(server.app.routes) if e[0] == "MOUNT"] == [("MOUNT", "/vendor/monaco-kusto")]


def test_guard_is_registered_inside_cors():
    from fastapi.middleware.cors import CORSMiddleware
    from starlette.middleware.base import BaseHTTPMiddleware

    from shared.request_guard import RequestGuardMiddleware

    classes = [m.cls for m in server.app.user_middleware]
    frame = classes.index(BaseHTTPMiddleware)
    cors = classes.index(CORSMiddleware)
    guard = classes.index(RequestGuardMiddleware)
    assert frame < cors < guard
    entry = server.app.user_middleware[guard]
    options = getattr(entry, "kwargs", None) or getattr(entry, "options")
    assert options["allowed_origins"] == server._ALLOWED_ORIGINS


def test_no_bypass_switch_exists():
    for rel in ("server.py", "shared/request_guard.py"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        for word in ("ENFORCE", "BYPASS", "GUARD_OFF", "dependency_overrides"):
            assert word not in text, (rel, word)
    assert "environ" not in (ROOT / "shared/request_guard.py").read_text(encoding="utf-8")


# --- tests that use the stub router -------------------------------------------------------------


@pytest.mark.parametrize("method,path", OPS, ids=OP_IDS)
async def test_walk_every_state_changing_operation_without_header_is_refused(stub_router, method, path):
    async with _client() as client:
        resp = await client.request(method, path, headers={"Origin": A})
    assert resp.status_code == 403
    assert resp.json()["code"] == REFUSAL_CODE
    assert resp.json()["detail"] == MSG_HEADER
    assert stub_router == []


@pytest.mark.parametrize("method,path", OPS, ids=OP_IDS)
async def test_walk_foreign_origin_with_header_is_refused(stub_router, method, path):
    async with _client() as client:
        resp = await client.request(method, path, headers={HEADER_NAME: HEADER_VALUE, "Origin": "http://evil.example"})
    assert resp.status_code == 403
    assert resp.json()["detail"] == MSG_ORIGIN
    assert stub_router == []


@pytest.mark.parametrize("method,path", OPS, ids=OP_IDS)
async def test_walk_no_origin_with_header_is_refused(stub_router, method, path):
    async with _client() as client:
        resp = await client.request(method, path, headers={HEADER_NAME: HEADER_VALUE})
    assert resp.status_code == 403
    assert resp.json()["detail"] == MSG_NO_ORIGIN
    assert stub_router == []


@pytest.mark.parametrize("method,path", OPS, ids=OP_IDS)
async def test_walk_positive_control_passes(stub_router, method, path):
    async with _client() as client:
        resp = await client.request(method, path, headers=forge_headers())
    assert resp.status_code == 204
    assert stub_router == [(method, path)]


@pytest.mark.parametrize("origin", server._ALLOWED_ORIGINS)
async def test_every_allowed_origin_passes(stub_router, origin):
    async with _client() as client:
        resp = await client.post("/api/vault/purge", headers={HEADER_NAME: HEADER_VALUE, "Origin": origin})
    assert resp.status_code == 204


async def test_preflight_for_the_header_is_approved_only_for_own_origin(stub_router):
    req = {"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "x-forge-request,content-type"}
    async with _client() as client:
        own = await client.options("/api/vault/purge", headers={"Origin": A, **req})
        foreign = await client.options("/api/vault/purge", headers={"Origin": "http://evil.example", **req})
    assert own.status_code == 200
    assert own.headers["access-control-allow-origin"] == A
    assert "x-forge-request" in own.headers["access-control-allow-headers"].lower()
    assert foreign.status_code == 400
    assert "access-control-allow-origin" not in foreign.headers


async def test_refusal_cors_and_frame_headers(stub_router):
    async with _client() as client:
        own = await client.post("/api/vault/purge", headers={"Origin": A})
        foreign = await client.post("/api/vault/purge", headers={HEADER_NAME: HEADER_VALUE, "Origin": "http://evil.example"})
    assert own.status_code == foreign.status_code == 403
    assert own.headers["access-control-allow-origin"] == A
    assert "access-control-allow-origin" not in foreign.headers
    assert own.headers["x-frame-options"] == foreign.headers["x-frame-options"] == "SAMEORIGIN"


async def test_wired_guard_logs_a_refusal_once(stub_router, caplog):
    with caplog.at_level(logging.WARNING, logger="shared.request_guard"):
        async with _client() as client:
            for _ in range(3):
                await client.post("/api/vault/purge", headers={"Origin": A})
    records = [r for r in caplog.records if r.name == "shared.request_guard"]
    assert len(records) == 1
    assert records[0].getMessage() == (
        "request refused: reason=header method=POST. Fix: send X-Forge-Request: 1 from the FORGE UI or client."
    )
    assert "/api/vault/purge" not in records[0].getMessage()


async def test_get_routes_are_untouched(stub_router):
    async with _client() as client:
        assert (await client.get("/api/health")).status_code == 204
        assert (await client.options("/x")).status_code == 204
