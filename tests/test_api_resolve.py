"""Tests for api.resolve routes -- session-scoped ID-resolution cache endpoints (FORGE-03)."""
from __future__ import annotations

import pytest
from httpx import AsyncClient, ASGITransport

import api.resolve as resolve_mod
from server import app
from tests.forge_client import forge_headers


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as c:
        yield c


@pytest.fixture(autouse=True)
def _isolated_cache():
    """Every test gets a fresh cache -- the module-level singleton must not leak state
    across tests (order-independence)."""
    resolve_mod.CACHE.clear()
    yield
    resolve_mod.CACHE.clear()


async def test_get_miss_returns_hit_false(client):
    r = await client.get("/api/resolve-cache", params={
        "platform": "falcon", "lookup_type": "hostname_to_device_id", "value": "UNKNOWN",
    })
    assert r.status_code == 200
    data = r.json()
    assert data == {"hit": False, "resolved_id": None}


async def test_post_then_get_round_trip(client):
    r = await client.post("/api/resolve-cache", json={
        "platform": "falcon", "lookup_type": "hostname_to_device_id",
        "value": "MACHINE01", "resolved_id": "abc123",
    })
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}

    r = await client.get("/api/resolve-cache", params={
        "platform": "falcon", "lookup_type": "hostname_to_device_id", "value": "MACHINE01",
    })
    assert r.json() == {"hit": True, "resolved_id": "abc123"}


async def test_post_empty_resolved_id_never_stored(client):
    r = await client.post("/api/resolve-cache", json={
        "platform": "entra", "lookup_type": "upn_to_user_id",
        "value": "nobody@corp.com", "resolved_id": "",
    })
    assert r.status_code == 200

    r = await client.get("/api/resolve-cache", params={
        "platform": "entra", "lookup_type": "upn_to_user_id", "value": "nobody@corp.com",
    })
    assert r.json()["hit"] is False


async def test_get_missing_query_params_422(client):
    r = await client.get("/api/resolve-cache", params={"platform": "falcon"})
    assert r.status_code == 422
