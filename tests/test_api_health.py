"""Tests for server health, UI serving, and CORS."""
from __future__ import annotations

import pytest
from httpx import AsyncClient, ASGITransport

from server import app, _VERSION


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def test_health_returns_ok(client):
    r = await client.get("/api/health")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ok"
    # Version comes from the repo-root VERSION file (single source of truth), not a literal.
    assert data["version"] == _VERSION
    assert _VERSION != "0.0.0"  # VERSION file present and read


def test_version_matches_version_file():
    """_VERSION must equal the VERSION file verbatim -- guards against drift if a
    second source (server literal / .iss) is ever reintroduced."""
    from pathlib import Path

    import server

    expected = (Path(server.__file__).resolve().parent / "VERSION").read_text(
        encoding="utf-8"
    ).strip()
    assert _VERSION == expected


async def test_health_cors_null_origin_not_allowed(client):
    # "null" is the Origin any file:// document sends -- a booby-trapped local HTML
    # file must not be able to pass CORS preflight against loopback FORGE endpoints
    # (e.g. /api/vault/purge). Loopback binding alone is not a sufficient control.
    r = await client.get("/api/health", headers={"Origin": "null"})
    assert r.status_code == 200  # request still succeeds -- CORS is a browser-side gate
    assert r.headers.get("access-control-allow-origin") != "null"


async def test_ui_serves_html(client):
    r = await client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert b"SECOPS FORGE" in r.content


async def test_favicon_serves_valid_ico(client):
    """favicon.ico must exist and parse as a real ICO (F6 — was 404)."""
    r = await client.get("/favicon.ico")
    assert r.status_code == 200
    assert r.headers["content-type"] == "image/x-icon"
    assert r.content[:4] == b"\x00\x00\x01\x00", "ICO magic header"
    # Pillow must be able to open it as a genuine ICO (no trusting hand-rolled bytes).
    import io
    from PIL import Image
    assert Image.open(io.BytesIO(r.content)).format == "ICO"


async def test_ui_sends_no_cache(client):
    """The HTML must not be cached, so a reinstall is picked up on reload (no stale JS)."""
    r = await client.get("/")
    assert r.status_code == 200
    assert "no-cache" in r.headers.get("cache-control", "").lower()
