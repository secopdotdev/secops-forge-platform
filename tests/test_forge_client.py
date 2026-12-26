"""Tests for tests/forge_client.py: the shared test client sends the real guard header and the server's own Origin."""
from __future__ import annotations

from pathlib import Path

import server
from tests.forge_client import forge_client, forge_headers


def test_forge_headers_use_the_server_constants():
    assert forge_headers() == {"X-Forge-Request": "1", "Origin": server._ALLOWED_ORIGINS[0]}
    assert server._ALLOWED_ORIGINS[0] == f"http://{server._HOST}:{server._PORT}"


async def test_forge_client_carries_default_headers():
    async with forge_client() as c:
        assert c.headers["x-forge-request"] == "1" and c.headers["origin"] == server._ALLOWED_ORIGINS[0]


def test_helper_has_no_switch():
    src = Path(__file__).with_name("forge_client.py").read_text(encoding="utf-8")
    for word in ("environ", "getenv", "ENFORCE", "bypass", "dependency_overrides"):
        assert word not in src, f"forge_client.py contains {word!r}: the helper must have no switch. Fix: remove it."
