"""Shared test client for the FORGE API.

Every request it makes carries the real state-changing guard header (HEADER_NAME and
HEADER_VALUE from shared/request_guard.py) and the server's own first allowed Origin
(server._ALLOWED_ORIGINS). The server is imported inside the functions, so importing
this module never imports the app.
"""
from __future__ import annotations

import httpx
from httpx import ASGITransport

from shared.request_guard import HEADER_NAME, HEADER_VALUE


def forge_headers() -> dict[str, str]:
    import server
    return {HEADER_NAME: HEADER_VALUE, "Origin": server._ALLOWED_ORIGINS[0]}


def forge_client(app=None) -> httpx.AsyncClient:
    import server
    return httpx.AsyncClient(transport=ASGITransport(app=app or server.app), base_url="http://test", headers=forge_headers())
