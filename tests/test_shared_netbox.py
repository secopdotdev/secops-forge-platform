"""Tests for shared/netbox.py — the shared NetBox fetch layer.

Hermetic: the httpx client is a MagicMock; no network. Covers URL normalization, Token-auth
headers, and `next`-following pagination/accumulation.
"""
from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

from shared.netbox import build_headers, clean_base_url, fetch_all


def test_clean_base_url_appends_api_and_is_idempotent():
    assert clean_base_url("https://nb.lan") == "https://nb.lan/api"
    assert clean_base_url("https://nb.lan/") == "https://nb.lan/api"
    assert clean_base_url("https://nb.lan/api") == "https://nb.lan/api"
    assert clean_base_url("https://nb.lan/api/") == "https://nb.lan/api"


def test_build_headers_token_auth_shape():
    h = build_headers("tok123")
    assert h["Authorization"] == "Token tok123"
    assert h["Accept"] == "application/json"


def _page(results, nxt, count):
    resp = MagicMock()
    resp.json.return_value = {"results": results, "next": nxt, "count": count}
    resp.raise_for_status = MagicMock()
    return resp


async def test_fetch_all_follows_next_and_accumulates():
    client = MagicMock()
    client.get = AsyncMock(side_effect=[
        _page([{"id": 1}], "https://nb/api/ipam/ip-addresses/?limit=1&offset=1", 2),
        _page([{"id": 2}], None, 2),
    ])
    rows = await fetch_all(client, "https://nb/api", "ipam/ip-addresses", {"A": "B"}, 1)
    assert [r["id"] for r in rows] == [1, 2]
    assert client.get.await_count == 2


async def test_fetch_all_empty_endpoint():
    client = MagicMock()
    client.get = AsyncMock(side_effect=[_page([], None, 0)])
    rows = await fetch_all(client, "https://nb/api", "ipam/ip-addresses", {}, 100)
    assert rows == []
