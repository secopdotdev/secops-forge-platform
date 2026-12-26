"""Verify that retry_send() is wired into the 5 read integrations.

All tests are hermetic: no real network, no credentials.

Patch target note: each module does ``from shared.http import retry_send``,
which binds the name into that module's own namespace.  Patching
``shared.http.retry_send`` after import has no effect because the local
binding already points at the original function.  Instead we patch the name
*in* the consuming module (``shared.sentinel.retry_send``,
``shared.netbox.retry_send``, etc.).  For kpi-reporting scripts loaded via
importlib we assign ``mod.retry_send`` directly before each call.
"""
from __future__ import annotations

import importlib.util

from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch




# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _mock_resp(payload: Any = None) -> MagicMock:
    """Return a sync MagicMock that looks like a successful httpx response."""
    resp = MagicMock()
    resp.raise_for_status = MagicMock()
    resp.json = MagicMock(return_value=payload or {})
    return resp


def _load_kpi_script(filename: str):
    """Load a kpi-reporting script via importlib (handles hyphenated names)."""
    script = Path(__file__).resolve().parent.parent / "kpi-reporting" / filename
    name = filename.replace("-", "_").replace(".py", "")
    spec = importlib.util.spec_from_file_location(name, script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# shared/sentinel.py — query_workspace
# ---------------------------------------------------------------------------

class TestSentinelQueryRetriesOn429:
    """query_workspace delegates its HTTP call through retry_send."""

    async def test_retry_send_called_once_on_success(self):
        """retry_send is invoked (not client.post) and result is returned."""
        import shared.sentinel as sentinel_mod

        payload = {
            "tables": [{"columns": [{"name": "col"}], "rows": [["val"]]}]
        }
        fake_resp = _mock_resp(payload)

        client = MagicMock()
        with patch.object(sentinel_mod, "retry_send", new=AsyncMock(return_value=fake_resp)) as mock_rs:
            result = await sentinel_mod.query_workspace(client, "tok", "ws-id", "Heartbeat | take 1")

        mock_rs.assert_awaited_once()
        assert result == [{"col": "val"}]

    async def test_retry_send_receives_correct_method_and_url(self):
        """retry_send is called with method='post' and a URL containing the workspace ID."""
        import shared.sentinel as sentinel_mod

        fake_resp = _mock_resp({"tables": []})

        client = MagicMock()
        with patch.object(sentinel_mod, "retry_send", new=AsyncMock(return_value=fake_resp)) as mock_rs:
            await sentinel_mod.query_workspace(client, "mytoken", "abc-123", "SecurityAlert")

        args, kwargs = mock_rs.call_args
        # call: retry_send(client, method, url, *, headers=..., json=...)
        assert args[1] == "post"
        assert "abc-123" in args[2]
        assert "Bearer mytoken" in kwargs["headers"]["Authorization"]

    async def test_client_post_not_called_directly(self):
        """client.post is bypassed — only retry_send is used."""
        import shared.sentinel as sentinel_mod

        fake_resp = _mock_resp({"tables": []})

        client = MagicMock()
        client.post = AsyncMock()
        with patch.object(sentinel_mod, "retry_send", new=AsyncMock(return_value=fake_resp)):
            await sentinel_mod.query_workspace(client, "tok", "ws", "Heartbeat")

        client.post.assert_not_awaited()

    async def test_empty_tables_returns_empty_list(self):
        """An API response with no tables is handled gracefully."""
        import shared.sentinel as sentinel_mod

        fake_resp = _mock_resp({"tables": []})

        client = MagicMock()
        with patch.object(sentinel_mod, "retry_send", new=AsyncMock(return_value=fake_resp)):
            result = await sentinel_mod.query_workspace(client, "tok", "ws", "Heartbeat")

        assert result == []


# ---------------------------------------------------------------------------
# shared/netbox.py — fetch_all
# ---------------------------------------------------------------------------

class TestNetboxRetriesOn429:
    """fetch_all delegates its HTTP call through retry_send."""

    async def test_retry_send_called_for_each_page(self):
        """retry_send is called once per page when following pagination."""
        import shared.netbox as netbox_mod

        page1 = _mock_resp({"results": [{"id": 1}], "next": "https://nb/api/ipam/?offset=1", "count": 2})
        page2 = _mock_resp({"results": [{"id": 2}], "next": None, "count": 2})

        client = MagicMock()
        with patch.object(netbox_mod, "retry_send", new=AsyncMock(side_effect=[page1, page2])) as mock_rs:
            rows = await netbox_mod.fetch_all(
                client, "https://nb/api", "ipam/ip-addresses",
                {"Authorization": "Token x"}, 1,
            )

        assert mock_rs.await_count == 2
        assert [r["id"] for r in rows] == [1, 2]

    async def test_retry_send_called_with_method_get(self):
        """fetch_all uses method='get' via retry_send."""
        import shared.netbox as netbox_mod

        fake_resp = _mock_resp({"results": [], "next": None, "count": 0})

        client = MagicMock()
        with patch.object(netbox_mod, "retry_send", new=AsyncMock(return_value=fake_resp)) as mock_rs:
            await netbox_mod.fetch_all(client, "https://nb/api", "dcim/devices", {}, 100)

        args, _kwargs = mock_rs.call_args
        assert args[1] == "get"

    async def test_client_get_not_called_directly(self):
        """client.get is NOT called — retry_send is the exclusive send path."""
        import shared.netbox as netbox_mod

        fake_resp = _mock_resp({"results": [], "next": None, "count": 0})

        client = MagicMock()
        client.get = AsyncMock()
        with patch.object(netbox_mod, "retry_send", new=AsyncMock(return_value=fake_resp)):
            await netbox_mod.fetch_all(client, "https://nb/api", "dcim/racks", {}, 50)

        client.get.assert_not_awaited()
