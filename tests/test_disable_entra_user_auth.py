"""Regression: submit_account_changes() must send a real bearer token on
its live Graph writes/reads, not the empty-string literal.

Background:
submit_account_changes() built a per-tenant shared.platform.graph.GraphClient but then
called `_set_account_enabled(clients[tenant_id], "", user_id, ...)` -- the hardcoded ""
flows straight into `bearer_headers(token)`, so the live PATCH /users/{id} carried
`Authorization: Bearer ` (empty) and Graph 401'd every real disable/enable.

_resolve_user_id was deleted as dead code (PR #242 follow-up 4) -- UPN resolution goes through shared.resolve.resolve_user()/build_user_providers() exclusively.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def _import_module():
    script = (
        Path(__file__).resolve().parent.parent
        / "incident-response"
        / "disable-entra-user.py"
    )
    spec = importlib.util.spec_from_file_location("disable_entra_user_auth", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_204() -> MagicMock:
    resp = MagicMock()
    resp.status_code = 204
    return resp


@pytest.mark.asyncio
async def test_submit_account_changes_patch_carries_real_bearer_token(monkeypatch):
    """Drives the REAL submit_account_changes() -> GraphClient -> _set_account_enabled()
    chain with only the transport (retry_send) and token acquisition
    (get_confidential_app/acquire_token_async, in shared.platform.graph's own namespace
    -- where GraphClient._token() looks them up) faked. Must FAIL on current HEAD with
    an empty 'Bearer ' header."""
    mod = _import_module()

    captured: list[dict] = []

    async def fake_retry_send(http_client, method, url, **kwargs):
        captured.append({"method": method, "url": url, "headers": kwargs.get("headers")})
        return _make_204()

    fake_app = object()
    app_calls: list[tuple] = []

    def fake_get_confidential_app(tenant_id, client_id, client_secret, cfg):
        app_calls.append((tenant_id, client_id, client_secret))
        return fake_app

    acquire = AsyncMock(return_value="tok-123")

    monkeypatch.setattr(mod, "retry_send", fake_retry_send)
    # ctx.client("graph", write=True, tenant_id=...) resolves get_confidential_app via
    # shared.addons.context's own import (not this script's module-level name) -- that's
    # the seam the client-build goes through. GraphClient._token() looks up
    # acquire_token_async in shared.platform.graph's own namespace.
    monkeypatch.setattr("shared.addons.context.get_confidential_app", fake_get_confidential_app)
    monkeypatch.setattr("shared.platform.graph.acquire_token_async", acquire)

    from shared.addons.context import AddonContext
    ctx = AddonContext(
        env={"GRAPH_RW_CLIENT_ID": "rw-client-id", "GRAPH_RW_CLIENT_SECRET": "rw-secret"},
        cfg=mod.load_config(),
    )

    inputs = [("11111111-2222-3333-4444-555555555555", False)]  # GUID -> skips resolve_user
    rows = await mod.submit_account_changes(
        ctx,
        inputs,
        "disable",
        "tenant-x",
    )

    assert rows and rows[0]["status"] == "ok"
    assert len(captured) == 1
    patch_call = captured[0]
    assert patch_call["method"] == "patch"
    assert patch_call["url"] == "https://graph.microsoft.com/v1.0/users/11111111-2222-3333-4444-555555555555"
    assert patch_call["headers"]["Authorization"] == "Bearer tok-123"

    # Token was acquired with the GRAPH_RW app (built from GRAPH_RW_CLIENT_ID/SECRET,
    # passed in here via get_rw_creds), not some other credential pair.
    assert app_calls == [("tenant-x", "rw-client-id", "rw-secret")]
    acquire.assert_awaited()


@pytest.mark.asyncio
async def test_submit_account_changes_hoists_one_client_and_token_per_tenant(monkeypatch):
    """RES-05 (connection/token churn fix): 2 users in the SAME tenant must share ONE
    httpx client open and ONE _token() acquisition -- not one open (and one
    acquire_token_async call) PER USER. Drives the REAL submit_account_changes() with
    only make_client/retry_send/get_confidential_app/acquire_token_async faked."""
    mod = _import_module()
    import shared.platform.base as _base_mod

    open_calls: list = []

    def fake_make_client(cfg, timeout=None):
        open_calls.append(1)
        client = MagicMock()

        async def _aclose():
            pass
        client.aclose = _aclose
        return client

    monkeypatch.setattr(_base_mod, "make_client", fake_make_client)

    patch_calls: list[dict] = []

    async def fake_retry_send(http_client, method, url, **kwargs):
        patch_calls.append({"method": method, "url": url, "headers": kwargs.get("headers")})
        return _make_204()

    monkeypatch.setattr(mod, "retry_send", fake_retry_send)

    app_calls: list = []

    def fake_get_confidential_app(tenant_id, client_id, client_secret, cfg):
        app_calls.append((tenant_id, client_id, client_secret))
        return object()

    monkeypatch.setattr("shared.addons.context.get_confidential_app", fake_get_confidential_app)

    acquire_calls: list = []

    async def fake_acquire(app, scopes):
        acquire_calls.append(app)
        return "tok-shared"

    monkeypatch.setattr("shared.platform.graph.acquire_token_async", fake_acquire)

    from shared.addons.context import AddonContext
    ctx = AddonContext(
        env={"GRAPH_RW_CLIENT_ID": "rw-client-id", "GRAPH_RW_CLIENT_SECRET": "rw-secret"},
        cfg=mod.load_config(),
    )

    inputs = [
        ("11111111-1111-1111-1111-111111111111", False),
        ("22222222-2222-2222-2222-222222222222", False),
    ]  # both raw GUIDs -> both skip resolve_user, both use fallback_tenant_id -> SAME tenant
    rows = await mod.submit_account_changes(
        ctx,
        inputs,
        "disable",
        "tenant-x",
    )

    assert [r["status"] for r in rows] == ["ok", "ok"]
    assert len(open_calls) == 1, f"expected 1 httpx client open for 1 tenant, got {len(open_calls)}"
    assert len(app_calls) == 1, f"expected 1 get_confidential_app() call for 1 tenant, got {len(app_calls)}"
    assert len(acquire_calls) == 1, f"expected 1 token acquisition for 1 tenant, got {len(acquire_calls)}"
    assert patch_calls[0]["headers"]["Authorization"] == "Bearer tok-shared"
    assert patch_calls[1]["headers"]["Authorization"] == "Bearer tok-shared"


@pytest.mark.asyncio
async def test_main_dry_run_zero_token_acquisitions_and_zero_write_calls(monkeypatch, tmp_path):
    """STAGE (--dry-run) must never touch credentials or the network -- zero token
    acquisitions, zero PATCH/GET calls."""
    mod = _import_module()

    acquire = AsyncMock(return_value="tok-123")
    monkeypatch.setattr("shared.platform.graph.acquire_token_async", acquire)
    monkeypatch.setattr(
        "shared.platform.graph.get_confidential_app",
        MagicMock(side_effect=AssertionError("dry-run must not build a confidential app")),
    )
    retry_send_spy = AsyncMock(side_effect=AssertionError("dry-run must not send any request"))
    monkeypatch.setattr(mod, "retry_send", retry_send_spy)

    monkeypatch.setattr(
        sys, "argv",
        ["disable-entra-user.py", "--upn", "alice@corp.com", "--action", "disable", "--dry-run",
         "--output-csv", str(tmp_path / "out.csv")],
    )

    rc = await mod.main()

    assert rc == 0
    acquire.assert_not_awaited()
    retry_send_spy.assert_not_awaited()
