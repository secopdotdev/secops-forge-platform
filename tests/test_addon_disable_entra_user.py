"""Tests for the disable-entra-user AddonSpec."""
import asyncio
import sys
from unittest.mock import AsyncMock, MagicMock

import pytest

from shared.addons.context import AddonContext, MissingCredentialsError
from shared.addons.dispatch import call_addon
from shared.addons.registry import discover_addon_tree
from shared.config import load as load_config


def test_disable_entra_user_addon_registered():
    from shared.addons.registry import discover_addon_tree
    addons = {a.id: a for a in discover_addon_tree()}
    assert "disable-entra-user" in addons
    assert addons["disable-entra-user"].category == "response"
    assert addons["disable-entra-user"].tier == "rw"


def test_disable_entra_user_offline_returns_empty_list():
    from shared.addons.registry import discover_addon_tree
    from shared.addons.context import AddonContext
    from shared.config import load as load_config
    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    # ctx.graph is None — must return []
    result = asyncio.run(addons["disable-entra-user"].run(ctx, action="disable"))
    assert result == []


def test_disable_entra_user_dry_run_returns_preview():
    from shared.addons.registry import discover_addon_tree
    from shared.addons.context import AddonContext
    from shared.config import load as load_config
    import unittest.mock as mock
    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    ctx.graph = mock.MagicMock()
    result = asyncio.run(
        addons["disable-entra-user"].run(ctx, dry_run=True, action="enable")
    )
    assert isinstance(result, list)
    assert len(result) == 1
    assert result[0]["status"] == "dry-run"
    assert result[0]["action"] == "enable"


# ---------------------------------------------------------------------------
# Further tests: in-process core via call_addon
# ---------------------------------------------------------------------------

def _addon():
    return {a.id: a for a in discover_addon_tree()}["disable-entra-user"]


def _m():
    return sys.modules[_addon().run.__module__]


@pytest.mark.asyncio
async def test_stage_is_credential_free_rows_per_user():
    rows = await call_addon(_addon(), AddonContext(), params={"action": "disable"}, dry_run=True,
                            input_text="upn\na@x.com\nb@x.com\n")
    assert [(r["target_id"], r["status"]) for r in rows] == [("a@x.com", "dry-run"), ("b@x.com", "dry-run")]


@pytest.mark.asyncio
async def test_submit_uses_graph_rw_creds_after_resolution(monkeypatch):
    m = _m()
    seen = {}

    async def submit(ctx, inputs, action, fallback_tenant_id):
        seen["inputs"], seen["action"] = inputs, action
        seen["creds"] = ctx.creds("GRAPH", write=True)
        return [{"target_id": raw, "status": "ok"} for raw, _ in inputs]
    monkeypatch.setattr(m._module, "submit_account_changes", submit)
    ctx = AddonContext(env={"GRAPH_RW_CLIENT_ID": "g", "GRAPH_RW_CLIENT_SECRET": "gs",
                            "AZURE_TENANT_ID": "t"})
    rows = await call_addon(_addon(), ctx, params={"action": "disable"}, dry_run=False,
                            input_text="upn,user_id\na@x.com,\n,1111\n")
    assert seen == {"inputs": [("a@x.com", True), ("1111", False)], "action": "disable",
                    "creds": ("g", "gs")}
    assert [r["status"] for r in rows] == ["ok", "ok"]


@pytest.mark.asyncio
async def test_submit_without_graph_rw_is_error_not_ok(monkeypatch):
    m = _m()

    async def submit(ctx, inputs, action, fallback_tenant_id):
        ctx.creds("GRAPH", write=True)
        return []
    monkeypatch.setattr(m._module, "submit_account_changes", submit)
    with pytest.raises(MissingCredentialsError, match="GRAPH_RW"):
        await call_addon(_addon(), AddonContext(env={"AZURE_TENANT_ID": "t"}),
                         params={"action": "disable"}, dry_run=False, input_text="upn\na@x.com\n")


@pytest.mark.asyncio
async def test_stage_never_calls_submit_account_changes(monkeypatch):
    """STAGE (dry_run=True) must make zero write calls -- submit_account_changes
    (the SUBMIT-only core that resolves + acts on Graph) must never be invoked."""
    m = _m()
    monkeypatch.setattr(
        m._module, "submit_account_changes",
        lambda *a, **k: pytest.fail("submit_account_changes called during STAGE"),
    )
    rows = await call_addon(_addon(), AddonContext(), params={"action": "disable"}, dry_run=True,
                            input_text="upn\na@x.com\n")
    assert [(r["target_id"], r["status"]) for r in rows] == [("a@x.com", "dry-run")]


@pytest.mark.asyncio
async def test_submit_credentialed_uses_real_graphclient_not_raw_httpx(monkeypatch):
    """Credentialed-branch regression guard (global-constraints.md): AF-19's reconcile
    merge silently reverted disable-entra-user.py's submit_account_changes() from
    MAIN's per-tenant shared.platform.graph.GraphClient (GraphClient(cfg) with `_app`
    set via get_confidential_app, PATCHed through GraphClient's own retry_send/
    bearer_headers-backed call surface) to ADDON's raw httpx.AsyncClient built via
    shared.http.make_client() + msal token map. This test does NOT patch
    submit_account_changes itself (a lambda there would mask exactly this kind of
    client-surface regression) -- it drives the wrapper's real run() ->
    submit_account_changes() -> GraphClient -> _set_account_enabled() chain, faking
    only the outermost seams: get_confidential_app() (no real MSAL call) and
    retry_send() (no real network), and asserts the PATCH went through
    shared.http.retry_send (GraphClient's call path) with the expected Graph URL,
    producing a real, non-empty 'ok' row."""
    m = _m()
    fake_app = object()
    seen_app_calls = []

    def fake_get_confidential_app(tenant_id, client_id, client_secret, cfg):
        seen_app_calls.append((tenant_id, client_id, client_secret))
        return fake_app

    async def fake_retry_send(http_client, method, url, **kwargs):
        assert method == "patch"
        assert url == "https://graph.microsoft.com/v1.0/users/11111111-2222-3333-4444-555555555555"
        assert kwargs["json"] == {"accountEnabled": False}
        # AF-21: the PATCH must carry a real, non-empty bearer token -- not the ""
        # literal that used to flow straight into bearer_headers().
        auth_header = (kwargs.get("headers") or {}).get("Authorization", "")
        assert auth_header and auth_header != "Bearer ", f"empty bearer token: {auth_header!r}"
        resp = MagicMock()
        resp.status_code = 204
        return resp

    monkeypatch.setattr("shared.addons.context.get_confidential_app", fake_get_confidential_app)
    monkeypatch.setattr("shared.platform.graph.acquire_token_async", AsyncMock(return_value="tok-wrapper"))
    monkeypatch.setattr(m._module, "retry_send", fake_retry_send)

    ctx = AddonContext(
        env={"GRAPH_RW_CLIENT_ID": "g", "GRAPH_RW_CLIENT_SECRET": "gs", "AZURE_TENANT_ID": "t"},
        cfg=load_config(),
    )
    rows = await call_addon(
        _addon(), ctx, params={"action": "disable"}, dry_run=False,
        input_text="user_id\n11111111-2222-3333-4444-555555555555\n",
    )

    assert rows
    assert rows[0]["status"] == "ok"
    assert rows[0]["user_id"] == "11111111-2222-3333-4444-555555555555"
    # GraphClient was built with the GRAPH_RW app for the resolved (fallback) tenant.
    assert seen_app_calls == [("t", "g", "gs")]
