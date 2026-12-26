"""Tests for incident-response/disable-entra-user.py.

Coverage targets:
  - _set_account_enabled dry-run disable: no PATCH call, status=='dry-run', action=='disable'
  - _set_account_enabled dry-run enable: no PATCH call, action=='enable'
  - _set_account_enabled live disable: PATCH called once with accountEnabled=False, 204 -> 'ok'
  - _set_account_enabled live enable: PATCH called with accountEnabled=True, 204 -> 'ok'
  - _set_account_enabled non-204 (403): status=='error', detail startswith 'HTTP 403:'
  - _set_account_enabled httpx.ConnectError: status=='error', detail==str(exc)
  - row has exactly the 7 required keys
  - timestamp_utc is ISO-8601 formatted and present
  - write_results_csv: now in shared.io; tested in tests/test_io.py
"""
from __future__ import annotations

import importlib.util
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


# ---------------------------------------------------------------------------
# Module loader
# ---------------------------------------------------------------------------

def _import_module():
    """Load the script under test via importlib (hyphenated filename)."""
    script = (
        Path(__file__).resolve().parent.parent
        / "incident-response"
        / "disable-entra-user.py"
    )
    spec = importlib.util.spec_from_file_location("disable_entra_user", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_EXPECTED_ROW_KEYS = {
    "input_value", "user_id", "upn", "action", "status", "detail", "timestamp_utc"
}


def _make_mock_response(status_code: int, text: str = "", json_body: dict | None = None) -> MagicMock:
    """Return a sync-only MagicMock that looks like an httpx.Response."""
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    resp.json.return_value = json_body if json_body is not None else {}
    return resp


def _make_204() -> MagicMock:
    """Return a MagicMock response with status 204."""
    resp = MagicMock()
    resp.status_code = 204
    return resp


# ---------------------------------------------------------------------------
# _set_account_enabled — dry-run paths (DESTRUCTIVE SAFETY)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_disable_dry_run_no_patch_called():
    """DESTRUCTIVE SAFETY: dry-run must never call client.patch."""
    mod = _import_module()
    mock_client = MagicMock()
    mock_client.patch = AsyncMock()

    row = await mod._set_account_enabled(
        mock_client, "tok", "guid-1", "alice@corp.com", enabled=False, dry_run=True
    )

    mock_client.patch.assert_not_called()
    assert row["status"] == "dry-run"
    assert row["action"] == "disable"
    assert row["detail"] == ""


@pytest.mark.asyncio
async def test_enable_dry_run_no_patch_called():
    """DESTRUCTIVE SAFETY: dry-run enable must never call client.patch."""
    mod = _import_module()
    mock_client = MagicMock()
    mock_client.patch = AsyncMock()

    row = await mod._set_account_enabled(
        mock_client, "tok", "guid-2", "bob@corp.com", enabled=True, dry_run=True
    )

    mock_client.patch.assert_not_called()
    assert row["action"] == "enable"
    assert row["status"] == "dry-run"


# ---------------------------------------------------------------------------
# _set_account_enabled — live disable / enable (204 success)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_disable_live_patches_account_enabled_false():
    """Live disable: PATCH payload must set accountEnabled=False and return status='ok'."""
    mod = _import_module()
    mock_resp = _make_mock_response(204)
    mock_client = MagicMock()
    mock_client.patch = AsyncMock(return_value=mock_resp)

    row = await mod._set_account_enabled(
        mock_client, "tok", "guid-1", "alice@corp.com", enabled=False, dry_run=False
    )

    mock_client.patch.assert_awaited_once()
    _, call_kwargs = mock_client.patch.call_args
    assert call_kwargs["json"] == {"accountEnabled": False}
    assert row["status"] == "ok"
    assert row["action"] == "disable"
    assert row["user_id"] == "guid-1"
    assert row["upn"] == "alice@corp.com"


@pytest.mark.asyncio
async def test_enable_live_patches_account_enabled_true():
    """Live enable: PATCH payload must set accountEnabled=True and return status='ok'."""
    mod = _import_module()
    mock_resp = _make_mock_response(204)
    mock_client = MagicMock()
    mock_client.patch = AsyncMock(return_value=mock_resp)

    row = await mod._set_account_enabled(
        mock_client, "tok", "guid-2", "bob@corp.com", enabled=True, dry_run=False
    )

    mock_client.patch.assert_awaited_once()
    _, call_kwargs = mock_client.patch.call_args
    assert call_kwargs["json"] == {"accountEnabled": True}
    assert row["status"] == "ok"
    assert row["action"] == "enable"


@pytest.mark.asyncio
async def test_disable_live_patches_correct_url():
    """PATCH must target /v1.0/users/{user_id}."""
    mod = _import_module()
    mock_resp = _make_mock_response(204)
    mock_client = MagicMock()
    mock_client.patch = AsyncMock(return_value=mock_resp)

    await mod._set_account_enabled(
        mock_client, "tok", "guid-99", "dave@corp.com", enabled=False, dry_run=False
    )

    url = mock_client.patch.call_args.args[0]
    assert url == "https://graph.microsoft.com/v1.0/users/guid-99"


# ---------------------------------------------------------------------------
# _set_account_enabled — non-204 and network error paths
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_non_204_response_returns_error_row():
    """A 403 response should produce status='error' with detail starting 'HTTP 403:'."""
    mod = _import_module()
    mock_resp = _make_mock_response(403, text="Forbidden")
    mock_client = MagicMock()
    mock_client.patch = AsyncMock(return_value=mock_resp)

    row = await mod._set_account_enabled(
        mock_client, "tok", "guid-1", "alice@corp.com", enabled=False, dry_run=False
    )

    assert row["status"] == "error"
    assert row["detail"].startswith("HTTP 403:")
    assert "Forbidden" in row["detail"]


@pytest.mark.asyncio
async def test_non_204_error_detail_truncated_at_200_chars():
    """Long error text in the response body must be truncated to 200 chars in detail."""
    mod = _import_module()
    long_text = "X" * 500
    mock_resp = _make_mock_response(500, text=long_text)
    mock_client = MagicMock()
    mock_client.patch = AsyncMock(return_value=mock_resp)

    row = await mod._set_account_enabled(
        mock_client, "tok", "guid-1", "alice@corp.com", enabled=False, dry_run=False
    )

    # detail = f"HTTP 500: {text[:200]}" — the text slice is 200 chars max
    assert row["status"] == "error"
    body_part = row["detail"].split(": ", 1)[1]
    assert len(body_part) <= 200


@pytest.mark.asyncio
async def test_request_error_returns_error_row():
    """An httpx.ConnectError (RequestError subclass) must be caught and returned as 'error'."""
    mod = _import_module()
    exc = httpx.ConnectError("boom")
    mock_client = MagicMock()
    mock_client.patch = AsyncMock(side_effect=exc)

    row = await mod._set_account_enabled(
        mock_client, "tok", "guid-1", "alice@corp.com", enabled=False, dry_run=False
    )

    assert row["status"] == "error"
    assert row["detail"] == str(exc)


# ---------------------------------------------------------------------------
# Row shape invariants
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_dry_run_row_has_exactly_seven_keys():
    """Every row — regardless of path — must carry exactly the 7 canonical keys."""
    mod = _import_module()
    mock_client = MagicMock()
    mock_client.patch = AsyncMock()

    row = await mod._set_account_enabled(
        mock_client, "tok", "guid-1", "alice@corp.com", enabled=False, dry_run=True
    )

    assert set(row.keys()) == _EXPECTED_ROW_KEYS


@pytest.mark.asyncio
async def test_live_ok_row_has_exactly_seven_keys():
    mod = _import_module()
    mock_resp = _make_mock_response(204)
    mock_client = MagicMock()
    mock_client.patch = AsyncMock(return_value=mock_resp)

    row = await mod._set_account_enabled(
        mock_client, "tok", "guid-1", "alice@corp.com", enabled=False, dry_run=False
    )

    assert set(row.keys()) == _EXPECTED_ROW_KEYS


@pytest.mark.asyncio
async def test_error_row_has_exactly_seven_keys():
    mod = _import_module()
    exc = httpx.ConnectError("network gone")
    mock_client = MagicMock()
    mock_client.patch = AsyncMock(side_effect=exc)

    row = await mod._set_account_enabled(
        mock_client, "tok", "guid-1", "alice@corp.com", enabled=False, dry_run=False
    )

    assert set(row.keys()) == _EXPECTED_ROW_KEYS


# ---------------------------------------------------------------------------
# timestamp_utc
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_timestamp_utc_is_present_and_iso_formatted():
    """timestamp_utc must be a valid ISO-8601 datetime string."""
    mod = _import_module()
    mock_client = MagicMock()
    mock_client.patch = AsyncMock()

    row = await mod._set_account_enabled(
        mock_client, "tok", "guid-1", "alice@corp.com", enabled=False, dry_run=True
    )

    assert "timestamp_utc" in row
    # Must parse cleanly as a UTC-aware ISO-8601 string
    parsed = datetime.fromisoformat(row["timestamp_utc"])
    assert parsed.tzinfo is not None


# _write_results is now write_results_csv in shared.io; tests live in tests/test_io.py.


# ---------------------------------------------------------------------------
# main() — gap-013: dry-run against raw user_ids must need no credentials;
# dry-run against UPNs still needs resolution (a real Graph lookup either way).
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_main_dry_run_user_id_never_acquires_credentials(monkeypatch, tmp_path):
    """--user-id --dry-run needs no resolution -- unlock_rw/acquire_token_async
    must never be called."""
    mod = _import_module()
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock(side_effect=AssertionError("no unlock in dry-run")))
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("no auth in dry-run")))
    monkeypatch.setattr(mod, "write_results_csv",
                        lambda rows, stem, output_path=None: tmp_path / "x.csv")
    monkeypatch.setattr(
        sys, "argv",
        ["disable-entra-user.py", "--user-id", "guid-1,guid-2", "--action", "disable", "--dry-run"],
    )
    rc = await mod.main()
    assert rc == 0


@pytest.mark.asyncio
async def test_main_dry_run_upn_never_resolves(monkeypatch, tmp_path):
    """--upn --dry-run (RES-01/D1): STAGE is now ALWAYS credential-free, including a
    UPN input -- resolution (and its live Graph lookup) is deferred to SUBMIT only.
    Previously a --upn --dry-run still ran a live, single-tenant Graph lookup; this
    locks the fix (unlock_rw/acquire_token_async/resolve_user must never be called)."""
    mod = _import_module()
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock(side_effect=AssertionError("no unlock in dry-run")))
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("no auth in dry-run")))
    monkeypatch.setattr(mod, "resolve_user", AsyncMock(side_effect=AssertionError("no resolve in dry-run")))
    monkeypatch.setattr(mod, "write_results_csv",
                        lambda rows, stem, output_path=None: tmp_path / "x.csv")
    monkeypatch.setattr(
        sys, "argv",
        ["disable-entra-user.py", "--upn", "alice@corp.com", "--action", "disable", "--dry-run"],
    )
    rc = await mod.main()
    assert rc == 0


# ---------------------------------------------------------------------------
# main() -- SUBMIT: resolve via shared.resolve, act on the resolved identity,
# and REFUSE (never act) on an ambiguous/zero/errored resolve (RES-01/02/04/06).
# ---------------------------------------------------------------------------

def _patch_submit_common(mod, monkeypatch, tmp_path):
    """Returns the fake get_confidential_app mock (so callers can assert on it) --
    patched at shared.addons.context.get_confidential_app, the real seam
    ctx.client("graph", write=True, tenant_id=...) resolves it through, not this
    script's own module-level name (which no longer calls it directly)."""
    monkeypatch.setenv("DEFENDER_TENANT_ID", "t")
    monkeypatch.setenv("GRAPH_RW_CLIENT_ID", "c")
    monkeypatch.setenv("GRAPH_RW_CLIENT_SECRET", "s")
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())
    import shared.addons.context as addons_context
    fake_gca = MagicMock()
    monkeypatch.setattr(addons_context, "get_confidential_app", fake_gca)
    monkeypatch.setattr(mod, "build_user_providers", lambda: ["fake-provider"])
    monkeypatch.setattr(mod, "write_results_csv",
                        lambda rows, stem, output_path=None: tmp_path / "x.csv")

    class _CM:
        async def __aenter__(self): return MagicMock()
        async def __aexit__(self, *a): return False
    monkeypatch.setattr(mod, "make_client", lambda cfg: _CM())
    return fake_gca


@pytest.mark.asyncio
async def test_main_submit_upn_resolves_and_acts_on_resolved_identity(monkeypatch, tmp_path):
    """--upn --execute (no --dry-run): resolves via shared.resolve, then acts on the
    RESOLVED native_id/tenant_id -- never re-derives them from ambient env (RES-04)."""
    mod = _import_module()
    fake_gca = _patch_submit_common(mod, monkeypatch, tmp_path)

    ident = mod.ResolvedIdentity(
        platform="graph", tenant_id="t-resolved", tenant_name="Resolved",
        native_id="guid-resolved", label="alice@corp.com",
    )

    async def fake_resolve_user(identifier, *, providers):
        assert identifier == "alice@corp.com"
        return mod.ResolveResult(identifier=identifier, matched=[ident], searched=["graph/Resolved"])

    monkeypatch.setattr(mod, "resolve_user", fake_resolve_user)
    acquire = AsyncMock(return_value="tok")
    monkeypatch.setattr("shared.platform.graph.acquire_token_async", acquire)

    set_enabled = AsyncMock(return_value={
        "input_value": "alice@corp.com", "user_id": "guid-resolved", "upn": "alice@corp.com",
        "action": "disable", "status": "ok", "detail": "", "timestamp_utc": "2026-01-01T00:00:00+00:00",
    })
    monkeypatch.setattr(mod, "_set_account_enabled", set_enabled)

    monkeypatch.setattr(
        sys, "argv",
        ["disable-entra-user.py", "--upn", "alice@corp.com", "--action", "disable"],
    )
    rc = await mod.main()
    assert rc == 0
    # Acted on the RESOLVED tenant's app/token, and the resolved native id -- not raw env.
    call_args = fake_gca.call_args
    assert call_args is not None and call_args.args[0] == "t-resolved"
    set_enabled.assert_awaited_once()
    await_args = set_enabled.await_args
    assert await_args is not None and await_args.args[2] == "guid-resolved"   # user_id


@pytest.mark.asyncio
async def test_main_submit_ambiguous_resolve_aborts_no_destructive_call(monkeypatch, tmp_path):
    """require_unique refuses on >1 match -- the destructive PATCH must never fire."""
    mod = _import_module()
    _patch_submit_common(mod, monkeypatch, tmp_path)

    a = mod.ResolvedIdentity(platform="graph", tenant_id="t-a", tenant_name="Alpha", native_id="g1", label="alice@corp.com")
    b = mod.ResolvedIdentity(platform="graph", tenant_id="t-b", tenant_name="Bravo", native_id="g2", label="alice@corp.com")

    async def fake_resolve_user(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=[a, b], searched=["graph/Alpha", "graph/Bravo"])

    monkeypatch.setattr(mod, "resolve_user", fake_resolve_user)
    monkeypatch.setattr("shared.platform.graph.acquire_token_async", AsyncMock(side_effect=AssertionError("must not auth")))
    set_enabled = AsyncMock(side_effect=AssertionError("must not act on an ambiguous resolve"))
    monkeypatch.setattr(mod, "_set_account_enabled", set_enabled)

    monkeypatch.setattr(
        sys, "argv",
        ["disable-entra-user.py", "--upn", "alice@corp.com", "--action", "disable"],
    )
    rc = await mod.main()
    assert rc == 1
    set_enabled.assert_not_awaited()


@pytest.mark.asyncio
async def test_main_submit_raw_guid_short_circuits_resolve(monkeypatch, tmp_path):
    """A raw --user-id already matching the GUID form skips shared.resolve entirely
    (it's already a native, unambiguous target) and acts in the fallback tenant."""
    mod = _import_module()
    _patch_submit_common(mod, monkeypatch, tmp_path)
    monkeypatch.setattr(mod, "resolve_user", AsyncMock(side_effect=AssertionError("must not resolve a raw GUID")))
    monkeypatch.setattr("shared.platform.graph.acquire_token_async", AsyncMock(return_value="tok"))
    set_enabled = AsyncMock(return_value={
        "input_value": "11111111-2222-3333-4444-555555555555", "user_id": "11111111-2222-3333-4444-555555555555",
        "upn": "", "action": "disable", "status": "ok", "detail": "", "timestamp_utc": "2026-01-01T00:00:00+00:00",
    })
    monkeypatch.setattr(mod, "_set_account_enabled", set_enabled)
    monkeypatch.setattr(
        sys, "argv",
        ["disable-entra-user.py", "--user-id", "11111111-2222-3333-4444-555555555555",
         "--action", "disable"],
    )
    rc = await mod.main()
    assert rc == 0
    set_enabled.assert_awaited_once()


@pytest.mark.asyncio
async def test_main_submit_missing_rw_creds_clean_exit_not_traceback(monkeypatch, tmp_path, capsys):
    """Regression test: GRAPH_RW_CLIENT_ID/
    SECRET entirely absent (not merely locked) must produce a clean single-line
    stderr message and return 1 -- not an unhandled MissingCredentialsError
    traceback. Still goes through ctx.aclose() via the existing finally. Uses a
    raw GUID --user-id (short-circuits shared.resolve, no network) so the only
    thing missing is the GRAPH_RW credential itself."""
    mod = _import_module()
    monkeypatch.setenv("DEFENDER_TENANT_ID", "t")
    monkeypatch.delenv("GRAPH_RW_CLIENT_ID", raising=False)
    monkeypatch.delenv("GRAPH_RW_CLIENT_SECRET", raising=False)
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())
    monkeypatch.setattr(mod, "resolve_user", AsyncMock(side_effect=AssertionError("must not resolve a raw GUID")))
    monkeypatch.setattr(
        sys, "argv",
        ["disable-entra-user.py", "--user-id", "11111111-2222-3333-4444-555555555555",
         "--action", "disable"],
    )
    rc = await mod.main()
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.err.strip() != ""
    assert len(captured.err.strip().splitlines()) == 1
    assert "Traceback" not in captured.err


@pytest.mark.asyncio
async def test_submit_account_changes_interleaved_multitenant_preserves_input_order(monkeypatch):
    """FIX-1 (ordering + hoisting together): interleaved multi-tenant input (A-user, B-user,
    A-user) must produce output rows in input order (A, B, A) while still achieving exactly
    ONE httpx client open and ONE token acquisition per tenant (2 total). Drives the REAL
    submit_account_changes() with only make_client/retry_send/get_confidential_app/
    acquire_token_async faked."""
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
        app_calls.append(tenant_id)
        return object()

    monkeypatch.setattr("shared.addons.context.get_confidential_app", fake_get_confidential_app)

    acquire_calls: list = []

    async def fake_acquire(app, scopes):
        acquire_calls.append(1)
        return f"tok-{len(acquire_calls)}"

    monkeypatch.setattr("shared.platform.graph.acquire_token_async", fake_acquire)

    from shared.addons.context import AddonContext
    ctx = AddonContext(
        env={"GRAPH_RW_CLIENT_ID": "rw-client-id", "GRAPH_RW_CLIENT_SECRET": "rw-secret"},
        cfg=mod.load_config(),
    )

    # Interleaved two-tenant input: tenant-a, tenant-b, tenant-a
    inputs = [
        ("11111111-1111-1111-1111-111111111111", False),  # -> fallback_tenant_id = tenant-a
        ("22222222-2222-2222-2222-222222222222", False),  # -> fallback_tenant_id = tenant-b
        ("33333333-3333-3333-3333-333333333333", False),  # -> fallback_tenant_id = tenant-a
    ]

    # Mock resolve to return alternating tenants
    tenant_sequence = ["tenant-a", "tenant-b", "tenant-a"]
    resolve_call_count = [0]

    async def fake_resolve_user_at_submit(raw, is_upn, fallback_tenant_id):
        idx = resolve_call_count[0]
        resolve_call_count[0] += 1
        if idx < len(tenant_sequence):
            return raw, tenant_sequence[idx], ""  # return the raw value as user_id for simplicity
        return raw, fallback_tenant_id, ""

    monkeypatch.setattr(mod, "_resolve_user_at_submit", fake_resolve_user_at_submit)

    rows = await mod.submit_account_changes(
        ctx,
        inputs,
        "disable",
        "fallback",
    )

    # Check output order matches input order
    output_target_ids = [r["target_id"] for r in rows]
    expected_order = [
        "11111111-1111-1111-1111-111111111111",
        "22222222-2222-2222-2222-222222222222",
        "33333333-3333-3333-3333-333333333333",
    ]
    assert output_target_ids == expected_order, (
        f"Output row order must match input order; got {output_target_ids}, "
        f"expected {expected_order}"
    )

    # Check hoisting: exactly 2 clients opened (one per tenant, not per user)
    assert len(open_calls) == 2, (
        f"Expected 2 httpx client opens (one per tenant), got {len(open_calls)}"
    )

    # Check hoisting: exactly 2 token acquisitions (one per tenant)
    assert len(acquire_calls) == 2, (
        f"Expected 2 token acquisitions (one per tenant), got {len(acquire_calls)}"
    )

    # Check hoisting: get_confidential_app called in order of first appearance (A, B)
    assert app_calls == ["tenant-a", "tenant-b"], (
        f"App calls should be in order of first tenant appearance; got {app_calls}"
    )


@pytest.mark.asyncio
async def test_submit_account_changes_retries_tenant_setup_after_failure(monkeypatch):
    """FIX-2 (fail-then-succeed): a transient tenant-setup failure (token acquisition
    raises AuthError) must NOT poison the tenant cache. User 1 (setup fails) is an
    error row; user 2 in the SAME tenant retries setup from scratch and succeeds.
    Exactly 2 token-acquisition attempts (1 failed + 1 succeeded) -- never a single
    cached exception reused for every later user of that tenant."""
    mod = _import_module()
    import shared.platform.base as _base_mod

    def fake_make_client(cfg, timeout=None):
        client = MagicMock()

        async def _aclose():
            pass
        client.aclose = _aclose
        return client

    monkeypatch.setattr(_base_mod, "make_client", fake_make_client)

    async def fake_retry_send(http_client, method, url, **kwargs):
        return _make_204()

    monkeypatch.setattr(mod, "retry_send", fake_retry_send)
    monkeypatch.setattr(
        "shared.addons.context.get_confidential_app",
        lambda tenant_id, cid, secret, cfg: object(),
    )

    acquire_calls: list = []

    async def fake_acquire(app, scopes):
        acquire_calls.append(1)
        if len(acquire_calls) == 1:
            raise mod.AuthError("transient token failure")
        return "tok"

    monkeypatch.setattr("shared.platform.graph.acquire_token_async", fake_acquire)

    async def fake_resolve_user_at_submit(raw, is_upn, fallback_tenant_id):
        return raw, "tenant-a", ""

    monkeypatch.setattr(mod, "_resolve_user_at_submit", fake_resolve_user_at_submit)

    from shared.addons.context import AddonContext
    ctx = AddonContext(
        env={"GRAPH_RW_CLIENT_ID": "rw-client-id", "GRAPH_RW_CLIENT_SECRET": "rw-secret"},
        cfg=mod.load_config(),
    )

    inputs = [("alice@corp.com", True), ("bob@corp.com", True)]

    rows = await mod.submit_account_changes(
        ctx,
        inputs,
        "disable",
        "fallback",
    )

    assert [r["target_id"] for r in rows] == ["alice@corp.com", "bob@corp.com"]
    assert rows[0]["status"] == "error"
    assert "transient token failure" in rows[0]["detail"]
    assert rows[1]["status"] == "ok"
    assert len(acquire_calls) == 2, (
        f"Expected 2 token-acquisition attempts (1 failed + 1 succeeded), got {len(acquire_calls)}"
    )


@pytest.mark.asyncio
async def test_submit_account_changes_persistent_tenant_failure_all_error_rows(monkeypatch):
    """Persistent tenant-setup failure, 3 users, one tenant: all 3 rows are errors, in
    input order, each carrying the exception text, and nothing raised. This fan-out
    behavior may already hold at HEAD -- this test pins it (no prior test covered it)."""
    mod = _import_module()
    import shared.platform.base as _base_mod

    def fake_make_client(cfg, timeout=None):
        client = MagicMock()

        async def _aclose():
            pass
        client.aclose = _aclose
        return client

    monkeypatch.setattr(_base_mod, "make_client", fake_make_client)
    monkeypatch.setattr(
        "shared.addons.context.get_confidential_app",
        lambda tenant_id, cid, secret, cfg: object(),
    )

    async def fake_acquire(app, scopes):
        raise mod.AuthError("tenant setup always fails")

    monkeypatch.setattr("shared.platform.graph.acquire_token_async", fake_acquire)

    async def fake_resolve_user_at_submit(raw, is_upn, fallback_tenant_id):
        return raw, "tenant-a", ""

    monkeypatch.setattr(mod, "_resolve_user_at_submit", fake_resolve_user_at_submit)

    from shared.addons.context import AddonContext
    ctx = AddonContext(
        env={"GRAPH_RW_CLIENT_ID": "rw-client-id", "GRAPH_RW_CLIENT_SECRET": "rw-secret"},
        cfg=mod.load_config(),
    )

    inputs = [("alice@corp.com", True), ("bob@corp.com", True), ("carol@corp.com", True)]

    rows = await mod.submit_account_changes(
        ctx,
        inputs,
        "disable",
        "fallback",
    )

    assert [r["status"] for r in rows] == ["error", "error", "error"]
    assert [r["target_id"] for r in rows] == [
        "alice@corp.com", "bob@corp.com", "carol@corp.com",
    ]
    for r in rows:
        assert "tenant setup always fails" in r["detail"]


def test_graphclient_is_imported():
    """disable-entra-user must import GraphClient from shared.platform.graph."""
    mod = _import_module()
    assert hasattr(mod, "GraphClient")
    source_text = Path("incident-response/disable-entra-user.py").read_text(encoding="utf-8")
    assert "from shared.platform.graph import GraphClient" in source_text
