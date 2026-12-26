"""Tests for api/auth_reset.py -- POST /api/auth/reset (gap-068, D-02, gap-074).

Hermetic: mocks api.pim's MSAL app builder and the eligible-role cache; asserts
the preview-then-confirm safety gate, the msal scope's remove_account()-only
eviction (never a cache-file delete), the audit trail, and that no response body
carries a credential value. Follows tests/test_api_secrets.py's fixture style --
route functions are called directly, not through an HTTP client -- except for
the one test that needs FastAPI's own request-body validation (a malformed
confirm marker), which uses an httpx ASGI client like tests/test_api_pim.py.
"""
from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

import api.auth_reset as ar
import api.pim as pim
import api.secrets as secrets_api
from shared import secrets as shared_secrets
from server import app
from tests.forge_client import forge_headers

pytestmark = pytest.mark.asyncio

_TENANT_A = "11111111-1111-1111-1111-111111111111"
_TENANT_B = "22222222-2222-2222-2222-222222222222"


@pytest.fixture(autouse=True)
def _clean_state(monkeypatch):
    monkeypatch.delenv("AZURE_TENANT_IDS", raising=False)
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)
    pim._ELIGIBLE_CACHE.clear()
    pim._REFRESH_IN_PROGRESS.clear()
    pim._RESET_TOMBSTONES.clear()
    secrets_api._unlocked_at = None
    secrets_api._ro_unlocked_at = None
    yield
    pim._ELIGIBLE_CACHE.clear()
    pim._REFRESH_IN_PROGRESS.clear()
    pim._RESET_TOMBSTONES.clear()
    secrets_api._unlocked_at = None
    secrets_api._ro_unlocked_at = None


def _seed_cache_entry(cache_key: str, roles=None) -> None:
    pim._ELIGIBLE_CACHE[cache_key] = (
        datetime.now(timezone.utc), roles or [], None, None, [],
    )


class _FakeAsyncCM:
    """A minimal async-context-manager stand-in for ``shared.http.make_client``."""

    def __init__(self, value):
        self._value = value

    async def __aenter__(self):
        return self._value

    async def __aexit__(self, *exc):
        return False


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as c:
        yield c


def _fake_msal_app(usernames: list[str], *, authenticated: bool = False):
    """A fake MSAL app whose get_accounts()/remove_account() share mutable
    state, so a confirm's removal is actually observable on a subsequent
    get_accounts() call -- proving a real ``remove_account()`` eviction, not
    just a call assertion. ``authenticated=True`` also configures
    ``acquire_token_silent_with_error()`` to return a token, for tests that call through
    to ``pim.auth_status()`` and need it to report authenticated."""
    accounts = [{"username": u} for u in usernames]

    app_mock = MagicMock()
    app_mock.get_accounts.side_effect = lambda: list(accounts)
    if authenticated:
        app_mock.acquire_token_silent_with_error.return_value = {"access_token": "fake-token"}

    def _remove(acct):
        accounts.remove(acct)

    app_mock.remove_account.side_effect = _remove
    return app_mock, accounts


# ---------------------------------------------------------------------------
# Scope parsing / validation
# ---------------------------------------------------------------------------

async def test_unrecognized_scope_rejected_before_mutation():
    with pytest.raises(ar.HTTPException) as ei:
        await ar.reset_scope(ar.ResetBody(scope="bogus", confirm=True))
    assert ei.value.status_code == 400
    msg = str(ei.value.detail)
    for name in ("msal", "ro", "rw", "pim-tenant"):
        assert name in msg


async def test_pim_tenant_non_guid_suffix_rejected():
    with pytest.raises(ar.HTTPException) as ei:
        await ar.reset_scope(ar.ResetBody(scope="pim-tenant:not-a-guid", confirm=True))
    assert ei.value.status_code == 400


async def test_pim_tenant_well_formed_guid_not_in_known_set_rejected():
    with pytest.raises(ar.HTTPException) as ei:
        await ar.reset_scope(ar.ResetBody(scope=f"pim-tenant:{_TENANT_A}", confirm=True))
    assert ei.value.status_code == 400


async def test_pim_tenant_guid_in_env_tenant_ids_is_accepted_by_validation(monkeypatch):
    """A well-formed GUID that IS in AZURE_TENANT_IDS passes validation (does
    not raise) -- proves the known-tenant check is a real allowlist, not a
    blanket rejection of every pim-tenant scope."""
    monkeypatch.setenv("AZURE_TENANT_IDS", _TENANT_A)
    out = await ar.reset_scope(ar.ResetBody(scope=f"pim-tenant:{_TENANT_A}", confirm=True))
    assert out["confirmed"] is True


# ---------------------------------------------------------------------------
# msal scope -- preview / confirm safety gate
# ---------------------------------------------------------------------------

async def test_msal_preview_reports_would_clear_and_mutates_nothing():
    fake_app, accounts = _fake_msal_app(["user@example.com"])
    with patch.object(pim, "_build_app", return_value=fake_app):
        first = await ar.reset_scope(ar.ResetBody(scope="msal", confirm=False))
        second = await ar.reset_scope(ar.ResetBody(scope="msal", confirm=False))
    assert first == second
    assert first["confirmed"] is False
    assert first["would_clear"]["account_count"] == 1
    assert first["would_clear"]["usernames"] == ["user@example.com"]
    fake_app.remove_account.assert_not_called()
    assert len(accounts) == 1


async def test_msal_preview_reports_resolved_cache_path():
    fake_app, _accounts = _fake_msal_app([])
    with patch.object(pim, "_build_app", return_value=fake_app):
        out = await ar.reset_scope(ar.ResetBody(scope="msal", confirm=False))
    assert out["cache_path"] == str(ar.cache_path())


async def test_msal_confirm_removes_every_account_and_status_reports_unauthenticated():
    fake_app, accounts = _fake_msal_app(["user@example.com", "user2@example.com"])
    with patch.object(pim, "_build_app", return_value=fake_app):
        out = await ar.reset_scope(ar.ResetBody(scope="msal", confirm=True))
        assert out["confirmed"] is True
        assert out["cleared"]["account_count"] == 2
        assert fake_app.remove_account.call_count == 2
        assert accounts == []
        status = await pim.auth_status()
    assert status["authenticated"] is False


async def test_msal_confirm_does_not_touch_cache_file(tmp_path, monkeypatch):
    cache_file = tmp_path / "token_cache.bin"
    cache_file.write_bytes(b"not-really-a-cache")
    before_size = cache_file.stat().st_size
    monkeypatch.setattr(ar, "cache_path", lambda: cache_file)

    fake_app, _accounts = _fake_msal_app(["user@example.com"])
    with patch.object(pim, "_build_app", return_value=fake_app):
        await ar.reset_scope(ar.ResetBody(scope="msal", confirm=True))

    assert cache_file.exists()
    assert cache_file.stat().st_size == before_size


async def test_msal_confirm_appends_exactly_one_audit_event(monkeypatch):
    appended = []
    monkeypatch.setattr(ar, "append_audit_event", lambda event: appended.append(event))
    fake_app, _accounts = _fake_msal_app(["user@example.com"])
    with patch.object(pim, "_build_app", return_value=fake_app):
        await ar.reset_scope(ar.ResetBody(scope="msal", confirm=True))
    assert len(appended) == 1
    assert appended[0].event_type == "reset"
    assert appended[0].tier == "msal"


async def test_msal_preview_does_not_append_audit_event(monkeypatch):
    appended = []
    monkeypatch.setattr(ar, "append_audit_event", lambda event: appended.append(event))
    fake_app, _accounts = _fake_msal_app(["user@example.com"])
    with patch.object(pim, "_build_app", return_value=fake_app):
        await ar.reset_scope(ar.ResetBody(scope="msal", confirm=False))
    assert appended == []


async def test_malformed_confirm_marker_rejected_without_mutation(client):
    """A ``confirm`` value pydantic cannot coerce to a boolean is rejected by
    FastAPI's own request validation (422) before the route body even runs --
    the request never reaches the msal branch, so nothing is cleared."""
    fake_app, accounts = _fake_msal_app(["user@example.com"])
    with patch.object(pim, "_build_app", return_value=fake_app):
        resp = await client.post(
            "/api/auth/reset", json={"scope": "msal", "confirm": "banana"}
        )
    assert 400 <= resp.status_code < 500
    assert resp.status_code != 403
    fake_app.remove_account.assert_not_called()
    assert len(accounts) == 1


# ---------------------------------------------------------------------------
# pim-tenant scope (D-02) -- tenant-scoped cache reset
# ---------------------------------------------------------------------------

async def test_pim_tenant_preview_reports_count_without_mutating():
    key_a = pim._aggregate_cache_key("user@example.com", [_TENANT_A])
    _seed_cache_entry(key_a, roles=[{"role": "Security Reader"}])

    out = await ar.reset_scope(ar.ResetBody(scope=f"pim-tenant:{_TENANT_A}", confirm=False))

    assert out["confirmed"] is False
    assert out["would_clear"]["cache_entry_count"] == 1
    assert key_a in pim._ELIGIBLE_CACHE  # untouched


async def test_pim_tenant_confirm_clears_only_that_tenants_entries():
    """Entries for tenant A and tenant B present; reset tenant A only -- B's
    entries survive (the selective-clear load-bearing test)."""
    key_a = pim._aggregate_cache_key("user@example.com", [_TENANT_A])
    key_b = pim._aggregate_cache_key("user@example.com", [_TENANT_B])
    _seed_cache_entry(key_a, roles=[{"role": "A-role"}])
    _seed_cache_entry(key_b, roles=[{"role": "B-role"}])

    out = await ar.reset_scope(ar.ResetBody(scope=f"pim-tenant:{_TENANT_A}", confirm=True))

    assert out["confirmed"] is True
    assert out["cleared"]["cache_entry_count"] == 1
    assert key_a not in pim._ELIGIBLE_CACHE
    assert key_b in pim._ELIGIBLE_CACHE


async def test_pim_tenant_confirm_clears_disk_mirror_alongside_memory(tmp_path, monkeypatch):
    monkeypatch.setattr(pim, "_DISK_CACHE_PATH", tmp_path / "pim-eligible-cache.json")
    key_a = pim._aggregate_cache_key("user@example.com", [_TENANT_A])
    key_b = pim._aggregate_cache_key("user@example.com", [_TENANT_B])
    _seed_cache_entry(key_a)
    _seed_cache_entry(key_b)
    pim._save_disk_cache(key_a, [], None, None, [])
    pim._save_disk_cache(key_b, [], None, None, [])

    await ar.reset_scope(ar.ResetBody(scope=f"pim-tenant:{_TENANT_A}", confirm=True))

    assert pim._load_disk_cache(key_a) is None
    assert pim._load_disk_cache(key_b) is not None


async def test_pim_tenant_confirm_leaves_msal_sign_in_authenticated(monkeypatch):
    monkeypatch.setattr(pim, "has_cached_account", lambda: True)   # the local cache holds the signed-in account
    key_a = pim._aggregate_cache_key("user@example.com", [_TENANT_A])
    _seed_cache_entry(key_a)
    fake_app, _accounts = _fake_msal_app(["user@example.com"], authenticated=True)

    with patch.object(pim, "_build_app", return_value=fake_app):
        out = await ar.reset_scope(ar.ResetBody(scope=f"pim-tenant:{_TENANT_A}", confirm=True))
        assert out["confirmed"] is True
        status = await pim.auth_status()

    assert status["authenticated"] is True


async def test_pim_tenant_confirm_leaves_ro_and_rw_unchanged():
    key_a = pim._aggregate_cache_key("user@example.com", [_TENANT_A])
    _seed_cache_entry(key_a)

    with patch.object(secrets_api, "lock_ro") as lock_ro_mock, \
         patch.object(secrets_api, "lock_rw") as lock_rw_mock:
        await ar.reset_scope(ar.ResetBody(scope=f"pim-tenant:{_TENANT_A}", confirm=True))

    lock_ro_mock.assert_not_called()
    lock_rw_mock.assert_not_called()


async def test_pim_tenant_zero_entries_previews_and_confirms_as_zero(monkeypatch):
    """A tenant that IS known (env-configured) but has no cached entries yet
    previews and confirms cleanly reporting zero -- never an error."""
    monkeypatch.setenv("AZURE_TENANT_IDS", _TENANT_A)

    preview = await ar.reset_scope(ar.ResetBody(scope=f"pim-tenant:{_TENANT_A}", confirm=False))
    assert preview["would_clear"]["cache_entry_count"] == 0

    confirm = await ar.reset_scope(ar.ResetBody(scope=f"pim-tenant:{_TENANT_A}", confirm=True))
    assert confirm["cleared"]["cache_entry_count"] == 0


async def test_pim_tenant_reset_tombstone_blocks_inflight_background_refresh():
    """A background refresh already in flight for a key WHEN the reset lands
    must not silently re-populate the just-cleared entry moments later
    (T-10-06-06) -- the tombstone set by clear_eligible_cache_entries() is
    consumed by _refresh_eligible_bg() instead of being ignored."""
    key_a = pim._aggregate_cache_key("user@example.com", [_TENANT_A])
    _seed_cache_entry(key_a, roles=[{"role": "stale"}])
    pim._REFRESH_IN_PROGRESS.add(key_a)

    # The reset lands while the (simulated) background refresh is in flight.
    await ar.reset_scope(ar.ResetBody(scope=f"pim-tenant:{_TENANT_A}", confirm=True))
    assert key_a not in pim._ELIGIBLE_CACHE
    assert key_a in pim._RESET_TOMBSTONES

    async def _fake_resolve_session(client):
        return MagicMock(), "user@example.com", MagicMock(), [_TENANT_A], {}, False

    async def _fake_enumerate_tenants(*a, **kw):
        return [{"role": "should-not-land"}], None, None, []

    with patch.object(pim, "_resolve_session", _fake_resolve_session), \
         patch.object(pim, "_enumerate_tenants", _fake_enumerate_tenants), \
         patch.object(pim, "make_client", lambda cfg, timeout=None: _FakeAsyncCM(MagicMock())):
        await pim._refresh_eligible_bg(key_a, ("entra", "arm"))

    # The stale in-flight write is suppressed -- the reset wins, and the
    # tombstone is consumed (one-shot) so a later, legitimate refresh is not
    # permanently blocked.
    assert key_a not in pim._ELIGIBLE_CACHE
    assert key_a not in pim._RESET_TOMBSTONES


# ---------------------------------------------------------------------------
# ro / rw scopes -- delegate to api/secrets.py's lock routes, never a value
# ---------------------------------------------------------------------------

async def test_ro_preview_reports_key_count_and_names_without_clearing(monkeypatch):
    monkeypatch.setattr(shared_secrets, "ro_injected_keys", lambda: ["SENTINEL_RO_CLIENT_ID"])
    out = await ar.reset_scope(ar.ResetBody(scope="ro", confirm=False))
    assert out["confirmed"] is False
    assert out["would_clear"]["key_count"] == 1
    assert out["would_clear"]["key_names"] == ["SENTINEL_RO_CLIENT_ID"]


async def test_rw_preview_reports_key_count_and_names_without_clearing(monkeypatch):
    monkeypatch.setattr(
        shared_secrets, "rw_injected_keys",
        lambda: ["FALCON_RW_CLIENT_ID", "FALCON_RW_CLIENT_SECRET"],
    )
    out = await ar.reset_scope(ar.ResetBody(scope="rw", confirm=False))
    assert out["confirmed"] is False
    assert out["would_clear"]["key_count"] == 2
    assert set(out["would_clear"]["key_names"]) == {
        "FALCON_RW_CLIENT_ID", "FALCON_RW_CLIENT_SECRET",
    }


async def test_ro_confirm_calls_lock_ro_and_resets_session_bookkeeping():
    """Confirm delegates to api.secrets.lock_ro() (the SAME function the
    /lock-ro route calls) rather than reimplementing eviction -- proven by
    both the underlying shared.secrets.lock_ro() call AND api/secrets.py's
    OWN idle-timer bookkeeping (_ro_unlocked_at) resetting, which a bare
    shared.secrets.lock_ro() call alone would not do."""
    secrets_api._ro_unlocked_at = 123.0
    with patch.object(shared_secrets, "ro_injected_keys", return_value=["SENTINEL_RO_CLIENT_ID"]), \
         patch.object(shared_secrets, "lock_ro") as lock_ro_mock:
        out = await ar.reset_scope(ar.ResetBody(scope="ro", confirm=True))
    assert out["confirmed"] is True
    assert out["cleared"]["key_count"] == 1
    lock_ro_mock.assert_called_once()
    assert secrets_api._ro_unlocked_at is None


async def test_rw_confirm_calls_lock_rw_and_resets_session_bookkeeping():
    secrets_api._unlocked_at = 123.0
    with patch.object(shared_secrets, "rw_injected_keys", return_value=["FALCON_RW_CLIENT_ID"]), \
         patch.object(shared_secrets, "lock_rw") as lock_rw_mock:
        out = await ar.reset_scope(ar.ResetBody(scope="rw", confirm=True))
    assert out["confirmed"] is True
    assert out["cleared"]["key_count"] == 1
    lock_rw_mock.assert_called_once()
    assert secrets_api._unlocked_at is None


async def test_ro_already_locked_confirm_is_zero_no_op():
    with patch.object(shared_secrets, "ro_injected_keys", return_value=[]):
        out = await ar.reset_scope(ar.ResetBody(scope="ro", confirm=True))
    assert out["confirmed"] is True
    assert out["cleared"]["key_count"] == 0


async def test_rw_already_locked_confirm_is_zero_no_op():
    with patch.object(shared_secrets, "rw_injected_keys", return_value=[]):
        out = await ar.reset_scope(ar.ResetBody(scope="rw", confirm=True))
    assert out["confirmed"] is True
    assert out["cleared"]["key_count"] == 0


async def test_ro_confirm_appends_exactly_one_reset_audit_event(monkeypatch):
    appended = []
    monkeypatch.setattr(ar, "append_audit_event", lambda event: appended.append(event))
    with patch.object(shared_secrets, "ro_injected_keys", return_value=["SENTINEL_RO_CLIENT_ID"]), \
         patch.object(shared_secrets, "lock_ro"):
        await ar.reset_scope(ar.ResetBody(scope="ro", confirm=True))
    assert len(appended) == 1
    assert appended[0].event_type == "reset"
    assert appended[0].tier == "ro"


async def test_rw_confirm_appends_exactly_one_reset_audit_event(monkeypatch):
    appended = []
    monkeypatch.setattr(ar, "append_audit_event", lambda event: appended.append(event))
    with patch.object(shared_secrets, "rw_injected_keys", return_value=["FALCON_RW_CLIENT_ID"]), \
         patch.object(shared_secrets, "lock_rw"):
        await ar.reset_scope(ar.ResetBody(scope="rw", confirm=True))
    assert len(appended) == 1
    assert appended[0].event_type == "reset"
    assert appended[0].tier == "rw"


async def test_no_response_body_contains_a_credential_value(monkeypatch):
    """Neither the ro nor rw preview response body contains any os.environ
    VALUE for an injected key -- only names."""
    monkeypatch.setenv("SENTINEL_RO_CLIENT_ID", "super-secret-ro-value")
    monkeypatch.setattr(shared_secrets, "ro_injected_keys", lambda: ["SENTINEL_RO_CLIENT_ID"])
    monkeypatch.setenv("FALCON_RW_CLIENT_SECRET", "super-secret-rw-value")
    monkeypatch.setattr(shared_secrets, "rw_injected_keys", lambda: ["FALCON_RW_CLIENT_SECRET"])

    ro_preview = await ar.reset_scope(ar.ResetBody(scope="ro", confirm=False))
    rw_preview = await ar.reset_scope(ar.ResetBody(scope="rw", confirm=False))

    for value in ("super-secret-ro-value", "super-secret-rw-value"):
        assert value not in str(ro_preview)
        assert value not in str(rw_preview)


async def test_unexpected_exception_yields_classified_error_no_raw_traceback():
    """An unexpected exception inside a branch (here: ro_injected_keys()
    itself blowing up) never reaches the caller as a raw traceback/upstream
    error string -- it's classified + translated into a short structured
    message (fix-083's rule, extended to this endpoint's own error handling)."""
    with patch.object(
        shared_secrets, "ro_injected_keys",
        side_effect=RuntimeError("boom: some internal implementation detail"),
    ):
        with pytest.raises(ar.HTTPException) as ei:
            await ar.reset_scope(ar.ResetBody(scope="ro", confirm=False))
    assert 400 <= ei.value.status_code < 600
    msg = str(ei.value.detail)
    assert "boom" not in msg
    assert "Traceback" not in msg


async def test_unexpected_msal_build_failure_does_not_500_as_raw_traceback():
    """The msal scope's own MSAL app-build failure (mirrors auth_status's
    degrade-gracefully contract) is also classified, not a raw traceback."""
    with patch.object(pim, "_build_app",
                       side_effect=ValueError("Unable to get authority configuration")):
        with pytest.raises(ar.HTTPException) as ei:
            await ar.reset_scope(ar.ResetBody(scope="msal", confirm=False))
    assert 400 <= ei.value.status_code < 600
    assert "Traceback" not in str(ei.value.detail)
