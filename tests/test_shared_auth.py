"""Tests for shared.auth — get_confidential_app(), get_public_app(), acquire_token_async().

az-CLI helper tests (run_az_login(), check_az_graph_pim_scope(), etc.) live in
tests/test_shared_az.py."""
from __future__ import annotations

import pytest
from unittest.mock import MagicMock, patch, call


def _cfg():
    from shared.config import AppConfig
    return AppConfig()


@pytest.fixture(autouse=True)
def reset_token_cache():
    """Reset the module-level cache singleton between tests."""
    import shared.auth as auth_mod
    auth_mod._token_cache = None
    yield
    auth_mod._token_cache = None


# ── _get_token_cache() observability (fix-082, gap-074) ───────────────────────

def test_get_token_cache_logs_resolved_path_at_info(tmp_path, monkeypatch, caplog):
    """gap-074: the resolved cache path is visible in the transcript on first call."""
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    from shared.auth import _get_token_cache, _cache_path
    with caplog.at_level("INFO", logger="shared.auth"):
        _get_token_cache()
    expected_path = str(_cache_path())
    info_records = [r for r in caplog.records if r.levelname == "INFO"]
    assert any(expected_path in r.getMessage() for r in info_records)


def test_get_token_cache_logs_path_exactly_once_across_repeat_calls(tmp_path, monkeypatch, caplog):
    """Calling _get_token_cache() twice returns the same object and logs the path once."""
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    from shared.auth import _get_token_cache
    with caplog.at_level("INFO", logger="shared.auth"):
        first = _get_token_cache()
        second = _get_token_cache()
    assert first is second
    path_records = [r for r in caplog.records
                     if r.levelname == "INFO" and "token cache path resolved" in r.getMessage()]
    assert len(path_records) == 1


def test_get_token_cache_logs_warning_on_construction_failure(tmp_path, monkeypatch, caplog):
    """fix-082: a WARNING carries the exception type, detail, and resolved path — no more
    silent bare-except degradation to in-memory-only."""
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    from shared.auth import _get_token_cache, _cache_path
    boom = RuntimeError("DPAPI unavailable")
    with patch("shared.auth.msal_extensions.FilePersistence", side_effect=boom), \
         patch("shared.auth.msal_extensions.FilePersistenceWithDataProtection", side_effect=boom), \
         caplog.at_level("WARNING", logger="shared.auth"):
        cache = _get_token_cache()
    import msal
    assert isinstance(cache, msal.SerializableTokenCache)
    warning_records = [r for r in caplog.records if r.levelname == "WARNING"]
    combined = " ".join(r.getMessage() for r in warning_records)
    assert "RuntimeError" in combined
    assert "DPAPI unavailable" in combined
    assert str(_cache_path()) in combined


def test_get_token_cache_archives_existing_file_on_construction_failure(tmp_path, monkeypatch, caplog):
    """A pre-existing cache file that fails to load is renamed aside with a timestamped
    suffix, matching IntervalRegulator._load_state()'s recovery shape."""
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    from shared.auth import _get_token_cache, _cache_path
    path = _cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"corrupt-bytes")
    boom = RuntimeError("bad cache file")
    with patch("shared.auth.msal_extensions.FilePersistence", side_effect=boom), \
         patch("shared.auth.msal_extensions.FilePersistenceWithDataProtection", side_effect=boom), \
         caplog.at_level("WARNING", logger="shared.auth"):
        _get_token_cache()
    assert not path.exists(), "corrupt cache file must be moved aside, not left in place"
    archived = list(path.parent.glob(f"{path.name}.bak.*"))
    assert len(archived) == 1
    assert archived[0].read_bytes() == b"corrupt-bytes"


def test_archive_corrupt_cache_returns_none_when_nothing_to_archive(tmp_path):
    from shared.auth import _archive_corrupt_cache
    missing = tmp_path / "does-not-exist.bin"
    assert _archive_corrupt_cache(missing) is None


def test_archive_corrupt_cache_returns_archived_path_on_success(tmp_path):
    from shared.auth import _archive_corrupt_cache
    path = tmp_path / "token_cache.bin"
    path.write_bytes(b"data")
    result = _archive_corrupt_cache(path)
    assert result is not None
    assert result.exists()
    assert not path.exists()
    assert result.name.startswith("token_cache.bin.bak.")


def test_get_token_cache_returns_usable_cache_when_archive_rename_actually_fails(
    tmp_path, monkeypatch, caplog
):
    """The REAL _archive_corrupt_cache() helper never raises (its own OSError catch) —
    proving end-to-end that a locked-file rename failure still yields a usable in-memory
    fallback cache from _get_token_cache()."""
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    from shared.auth import _get_token_cache, _cache_path
    import msal
    path = _cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"corrupt")
    boom = RuntimeError("construction failed")
    with patch("shared.auth.msal_extensions.FilePersistence", side_effect=boom), \
         patch("shared.auth.msal_extensions.FilePersistenceWithDataProtection", side_effect=boom), \
         patch("pathlib.Path.rename", side_effect=OSError("locked")):
        cache = _get_token_cache()
    assert isinstance(cache, msal.SerializableTokenCache)


def test_cache_path_public_wrapper_matches_private(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    from shared.auth import cache_path, _cache_path
    assert cache_path() == _cache_path()


# ── _authority() (boost-033) ────────────────────────────────────────────────

def test_authority_for_guid_tenant():
    from shared.auth import _authority
    assert _authority("11111111-2222-3333-4444-555555555555") == (
        "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555"
    )


def test_authority_for_organizations_alias():
    from shared.auth import _authority
    assert _authority("organizations") == "https://login.microsoftonline.com/organizations"


def test_get_confidential_app_authority_contains_tenant(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    with patch("shared.auth._get_token_cache", return_value=MagicMock()), \
         patch("shared.auth.msal.ConfidentialClientApplication") as mock_app_cls:
        from shared.auth import get_confidential_app
        get_confidential_app("tenant-abc", "client1", "secret1", _cfg())
        _, kwargs = mock_app_cls.call_args
        assert "tenant-abc" in kwargs["authority"]


def test_get_confidential_app_ephemeral_authority_contains_tenant():
    with patch("shared.auth.msal.ConfidentialClientApplication") as mock_app_cls:
        from shared.auth import get_confidential_app_ephemeral
        get_confidential_app_ephemeral("tenant-eph", "client1", "secret1", _cfg())
        _, kwargs = mock_app_cls.call_args
        assert "tenant-eph" in kwargs["authority"]


def test_get_public_app_authority_contains_tenant(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    with patch("shared.auth._get_token_cache", return_value=MagicMock()), \
         patch("shared.auth.msal.PublicClientApplication") as mock_app_cls:
        from shared.auth import get_public_app
        get_public_app("tenant-pub", "client1", _cfg())
        _, kwargs = mock_app_cls.call_args
        assert "tenant-pub" in kwargs["authority"]


# ── get_confidential_app() ────────────────────────────────────────────────────

def test_get_confidential_app_calls_msal(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    with patch("shared.auth._get_token_cache") as mock_cache, \
         patch("shared.auth.msal.ConfidentialClientApplication") as mock_app_cls:
        mock_cache.return_value = MagicMock()
        from shared.auth import get_confidential_app
        get_confidential_app("tenant1", "client1", "secret1", _cfg())
        mock_app_cls.assert_called_once()
        args, kwargs = mock_app_cls.call_args
        assert args[0] == "client1"
        assert "tenant1" in kwargs["authority"]
        assert kwargs["client_credential"] == "secret1"


def test_get_confidential_app_passes_token_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    fake_cache = MagicMock()
    with patch("shared.auth._get_token_cache", return_value=fake_cache), \
         patch("shared.auth.msal.ConfidentialClientApplication") as mock_app_cls:
        from shared.auth import get_confidential_app
        get_confidential_app("t", "c", "s", _cfg())
        _, kwargs = mock_app_cls.call_args
        assert kwargs["token_cache"] is fake_cache


# ── get_public_app() ──────────────────────────────────────────────────────────

def test_get_public_app_calls_msal(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    with patch("shared.auth._get_token_cache") as mock_cache, \
         patch("shared.auth.msal.PublicClientApplication") as mock_app_cls:
        mock_cache.return_value = MagicMock()
        from shared.auth import get_public_app
        get_public_app("tenant1", "client1", _cfg())
        mock_app_cls.assert_called_once()
        args, kwargs = mock_app_cls.call_args
        assert args[0] == "client1"
        assert "tenant1" in kwargs["authority"]


# ── acquire_token_async() — confidential client ───────────────────────────────

async def test_acquire_token_async_returns_silent_token():
    """Cache hit path for confidential client — no network call."""
    import msal
    mock_app = MagicMock(spec=msal.ConfidentialClientApplication)
    mock_app.acquire_token_for_client.return_value = {
        "access_token": "cached_tok", "token_type": "Bearer"
    }
    from shared.auth import acquire_token_async
    token = await acquire_token_async(mock_app, ["https://example/.default"])
    assert token == "cached_tok"


async def test_acquire_token_async_confidential_calls_acquire_token_for_client_directly():
    """boost-033: the confidential-client path calls acquire_token_for_client() exactly
    once, with no explicit acquire_token_silent() pre-check ahead of it — MSAL Python has
    auto-checked its own cache inside acquire_token_for_client since 1.23 (repo pins
    1.37.0), so the pre-check was redundant work, not a distinct step."""
    import msal
    mock_app = MagicMock(spec=msal.ConfidentialClientApplication)
    mock_app.acquire_token_for_client.return_value = {
        "access_token": "fresh_tok", "token_type": "Bearer"
    }
    from shared.auth import acquire_token_async
    token = await acquire_token_async(mock_app, ["https://example/.default"])
    assert token == "fresh_tok"
    mock_app.acquire_token_for_client.assert_called_once_with(["https://example/.default"])
    mock_app.acquire_token_silent.assert_not_called()


async def test_acquire_token_async_raises_auth_error_on_msal_error():
    """MSAL error dict → AuthError with error details in message."""
    import msal
    mock_app = MagicMock(spec=msal.ConfidentialClientApplication)
    mock_app.acquire_token_for_client.return_value = {
        "error": "invalid_client",
        "error_description": "Bad credentials.",
    }
    from shared.auth import acquire_token_async, AuthError
    with pytest.raises(AuthError) as exc_info:
        await acquire_token_async(mock_app, ["https://example/.default"])
    assert "invalid_client" in str(exc_info.value)


# ── acquire_token_async() — public client ─────────────────────────────────────

async def test_acquire_token_async_public_client_uses_cached_account():
    """Public client cache hit must pass accounts[0] to acquire_token_silent."""
    import msal
    mock_app = MagicMock(spec=msal.PublicClientApplication)
    fake_account = {"username": "user@example.com"}
    mock_app.get_accounts.return_value = [fake_account]
    mock_app.acquire_token_silent.return_value = {
        "access_token": "pub_cached", "token_type": "Bearer"
    }
    from shared.auth import acquire_token_async
    token = await acquire_token_async(mock_app, ["https://pim/.default"])
    assert token == "pub_cached"
    # Verify it called with the account object, not None
    mock_app.acquire_token_silent.assert_called_once_with(
        ["https://pim/.default"], account=fake_account
    )


async def test_acquire_token_async_public_client_no_accounts_raises():
    """Public client with no cached accounts raises AuthError (no interactive flow here)."""
    import msal
    mock_app = MagicMock(spec=msal.PublicClientApplication)
    mock_app.get_accounts.return_value = []
    from shared.auth import acquire_token_async, AuthError
    with pytest.raises(AuthError) as exc_info:
        await acquire_token_async(mock_app, ["https://pim/.default"])
    assert "device-code" in str(exc_info.value).lower() or "cached" in str(exc_info.value).lower()


async def test_acquire_token_async_public_client_cache_miss_raises():
    """Public client with an account but a stale/missing cache entry raises AuthError."""
    import msal
    mock_app = MagicMock(spec=msal.PublicClientApplication)
    mock_app.get_accounts.return_value = [{"username": "u@t.com"}]
    mock_app.acquire_token_silent.return_value = None
    from shared.auth import acquire_token_async, AuthError
    with pytest.raises(AuthError):
        await acquire_token_async(mock_app, ["https://pim/.default"])


def test_remove_confidential_tokens_evicts_app_token(monkeypatch):
    """State-based: a seeded app-only access token is gone after eviction (F2).

    Asserts cache STATE (entry removed), not merely that a method was called —
    so the test fails if the eviction mechanism is wrong.
    """
    import msal
    from msal.token_cache import TokenCache
    from shared import auth

    cache = msal.SerializableTokenCache()
    cache.add({
        "client_id": "CID-RESET",
        "scope": ["https://graph.microsoft.com/.default"],
        "token_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        "response": {"access_token": "seeded-tok", "expires_in": 3600, "token_type": "Bearer"},
    })
    monkeypatch.setattr(auth, "_token_cache", cache)

    def _ats():
        return list(cache.search(TokenCache.CredentialType.ACCESS_TOKEN,
                                 query={"client_id": "CID-RESET", "home_account_id": None}))

    assert len(_ats()) == 1, "precondition: one app token seeded"
    removed = auth.remove_confidential_tokens("CID-RESET")
    assert removed == 1
    assert len(_ats()) == 0, "app token must be GONE after eviction"


def test_remove_confidential_tokens_empty_client_id_is_noop(monkeypatch):
    from shared import auth
    import msal
    monkeypatch.setattr(auth, "_token_cache", msal.SerializableTokenCache())
    assert auth.remove_confidential_tokens("") == 0


def test_remove_confidential_tokens_leaves_user_tokens(monkeypatch):
    """User tokens (with a home_account_id) must NOT be evicted by client reset."""
    import msal
    from msal.token_cache import TokenCache
    from shared import auth

    cache = msal.SerializableTokenCache()
    cache.add({
        "client_id": "CID-RESET",
        "scope": ["https://graph.microsoft.com/.default"],
        "token_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        "response": {
            "access_token": "user-tok", "expires_in": 3600, "token_type": "Bearer",
            "id_token_claims": {"sub": "u1", "oid": "u1", "tid": "t1", "preferred_username": "u@x"},
        },
        "id_token_claims": {"sub": "u1", "oid": "u1", "tid": "t1", "preferred_username": "u@x"},
    })
    monkeypatch.setattr(auth, "_token_cache", cache)
    removed = auth.remove_confidential_tokens("CID-RESET")
    remaining = list(cache.search(TokenCache.CredentialType.ACCESS_TOKEN, query={"client_id": "CID-RESET"}))
    assert removed == 0, "user (delegated) tokens are not app-only and must be preserved"
    assert len(remaining) == 1


# ── MSAL CA-trust + proxy inheritance from shared.tls_bootstrap.apply() ───────
#
# Empirically prove (not assume) that a REAL msal.PublicClientApplication
# built via get_public_app() inherits tls_bootstrap's patched CA-trust + resolved proxy,
# against the actually-installed msal==1.37.0 (confirmed via `pip show msal`).
#
# These tests construct a genuine msal.PublicClientApplication (not a MagicMock stand-in
# for the class) so the assertions inspect msal's real internal requests.Session. The ONLY
# thing mocked is msal.authority.tenant_discovery -- the network call MSAL's own Authority
# class makes to fetch OIDC metadata -- confirmed via source inspection
# (venv_linux/lib/python3.12/site-packages/msal/authority.py) to run strictly AFTER
# ClientApplication.__init__ has already built self.http_client, so mocking it does not
# touch the http_client object under test. login.microsoftonline.com is in msal's
# WELL_KNOWN_AUTHORITY_HOSTS, so no separate instance-discovery call happens either.

import os
import ssl

import requests
import requests.adapters


def _build_public_app_for_introspection():
    """Construct a REAL msal.PublicClientApplication via shared.auth.get_public_app(),
    mocking only the OIDC tenant-discovery network call so the app's genuine internal
    http_client (msal.throttled_http_client.ThrottledHttpClient wrapping a real
    requests.Session -- confirmed via source read of msal/application.py L652-669) is
    left fully intact for introspection.
    """
    fake_oidc_config = {
        "issuer": "https://login.microsoftonline.com/faketenant/v2.0",
        "authorization_endpoint": "https://login.microsoftonline.com/faketenant/oauth2/v2.0/authorize",
        "token_endpoint": "https://login.microsoftonline.com/faketenant/oauth2/v2.0/token",
    }
    with patch("msal.authority.tenant_discovery", return_value=dict(fake_oidc_config)), \
         patch("shared.auth._get_token_cache", return_value=MagicMock()):
        from shared.auth import get_public_app
        return get_public_app("faketenant", "fake-client-id", _cfg())


def _unwrap_msal_session(app) -> requests.Session:
    """Unwrap msal.throttled_http_client.ThrottledHttpClient -> the real requests.Session.

    A plain attribute access (`app.http_client.http_client`) is empirically correct (see
    msal/application.py L652-669 and msal/throttled_http_client.py L85-88) but pyright
    infers `app.http_client`'s type from msal's own (loose) type hints, which don't model
    the wrapper -- isolate the `# type: ignore` to this one helper instead of scattering it
    across every test.
    """
    session = app.http_client.http_client  # type: ignore[attr-defined]
    assert isinstance(session, requests.Session)
    return session


_BOOTSTRAP_ENV_KEYS = (
    "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE",
    "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
)


@pytest.fixture(autouse=True)
def _reset_tls_bootstrap_and_ssl_globals(monkeypatch):
    """tls_bootstrap.apply() mutates process-global state (ssl.SSLContext via
    truststore.inject_into_ssl(), ssl.create_default_context, urllib3's own SSLContext
    reference, os.environ) -- reset the idempotency flag before each test and restore
    every patched global after, mirroring tests/test_tls_bootstrap.py's own isolation
    fixtures (extended here to also cover ssl.SSLContext / urllib3_ssl.SSLContext, since
    unlike test_tls_bootstrap.py this file calls the REAL truststore.inject_into_ssl(),
    not a mocked stand-in).

    tls_bootstrap._apply_ca_trust()/_apply_proxy_env() write directly to os.environ via
    os.environ.setdefault() -- not through monkeypatch.setenv() -- so those exports must
    also be snapshotted/restored explicitly, or they leak into a later test in this same
    process (confirmed empirically: an unrestored REQUESTS_CA_BUNDLE silently steered a
    later apply() call down the explicit-bundle branch instead of the truststore branch
    it intended to exercise).

    Also mocks shared.proxy._resolve_pac_proxy() to always return "" (never a real PAC/
    WPAD network attempt): every test here that doesn't set cfg.proxy.https_proxy
    explicitly would otherwise reach resolve_proxy()'s PAC-discovery tier (bounded 2s
    timeout, degrades to "" on any failure per shared/proxy.py -- never raises), which is
    unrelated to what these tests verify (MSAL/FalconPy inheritance, not PAC resolution
    itself) and makes the test non-hermetic/network-dependent. The tests that DO test
    proxy inheritance set cfg.proxy.https_proxy explicitly, which resolve_proxy() checks
    BEFORE ever calling _resolve_pac_proxy() -- so this mock has no effect on them.

    Also restores requests.adapters._preloaded_ssl_context (a requests>=2.32 attribute
    truststore.inject_into_ssl() also patches, per truststore/_api.py -- absent in this
    repo's currently-pinned requests==2.31.0, but guarded defensively in case of a future
    upgrade) so a real truststore-patched context never leaks into a later, unrelated
    requests-based test in this same process.
    """
    import shared.tls_bootstrap as tls_bootstrap_mod
    import urllib3.util.ssl_ as urllib3_ssl_mod

    orig_ssl_context = ssl.SSLContext
    orig_create_default_context = ssl.create_default_context
    orig_urllib3_ssl_context = getattr(urllib3_ssl_mod, "SSLContext")
    _has_preloaded_ctx = hasattr(requests.adapters, "_preloaded_ssl_context")
    orig_preloaded_ctx = getattr(requests.adapters, "_preloaded_ssl_context", None)
    orig_env = {key: os.environ.get(key) for key in _BOOTSTRAP_ENV_KEYS}
    monkeypatch.setattr(tls_bootstrap_mod, "_applied", False)
    monkeypatch.setattr("shared.proxy._resolve_pac_proxy", lambda: "")
    yield
    ssl.SSLContext = orig_ssl_context
    ssl.create_default_context = orig_create_default_context
    if _has_preloaded_ctx:
        requests.adapters._preloaded_ssl_context = orig_preloaded_ctx  # type: ignore[attr-defined]
    setattr(urllib3_ssl_mod, "SSLContext", orig_urllib3_ssl_context)
    for key, value in orig_env.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value


def test_msal_public_app_session_trust_env_is_true_after_bootstrap(monkeypatch):
    """MSAL never touches .trust_env on its internal session (confirmed via source read
    of msal/application.py L652-669: only .verify and .proxies are set) -- proving
    requests' own trust_env=True default (which drives env-based proxy inheritance) is
    left intact after tls_bootstrap.apply() runs.
    """
    import shared.tls_bootstrap as tls_bootstrap
    cfg = _cfg()
    tls_bootstrap.apply(cfg)

    app = _build_public_app_for_introspection()
    session = _unwrap_msal_session(app)
    assert session.trust_env is True


def test_msal_public_app_session_resolves_https_proxy_set_by_bootstrap(monkeypatch):
    """Empirical proof, not an attribute check alone: call the REAL requests.Session's own
    merge_environment_settings() -- the exact method `requests` invokes internally on every
    request MSAL issues -- and confirm it resolves the proxy tls_bootstrap.apply() exported.
    Uses cfg.proxy.https_proxy (tier-1 explicit override in shared/proxy.py's
    resolve_proxy() precedence) rather than the HTTPS_PROXY env var directly, so this test
    never triggers a real PAC/WPAD network discovery attempt.
    """
    import shared.tls_bootstrap as tls_bootstrap
    from shared.config import ProxyConfig
    cfg = _cfg()
    cfg.proxy = ProxyConfig(https_proxy="http://proxy.example.corp:8080")
    tls_bootstrap.apply(cfg)
    assert os.environ.get("HTTPS_PROXY") == "http://proxy.example.corp:8080"

    app = _build_public_app_for_introspection()
    session = _unwrap_msal_session(app)
    resolved = session.merge_environment_settings(
        "https://graph.microsoft.com/v1.0/me", {}, None, None, None
    )
    assert resolved["proxies"].get("https") == "http://proxy.example.corp:8080"


def test_msal_public_app_session_verify_not_disabled_after_bootstrap(monkeypatch):
    """CA verification must never be silently turned off by the bootstrap."""
    import shared.tls_bootstrap as tls_bootstrap
    cfg = _cfg()
    tls_bootstrap.apply(cfg)

    app = _build_public_app_for_introspection()
    session = _unwrap_msal_session(app)
    assert session.verify is not False


def test_msal_public_app_inherits_truststore_patched_sslcontext(monkeypatch):
    """Proves the MECHANISM, not just the symptom. truststore.inject_into_ssl() (confirmed
    via source read of truststore/_api.py) explicitly patches BOTH ssl.SSLContext AND
    urllib3.util.ssl_.SSLContext (urllib3 caches its own reference), which matters because
    urllib3/util/ssl_.py's create_urllib3_context() builds its context via the bare name
    `SSLContext(PROTOCOL_TLS_CLIENT)` -- a lookup against urllib3's own module attribute,
    not ssl.create_default_context(). Since MSAL's session.verify stays a plain boolean
    (True) with no explicit CA bundle configured, requests/urllib3 build their SSLContext
    via exactly this patched code path -- proving MSAL inherits OS-trust-store
    verification with zero MSAL-side code change.
    """
    import shared.tls_bootstrap as tls_bootstrap
    import truststore
    import urllib3.util.ssl_ as urllib3_ssl
    cfg = _cfg()  # no explicit ca_bundle -> truststore branch
    tls_bootstrap.apply(cfg)

    app = _build_public_app_for_introspection()
    session = _unwrap_msal_session(app)
    assert session.verify is not False
    assert ssl.SSLContext is truststore.SSLContext
    assert getattr(urllib3_ssl, "SSLContext") is truststore.SSLContext


def test_msal_public_app_inherits_explicit_ca_bundle_via_requests_env_var_not_ssl_patch(
    tmp_path, monkeypatch
):
    """Empirically CORRECTS an inaccurate claim in shared/tls_bootstrap.py's own module
    docstring: it states the ssl.create_default_context patch "covers ... MSAL's/FalconPy's
    requests.Session". Source inspection of urllib3/util/ssl_.py's create_urllib3_context()
    shows urllib3 builds its SSLContext directly via `SSLContext(PROTOCOL_TLS_CLIENT)` and
    NEVER calls ssl.create_default_context() -- so that monkeypatch has zero effect on
    requests-based sessions (MSAL, FalconPy). The REAL mechanism for the explicit-bundle
    case is requests' own REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE env-var precedence, built into
    Session.merge_environment_settings() (see requests/sessions.py L845-861), which
    tls_bootstrap._apply_ca_trust() exports via os.environ.setdefault(). This test proves
    that env-var path end-to-end against MSAL's real session.
    """
    import shared.tls_bootstrap as tls_bootstrap
    from shared.config import ProxyConfig

    bundle = tmp_path / "corp-ca.pem"
    bundle.write_text("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n")
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    monkeypatch.delenv("CURL_CA_BUNDLE", raising=False)

    cfg = _cfg()
    cfg.proxy = ProxyConfig(ca_bundle=str(bundle))
    tls_bootstrap.apply(cfg)
    assert os.environ.get("REQUESTS_CA_BUNDLE") == str(bundle)

    app = _build_public_app_for_introspection()
    session = _unwrap_msal_session(app)
    resolved = session.merge_environment_settings(
        "https://graph.microsoft.com/v1.0/me", {}, None, None, None
    )
    assert resolved["verify"] == str(bundle)
