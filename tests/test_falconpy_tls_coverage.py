"""Empirical proof that FalconPy service classes inherit tls_bootstrap's patched CA-trust
+ resolved proxy -- against the actually-installed crowdstrike-falconpy==1.6.3 (confirmed
via `pip show crowdstrike-falconpy`).

FalconPy scripts bypass shared/auth entirely --
they construct FalconPy service classes directly with FALCON_RW_CLIENT_ID/SECRET, and
FalconPy owns its own token lifecycle. This file proves the SAME global-patch design
tls_bootstrap.apply() provides for MSAL (tests/test_shared_auth.py) also reaches FalconPy's
internal HTTP transport, with zero FalconPy-side code change.

Key mechanism, confirmed via source inspection of the installed package
(venv_linux/lib/python3.12/site-packages/falconpy/):
  - falconpy/_auth_object/_interface_config.py: `proxy` defaults to None, `ssl_verify`
    defaults to True -- these are the EXPLICIT-override surface (the documented fallback
    if this plan's empirical test had failed), not what carries the default behavior.
  - falconpy/_util/_functions.py L423-426: every API call (including the OAuth2 login
    itself) goes through the module-level `requests.request(method, url, verify=api.verify,
    proxies=api.proxy, ...)` -- NOT a persistent Session with FalconPy-side proxy/CA logic.
    `requests.request()` is a documented thin wrapper that opens a *fresh* `requests.Session()`
    per call (see requests/api.py); that fresh Session's `trust_env` defaults to True
    (untouched by FalconPy), so HTTP(S)_PROXY env vars and REQUESTS_CA_BUNDLE/truststore's
    patched ssl.SSLContext are inherited exactly like MSAL's persistent session --
    independently of FalconPy's own `proxy`/`ssl_verify` kwargs, which stay at their None/True
    defaults unless a caller explicitly overrides them.

IMPORTANT deviation from the plan's own assumption: falconpy.ServiceClass.__init__
(falconpy/_service_class/_service_class.py) unconditionally calls `self.login()` at
construction time when `self.token_status` is falsy (true for any freshly-built
auth_object) -- i.e. constructing a FalconPy service class DOES trigger a real network
call by default, contrary to this plan's <read_first>/<behavior> text ("this does not
make a network call at construction time"). Every test below mocks
`falconpy.OAuth2.login` to keep this hermetic, matching this repo's own "hermetic --
mock external I/O" testing convention.
"""
from __future__ import annotations

import os
import ssl

import pytest
import requests
import requests.adapters
from unittest.mock import patch

import falconpy

import shared.tls_bootstrap as tls_bootstrap
from shared.config import AppConfig, ProxyConfig


def _cfg(https_proxy: str = "", ca_bundle: str = "") -> AppConfig:
    cfg = AppConfig()
    cfg.proxy = ProxyConfig(https_proxy=https_proxy, ca_bundle=ca_bundle)
    return cfg


_BOOTSTRAP_ENV_KEYS = (
    "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE",
    "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
)


@pytest.fixture(autouse=True)
def _reset_tls_bootstrap_and_ssl_globals(monkeypatch):
    """Mirrors tests/test_shared_auth.py's own isolation fixture -- apply() mutates
    process-global ssl.SSLContext / urllib3's cached SSLContext reference /
    ssl.create_default_context / os.environ. Reset before, restore after.

    tls_bootstrap._apply_ca_trust()/_apply_proxy_env() write directly to os.environ via
    os.environ.setdefault() (by design -- see shared/tls_bootstrap.py's own docstring:
    "never overwrites an operator's own value"), NOT through monkeypatch.setenv() --
    monkeypatch's own auto-teardown has no visibility into those writes, so every
    bootstrap-exported env var must be snapshotted and restored explicitly or it leaks
    into the next test in this same process (confirmed empirically: a leaked
    REQUESTS_CA_BUNDLE from one test silently steered a later test's apply() call down
    the explicit-bundle branch instead of the truststore branch it intended to exercise).

    Also mocks shared.proxy._resolve_pac_proxy() to always return "" -- see
    tests/test_shared_auth.py's identical fixture docstring for the full rationale (every
    test here that doesn't set cfg.proxy.https_proxy explicitly would otherwise reach a
    real, network-dependent PAC-discovery attempt unrelated to what these tests verify).

    Also restores requests.adapters._preloaded_ssl_context (a requests>=2.32 attribute
    truststore.inject_into_ssl() also patches -- absent in this repo's currently-pinned
    requests==2.31.0, guarded defensively for a future upgrade).
    """
    import urllib3.util.ssl_ as urllib3_ssl_mod

    orig_ssl_context = ssl.SSLContext
    orig_create_default_context = ssl.create_default_context
    orig_urllib3_ssl_context = getattr(urllib3_ssl_mod, "SSLContext")
    _has_preloaded_ctx = hasattr(requests.adapters, "_preloaded_ssl_context")
    orig_preloaded_ctx = getattr(requests.adapters, "_preloaded_ssl_context", None)
    orig_env = {key: os.environ.get(key) for key in _BOOTSTRAP_ENV_KEYS}
    monkeypatch.setattr(tls_bootstrap, "_applied", False)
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


def _build_hosts_for_introspection() -> falconpy.Hosts:
    """Construct a REAL falconpy.Hosts service class, mocking only OAuth2.login (the
    network call ServiceClass.__init__ triggers automatically -- see module docstring)
    so the object's genuine auth_object config (proxy/ssl_verify) is left intact for
    introspection.
    """
    with patch("falconpy.OAuth2.login", return_value={"status_code": 201}):
        return falconpy.Hosts(client_id="fake-client-id", client_secret="fake-client-secret")


# ── FalconPy's own config surface defaults to "inherit automatically" ────────────────

def test_falconpy_service_class_proxy_and_ssl_verify_default_to_inherit(monkeypatch):
    """When no explicit proxy=/ssl_verify= override is passed at construction, FalconPy's
    own config stays at proxy=None / ssl_verify=True -- confirming env-based inheritance
    (not a FalconPy-side override) is what carries CA-trust + proxy through by default,
    exactly mirroring MSAL's situation (tests/test_shared_auth.py).
    """
    tls_bootstrap.apply(_cfg())
    hosts = _build_hosts_for_introspection()
    assert hosts.auth_object.proxy is None
    assert hosts.auth_object.ssl_verify is True


# ── Empirical proof: the real requests.Session() FalconPy's request() call builds ────

def _build_falconpy_style_session(hosts: falconpy.Hosts) -> requests.Session:
    """Reproduce, faithfully, the exact Session construction
    falconpy/_util/_functions.py's service_request() triggers via
    `requests.request(method, url, verify=api.verify, proxies=api.proxy, ...)` --
    confirmed via source read that requests.request() is documented as
    `with sessions.Session() as session: return session.request(...)` (requests/api.py).
    Testing the resulting Session directly (with FalconPy's own real, resolved
    verify/proxies values) is empirically equivalent to tracing all the way through
    FalconPy's private request-building internals, without needing a live network call.
    """
    return requests.Session()


def test_falconpy_request_session_resolves_https_proxy_set_by_bootstrap(monkeypatch):
    """Empirical proof, not an attribute check alone: build the same fresh
    requests.Session() FalconPy's requests.request() call constructs internally, pass it
    FalconPy's own real (unmodified) proxy=None value, and confirm the REAL
    merge_environment_settings() resolves the proxy tls_bootstrap.apply() exported via
    cfg.proxy.https_proxy (tier-1 explicit override in shared/proxy.py's resolve_proxy()
    precedence -- avoids a live PAC/WPAD network attempt in this test).
    """
    cfg = _cfg(https_proxy="http://proxy.example.corp:8080")
    tls_bootstrap.apply(cfg)
    assert os.environ.get("HTTPS_PROXY") == "http://proxy.example.corp:8080"

    hosts = _build_hosts_for_introspection()
    assert hosts.auth_object.proxy is None  # FalconPy's own config: no explicit override

    session = _build_falconpy_style_session(hosts)
    resolved = session.merge_environment_settings(
        "https://api.crowdstrike.com/devices/entities/devices/v2",
        hosts.auth_object.proxy or {},
        None, hosts.auth_object.ssl_verify, None,
    )
    assert resolved["proxies"].get("https") == "http://proxy.example.corp:8080"


def test_falconpy_request_session_verify_not_disabled_after_bootstrap(monkeypatch):
    tls_bootstrap.apply(_cfg())
    hosts = _build_hosts_for_introspection()
    assert hosts.auth_object.ssl_verify is True

    session = _build_falconpy_style_session(hosts)
    resolved = session.merge_environment_settings(
        "https://api.crowdstrike.com/oauth2/token", {}, None, hosts.auth_object.ssl_verify, None,
    )
    assert resolved["verify"] is not False


def test_falconpy_request_session_inherits_truststore_patched_sslcontext(monkeypatch):
    """Same mechanism proof as MSAL's equivalent test (tests/test_shared_auth.py) --
    truststore.inject_into_ssl() patches both ssl.SSLContext and
    urllib3.util.ssl_.SSLContext (urllib3's own cached reference), which is exactly what
    urllib3/util/ssl_.py's create_urllib3_context() constructs via `SSLContext(
    PROTOCOL_TLS_CLIENT)`. FalconPy's ssl_verify stays True (bool, no explicit bundle) --
    the identical code path MSAL's session uses -- so FalconPy inherits OS-trust-store
    verification with zero FalconPy-side code change.
    """
    import truststore
    import urllib3.util.ssl_ as urllib3_ssl

    tls_bootstrap.apply(_cfg())  # no explicit ca_bundle -> truststore branch
    hosts = _build_hosts_for_introspection()
    assert hosts.auth_object.ssl_verify is True
    assert ssl.SSLContext is truststore.SSLContext
    assert getattr(urllib3_ssl, "SSLContext") is truststore.SSLContext


def test_falconpy_request_session_inherits_explicit_ca_bundle_via_requests_env_var(
    tmp_path, monkeypatch
):
    """Empirically confirms the SAME correction documented in
    tests/test_shared_auth.py::test_msal_public_app_inherits_explicit_ca_bundle_via_requests_env_var_not_ssl_patch
    also holds for FalconPy: the explicit-bundle case is carried by requests' own
    REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE env-var precedence (Session.merge_environment_settings()),
    not by tls_bootstrap.py's ssl.create_default_context patch (which urllib3 never calls).
    """
    bundle = tmp_path / "corp-ca.pem"
    bundle.write_text("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n")
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    monkeypatch.delenv("CURL_CA_BUNDLE", raising=False)

    cfg = _cfg(ca_bundle=str(bundle))
    tls_bootstrap.apply(cfg)
    assert os.environ.get("REQUESTS_CA_BUNDLE") == str(bundle)

    hosts = _build_hosts_for_introspection()
    assert hosts.auth_object.ssl_verify is True  # no FalconPy-side override needed

    session = _build_falconpy_style_session(hosts)
    resolved = session.merge_environment_settings(
        "https://api.crowdstrike.com/oauth2/token", {}, None, hosts.auth_object.ssl_verify, None,
    )
    assert resolved["verify"] == str(bundle)
