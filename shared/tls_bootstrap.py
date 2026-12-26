"""Global CA-trust + proxy-env bootstrap for everything shared/http.py doesn't cover.

shared/http.py's make_client()/make_sync_client() already resolve CA trust (via
truststore.SSLContext, see _verify()) and PAC-aware proxy (via shared.proxy.resolve_proxy())
correctly for every httpx client built through those two factories. The gap this module
closes is everything that does NOT go through those factories: MSAL's internal
requests.Session (shared/auth.py's PublicClientApplication/ConfidentialClientApplication),
and FalconPy's internal requests-based transport (FalconPy service classes constructed
directly in incident-response/, utilities/, investigations/ scripts, bypassing shared/auth
entirely per this repo's own documented pattern).

apply(cfg=None) is the single public entry point: idempotent (safe to call redundantly
from multiple entry points) and never raises (every external call this module makes --
truststore.inject_into_ssl, ssl.create_default_context patching, shared.proxy.resolve_proxy
-- degrades to a logged warning on failure rather than propagating an exception).

Design note -- why this module does NOT patch requests.Session.__init__ or
httpx.Client/AsyncClient.__init__ the way a string-templated startup shim would in its
preamble does: `requests` (and therefore MSAL's and FalconPy's default internal sessions,
both plain requests.Session() instances with no special override) already reads
HTTP_PROXY/HTTPS_PROXY env vars via its own trust_env=True default, and
truststore.inject_into_ssl() already patches ssl.SSLContext globally so requests' underlying
urllib3 connection pool inherits OS-trust-store verification with no Session-level patch
needed. httpx clients are deliberately NOT patched here because they already get correct
CA+proxy behavior through shared/http.py's two factories -- patching httpx globally here
would be redundant surface area with zero marginal benefit. If a live-verification session
later proves this assumption wrong for a specific MSAL/FalconPy version, the fallback is to
pass proxies=/verify= (MSAL) or proxy=/ssl_verify= (FalconPy) explicitly at each construction
site -- do not add that complexity preemptively without empirical evidence it's needed.

Explicit-CA-bundle branch caveat: the ssl.create_default_context() patch applied by
_apply_ca_trust() does NOT reach requests/urllib3-based sessions (MSAL's and FalconPy's
internal transport included) -- urllib3 builds its SSLContext via its own
create_urllib3_context(), calling ssl.SSLContext(...) directly rather than
ssl.create_default_context(). Coverage for those clients in the explicit-bundle branch
comes entirely from the REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE/SSL_CERT_FILE env vars that
_apply_ca_trust() exports (requests reads REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE itself), not
from the create_default_context patch.
"""
from __future__ import annotations

import logging
import os
import ssl
from typing import Optional

from .config import AppConfig

try:
    import truststore
except ImportError:  # pragma: no cover -- exercised via patch("shared.tls_bootstrap.truststore", None)
    truststore = None  # type: ignore[assignment]

from .proxy import resolve_proxy

_LOG = logging.getLogger(__name__)

_applied: bool = False


def _load_config() -> AppConfig:
    from .config import load as _load
    return _load()


def apply(cfg: Optional[AppConfig] = None) -> None:
    """Apply the global CA-trust + proxy-env bootstrap once per process. Never raises.

    Safe to call redundantly from multiple entry points (run.py, server.py,
    shared.config.ensure_secrets_loaded()) -- only the first call performs any work.
    """
    global _applied
    if _applied:
        return
    _applied = True

    if cfg is None:
        try:
            cfg = _load_config()
        except Exception:
            _LOG.warning("tls_bootstrap: failed to load config -- skipping bootstrap", exc_info=True)
            return

    try:
        _apply_ca_trust(cfg)
    except Exception:
        _LOG.warning("tls_bootstrap: CA-trust bootstrap failed", exc_info=True)

    try:
        _apply_proxy_env(cfg)
    except Exception:
        _LOG.warning("tls_bootstrap: proxy-env bootstrap failed", exc_info=True)


def _apply_ca_trust(cfg: AppConfig) -> None:
    """Resolve CA trust: explicit bundle > REQUESTS_CA_BUNDLE env > OS trust store.

    Mirrors shared/http.py's _verify() precedence exactly. An explicit bundle patches
    ssl.create_default_context (covers urllib, http.client, boto3, paramiko, and any
    library that builds its SSL context by calling ssl.create_default_context() directly)
    and exports REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE/SSL_CERT_FILE via os.environ.setdefault
    (never overwrites an operator's own value). requests/urllib3-based sessions --
    including MSAL's and FalconPy's internal requests.Session transport -- are NOT reached
    by the create_default_context patch itself (urllib3 builds its SSLContext via its own
    create_urllib3_context(), bypassing ssl.create_default_context() entirely); those
    sessions instead pick up the explicit bundle through the REQUESTS_CA_BUNDLE/
    CURL_CA_BUNDLE env vars exported here. A configured bundle path that isn't a readable
    file degrades to a warning and falls through to the truststore branch, matching
    _verify()'s own downgrade-to-warning contract. No usable bundle ->
    truststore.inject_into_ssl() (OS trust store, patches ssl.SSLContext globally --
    this branch DOES cover requests/urllib3, since urllib3 instantiates ssl.SSLContext
    directly). truststore not importable -> warn and silently fall back to certifi's
    bundled defaults, exactly as today's unpatched behavior.
    """
    bundle = cfg.proxy.ca_bundle or os.environ.get("REQUESTS_CA_BUNDLE", "")

    if bundle and os.path.isfile(bundle):
        _patch_create_default_context(bundle)
        for key in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE"):
            os.environ.setdefault(key, bundle)
        return

    if bundle:
        _LOG.warning(
            "CA bundle path is set but not a readable file: %r -- falling back to the "
            "OS trust store. Fix REQUESTS_CA_BUNDLE / proxy.ca_bundle or "
            "add the proxy root CA to the OS trust store.",
            bundle,
        )

    if truststore is None:
        _LOG.warning(
            "truststore is not importable -- falling back to certifi's bundled CA "
            "defaults (no OS trust store injection). Install truststore or configure "
            "an explicit CA bundle."
        )
        return

    try:
        truststore.inject_into_ssl()
    except Exception:
        _LOG.warning("truststore.inject_into_ssl() failed -- OS trust store not active", exc_info=True)


def _patch_create_default_context(bundle: str) -> None:
    """Patch ssl.create_default_context to also load_verify_locations(bundle).

    Calls through to the original function first, then loads the explicit bundle onto
    the resulting context. A load failure is caught and logged -- the original,
    unpatched context is still returned so a bad bundle never yields an unusable client.
    """
    orig_create_default_context = ssl.create_default_context

    def _patched(*args: object, **kwargs: object) -> ssl.SSLContext:
        ctx = orig_create_default_context(*args, **kwargs)  # type: ignore[arg-type]
        try:
            ctx.load_verify_locations(bundle)
        except Exception:
            _LOG.warning("Failed to load CA bundle %r into SSL context", bundle, exc_info=True)
        return ctx

    ssl.create_default_context = _patched  # type: ignore[assignment]


def _apply_proxy_env(cfg: AppConfig) -> None:
    """Export HTTP_PROXY/HTTPS_PROXY/http_proxy/https_proxy from resolve_proxy(cfg).

    Uses os.environ.setdefault for every casing -- an operator's own pre-existing proxy
    env var is never silently overridden, matching resolve_proxy()'s own explicit-override
    precedence (an explicit setting is never silently overridden). A "" result
    (direct connection -- no proxy) touches no env vars at all.
    """
    proxy_url = resolve_proxy(cfg)
    if not proxy_url:
        return
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        os.environ.setdefault(key, proxy_url)
