"""Shared MSAL auth helpers with DPAPI-backed persistent token cache.

Provides:
  get_confidential_app() / get_public_app() — MSAL app factories (shared cache)
  acquire_token_async()                      — cache-first, thread-executor wrapper
  AuthError                                  — raised when token acquisition fails

Token cache sharing:
  - ConfidentialClientApplication runs across scripts that share (client_id, tenant, scope).
  - PublicClientApplication (PIM device-code) caches per account; cross-run reuse works
    only after the first interactive device-code flow populates the cache.
  - Public and confidential clients do NOT share cache entries (different principal types).
"""
from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import platform
import shutil
import subprocess
import threading
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, List, Optional

_LOG = logging.getLogger(__name__)

import msal
import msal_extensions

from shared import token_claims
from .config import AppConfig

# az-CLI session helpers moved to shared/az.py (2026-09-14) — re-exported here
# for back-compat; new code should import from shared.az directly.
from .az import (  # noqa: E402,F401
    check_az_token,
    run_az_login,
    ensure_az_sessions,
    check_az_graph_pim_scope,
)

_token_cache: Optional[msal_extensions.PersistedTokenCache] = None
_cache_lock = threading.Lock()


class AuthError(Exception):
    """Raised when MSAL token acquisition fails, with error details in the message."""


def _cache_path() -> Path:
    base = Path(os.environ.get("USERPROFILE", str(Path.home())))
    return base / ".secops-forge" / "token_cache.bin"


def cache_path() -> Path:
    """Public accessor for the resolved MSAL token cache path.

    Thin wrapper over ``_cache_path()`` so callers outside this module (10-06's
    cache-reset endpoint, any future diagnostic surface) can report the cache
    location without importing a private name.
    """
    return _cache_path()


def _authority(tenant_id: str) -> str:
    """Return the MSAL authority URL for ``tenant_id``.

    Single construction point shared by every app builder below, in place of
    three independent ``f"https://login.microsoftonline.com/{tenant_id}"``
    constructions (boost-033). All three previously constructed this exact
    string with no divergence, so this is a pure extraction.
    """
    return f"https://login.microsoftonline.com/{tenant_id}"


def _archive_corrupt_cache(path: Path) -> Optional[Path]:
    """Rename a token-cache file that failed to load aside, so the next
    ``_get_token_cache()`` call starts clean instead of hitting the same
    failure forever (fix-082).

    Modelled on ``IntervalRegulator._load_state()``'s recovery shape
    (``shared/troubleshooter.py``): rename to a sibling with a UTC-timestamped
    ``.bak.`` suffix, never delete. Returns the archived path, or ``None``
    when there was nothing to archive (``path`` does not exist) or the rename
    itself failed (e.g. the file is locked by another process) — either
    outcome is caught here and never propagates, so the caller's in-memory
    fallback is always returned regardless of archive success.
    """
    if not path.exists():
        return None
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    backup = path.with_suffix(path.suffix + f".bak.{ts}")
    try:
        path.rename(backup)
    except OSError as exc:
        _LOG.warning(
            "Failed to archive corrupt token cache %s: %s: %s — leaving it in place.",
            path, type(exc).__name__, exc,
        )
        return None
    _LOG.warning("Corrupt token cache archived to %s", backup)
    return backup


def _get_token_cache() -> msal_extensions.PersistedTokenCache:
    """Return the module-level singleton token cache, creating it on first call.

    Falls back to an in-memory SerializableTokenCache if the persistence layer
    fails (e.g., DPAPI unavailable in CI, or a corrupt/locked cache file).

    Thread-safe via double-checked locking: the outer check avoids acquiring
    the lock on every call once the cache is initialised; the inner check
    closes the TOCTOU race when two threads reach the outer check simultaneously.
    """
    global _token_cache
    if _token_cache is not None:
        return _token_cache

    with _cache_lock:
        if _token_cache is not None:  # another thread beat us here
            return _token_cache

        path = _cache_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        # gap-074's entire fix: make a USERPROFILE difference across execution
        # contexts visible in the transcript instead of an unexplained cache
        # miss. Inside the lock so this fires exactly once per process.
        _LOG.info("MSAL token cache path resolved to %s", path)

        try:
            if platform.system() == "Windows":
                persistence = msal_extensions.FilePersistenceWithDataProtection(str(path))
            else:
                persistence = msal_extensions.FilePersistence(str(path))
            _token_cache = msal_extensions.PersistedTokenCache(persistence)
        except Exception as exc:
            # CI / headless environments where DPAPI is unavailable, or a
            # corrupt/locked cache file — in-memory only, but no longer
            # silent (fix-082).
            _LOG.warning(
                "Failed to construct persistent token cache at %s: %s: %s — "
                "falling back to an in-memory-only cache for this process.",
                path, type(exc).__name__, exc,
            )
            _archive_corrupt_cache(path)
            _token_cache = msal.SerializableTokenCache()  # type: ignore[assignment]

    assert _token_cache is not None
    return _token_cache


def has_cached_account() -> bool:
    """True when the local persisted token cache holds a signed-in user account.

    Reads ONLY the local cache: no MSAL app is built and no network call is made, so it is safe
    to ask at server start. A cache that cannot be read (corrupt file, DPAPI unavailable ->
    the in-memory fallback is empty anyway) counts as "no account": never raises.
    """
    try:
        return any(True for _ in _get_token_cache().search(msal.TokenCache.CredentialType.ACCOUNT))
    except Exception as exc:  # noqa: BLE001 - an unreadable cache means "not signed in"
        _LOG.debug("has_cached_account: cache unreadable (%s); treating as signed out", type(exc).__name__)
        return False


ON_USER_RECORDED: List[Callable[[], None]] = []  # run by record_forge_user (the mail-issue clear registers here)
_FORGE_USER: Optional[str] = None
_APP_NAMES: dict[str, str] = {}
_APP_NAME_MAX = 120


def record_forge_user(username: str) -> None:
    """Remember (in memory) the user who signed in to FORGE, then run ``ON_USER_RECORDED``.

    An empty/absent username clears a stale record; callbacks run after every sign-in. A callback that raises neither breaks the sign-in nor stops the later callbacks; only the
    exception class name is logged (a message can carry a username).
    """
    global _FORGE_USER
    _FORGE_USER = username.strip() or None if isinstance(username, str) else None  # no identity clears a stale user
    for cb in list(ON_USER_RECORDED):
        try:
            cb()
        except Exception as exc:  # noqa: BLE001 - a callback must never break sign-in
            _LOG.warning("record_forge_user: a sign-in callback failed (%s)", type(exc).__name__)


def recorded_forge_username() -> Optional[str]:
    """The user recorded by ``record_forge_user`` this process, exactly as recorded (cached or not), else None."""
    return _FORGE_USER


def cached_usernames() -> List[str]:
    """Usernames of the ACCOUNT entries of the persisted token cache (order kept, duplicates dropped).

    Reads ONLY the local cache, like ``has_cached_account``: no MSAL app is built and no network
    call is made. An unreadable or corrupt cache gives ``[]`` and never raises; usernames are PII
    and are never logged.
    """
    try:
        names: List[str] = []
        seen: set = set()
        for entry in _get_token_cache().search(msal.TokenCache.CredentialType.ACCOUNT):
            name = entry.get("username") if isinstance(entry, dict) else None
            if isinstance(name, str) and name and name.lower() not in seen:
                seen.add(name.lower())
                names.append(name)
        return names
    except Exception as exc:  # noqa: BLE001 - an unreadable cache means "no accounts"
        _LOG.debug("cached_usernames: cache unreadable (%s); treating as no accounts", type(exc).__name__)
        return []


def forge_signed_in_username() -> Optional[str]:
    """The recorded FORGE user when cached (case-insensitive), else None; never another cached account.

    Only when NOTHING was recorded this process (after a server restart) is exactly one cached name used; two or
    more cached accounts give None (never the first one). A recorded user that is no longer cached gives None, so a
    signed-out user is never replaced by whoever else happens to be cached.
    """
    names = cached_usernames()
    if _FORGE_USER:
        return _FORGE_USER if _FORGE_USER.lower() in (n.lower() for n in names) else None
    return names[0] if len(names) == 1 else None


def selected_account(app, username: Optional[str]) -> Optional[dict]:
    """The ``app.get_accounts()`` entry whose username equals ``username`` (case-insensitive), else None."""
    if not username:
        return None
    wanted = username.lower()
    for acct in app.get_accounts():
        name = acct.get("username")
        if isinstance(name, str) and name.lower() == wanted:
            return acct
    return None


def _clean_app_name(name: str) -> str:
    """Drop control, format (bidi), surrogate/private/unassigned and line/paragraph-separator characters; cap the length."""
    kept = "".join(ch for ch in name if unicodedata.category(ch)[0] != "C" and unicodedata.category(ch) not in ("Zl", "Zp"))
    return kept.strip()[:_APP_NAME_MAX].strip()


def record_app_name(client_id: str, name: str) -> None:
    """Remember (in memory) a display name OBSERVED from Graph for ``client_id``; tenant-controlled, so sanitised."""
    if not isinstance(client_id, str) or not isinstance(name, str):
        return
    cleaned = _clean_app_name(name)
    if client_id.strip() and cleaned:
        _APP_NAMES[client_id.strip().lower()] = cleaned


APP_LABEL_FALLBACK = "FORGE sign-in app"
MAIL_APP_LABEL_FALLBACK = "MAIL application"      # the MAIL app until Graph names it


def has_app_name(client_id: str) -> bool:
    """True when a display name was OBSERVED from Graph for ``client_id`` (so the label is a real Entra name)."""
    cid = client_id.strip() if isinstance(client_id, str) else ""
    return bool(cid) and cid.lower() in _APP_NAMES


def app_display_label(client_id: str, fallback: str = APP_LABEL_FALLBACK) -> str:
    """The recorded display name, else the fixed neutral ``fallback``; never invents a name and never shows the id."""
    cid = client_id.strip() if isinstance(client_id, str) else ""
    return _APP_NAMES.get(cid.lower()) or fallback


def remove_confidential_tokens(client_id: str) -> int:
    """Evict cached app-only (client-credential) access tokens for ``client_id``.

    Operates directly on the shared token cache — no app construction, no network
    OIDC discovery. App-only tokens are those acquired via
    ``acquire_token_for_client`` and are identified by ``home_account_id`` being
    absent/None, exactly as MSAL's own
    ``ConfidentialClientApplication.remove_tokens_for_client`` selects them.

    Returns the number of access-token entries removed (0 when ``client_id`` is
    empty or nothing was cached). Confidential clients hold no refresh tokens, so
    there is nothing else to remove.
    """
    if not client_id:
        return 0
    cache = _get_token_cache()
    removed = 0
    for at in list(cache.search(
        msal.TokenCache.CredentialType.ACCESS_TOKEN,
        query={"client_id": client_id, "home_account_id": None},
    )):
        cache.remove_at(at)
        removed += 1
    return removed


def get_confidential_app(
    tenant_id: str,
    client_id: str,
    client_secret: str,
    cfg: AppConfig,
) -> msal.ConfidentialClientApplication:
    """Build a ConfidentialClientApplication backed by the shared token cache.

    No explicit ``proxies=``/``verify=`` wiring is needed here: CA-trust + resolved
    proxy are inherited automatically via ``shared.tls_bootstrap.apply()`` (called from
    ``shared.config.ensure_secrets_loaded()``, which every caller of this function has
    already invoked per this repo's own "Add a new SOC script" convention). Empirically
    confirmed against the actual installed ``msal==1.37.0`` (MSAL's
    internal ``requests.Session`` is untouched -- ``.trust_env`` stays ``True`` and
    ``.verify``/``.proxies`` stay at MSAL's own True/None constructor defaults -- so both
    ``truststore.inject_into_ssl()``'s global ``ssl.SSLContext`` patch and the
    ``REQUESTS_CA_BUNDLE``/``HTTPS_PROXY`` env-var exports reach it with zero code change
    here). No fallback wiring was required.
    """
    authority = _authority(tenant_id)
    app = msal.ConfidentialClientApplication(
        client_id,
        authority=authority,
        client_credential=client_secret,
        token_cache=_get_token_cache(),
    )
    app.forge_tenant_id = tenant_id  # read by _observe_claims; caller-known, never token-derived
    app.forge_epoch = token_claims.epoch()  # I-1/F2: the lock epoch this app was built in
    return app


def get_confidential_app_ephemeral(
    tenant_id: str,
    client_id: str,
    client_secret: str,
    cfg: AppConfig,
    *,
    http_client=None,
) -> msal.ConfidentialClientApplication:
    """Build a ConfidentialClientApplication backed by a fresh IN-MEMORY-ONLY cache.

    Unlike ``get_confidential_app()``, this never touches ``_get_token_cache()``'s
    shared persisted cache. That cache is DPAPI-encrypted on Windows but falls back
    to plaintext ``msal_extensions.FilePersistence`` on Linux (there is no DPAPI
    equivalent there) -- fine for the confidential-client callers that have only
    ever run on Windows so far, but wrong for a caller specifically targeting
    headless Linux cron/systemd deployment (e.g. PIM-02's --service-principal
    flow), where it would persist a live app-only bearer token to disk in the
    clear. Client-credentials tokens are cheap to reacquire (no interactive
    friction, no device-code, no user present to prompt) -- there is no real need
    to persist them across process runs, so an ephemeral in-memory cache (never
    serialized, discarded when the process exits) is strictly safer with no
    practical downside for this auth pattern.

    ``http_client`` (keyword, optional) is handed to msal as its HTTP client, for a caller that
    records response statuses. ``None`` passes nothing: msal builds its own default session.
    """
    authority = _authority(tenant_id)
    extra = {} if http_client is None else {"http_client": http_client}
    app = msal.ConfidentialClientApplication(
        client_id,
        authority=authority,
        client_credential=client_secret,
        token_cache=msal.SerializableTokenCache(),
        **extra,
    )
    app.forge_tenant_id = tenant_id  # read by _observe_claims; caller-known, never token-derived
    app.forge_epoch = token_claims.epoch()  # I-1/F2: the lock epoch this app was built in
    return app


def get_public_app(
    tenant_id: str,
    client_id: str,
    cfg: AppConfig,
) -> msal.PublicClientApplication:
    """Build a PublicClientApplication backed by the shared token cache.

    Same CA-trust + proxy inheritance note as ``get_confidential_app()`` above applies
    here -- empirically confirmed against ``msal==1.37.0``; no
    ``proxies=``/``verify=`` fallback wiring was required.
    """
    authority = _authority(tenant_id)
    app = msal.PublicClientApplication(
        client_id,
        authority=authority,
        token_cache=_get_token_cache(),
    )
    app.forge_tenant_id = tenant_id  # read by _observe_claims; caller-known, never token-derived
    app.forge_epoch = token_claims.epoch()  # I-1/F2: the lock epoch this app was built in
    return app


def _observe_claims(app, scopes: list[str], result: dict, started_epoch: int) -> None:
    """Record permission NAMES only (shared.token_claims), for a factory-built app, one scope, and no lock since
    the app was built or the acquisition began. Never raises, never logs."""
    try:
        tenant = getattr(app, "forge_tenant_id", "") or ""
        built = getattr(app, "forge_epoch", None)
        if isinstance(scopes, list) and len(scopes) == 1 and tenant and built is not None \
                and result.get("access_token"):
            token_claims.observe(scopes[0], str(app.client_id), tenant, result["access_token"],
                                 since=min(built, started_epoch))
    except Exception:  # noqa: BLE001 - the health panel must never break token acquisition
        pass


async def acquire_token_async(
    app: msal.ClientApplication,
    scopes: list[str],
) -> str:
    """Acquire an access token — cache first; falls through to network as needed.

    ConfidentialClientApplication path:
      1. acquire_token_for_client(scopes) — client credentials, with MSAL's own
         internal cache check happening first. MSAL Python has auto-checked its
         app-level cache inside ``acquire_token_for_client`` since 1.23 (this
         repo pins 1.37.0), so a separate explicit ``acquire_token_silent()``
         pre-check ahead of it is redundant work, not a distinct step —
         removed per boost-033. Do not "restore" it; the cache is still
         checked, just inside the one call instead of two.

    PublicClientApplication path (unchanged — this silent-acquire is NOT
    redundant, it is the only path):
      1. get_accounts() to find a cached account
      2. acquire_token_silent(scopes, account=accounts[0])  — checks user cache
      3. If no account or no cached token → AuthError (caller must do device-code first)

    MSAL sync calls run in the asyncio thread executor to avoid blocking the event loop.
    Raises AuthError with MSAL error details on any failure.
    """
    loop = asyncio.get_running_loop()

    def _acquire_sync() -> dict:
        if isinstance(app, msal.ConfidentialClientApplication):
            result = app.acquire_token_for_client(scopes)
        else:
            # PublicClientApplication — must use a cached account as the key.
            accounts = app.get_accounts()
            if not accounts:
                raise AuthError(
                    f"No cached account for scopes {scopes}. "
                    "Run the device-code or browser flow first to populate the cache."
                )
            result = app.acquire_token_silent(scopes, account=accounts[0])
            if result is None:
                raise AuthError(
                    f"Cached account found but no valid token for scopes {scopes}. "
                    "Re-run the device-code flow to refresh."
                )
        assert result is not None
        return result

    started_epoch = token_claims.epoch()  # read before the executor: a lock during the call voids the result (I-1, F1)
    try:
        result = await loop.run_in_executor(None, _acquire_sync)
    except AuthError:
        raise
    except Exception as exc:
        raise AuthError(f"Token acquisition error: {exc}") from exc

    if "error" in result:
        raise AuthError(
            f"{result.get('error')}: {result.get('error_description', '(no description)')}"
        )

    _observe_claims(app, scopes, result, started_epoch)
    return result["access_token"]


def verify_token_tid(result: dict, expected_tenant_id: str) -> None:
    """Decode the id_token from an MSAL result and assert tid matches expected_tenant_id.

    DEFENSE-IN-DEPTH ONLY.  The real security gates are:
      G1 — AADSTS50020: single-tenant Entra app rejects token issuance for foreign tenants.
      G2 — Key Vault Secrets User RBAC: the Key Vault rejects reads from unauthorised identities.
    This function is a third, client-side, non-load-bearing layer.  An attacker who can
    patch this code still cannot obtain the content_key (no key in the package; G1/G2 stand).

    Prefers ``id_token_claims`` (pre-decoded dict, present in MSAL device-code, interactive,
    and silent-refresh results) to avoid the base64-decode path.  Falls back to raw ``id_token``
    JWT decode when ``id_token_claims`` is absent (older MSAL builds or edge-case flows).
    CONFIRMED against MSAL Python docs: both fields are present in standard token responses.

    Raises AuthError if:
      - *result* contains neither ``id_token_claims`` nor ``id_token``
      - the decoded ``tid`` claim does not match *expected_tenant_id*
    """
    # Primary: pre-decoded claims dict (no base64 gymnastics, more resilient).
    claims = result.get("id_token_claims")
    if claims and isinstance(claims, dict) and "tid" in claims:
        tid = str(claims["tid"])
    else:
        # Fallback: raw JWT — base64url-decode the payload segment.
        id_token = result.get("id_token")
        if not id_token:
            raise AuthError(
                "MSAL result did not contain id_token or id_token_claims — "
                "cannot verify tenant binding. "
                "Ensure the MSAL app is configured for a single-tenant authority."
            )
        try:
            payload_b64 = id_token.split(".")[1]
            padding = (4 - len(payload_b64) % 4) % 4
            payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "=" * padding))
        except Exception as exc:
            raise AuthError(f"Could not decode id_token payload: {exc}") from exc
        tid = payload.get("tid", "")
    if tid.lower() != expected_tenant_id.lower():
        raise AuthError(
            "Token tenant mismatch (defense-in-depth check): the token was issued for a different tenant "
            "than the one requested. Fix: sign in with an account of the requested tenant"
        )


