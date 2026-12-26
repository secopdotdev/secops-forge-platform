"""PAC (Proxy Auto-Config / WPAD) aware proxy resolution.

resolve_proxy(cfg) -- 4-tier resolution, never raises:

    1. cfg.proxy.https_proxy (explicit operator override -- highest priority,
       never silently overridden; PAC is not even consulted when this is set)
    2. PAC-resolved proxy (via pypac, auto-discovered via WPAD/registry)
    3. HTTPS_PROXY env var
    4. "" (direct connection -- no proxy)

PAC discovery/parsing failures degrade to the next tier and never raise --
this mirrors shared/http.py's _verify() pattern of downgrading a bad CA-bundle
path to a warning + fallback rather than a hard crash. PAC files are
network-supplied, effectively untrusted content
(part of the threat model), so a malformed or adversarial
PAC must never take down a caller.

This module is wired into shared/http.py's make_client()/make_sync_client(). The
PAC lookup (tier 2) is cached process-wide: a found proxy for 900 s, none/DIRECT/
failure for 600 s. An expired entry is returned stale at once and refreshed on one
daemon thread (forge-pac-refresh); only a cold miss resolves on the calling thread,
single-flight. invalidate_pac_cache() (rate-limited to once per 60 s) marks the entry
stale so the next call refreshes it without blocking.
"""
from __future__ import annotations

import logging
import os
import threading
import time

from .config import AppConfig

_LOG = logging.getLogger(__name__)

# Fixed, representative probe URL/host used to query the PAC file. ProxyConfig/
# AppConfig already model a single global https_proxy string (not per-destination),
# so this toolkit's existing architecture has no per-host proxy concept to
# preserve -- PAC is queried once, up front, with a generic HTTPS URL rather than
# the real per-call-site destination.
_PROBE_URL = "https://example.org"
_PROBE_HOST = "example.org"

PAC_TTL_FOUND_S = 900.0
PAC_TTL_NONE_S = 600.0
PAC_INVALIDATE_MIN_INTERVAL_S = 60.0
PAC_TTL_FAILED_S = 60.0  # a failed lookup keeps the previous value (if any) and retries after this long
# pypac.get_pac returns None (it does not raise) when the PAC host times out or fails DNS, so a found -> "" answer
# is uncertain: keep the previous proxy and retry every PAC_TTL_FAILED_S. Consecutive "" answers for this long are
# accepted as a genuine change to "no proxy".
PAC_UNCERTAIN_MAX_S = 600.0
# A background refresh normally ends in seconds (pypac is called with timeout=2). One still unfinished after this
# long (a hung WPAD DNS lookup, a dead thread) is treated as abandoned so a new refresh may start and
# invalidate_pac_cache() works again; the hung thread is left to die on its own and its late answer is discarded.
PAC_REFRESH_TIMEOUT_S = 120.0
PAC_MAX_ABANDONED_REFRESHES = 2  # abandoned threads still alive; past this no new refresh starts (the stale value keeps serving)

_clock = time.monotonic  # seam for tests (replaced only by monkeypatch)


class _PacCache:
    """All mutable state of the PAC cache; one process-wide instance, _PAC. Guarded by ``lock``."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.cold_lock = threading.Lock()  # single-flight for the cold (no entry) synchronous lookup
        self.epoch = 0
        self.known = False
        self.value = ""
        self.stamp = 0.0
        self.ttl = PAC_TTL_NONE_S
        self.stale = False
        self.refreshing = False
        self.refresh_started = 0.0  # _clock() when the running refresh began
        self.refresh_token = 0  # identifies the refresh whose answer/exit still counts (an abandoned one no longer does)
        self.abandoned: list[threading.Thread] = []
        self.thread: threading.Thread | None = None
        self.last_invalidate: float | None = None
        self.held_since: float | None = None  # first of the consecutive found -> "" answers being held back


_PAC = _PacCache()


def _ttl(value: str) -> float:
    return PAC_TTL_FOUND_S if value else PAC_TTL_NONE_S


def _discover(epoch: int) -> tuple[str, bool]:
    """One real discovery (never raises) -> (value, ok). ok is False when the lookup itself failed (as opposed to
    finding no PAC / DIRECT). Logs one line unless a reset made this result obsolete."""
    started = _clock()
    ok = True
    try:
        value = _resolve_pac_proxy()
    except Exception as exc:
        _LOG.warning("PAC lookup failed: %s. Fix: none needed; the previous proxy stays in use and the lookup retries in %d s",
                     type(exc).__name__, int(PAC_TTL_FAILED_S), extra={"ui_dedup_s": 900}, exc_info=True)
        value, ok = "", False
    if _PAC.epoch == epoch:
        ms = int((_clock() - started) * 1000)
        _LOG.info("proxy: PAC discovery took %d ms (%s; thread %s)", ms,
                  "proxy found" if value else "no proxy", threading.current_thread().name,
                  extra={"ui_status": "suppress"})
    return value, ok


def _refresh_active(now: float) -> bool:
    """True while a refresh started less than PAC_REFRESH_TIMEOUT_S ago is still running. Caller holds _PAC.lock.
    A refresh older than that is abandoned: the flag is cleared and the thread remembered (bounded) so the
    caller may start one new refresh."""
    if not _PAC.refreshing:
        return False
    if now - _PAC.refresh_started < PAC_REFRESH_TIMEOUT_S:
        return True
    t = _PAC.thread
    if t is not None and t.is_alive():
        _PAC.abandoned.append(t)
    _PAC.refreshing, _PAC.thread = False, None
    _PAC.refresh_token += 1  # the abandoned thread's answer and exit no longer count
    _LOG.warning("proxy: PAC refresh did not finish within %d s and was abandoned. Fix: none needed; the previous proxy "
                 "stays in use and a new lookup starts", int(PAC_REFRESH_TIMEOUT_S), extra={"ui_status": "suppress"})
    return False


def _may_start_refresh() -> bool:
    """Caller holds _PAC.lock. Bounded: never more than PAC_MAX_ABANDONED_REFRESHES hung threads alive at once."""
    _PAC.abandoned = [t for t in _PAC.abandoned if t.is_alive()]
    return len(_PAC.abandoned) < PAC_MAX_ABANDONED_REFRESHES


def _store(epoch: int, value: str, ok: bool = True, token: int | None = None) -> bool:
    with _PAC.lock:
        if _PAC.epoch != epoch or (token is not None and _PAC.refresh_token != token):
            return False
        now = _clock()
        uncertain = ok and not value and _PAC.known and bool(_PAC.value) and (
            _PAC.held_since is None or now - _PAC.held_since < PAC_UNCERTAIN_MAX_S
        )
        if ok and not uncertain:
            ttl = _ttl(value)
            _PAC.held_since = None
        else:  # failed or uncertain lookup: keep the previous value (never swap a good proxy for direct), retry soon
            if uncertain and _PAC.held_since is None:
                _PAC.held_since = now
            value, ttl = (_PAC.value if _PAC.known else ""), PAC_TTL_FAILED_S
        _PAC.known, _PAC.value, _PAC.stamp, _PAC.ttl, _PAC.stale = True, value, now, ttl, False
        return True


def _refresh(epoch: int, token: int) -> None:
    try:
        value, ok = _discover(epoch)
        _store(epoch, value, ok, token)
    finally:
        with _PAC.lock:
            if _PAC.epoch == epoch and _PAC.refresh_token == token:
                _PAC.refreshing = False


def _cached_pac_proxy() -> str:
    """Tier-2 PAC result from the process-wide cache. Never raises, never blocks except on a cold miss."""
    with _PAC.lock:
        if _PAC.known:
            if not _PAC.stale and _clock() - _PAC.stamp < _PAC.ttl:
                return _PAC.value
            now = _clock()
            if not _refresh_active(now) and _may_start_refresh():
                token = _PAC.refresh_token = _PAC.refresh_token + 1
                t = threading.Thread(target=_refresh, args=(_PAC.epoch, token), name="forge-pac-refresh", daemon=True)
                try:
                    t.start()
                except Exception:  # cannot start a thread: keep serving the previous value, retry on the next call
                    _LOG.debug("PAC refresh thread did not start", exc_info=True)
                else:
                    _PAC.refreshing = True
                    _PAC.refresh_started = now
                    _PAC.thread = t
            return _PAC.value
        epoch = _PAC.epoch
    with _PAC.cold_lock:
        with _PAC.lock:
            if _PAC.known and _PAC.epoch == epoch:
                return _PAC.value
        value, ok = _discover(epoch)
        _store(epoch, value, ok)
        return value


def invalidate_pac_cache() -> bool:
    """Mark the cached entry stale (the next lookup refreshes it in the background). Rate-limited.

    Returns True when the entry was marked stale; False when there is no entry, a refresh is running, or an
    invalidation already happened in the last PAC_INVALIDATE_MIN_INTERVAL_S seconds.
    """
    with _PAC.lock:
        now = _clock()
        if not _PAC.known or _refresh_active(now):
            return False
        if _PAC.last_invalidate is not None and now - _PAC.last_invalidate < PAC_INVALIDATE_MIN_INTERVAL_S:
            return False
        _PAC.stale = True
        _PAC.last_invalidate = now
        return True


def reset_pac_cache() -> None:
    """Forget the cached entry. A refresh still running is discarded (epoch bump); wait up to 1 s for it."""
    with _PAC.lock:
        _PAC.epoch += 1
        _PAC.known, _PAC.value, _PAC.stamp = False, "", 0.0
        _PAC.stale = _PAC.refreshing = False
        _PAC.refresh_token += 1
        _PAC.abandoned = [t for t in _PAC.abandoned if t.is_alive()]
        _PAC.last_invalidate = _PAC.held_since = None
        t, _PAC.thread = _PAC.thread, None
    if t is not None and t is not threading.current_thread():
        t.join(1.0)


def pac_cache_state() -> dict:
    with _PAC.lock:
        return {"known": _PAC.known, "value": _PAC.value,
                "age_s": (_clock() - _PAC.stamp) if _PAC.known else None, "refreshing": _PAC.refreshing}


def resolve_proxy(cfg: AppConfig) -> str:
    """Resolve the proxy URL to use for outbound HTTPS calls. Never raises.

    Precedence: explicit cfg.proxy.https_proxy > PAC auto-discovery > HTTPS_PROXY
    env var > "" (direct connection).
    """
    if cfg.proxy.https_proxy:
        return cfg.proxy.https_proxy

    pac_proxy = _cached_pac_proxy()
    if pac_proxy:
        return pac_proxy

    return os.environ.get("HTTPS_PROXY", "")


def _resolve_pac_proxy() -> str:
    """Discover a PAC file (WPAD/registry) and resolve a proxy from it.

    Returns "" when no proxy applies (pypac not installed, no PAC discoverable,
    or a DIRECT/unsupported result). A lookup that FAILS (discovery timeout,
    malformed PAC JS, any other error) raises: _discover() catches it so the
    cache can keep a previous good value instead of caching "direct". Callers
    reach this only through the cache, so nothing raises to resolve_proxy's
    caller. A broad except is deliberate in _discover: PAC files are untrusted
    network-supplied JavaScript (pypac's MalformedPacError/
    ProxyConfigExhaustedError plus any other failure mode).
    """
    try:
        import pypac
    except ImportError:
        return ""

    try:
        pac = pypac.get_pac(timeout=2)
        if pac is None:
            return ""
        result = pac.find_proxy_for_url(_PROBE_URL, _PROBE_HOST)
    except Exception:
        _LOG.debug("PAC lookup raised", exc_info=True)
        raise  # _discover logs it and reports a failure (distinct from "no PAC found")

    if not result:
        return ""
    return _parse_pac_result(str(result))


def _parse_pac_result(result: str) -> str:
    """Parse a FindProxyForURL()-style result string into a proxy URL or "".

    PAC semantics: the result is an ordered, semicolon-separated fallback list;
    the FIRST non-empty entry wins. A "PROXY host:port" entry becomes
    "http://host:port"; a "DIRECT" entry (or any unsupported keyword such as
    "SOCKS"/"SOCKS5", which httpx's proxy= kwarg cannot accept) degrades to ""
    (no proxy) rather than passing httpx a URL it would reject at request time.
    """
    for entry in result.split(";"):
        entry = entry.strip()
        if not entry:
            continue
        parts = entry.split(None, 1)
        keyword = parts[0].upper()
        if keyword == "PROXY" and len(parts) > 1:
            return f"http://{parts[1].strip()}"
        if keyword == "DIRECT":
            return ""
        # Unsupported keyword (SOCKS, SOCKS5, unparseable garbage) -- degrade
        # to no-proxy rather than pass httpx something it will reject.
        return ""
    return ""
