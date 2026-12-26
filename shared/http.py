"""Shared async + sync httpx client factories.

make_client()      — primary factory for all scripts (async); retries an idempotent GET once on a dropped connection.
make_sync_client() — sync variant for Jupyter notebook cells and legacy callers.
retry_send()       — Retry-After-aware async send with semaphore concurrency cap.
bearer_headers()   — Convenience helper for Bearer token Authorization headers.
"""
from __future__ import annotations

import asyncio
import contextvars
import email.utils
import logging
import os
import random
import re
import ssl
import time
from datetime import datetime, timezone
from typing import Optional

import httpx
import truststore
import urllib3

from .config import AppConfig
from .log_redact import redact_text
from .proxy import invalidate_pac_cache, resolve_proxy

_TRANSCRIPT_LOG = logging.getLogger("secops_forge.http")
_START_TIME_EXT = "secops_forge_start_time"


def _log_request(request: httpx.Request) -> None:
    request.extensions[_START_TIME_EXT] = time.monotonic()


def _log_status_line(response: httpx.Response) -> None:
    request = response.request
    elapsed_ms = None
    start = request.extensions.get(_START_TIME_EXT)
    if start is not None:
        elapsed_ms = round((time.monotonic() - start) * 1000, 1)
    # Only 4xx/5xx are failures; a 3xx (e.g. the Graph /content redirect) is normal traffic.
    level = logging.WARNING if response.status_code >= 400 else logging.INFO
    _TRANSCRIPT_LOG.log(
        level,
        "HTTP %s %s -> %d (%s ms)",
        request.method,
        str(request.url),
        response.status_code,
        elapsed_ms,
        extra={
            "http_status": response.status_code,
            "http_method": request.method,
            "ui_status": "suppress",
        },
    )


def _log_failure_body(response: httpx.Response, body: str) -> None:
    request = response.request
    _TRANSCRIPT_LOG.warning(
        "HTTP %s %s failed body: %s",
        request.method,
        str(request.url),
        redact_text(body)[:_BODY_LOG_CHARS],  # idempotent second pass; the body is already redacted+capped
        extra={
            "http_status": response.status_code,
            "http_method": request.method,
            "ui_status": "suppress",
        },
    )


_BODY_UNAVAILABLE = "<body unavailable — stream not read>"
_BODY_UNDECODABLE = "<body unavailable — undecodable>"
_BODY_LOG_CHARS = 500
_BODY_LOGGED_EXT = "_secops_forge_body_logged"   # private once-per-response flag in response.extensions
_BODY_WINDOW_BYTES = 8192   # only this prefix of an already-read body is ever decoded and redacted
_WINDOW_DELIMS = " \t\r\n\"',;&{}[]()<>"
_CONTROL_RE = re.compile("[\x00-\x1f\x7f\x85\u2028\u2029]+")  # also what str.splitlines() splits on


def _log_response(response: httpx.Response) -> None:
    """Response hook: status line only. It never touches the body or the stream."""
    _log_status_line(response)


async def _log_request_async(request: httpx.Request) -> None:
    _log_request(request)


async def _log_response_async(response: httpx.Response) -> None:
    try:
        _log_status_line(response)
    except Exception:  # logging must never break a request
        pass


def _decode_window(window: bytes, charset: Optional[str]) -> str:
    # Bytes that plainly are UTF-16 (BOM, or ASCII-range text with a NUL in every other byte) are
    # decoded as such whatever the header claims: read as utf-8 they would be NUL-spaced characters.
    detected = None
    if window[:2] in (b"\xff\xfe", b"\xfe\xff"):
        detected = "utf-16"
    elif len(window) >= 8:
        half = len(window) // 2
        odd_nul, even_nul = window[1::2].count(0), window[0::2].count(0)
        if odd_nul >= 0.6 * half and even_nul <= 0.1 * half:
            detected = "utf-16-le"   # ASCII-range text in UTF-16 without a BOM
        elif even_nul >= 0.6 * half and odd_nul <= 0.1 * half:
            detected = "utf-16-be"
    declared_16 = bool(charset) and charset.lower().replace("_", "-").startswith("utf-16")
    if detected and not declared_16:
        charset = detected
    charset = charset or "utf-8"
    if charset.lower().replace("_", "-").startswith("utf-16"):
        window = window[: len(window) & ~1]
    try:
        return window.decode(charset, errors="replace")
    except Exception:  # unknown charset label
        return window.decode("utf-8", errors="replace")


def _body_window_text(response: httpx.Response) -> str:
    """Bounded, redacted, single-line text of an already-read body.

    Never calls ``response.text``/``.json()`` (those decode the whole body: unbounded CPU and
    memory on the event loop). Order matters: decode the first ``_BODY_WINDOW_BYTES`` bytes, REDACT
    the window text (unterminated labelled values at the window edge are redacted too), only then
    drop a trailing partial word if the body was longer than the window, and cap to 500 chars.
    """
    content = response.content  # raises ResponseNotRead for an unread (streamed) response
    text = redact_text(_decode_window(content[:_BODY_WINDOW_BYTES], response.charset_encoding))
    if len(content) > _BODY_WINDOW_BYTES:
        cut = max(text.rfind(d) for d in _WINDOW_DELIMS)
        if cut > 0:
            text = text[:cut]
    return _CONTROL_RE.sub(" ", text)[:_BODY_LOG_CHARS]


def _log_failure_body_after_send(response: httpx.Response) -> None:
    """Log the redacted body of a 4xx/5xx once, AFTER ``send()`` returned.

    Reads nothing: a non-streamed response was already read by httpx, so ``response.text`` is free;
    a streamed one is logged as a placeholder. A decode error only affects this log line. Never
    raises. Called from the retrying clients' ``send`` so the hook itself stays read-free.
    """
    try:
        if response.status_code < 400 or response.extensions.get(_BODY_LOGGED_EXT):
            return
        response.extensions[_BODY_LOGGED_EXT] = True
        try:
            body = _body_window_text(response)
        except httpx.ResponseNotRead:
            body = _BODY_UNAVAILABLE
        except Exception:
            body = _BODY_UNDECODABLE
        _log_failure_body(response, body)
    except Exception:
        pass


def _verify(cfg: AppConfig) -> ssl.SSLContext:
    """Resolve SSL verification: explicit bundle > REQUESTS_CA_BUNDLE > OS trust store.

    Always returns an ssl.SSLContext — never a path string (deprecated in httpx 0.28+).

    A configured bundle path that does not point at a real file is downgraded to a
    warning + OS-trust-store fallback rather than a hard crash. This matches run.py's
    validation contract (a missing REQUESTS_CA_BUNDLE is a [WARN], not fatal) and
    keeps a malformed env value from taking down every network call. (2026-06-28:
    a commented-but-empty ``REQUESTS_CA_BUNDLE=  # note`` template line leaked its
    comment into os.environ and ssl.create_default_context raised FileNotFoundError.)
    """
    bundle = cfg.proxy.ca_bundle or os.environ.get("REQUESTS_CA_BUNDLE", "")
    if bundle and os.path.isfile(bundle):
        return ssl.create_default_context(cafile=bundle)
    if bundle:
        _LOG.warning(
            "CA bundle path is set but not a readable file: %r — falling back to the "
            "OS trust store. Fix REQUESTS_CA_BUNDLE / proxy.ca_bundle or "
            "add the proxy root CA to the OS trust store.",
            bundle,
        )
    # Use OS trust store via truststore — does not mutate the global ssl module.
    return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


def _timeout(cfg: AppConfig) -> httpx.Timeout:
    connect = float(cfg.http.connect_timeout_seconds)
    read = float(cfg.http.read_timeout_seconds)
    return httpx.Timeout(read, connect=connect)


# ---------------------------------------------------------------------------
# One retry for an idempotent GET whose connection dropped
# ---------------------------------------------------------------------------

_RETRY_ONCE_METHODS = frozenset({"GET"})
_RETRY_ON = (httpx.ReadError, httpx.WriteError, httpx.RemoteProtocolError)
_RETRY_DELAY_RANGE_S = (0.2, 0.6)


def _retry_once_allowed(request: httpx.Request, exc: Exception) -> bool:
    """True only for a GET, a connection-level error and a replayable body.

    A streamed body (generator, file) cannot be sent twice, so only a request whose stream is
    an ``httpx.ByteStream`` (no body, or ``content=``/``json=``/``data=`` bytes) qualifies.
    POST/PUT/PATCH/DELETE (and HEAD/OPTIONS) are never replayed.
    """
    return (
        request.method.upper() in _RETRY_ONCE_METHODS
        and isinstance(exc, _RETRY_ON)
        and isinstance(request.stream, httpx.ByteStream)
    )


def _log_retry(request: httpx.Request, exc: Exception, delay: float) -> None:
    _LOG.info(
        "%s %s%s: connection dropped (%s); retrying once in %.1f s",
        request.method, request.url.host, request.url.path, type(exc).__name__, delay,
        extra={"ui_status": "suppress"},
    )


class _RetryingAsyncClient(httpx.AsyncClient):
    """AsyncClient that retries an idempotent GET once after a dropped connection.

    A connect/proxy failure is not retried here; it marks the PAC cache stale (rate-limited in
    shared.proxy) so the next client built discovers the proxy again. The retry itself re-sends
    through this same client, so it keeps the proxy the client was built with.
    """

    async def send(self, request: httpx.Request, **kwargs):  # type: ignore[override]
        try:
            response = await super().send(request, **kwargs)
            _log_failure_body_after_send(response)
            return response
        except (httpx.ProxyError, httpx.ConnectError):
            invalidate_pac_cache()
            raise
        except _RETRY_ON as exc:
            if not _retry_once_allowed(request, exc):
                raise
            delay = random.uniform(*_RETRY_DELAY_RANGE_S)
            _log_retry(request, exc, delay)
            await asyncio.sleep(delay)
            response = await super().send(request, **kwargs)
            _log_failure_body_after_send(response)
            return response


class _RetryingClient(httpx.Client):
    """Sync twin of _RetryingAsyncClient (same rules, time.sleep)."""

    def send(self, request: httpx.Request, **kwargs):  # type: ignore[override]
        try:
            response = super().send(request, **kwargs)
            _log_failure_body_after_send(response)
            return response
        except (httpx.ProxyError, httpx.ConnectError):
            invalidate_pac_cache()
            raise
        except _RETRY_ON as exc:
            if not _retry_once_allowed(request, exc):
                raise
            delay = random.uniform(*_RETRY_DELAY_RANGE_S)
            _log_retry(request, exc, delay)
            time.sleep(delay)
            response = super().send(request, **kwargs)
            _log_failure_body_after_send(response)
            return response


def make_client(
    cfg: AppConfig,
    timeout: float | httpx.Timeout | None = None,
    *,
    verify: bool | None = None,
) -> httpx.AsyncClient:
    """Primary async HTTP client with proxy, CA bundle, and timeouts from cfg.

    `timeout` (seconds, or an httpx.Timeout) overrides the cfg-derived default when given —
    e.g. azure-sentinel-query's ``--timeout`` for long-running Log Analytics queries.
    ``verify=False`` disables TLS verification (and silences urllib3's warning); ``None``
    keeps the cfg/OS-trust-store context.
    """
    proxy_url = resolve_proxy(cfg)
    if verify is False:
        urllib3.disable_warnings()
    kwargs: dict = {
        "verify": False if verify is False else _verify(cfg),
        "timeout": _timeout(cfg) if timeout is None else timeout,
        "event_hooks": {"request": [_log_request_async], "response": [_log_response_async]},
    }
    if proxy_url:
        kwargs["proxy"] = proxy_url
    return _RetryingAsyncClient(**kwargs)


def make_sync_client(cfg: AppConfig) -> httpx.Client:
    """Sync HTTP client for notebook cells and legacy call sites. Same settings."""
    proxy_url = resolve_proxy(cfg)
    kwargs: dict = {
        "verify": _verify(cfg),
        "timeout": _timeout(cfg),
        "event_hooks": {"request": [_log_request], "response": [_log_response]},
    }
    if proxy_url:
        kwargs["proxy"] = proxy_url
    return _RetryingClient(**kwargs)


def make_local_client(timeout: float) -> httpx.AsyncClient:
    """Loopback async client: no proxy, no CA bundle (127.0.0.1 must not use the corporate proxy)."""
    return httpx.AsyncClient(timeout=timeout)


def make_local_sync_client(timeout: float) -> httpx.Client:
    """Loopback sync client: no proxy, no CA bundle."""
    return httpx.Client(timeout=timeout)


# ---------------------------------------------------------------------------
# Bearer token headers helper
# ---------------------------------------------------------------------------

def bearer_headers(token: str) -> dict[str, str]:
    """Return Authorization + Content-Type headers for Bearer token auth."""
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def auth_header(token: str) -> dict[str, str]:
    """Authorization-only header (no Content-Type) — for multipart uploads."""
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# Retry-After header parsing
# ---------------------------------------------------------------------------

def _parse_retry_after(value: Optional[str]) -> Optional[float]:
    """Parse an HTTP Retry-After header value to seconds-from-now.

    Accepts delta-seconds (RFC 7231 numeric form) or HTTP-date form.
    Returns None if missing or unparseable. Past-dated headers return 0.0.
    """
    if not value:
        return None
    text = value.strip()
    try:
        return max(0.0, float(text))
    except ValueError:
        pass
    try:
        parsed = email.utils.parsedate_to_datetime(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        delta = (parsed - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, delta)
    except (TypeError, ValueError):
        return None


def _parse_retry_wait(headers: httpx.Headers) -> Optional[float]:
    """Return seconds to wait from Microsoft API response headers.

    Precedence: Retry-After-Ms > x-ms-retry-after-ms > Retry-After.
    Returns None when no parseable throttle signal is present.
    """
    for key in ("Retry-After-Ms", "x-ms-retry-after-ms"):
        raw = (headers.get(key) or "").strip()
        if raw:
            try:
                return max(0.0, float(raw) / 1000.0)
            except ValueError:
                pass
    return _parse_retry_after(headers.get("Retry-After"))


# ---------------------------------------------------------------------------
# Global concurrency semaphore (lazily initialised to avoid event-loop binding
# at import time — asyncio.Semaphore must be created inside a running loop).
# ---------------------------------------------------------------------------

_LOG = logging.getLogger(__name__)

_MAX_HTTP_WORKERS = 8
_GLOBAL_HTTP_SEM: asyncio.Semaphore  # declared here; initialised on first use


def _get_global_sem() -> asyncio.Semaphore:
    """Return (or lazily create) the module-level concurrency semaphore."""
    global _GLOBAL_HTTP_SEM
    try:
        return _GLOBAL_HTTP_SEM
    except NameError:
        # _GLOBAL_HTTP_SEM is only type-annotated, not assigned, until first use.
        # Annotated-but-unbound module globals raise NameError, not AttributeError.
        _GLOBAL_HTTP_SEM = asyncio.Semaphore(_MAX_HTTP_WORKERS)
        return _GLOBAL_HTTP_SEM


# ---------------------------------------------------------------------------
# Retry-aware HTTP send
# ---------------------------------------------------------------------------

_RETRYABLE_STATUSES = frozenset({429, 503})
_MAX_RETRY_SECONDS = 300.0
_DEFAULT_MAX_RETRIES = 3


# Per-request timeout applied by retry_send when the caller passes none. Set by the
# hunt engine around hunting queries only; unset (None) for every other caller.
REQUEST_TIMEOUT: contextvars.ContextVar = contextvars.ContextVar("request_timeout", default=None)


async def retry_send(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    max_retries: int = _DEFAULT_MAX_RETRIES,
    sem: Optional[asyncio.Semaphore] = None,
    **kwargs: object,
) -> httpx.Response:
    """Send an HTTP request with Retry-After-aware backoff on 429/503.

    Header precedence: Retry-After-Ms > x-ms-retry-after-ms > Retry-After.
    Concurrent requests are bounded by ``sem`` (defaults to _GLOBAL_HTTP_SEM).

    Args:
        client: httpx.AsyncClient to use.
        method: HTTP method string ("get", "post", "patch", etc.).
        url: Full URL.
        headers: Request headers (Authorization etc.).
        max_retries: Maximum retry attempts before returning the final response.
        sem: Concurrency semaphore (default: module-level _GLOBAL_HTTP_SEM).
        **kwargs: Passed through to the httpx method (json=, params=, etc.).

    Returns:
        httpx.Response — may still be a 4xx/5xx if retries are exhausted.
    """
    sem = sem or _get_global_sem()
    override = REQUEST_TIMEOUT.get()
    if override is not None and "timeout" not in kwargs:
        kwargs["timeout"] = override
    resp: httpx.Response | None = None
    for attempt in range(max_retries + 1):
        async with sem:
            resp = await getattr(client, method)(url, headers=headers, **kwargs)
        assert resp is not None
        if resp.status_code not in _RETRYABLE_STATUSES:
            return resp
        if attempt >= max_retries:
            _LOG.warning(
                "HTTP %d after %d retry attempt(s); giving up. url=%s",
                resp.status_code,
                max_retries,
                url,
            )
            return resp
        wait_s = _parse_retry_wait(resp.headers)
        if wait_s is None:
            _LOG.warning(
                "HTTP %d with no parseable throttle header; not retrying. url=%s",
                resp.status_code,
                url,
            )
            return resp
        wait_s = max(1.0, min(wait_s, _MAX_RETRY_SECONDS))
        _LOG.warning(
            "Throttled (HTTP %d). wait=%.1fs url=%s — retrying (%d/%d).",
            resp.status_code,
            wait_s,
            url,
            attempt + 1,
            max_retries,
        )
        await asyncio.sleep(wait_s)
    assert resp is not None  # loop runs at least once (max_retries >= 0)
    return resp
