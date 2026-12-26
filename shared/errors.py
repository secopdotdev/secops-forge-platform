"""shared.errors — Microsoft API error formatting utilities.

Provides functions for parsing, redacting, and formatting Microsoft Graph and
ARM API error responses.  Extracted from ``utilities/azure-pim-requestor.py``
so any script can produce consistent, safe error strings without duplicating
the parsing logic.

Public API
----------
redact_bearer_tokens(exc_or_str, limit)   Bearer-token-scrubbed representation
format_api_error(status_code, err)        Structured dict → compact error string
format_plain_error(status_code, text)     Plain text / unknown body → error string
parse_embedded_error(value)               Extract embedded JSON error from a string
extract_missing_permissions(message)      Pull permission scope names from a message
summarize_missing_permissions(missing)    Produce a user-readable scope summary
cleanup_error_message(message, limit)     Normalise whitespace, truncate, substitute
"""
from __future__ import annotations

import json
import logging
import re
from typing import Optional, Union

import httpx
from httpx import AsyncClient, Client, HTTPStatusError, RequestError, Response, Timeout, TransportError  # noqa: F401  re-exports
from shared.pagination import PaginationError  # noqa: F401  re-export

LOG = logging.getLogger(__name__)


class MissingCredentialsError(RuntimeError):
    """A required credential pair / tenant id is not loaded in this process."""

    def __init__(self, message: str = "", *, platform: Optional[str] = None, write: bool = False) -> None:
        super().__init__(message)
        self.platform = platform
        self.write = write


TRANSPORT_FIX = "none needed if it does not repeat; the next refresh retries"

# First match wins: most specific type first.
_TRANSPORT_PHRASES = (
    (httpx.RemoteProtocolError, "the server closed the connection before answering"),
    (httpx.ReadError, "the connection dropped while reading the response"),
    (httpx.WriteError, "the connection dropped while sending the request"),
    (httpx.ProxyError, "the proxy refused or dropped the connection"),
    (httpx.ConnectError, "could not connect to the server"),
    (httpx.ConnectTimeout, "the connection attempt timed out"),
    (httpx.ReadTimeout, "the server did not answer in time"),
    (httpx.WriteTimeout, "sending the request timed out"),
    (httpx.PoolTimeout, "no free connection was available in time"),
    (httpx.TimeoutException, "the request timed out"),
    (httpx.TransportError, "the network connection failed"),
)


def is_transport_error(exc: object) -> bool:
    """True for an httpx transport-level failure (dropped/refused connection, timeout, proxy)."""
    return isinstance(exc, httpx.TransportError)


def describe_exception(exc: BaseException) -> str:
    """One-line, never-empty cause for an exception: ``Type: message`` or a plain-language phrase.

    An empty message (httpx ReadError often has none) falls back to the first non-empty message on the
    ``__cause__``/``__context__`` chain (5 hops, cycle-safe), then to a phrase naming the failure kind.
    """
    name = type(exc).__name__
    msg = str(exc).strip()
    if msg:
        return f"{name}: {msg}"
    seen = {id(exc)}
    cur: Optional[BaseException] = exc
    for _ in range(5):
        nxt = cur.__cause__ or cur.__context__ if cur is not None else None
        if nxt is None or id(nxt) in seen:
            break
        seen.add(id(nxt))
        inner = str(nxt).strip()
        if inner:
            return f"{name}: {inner}"
        cur = nxt
    phrase = next((p for t, p in _TRANSPORT_PHRASES if isinstance(exc, t)), "no detail was given")
    return f"{phrase} ({name})"


# Left boundary (never inside a word or a URL such as ``https://``); ``//`` after a drive letter is a URL, not a path.
_PATH_LEFT = r"(?<![A-Za-z0-9_.~%-])"
_DRIVE = r"(?:[A-Za-z]:|/mnt/[A-Za-z])"  # a Windows drive, or its WSL mount
_SEG_CH = r"""[^\\/:*?"'<>|]"""  # one character of a path segment (a space is allowed: user folders hold spaces)
_PROFILE_PATH_RE = re.compile(
    _PATH_LEFT + r"""(?:[A-Za-z]:[\\/](?![\\/]{2})|/mnt/[A-Za-z]/|/(?:home|Users)/)[^\s'"<>|]*"""
)
# A user-profile root plus the user segment, then whatever follows. The root is a drive-rooted ``Users`` /
# ``Profiles`` / ``Documents and Settings`` / ``home(s)`` folder (up to 3 folders deep, so a ``\\?\`` long-path prefix,
# a second-level share folder or a WSL ``/mnt/<drive>`` mount all match) or a POSIX ``/home`` / ``/Users``. The user
# segment runs to the NEXT separator whatever it holds (any number of words, ``(Admin)``, dots; capped at 64 chars)
# and is never shown; a segment with no separator after it (a bare profile folder) is scrubbed to the end of its text run.
_PROFILE_ROOT_RE = re.compile(
    _PATH_LEFT + r"(?P<root>(?:" + _DRIVE + r"[\\/]+(?:" + _SEG_CH + r"+[\\/]+){0,3}?"
    r"(?:Users|Profiles?|Documents and Settings|homes?)[\\/]+|/(?:home|Users|homes)/+))"
    r"""(?P<user>[^\s\\/:*?"'<>|]""" + _SEG_CH + r"""{0,63})"""
    r"""(?P<rest>[\\/]+[^\s'"<>|]*)?""",
    re.IGNORECASE,
)
# A UNC path (``\\server\share\...``; also the doubled-backslash repr form): host, share and any folder may hold
# spaces. Shown as ``<unc>/<last component>`` because a share root is where home folders live.
_UNC_RE = re.compile(
    r"(?<![A-Za-z0-9_.~%:\\/-])\\{2,}[^\s\\/:*?\"'<>|]{2,}"
    r"(?:[\\/]+" + _SEG_CH + r"+(?=[\\/]))*[\\/]+[^\s\\/:*?\"'<>|]*"
)
_ID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}(?:-[0-9a-fA-F]{1,12}){0,3}\b|\b[0-9a-fA-F]{32}\b")


def _below_profile_root(match: "re.Match[str]", display_path) -> str:
    """The part of a profile path below ``<root>\\<user>`` cut to its last two components; never the user segment."""
    parts = [p for p in re.split(r"[\\/]+", (match.group("rest") or "").rstrip(".,;:)")) if p]
    return display_path("/".join(parts)) if parts else "<profile>"


def _unc_last_component(match: "re.Match[str]") -> str:
    parts = [p for p in re.split(r"[\\/]+", match.group(0).rstrip(".,;:)")) if p]
    return f"<unc>/{parts[-1]}" if len(parts) > 2 else "<unc>"


def visible_exception(exc: BaseException) -> str:
    """:func:`describe_exception` made safe for an operator-visible line (Activity Log / UI note).

    One line; bearer tokens, JWTs, ``secret=`` values and UPNs redacted (``shared.log_redact.redact_text``, the
    one redactor); a user-profile path shown only below the user folder, a UNC path as ``<unc>/<file>``, any other
    absolute path cut to its last two components (the repo's ``display_path``); then any GUID (or truncated
    GUID, id-prefix shape, or undashed 32-hex id) replaced by ``<id>``. The disk log keeps the full text.
    """
    from shared.loop_watchdog import display_path  # noqa: PLC0415 - lazy: keeps errors import-light
    from shared.log_ring import _GUID_RE  # noqa: PLC0415
    from shared.log_redact import redact_text  # noqa: PLC0415

    text = redact_text(" ".join(describe_exception(exc).split()))
    text = _PROFILE_ROOT_RE.sub(lambda m: _below_profile_root(m, display_path), text)
    text = _UNC_RE.sub(_unc_last_component, text)
    text = _PROFILE_PATH_RE.sub(lambda m: display_path(m.group(0).rstrip(".,;:)")), text)
    text = _GUID_RE.sub("<id>", text)
    return _ID_RE.sub("<id>", text)


def redact_bearer_tokens(
    exc_or_str: Union[BaseException, str],
    limit: int = 240,
) -> str:
    """Return a bounded, bearer-token-scrubbed string.

    Accepts either a :class:`BaseException` (including the exception type name
    in the output) or a plain string.  In both cases bearer tokens are replaced
    with ``Bearer <redacted>`` before the result is truncated to *limit* chars.

    Prevents accidental credential leakage into printed results tables or log
    files when httpx transport exceptions embed the full request object.
    """
    if isinstance(exc_or_str, BaseException):
        text = f"{type(exc_or_str).__name__}: {exc_or_str}"
    else:
        text = str(exc_or_str)
    text = re.sub(r"Bearer\s+[A-Za-z0-9._\-+/=]{20,}", "Bearer <redacted>", text)
    return text[:limit]


def format_api_error(status_code: int, err: object) -> str:
    """Produce a compact error string from a Microsoft API error dict.

    Handles nested/embedded JSON error objects, ``missingPermissions`` extraction,
    and falls back to :func:`format_plain_error` when *err* is not a dict.
    """
    if not isinstance(err, dict):
        return format_plain_error(status_code, str(err))

    code = str(err.get("code") or err.get("errorCode") or "").strip()
    msg = str(err.get("message") or err.get("error_description") or "").strip()
    inner = parse_embedded_error(msg)

    if inner:
        code = inner.get("errorCode") or inner.get("code") or code
        msg = inner.get("message") or msg
        missing = inner.get("missingPermissions")
        if missing:
            msg = summarize_missing_permissions(missing)

    msg = cleanup_error_message(msg)
    code_part = f": {code}" if code else ""
    return f"error {status_code}{code_part} - {msg}".rstrip(" -")


def format_plain_error(status_code: int, text: str) -> str:
    """Produce a compact error string from a plain-text or unknown response body.

    Attempts to extract an embedded JSON object first; if found, delegates to
    :func:`format_api_error` for consistent structured formatting.
    """
    embedded = parse_embedded_error(text)
    if embedded:
        return format_api_error(status_code, embedded)
    return f"error {status_code}: {cleanup_error_message(text)}"


def parse_embedded_error(value: str) -> Optional[dict]:
    """Extract and parse the first JSON object embedded in a string.

    Microsoft error messages often contain a serialised JSON payload inside a
    ``message`` or ``error_description`` field.  This function locates the
    outermost ``{…}`` substring, parses it, and enriches the result with a
    ``missingPermissions`` key when the ``message`` field references missing
    permission scopes.

    Returns ``None`` when no valid embedded object is found.
    """
    if not value:
        return None

    start = value.find("{")
    end = value.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return None

    try:
        parsed = json.loads(value[start:end + 1])
    except json.JSONDecodeError:
        return None

    if not isinstance(parsed, dict):
        return None

    message = str(parsed.get("message", ""))
    missing = extract_missing_permissions(message)
    if missing:
        parsed["missingPermissions"] = missing
    return parsed


def extract_missing_permissions(message: str) -> str:
    """Extract permission scope names from a ``missing permission scope …`` phrase.

    Returns a comma-separated string of scope names, or an empty string when the
    phrase is absent.
    """
    marker = "missing permission scope "
    index = message.lower().find(marker)
    if index == -1:
        return ""
    permission_text = message[index + len(marker):].strip().rstrip(".")
    permissions = [part.strip() for part in permission_text.split(",") if part.strip()]
    return ", ".join(permissions)


def summarize_missing_permissions(missing: str) -> str:
    """Produce a user-readable summary of missing Graph permission scopes.

    Prefers ``RoleEligibilitySchedule.Read.Directory`` as the representative
    scope (the most commonly required PIM scope) and notes the count of
    additional accepted alternatives.
    """
    permissions = [part.strip() for part in missing.split(",") if part.strip()]
    preferred = next(
        (p for p in permissions if p == "RoleEligibilitySchedule.Read.Directory"),
        permissions[0] if permissions else missing,
    )
    alternatives = max(len(permissions) - 1, 0)
    if alternatives:
        return f"Missing Graph scope: {preferred} ({alternatives} alternate accepted scope(s))"
    return f"Missing Graph scope: {preferred}"


def cleanup_error_message(message: str, limit: int = 220) -> str:
    """Normalise whitespace, substitute verbose phrases, and truncate.

    Collapses internal whitespace, replaces the verbose Graph authorization
    failure prefix with a shorter form, and truncates to *limit* characters
    with an ellipsis when necessary.
    """
    message = re.sub(r"\s+", " ", message or "").strip()
    message = message.replace(
        "Authorization failed due to missing permission scope ",
        "Missing permission scope(s): ",
    )
    if len(message) <= limit:
        return message
    return message[: limit - 3].rstrip() + "..."


# ---------------------------------------------------------------------------
# Structured HTTP read-path error
# ---------------------------------------------------------------------------

class StructuredReadError(httpx.HTTPStatusError):
    """HTTP read error with classified error class and operational context.

    Subclasses ``httpx.HTTPStatusError`` so existing
    ``except httpx.HTTPStatusError`` catch blocks in caller scripts continue
    to work unchanged.

    Attributes:
        error_class:   Classified error category name (e.g. "RATE_LIMITED").
        tenant_id:     AAD tenant GUID, if known at the call site.
        workspace_id:  Log Analytics workspace GUID, if applicable.
        operation:     Short label describing the operation that failed.
        response_body: First 300 chars of the HTTP response body.
    """

    def __init__(
        self,
        *,
        response: httpx.Response,
        error_class: str = "UNCLASSIFIED",
        tenant_id: str = "",
        workspace_id: str = "",
        operation: str = "",
    ) -> None:
        body = ""
        try:
            body = response.text[:300]
        except Exception as exc:  # noqa: BLE001
            LOG.warning("StructuredReadError: could not decode response body: %s", exc)

        msg = f"[{error_class}]"
        if operation:
            msg += f" {operation}"
        # tenant_id / workspace_id stay as attributes; they are never part of the operator-visible text
        msg += f" HTTP {response.status_code}"
        if body:
            msg += f" | {body}"

        super().__init__(msg, request=response.request, response=response)
        self.error_class = error_class
        self.tenant_id = tenant_id
        self.workspace_id = workspace_id
        self.operation = operation
        self.response_body = body

    def __str__(self) -> str:
        parts = [f"[{self.error_class}]"]
        if self.operation:
            parts.append(self.operation)
        parts.append(f"HTTP {self.response.status_code}")
        if self.response_body:
            parts.append(self.response_body[:300])
        return " | ".join(parts)


def classify_and_raise(resp: httpx.Response, ctx: dict) -> None:
    """Classify an HTTP error response and raise StructuredReadError.

    Only raises for status_code >= 400.  For 2xx/3xx responses does nothing,
    so callers can call this unconditionally after receiving a response without
    guarding on success status themselves.

    Args:
        resp: The httpx.Response (must have .status_code and .request).
        ctx:  Operational context dict — any subset of keys:
              tenant_id, workspace_id, operation, url.

    Raises:
        StructuredReadError: subclass of httpx.HTTPStatusError, for any status_code >= 400.
    """
    try:
        is_success = resp.status_code < 400
    except TypeError:
        # status_code is not integer-comparable (e.g., MagicMock in unit tests).
        # Fall back to raise_for_status() to preserve existing test-mock behaviour.
        resp.raise_for_status()
        return

    if is_success:
        return

    # Lazy import to avoid circular dependency:
    #   errors → troubleshooter → config → (potentially back to errors at import time).
    from shared.troubleshooter import classify_response, ErrorClass  # noqa: PLC0415

    raw_class: Optional[ErrorClass] = classify_response(resp)
    error_class_str = raw_class.name if raw_class is not None else "UNCLASSIFIED"

    raise StructuredReadError(
        response=resp,
        error_class=error_class_str,
        tenant_id=ctx.get("tenant_id", ""),
        workspace_id=ctx.get("workspace_id", ""),
        operation=ctx.get("operation", ctx.get("url", "")),
    )
