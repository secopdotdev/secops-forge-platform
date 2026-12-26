"""Shared HTTP troubleshooter — error classification, interval regulation, escalation.

Moved from utilities/azure_pim_troubleshooter.py. Changes from the original:
  - IntervalRegulator reads its default interval from config.toml [poll] via
    HttpTroubleshooter.from_config() / from_env().
  - State sidecar lives at %USERPROFILE%\\.secops-forge\\state.json.
  - Loaded as a module; never invoked as a script.

utilities/azure_pim_troubleshooter.py is now a one-line re-export shim.

Scope: this classifier covers the Web paths only -- api/pim.py, shared/secrets.py,
api/tools.py. utilities/azure-pim-requestor.py's own ad-hoc
``"AADSTS65002" in desc`` substring check is intentionally left in place;
unifying it into this module has not been done.
"""
from __future__ import annotations

import asyncio
import atexit
import json
import logging
import logging.handlers
import math
import os
import queue
import re
import subprocess
import sys
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta, timezone
from enum import Enum
from functools import partial
from pathlib import Path
from typing import Callable, List, Mapping, Optional, TYPE_CHECKING
from urllib.parse import urlsplit

from .fail_back import FailBackSchedule

if TYPE_CHECKING:
    from .config import AppConfig


class ErrorClass(Enum):
    RATE_LIMITED = "rate_limited"
    TOKEN_EXPIRED = "token_expired"
    SCOPE_MISSING = "scope_missing"
    TENANT_MISROUTED = "tenant_misrouted"
    UPSTREAM_DOWN = "upstream_down"
    NETWORK_BROKEN = "network_broken"
    UNCLASSIFIED = "unclassified"
    # --- MSAL/AADSTS-layer taxonomy -----
    # Do not reorder or rename the seven members above: ToastEscalator and
    # IntervalRegulator key off their .value strings, and tests/test_troubleshooter.py
    # pins them. New members are always appended below this line.
    MSAL_STALE_TOKEN = "msal_stale_token"
    MSAL_TENANT_STALE = "msal_tenant_stale"
    MSAL_CONFIG_MISSING = "msal_config_missing"
    RO_LOCKED = "ro_locked"
    RO_MECHANISM_FAILED = "ro_mechanism_failed"
    RW_UNLOCK_REFUSED = "rw_unlock_refused"
    TENANT_UNREACHABLE = "tenant_unreachable"
    TENANT_DEGRADED = "tenant_degraded"
    TENANT_PROBE_TIMEOUT = "tenant_probe_timeout"
    MSAL_REDIRECT_URI_MISSING = "msal_redirect_uri_missing"
    MSAL_RESOURCE_NOT_FOUND = "msal_resource_not_found"


# Body-signature regexes. Case-insensitive. Order matters — first hit wins.
_BODY_SIGS = [
    (re.compile(r"InvalidAuthenticationToken", re.I), 401, ErrorClass.TOKEN_EXPIRED),
    # \s* (not \s+) is deliberate: it must match both the no-space CamelCase form
    # Graph emits inside a JSON error code ("InsufficientPrivileges") and the spaced
    # prose form Graph emits in its human-readable message ("Insufficient privileges
    # to complete the operation.") -- two different serializations of the same
    # upstream condition (fix-081). ARM's AuthorizationFailed and Graph's
    # Authorization_RequestDenied are the sibling 403 bodies for the same class.
    (re.compile(r"Insufficient\s*privileges|AuthorizationFailed|Authorization_RequestDenied", re.I), 403, ErrorClass.SCOPE_MISSING),
    # AADSTS53003: Conditional Access blocked — step-up MFA or CA auth context required.
    # Surfaces on PIM activation when the tenant enforces CA Authentication Context.
    (re.compile(r"AADSTS53003|ConditionalAccessBlock", re.I), 403, ErrorClass.SCOPE_MISSING),
    (re.compile(r"Tenant\s+['\"]?[\w-]+['\"]?\s+(not found|does not exist)|TenantNotFound|AADSTS90002", re.I), 400, ErrorClass.TENANT_MISROUTED),
]

_STATUS_DEFAULT = {
    429: ErrorClass.RATE_LIMITED,
    502: ErrorClass.UPSTREAM_DOWN,
    503: ErrorClass.UPSTREAM_DOWN,
    504: ErrorClass.UPSTREAM_DOWN,
}

_STATUS_UNCLASSIFIED = {400, 404, 405, 409, 412, 422, 500}


def error_code(resp) -> str:
    """The API error code (``body["error"]["code"]``) of a response, or "" when absent. Never raises."""
    try:
        text = getattr(resp, "text", None)
        if not isinstance(text, str):
            return ""
        body = json.loads(text)
        code = body["error"]["code"]
        return code if isinstance(code, str) else ""
    except Exception:  # noqa: BLE001 - a non-JSON or odd body is simply "no code"
        return ""


def is_expected_response(resp, expected: "Optional[Mapping[int, frozenset]]") -> bool:
    """True when the caller declared this exact status AND error code as handled on purpose."""
    try:
        if not expected:
            return False
        codes = expected.get(resp.status_code)
        return codes is not None and error_code(resp) in codes
    except Exception:  # noqa: BLE001
        return False


def classify_response(resp) -> Optional[ErrorClass]:
    """Map a response (requests.Response or duck-typed httpx equivalent) to an ErrorClass.

    Returns None for 2xx/3xx. Returns ErrorClass for actionable errors;
    UNCLASSIFIED for noticed-but-no-action status codes.
    """
    status = resp.status_code
    if 200 <= status < 400:
        return None

    body = getattr(resp, "text", "") or ""

    for pattern, expected_status, cls in _BODY_SIGS:
        if status == expected_status and pattern.search(body):
            return cls

    if status in _STATUS_DEFAULT:
        return _STATUS_DEFAULT[status]

    if status in _STATUS_UNCLASSIFIED:
        return ErrorClass.UNCLASSIFIED

    return ErrorClass.UNCLASSIFIED


_NETWORK_SIGS = re.compile(
    r"SSLError|certificate verify|unable to get local issuer|"
    r"Cannot connect to proxy|ProxyError|getaddrinfo|"
    r"NameResolutionError|ConnectionRefusedError|"
    # Connect/read timeouts (fix-081/gap-069) -- ordered after the TLS/proxy/DNS
    # signatures above so no existing match is shadowed.
    r"ConnectTimeout|ReadTimeout|WriteTimeout|PoolTimeout|TimeoutError",
    re.I,
)


def classify_exception(exc: BaseException) -> ErrorClass:
    """Map a network/TLS exception to an ErrorClass."""
    msg = f"{type(exc).__name__}: {exc}"
    if _NETWORK_SIGS.search(msg):
        return ErrorClass.NETWORK_BROKEN
    return ErrorClass.UNCLASSIFIED


# ---------------------------------------------------------------------------
# MSAL/AADSTS-layer classification + translation (gap-069, fix-083, gap-068).
#
# classify_response()/classify_exception() above only ever see POST-TOKEN HTTP
# responses (Graph/ARM REST calls). MSAL's own token-acquisition failures never
# raise a Python exception for an OAuth-level failure -- they return a dict
# carrying "error"/"error_description" keys instead (a pure acquire_token_silent
# cache miss returns bare None, which is NOT an error). classify_msal_result()
# extends the same first-match-wins regex-table shape used by _BODY_SIGS above
# to that dict shape, so classification stays in ONE place instead of a second,
# ad-hoc system (the exact split gap-069 was filed to close).
#
# translate_error()/extract_aadsts_code() turn a classified failure into a
# short, operator-facing sentence -- the raw MSAL/AADSTS text (Trace ID /
# Correlation ID / Timestamp) must never reach the Activity Log; callers keep
# the raw text server-side only (LOG.exception / a lazy-%s LOG.error call)
# and emit ONLY the translated string through the ring-buffer pipeline
# (shared/log_ring.py's RingBufferHandler, via extra={"ui_status": ...,
# "ui_concept": ...}) -- see shared/log_ring.py:94-99 for the admission gate
# this reuses; no second UI-delivery channel is created here.
# ---------------------------------------------------------------------------

_MSAL_SIGS: list[tuple[re.Pattern[str], ErrorClass]] = [
    # Specific AADSTS-code patterns are ordered BEFORE the generic OAuth
    # error-key patterns below so a specific code embedded inside a generic
    # response (e.g. AADSTS70043 inside an invalid_grant error_description)
    # resolves to its specific class rather than being swallowed by the
    # generic entry. Add new specific-code entries ABOVE the generic block;
    # never below it.
    (re.compile(r"AADSTS65002", re.I), ErrorClass.MSAL_CONFIG_MISSING),
    (re.compile(r"AADSTS700016", re.I), ErrorClass.TENANT_UNREACHABLE),
    (re.compile(r"AADSTS500011", re.I), ErrorClass.MSAL_RESOURCE_NOT_FOUND),
    (re.compile(r"AADSTS900971", re.I), ErrorClass.MSAL_REDIRECT_URI_MISSING),
    (re.compile(r"AADSTS70043", re.I), ErrorClass.MSAL_TENANT_STALE),
    (re.compile(r"AADSTS53003", re.I), ErrorClass.SCOPE_MISSING),
    (re.compile(r"AADSTS50076", re.I), ErrorClass.MSAL_STALE_TOKEN),
    # --- generic OAuth error-key patterns (checked only when no specific
    # AADSTS code above matched) ---
    (re.compile(r"interaction_required", re.I), ErrorClass.MSAL_STALE_TOKEN),
    (re.compile(r"invalid_grant", re.I), ErrorClass.MSAL_STALE_TOKEN),
    (re.compile(r"unauthorized_client", re.I), ErrorClass.MSAL_CONFIG_MISSING),
]

_AADSTS_CODE_RE = re.compile(r"AADSTS\d+")


def classify_msal_result(result: Optional[dict]) -> Optional[ErrorClass]:
    """Classify an MSAL ``acquire_token_*`` result dict.

    Returns ``None`` when ``result`` is falsy or carries no ``"error"`` key --
    this covers both a successful acquisition (a dict with ``"access_token"``)
    and a pure ``acquire_token_silent`` cache miss (represented by MSAL as a
    bare ``None``), neither of which is a failure to classify.

    Once an ``"error"`` key IS present, this always returns a concrete
    ``ErrorClass`` -- ``UNCLASSIFIED`` rather than ``None`` -- so a caller can
    always distinguish "not an error" from "an error we could not name".
    """
    if not result or "error" not in result:
        return None
    haystack = f"{result.get('error', '')} {result.get('error_description', '')}"
    for pattern, cls in _MSAL_SIGS:
        if pattern.search(haystack):
            return cls
    return ErrorClass.UNCLASSIFIED


# Copy strings are fixed user-facing text.
# Every ErrorClass member with such text has an entry here; the
# pre-existing seven REST-layer members (RATE_LIMITED..UNCLASSIFIED) do NOT
# have such text by design -- they're surfaced through
# HttpTroubleshooter's Escalation/ToastEscalator path instead, not through
# translate_error()'s Activity Log taxonomy.
_TAXONOMY_COPY: dict[ErrorClass, str] = {
    # Every entry below names the ROOT CAUSE first, then the SOLUTION (operator
    # directive, 2026-10-13) -- not just "what happened", so the Activity Log
    # line is actionable on its own without opening a support ticket.
    ErrorClass.MSAL_STALE_TOKEN: (
        "Your Microsoft sign-in expired or was revoked — click Re-authenticate to sign in again."
    ),
    ErrorClass.MSAL_TENANT_STALE: (
        "{tenant_ref}'s cached sign-in expired — often a Conditional Access "
        "sign-in-frequency policy forcing periodic re-auth. Re-authenticate this tenant "
        "to restore its roles."
    ),
    ErrorClass.MSAL_CONFIG_MISSING: (
        "Microsoft sign-in isn't configured for this operation ({detail}) — the app "
        "registration is missing admin consent or a required value. Contact your FORGE "
        "administrator to grant consent or fix the registration."
    ),
    # AADSTS53003 (Conditional Access block, e.g. step-up/MFA required) is the only
    # path that reaches this entry -- the pre-existing REST-layer SCOPE_MISSING (plain
    # HTTP 403s) is surfaced through HttpTroubleshooter's Escalation path instead, not
    # through translate_error(); see this module's docstring just above _TAXONOMY_COPY.
    ErrorClass.SCOPE_MISSING: (
        "Access denied by your organization's Conditional Access policy (e.g. step-up "
        "verification required) or a missing permission. Sign in again and complete any "
        "additional verification requested, or contact your Azure administrator."
    ),
    ErrorClass.RO_LOCKED: (
        "Read-only credentials haven't been unlocked yet this session — click Unlock RO "
        "to continue."
    ),
    # Kept short deliberately -- shared/secrets.py's two RO-unlock call sites append
    # a per-deployment remediation sentence after this (tenant ID, Key Vault URI) and
    # sometimes a trailing AADSTS code too, and tests/test_shared_secrets_ro.py pins
    # the fully-combined message under 250 chars.
    ErrorClass.RO_MECHANISM_FAILED: "RO unlock failed: {detail}; retry or escalate.",
    ErrorClass.RW_UNLOCK_REFUSED: (
        "RW unlock requires an interactive session and was attempted non-interactively "
        "(e.g. a background job) — retry from an interactive terminal or the FORGE UI."
    ),
    ErrorClass.TENANT_UNREACHABLE: (
        "{tenant_ref} is unreachable — the app or resource isn't registered "
        "there. Verify the tenant ID, or contact your Azure administrator."
    ),
    ErrorClass.MSAL_REDIRECT_URI_MISSING: (
        "Sign-in failed: the app registration has no redirect URI. Fix: add http://localhost "
        "under 'Mobile and desktop applications' and enable 'Allow public client flows'."
    ),
    ErrorClass.MSAL_RESOURCE_NOT_FOUND: (
        "Token request failed: wrong resource in scope, or its service principal is missing "
        "in the tenant. Fix: request https://<resource>/.default; else ask an admin to add it."
    ),
    ErrorClass.TENANT_DEGRADED: (
        "{tenant_ref}'s Azure resource roles (ARM) are temporarily unavailable — "
        "re-authenticate to restore full visibility."
    ),
    # 2026-10-13: a hung/unreachable tenant's silent MSAL call used to block the whole
    # /auth/status response (no per-probe timeout existed), which made the frontend treat
    # a healthy home tenant as fully signed-out too -- stranding the operator on a bare
    # "Sign in" button with no way to flush the cache or clear the one stuck tenant. The
    # per-tenant probe is now individually time-bounded; this is its degraded entry.
    ErrorClass.TENANT_PROBE_TIMEOUT: (
        "{tenant_ref}'s sign-in check timed out — likely a network/VPN/proxy path "
        "to this tenant, not your account. Other tenants are unaffected; clear this "
        "tenant's cached state or retry once network access is restored."
    ),
}

# MSAL_STALE_TOKEN has two copy variants:
# a self-heal-in-progress "info" line and a self-heal-failed "warn" line. Modeled
# as a second optional kwarg on translate_error() rather than a second enum
# member -- the taxonomy classifies the FAILURE, not the retry state.
_MSAL_STALE_TOKEN_SELF_HEAL_PENDING_COPY = (
    "Your Microsoft sign-in expired — refreshing automatically…"
)

_UNCLASSIFIED_FALLBACK_TEMPLATE = "{operation} failed. See the Activity Log for detail."


def translate_error(
    cls: ErrorClass,
    *,
    tenant_name: Optional[str] = None,
    aadsts_code: Optional[str] = None,
    detail: Optional[str] = None,
    self_heal_pending: bool = False,
) -> str:
    """Operator-facing copy for a classified error.

    Copy strings are fixed user-facing text,
    sourced from ``_TAXONOMY_COPY``. ``{tenant_name}``/``{detail}`` placeholders
    are filled from the keyword args and fall back to sensible defaults when
    absent. When ``aadsts_code`` is supplied it is appended as a trailing
    space-separated token so the frontend's ``.le-code`` badge has something to
    extract; when absent nothing is appended. ``self_heal_pending=True`` selects
    ``MSAL_STALE_TOKEN``'s self-heal-in-progress copy instead of the default
    self-heal-failed copy; ignored for every other class.
    """
    if cls == ErrorClass.MSAL_STALE_TOKEN and self_heal_pending:
        template = _MSAL_STALE_TOKEN_SELF_HEAL_PENDING_COPY
    else:
        template = _TAXONOMY_COPY.get(cls, _UNCLASSIFIED_FALLBACK_TEMPLATE)
    msg = template.format(
        tenant_name=tenant_name or "this tenant",
        # "Tenant Contoso" when named, else "This tenant" -- never "Tenant this tenant".
        tenant_ref=f"Tenant {tenant_name}" if tenant_name else "This tenant",
        detail=detail or "a required configuration value",
        operation=detail or "Operation",
    )
    if aadsts_code:
        msg = f"{msg} {aadsts_code}"
    return msg


# Normalizes the taxonomy's "Log level" value
# (info/warn/err) into shared/log_ring.py's accepted ui_status vocabulary
# ({"pass", "warn", "fail"}): info -> pass, warn -> warn, err -> fail.
_TAXONOMY_UI_STATUS: dict[ErrorClass, str] = {
    ErrorClass.MSAL_STALE_TOKEN: "warn",
    ErrorClass.MSAL_TENANT_STALE: "warn",
    ErrorClass.MSAL_CONFIG_MISSING: "fail",
    ErrorClass.SCOPE_MISSING: "fail",
    ErrorClass.RO_LOCKED: "pass",
    ErrorClass.RO_MECHANISM_FAILED: "fail",
    ErrorClass.RW_UNLOCK_REFUSED: "fail",
    ErrorClass.TENANT_UNREACHABLE: "fail",
    ErrorClass.TENANT_DEGRADED: "warn",
    ErrorClass.TENANT_PROBE_TIMEOUT: "warn",
    ErrorClass.MSAL_REDIRECT_URI_MISSING: "fail",
    ErrorClass.MSAL_RESOURCE_NOT_FOUND: "fail",
}


def ui_status_for(cls: ErrorClass) -> str:
    """The ring-buffer ``ui_status`` for a taxonomy class.

    Exposed so call sites in 10-04/10-05/10-06 read this ONE mapping instead
    of each re-deriving the info/warn/err -> pass/warn/fail normalization and
    drifting. Always returns a value in shared/log_ring.py's accepted set.
    """
    return _TAXONOMY_UI_STATUS.get(cls, "fail")


def extract_aadsts_code(text: str) -> Optional[str]:
    """First ``AADSTS####`` code in ``text``, uppercased, or ``None``."""
    if not text:
        return None
    match = _AADSTS_CODE_RE.search(text.upper())
    return match.group(0) if match else None


# Short operator-facing labels for the taxonomy, distinct from _TAXONOMY_COPY's
# full sentences -- used as a compact badge/heading in the Activity Log so an
# AADSTS failure is scannable without reading the whole translated sentence.
# Every class that can reach the UI via translate_error() has an entry; an
# unmapped class falls back to its Title Cased enum value in taxonomy_label().
_TAXONOMY_LABEL: dict[ErrorClass, str] = {
    ErrorClass.MSAL_STALE_TOKEN: "Sign-in expired",
    ErrorClass.MSAL_TENANT_STALE: "Tenant sign-in stale",
    ErrorClass.MSAL_CONFIG_MISSING: "Sign-in not configured",
    ErrorClass.SCOPE_MISSING: "Access denied",
    ErrorClass.RO_LOCKED: "RO locked",
    ErrorClass.RO_MECHANISM_FAILED: "RO unlock failed",
    ErrorClass.RW_UNLOCK_REFUSED: "RW unlock refused",
    ErrorClass.TENANT_UNREACHABLE: "Tenant unreachable",
    ErrorClass.TENANT_DEGRADED: "Tenant degraded",
    ErrorClass.TENANT_PROBE_TIMEOUT: "Tenant check timed out",
    ErrorClass.MSAL_REDIRECT_URI_MISSING: "Redirect URI missing",
    ErrorClass.MSAL_RESOURCE_NOT_FOUND: "Resource not found",
}


def taxonomy_label(cls: ErrorClass) -> str:
    """Compact human label for a taxonomy class (e.g. "Tenant sign-in stale").

    Exposed so call sites read this ONE mapping instead of each re-deriving a
    display name -- mirrors ``ui_status_for()``'s existing centralization.
    """
    return _TAXONOMY_LABEL.get(cls, cls.value.replace("_", " ").title())


def msal_log_extra(
    cls: ErrorClass,
    *,
    aadsts_code: Optional[str] = None,
    ui_concept: Optional[str] = None,
    ui_status: Optional[str] = None,
) -> dict:
    """Build the ``extra=`` dict for a classified MSAL/AADSTS-layer log record.

    Centralizes what every ``classify_msal_result()``-derived call site needs
    to pass so the error code, the taxonomy's descriptive label, and the UI
    status/dedup key reach ``shared/log_ring.py``'s ring buffer consistently
    (fix: the code/label were previously only ever embedded as trailing prose
    inside ``translate_error()``'s own string, so the Activity Log UI had no
    structured field to badge them with). ``aadsts_code`` is the raw
    ``AADSTS####`` token (from ``extract_aadsts_code()``) or ``None`` when the
    failure carried no recognizable code (e.g. a tenant with zero cached
    accounts). ``ui_concept`` defaults to the existing ``msal-{cls.value}``
    convention used throughout this module's callers. ``ui_status`` defaults
    to ``ui_status_for(cls)`` -- pass it explicitly when the call site's own
    severity doesn't track the taxonomy's default (e.g. an interactive
    sign-in attempt that failed outright is always "fail", even for a class
    ``ui_status_for()`` otherwise maps to "warn" in a background health probe).
    """
    return {
        "ui_status": ui_status or ui_status_for(cls),
        "ui_concept": ui_concept or f"msal-{cls.value}",
        "aadsts_code": aadsts_code,
        "error_class": cls.value,
        "error_label": taxonomy_label(cls),
    }


LOG = logging.getLogger("azure_pim_troubleshooter")


@dataclass
class SidecarState:
    version: int = 1
    last_429_timestamps: List[str] = field(default_factory=list)
    current_interval_seconds: int = 60
    last_adjustment_at: Optional[str] = None
    last_adjustment_reason: Optional[str] = None


@dataclass
class RegulatorConfig:
    env_file: Path
    state_file: Path
    log_file: Path
    min_seconds: int = 30
    max_seconds: int = 600
    default_seconds: int = 60
    anti_thrash_window: timedelta = field(default_factory=lambda: timedelta(minutes=5))
    recovery_window: timedelta = field(default_factory=lambda: timedelta(hours=6))
    rolling_429_window: timedelta = field(default_factory=lambda: timedelta(hours=1))
    dry_run: bool = False


class Direction(Enum):
    BUMP = "bump"
    RECOVER = "recover"
    NONE = "none"


@dataclass(frozen=True)
class AdjustmentDecision:
    direction: Direction
    old_seconds: int
    new_seconds: int
    reason: str


class IntervalRegulator:
    """Owns 429 history sidecar + persistent interval adjustments."""

    _PRUNE_AFTER = timedelta(days=7)

    def __init__(self, cfg: RegulatorConfig):
        self.cfg = cfg
        self.state: SidecarState = self._load_state()

    # ------- state I/O -------
    def _load_state(self) -> SidecarState:
        if not self.cfg.state_file.exists():
            return SidecarState(current_interval_seconds=self.cfg.default_seconds)
        try:
            raw = json.loads(self.cfg.state_file.read_text(encoding="utf-8"))
            return SidecarState(
                version=raw.get("version", 1),
                last_429_timestamps=list(raw.get("last_429_timestamps", [])),
                current_interval_seconds=int(
                    raw.get("current_interval_seconds", self.cfg.default_seconds)
                ),
                last_adjustment_at=raw.get("last_adjustment_at"),
                last_adjustment_reason=raw.get("last_adjustment_reason"),
            )
        except (json.JSONDecodeError, ValueError, TypeError, OSError) as exc:
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
            bak = self.cfg.state_file.with_suffix(
                self.cfg.state_file.suffix + f".bak.{ts}"
            )
            try:
                self.cfg.state_file.rename(bak)
            except OSError:
                pass
            LOG.warning("Corrupt state file archived to %s: %s", bak, exc)
            return SidecarState(current_interval_seconds=self.cfg.default_seconds)

    def _save_state(self) -> None:
        if self.cfg.dry_run:
            LOG.info("DRYRUN: would save state %s", asdict(self.state))
            return
        self._prune_old_timestamps()
        try:
            self.cfg.state_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.cfg.state_file.with_suffix(
                self.cfg.state_file.suffix + f".tmp.{os.getpid()}"
            )
            tmp.write_text(json.dumps(asdict(self.state), indent=2), encoding="utf-8")
            os.replace(tmp, self.cfg.state_file)
        except Exception as exc:  # noqa: BLE001 — must not propagate; called from observe()
            LOG.warning("Could not save state to %s: %s", self.cfg.state_file, exc)

    def _prune_old_timestamps(self) -> None:
        cutoff = datetime.now(timezone.utc) - self._PRUNE_AFTER
        kept: List[str] = []
        for ts_str in self.state.last_429_timestamps:
            try:
                dt = datetime.fromisoformat(ts_str)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if dt >= cutoff:
                    kept.append(ts_str)
            except (ValueError, TypeError):
                continue
        self.state.last_429_timestamps = kept

    def record_429(self, now: datetime) -> AdjustmentDecision:
        """Record a 429 event and decide whether to bump the interval."""
        self.state.last_429_timestamps.append(now.isoformat())
        old = self.state.current_interval_seconds

        if self._inside_anti_thrash(now):
            self._save_state()
            return AdjustmentDecision(Direction.NONE, old, old, "within anti-thrash window")

        new = min(old * 2, self.cfg.max_seconds)
        if new == old:
            self._save_state()
            return AdjustmentDecision(Direction.NONE, old, old, "already at max")

        self.state.current_interval_seconds = new
        self.state.last_adjustment_at = now.isoformat()
        self.state.last_adjustment_reason = f"bumped {old} -> {new} on 429"
        self._save_state()
        return AdjustmentDecision(Direction.BUMP, old, new, self.state.last_adjustment_reason)

    def maybe_recover(self, now: datetime) -> AdjustmentDecision:
        """If we've been quiet long enough, halve toward the minimum."""
        old = self.state.current_interval_seconds
        if old <= self.cfg.min_seconds:
            return AdjustmentDecision(Direction.NONE, old, old, "already at min")

        cutoff = now - self.cfg.recovery_window
        recent = []
        for t in self.state.last_429_timestamps:
            dt = self._parse_iso(t)
            if dt is None:
                continue
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            if dt >= cutoff:
                recent.append(t)
        if recent:
            return AdjustmentDecision(Direction.NONE, old, old, f"{len(recent)} recent 429 in recovery window")

        new = max(old // 2, self.cfg.min_seconds)
        self.state.current_interval_seconds = new
        self.state.last_adjustment_at = now.isoformat()
        self.state.last_adjustment_reason = f"recovered {old} -> {new}"
        self._save_state()
        return AdjustmentDecision(Direction.RECOVER, old, new, self.state.last_adjustment_reason)

    def _inside_anti_thrash(self, now: datetime) -> bool:
        if not self.state.last_adjustment_at:
            return False
        last = self._parse_iso(self.state.last_adjustment_at)
        if last is None:
            return False
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        return (now - last) < self.cfg.anti_thrash_window

    @staticmethod
    def _parse_iso(s: str):
        try:
            return datetime.fromisoformat(s)
        except (ValueError, TypeError):
            return None

    _ENV_LINE_RE = re.compile(
        r'^(?P<lead>\s*set\s+")PIM_POLL_INTERVAL_SECONDS=\d+(?P<trail>"\s*)$',
        re.MULTILINE,
    )

    def write_interval_to_env_file(self, new_seconds: int) -> bool:
        """Rewrite the PIM_POLL_INTERVAL_SECONDS line in pim.env.bat atomically.

        Returns True on success; False on any error (logged, never raised).
        Kept for backwards compatibility during migration to config.toml; will
        be retired when utilities/pim.env.bat is removed.
        """
        if self.cfg.dry_run:
            LOG.info("DRYRUN: would rewrite %s to PIM_POLL_INTERVAL_SECONDS=%d", self.cfg.env_file, new_seconds)
            return True
        try:
            content = self.cfg.env_file.read_text(encoding="utf-8") if self.cfg.env_file.exists() else ""
            if self._ENV_LINE_RE.search(content):
                new_content = self._ENV_LINE_RE.sub(
                    rf'\g<lead>PIM_POLL_INTERVAL_SECONDS={new_seconds}\g<trail>',
                    content,
                )
            else:
                appendix = (
                    "\nrem azure-pim-troubleshooter auto-managed\n"
                    f'set "PIM_POLL_INTERVAL_SECONDS={new_seconds}"\n'
                )
                new_content = content + appendix

            tmp = self.cfg.env_file.with_suffix(self.cfg.env_file.suffix + f".tmp.{os.getpid()}")
            tmp.write_text(new_content, encoding="utf-8")
            os.replace(tmp, self.cfg.env_file)
            return True
        except Exception as exc:  # noqa: BLE001 — must not propagate
            LOG.warning("Could not rewrite %s: %s", self.cfg.env_file, exc)
            return False

    def setx_interval(self, new_seconds: int) -> bool:
        """Mirror the interval into HKCU\\Environment via setx.

        Returns True on success; False on any error (logged, never raised).
        """
        if self.cfg.dry_run:
            LOG.info("DRYRUN: would setx PIM_POLL_INTERVAL_SECONDS=%d", new_seconds)
            return True
        try:
            result = subprocess.run(
                ["setx", "PIM_POLL_INTERVAL_SECONDS", str(new_seconds)],
                capture_output=True,
                text=True,
                check=False,
            )
            return result.returncode == 0
        except (FileNotFoundError, OSError) as exc:
            LOG.warning("setx unavailable or failed: %s", exc)
            return False

    def apply_new_interval(self, new_seconds: int) -> bool:
        """Write to env file (canonical), then setx (best-effort mirror), then current-process env.

        Returns True only if the canonical file write succeeded. setx failure is
        non-fatal because the file is authoritative on next shell launch.
        """
        file_ok = self.write_interval_to_env_file(new_seconds)
        if not file_ok:
            LOG.warning(
                "apply_new_interval: env file write failed; skipping setx and os.environ update "
                "to avoid split-brain (.bat would override stale registry on next shell)"
            )
            return False
        self.setx_interval(new_seconds)
        os.environ["PIM_POLL_INTERVAL_SECONDS"] = str(new_seconds)
        return True


@dataclass(frozen=True)
class Escalation:
    error_class: ErrorClass
    one_line: str
    fix_hint: str
    suspect_env_var: Optional[str] = None
    suspect_value: Optional[str] = None
    request_url: Optional[str] = None
    status: Optional[int] = None
    tenant_id: Optional[str] = None


@dataclass
class EscalatorConfig:
    log_file: Path
    enable_toast: bool = True
    # Ignored since the process-wide fail-back schedule (toast_guard) governs repeats; kept so callers still build.
    throttle_window: timedelta = field(default_factory=lambda: timedelta(minutes=10))


# --------------------------------------------------------------------------------------------- toast fail-back knobs
TOAST_FIRST_MINUTES_ENV = "PIM_TROUBLESHOOTER_TOAST_FIRST_MINUTES"
TOAST_MAX_HOURS_ENV = "PIM_TROUBLESHOOTER_TOAST_MAX_HOURS"
_FIRST_DEFAULT_MIN, _FIRST_RANGE_MIN = 10.0, (1.0, 60.0)
_MAX_DEFAULT_H, _MAX_RANGE_H = 6.0, (1.0, 24.0)


def _read_knob(var: str, default: float, lo: float, hi: float) -> float:
    """One env knob as a float in [lo, hi]. Empty means the default; a bad or out-of-range value warns ONCE."""
    raw = os.environ.get(var, "").strip()
    if not raw:
        return default
    shown = "".join(ch for ch in raw[:40] if ch.isprintable())
    try:
        value = float(raw)
    except ValueError:
        value = float("nan")
    if not math.isfinite(value) or value <= 0:
        LOG.warning("%s=%s is not a usable number; using %g. Fix: set a number in the allowed range or clear it",
                    var, shown, default)
        return default
    clamped = min(max(value, lo), hi)
    if clamped != value:
        LOG.warning("%s=%s is out of range; using %g. Fix: set a value between %g and %g",
                    var, shown, clamped, lo, hi)
    return clamped


def _toast_schedule_params() -> "tuple[float, float]":
    """(first_s, cap_s) for the toast fail-back schedule. Never raises and never disables toasts."""
    try:
        first_s = _read_knob(TOAST_FIRST_MINUTES_ENV, _FIRST_DEFAULT_MIN, *_FIRST_RANGE_MIN) * 60.0
        hours = _read_knob(TOAST_MAX_HOURS_ENV, _MAX_DEFAULT_H, *_MAX_RANGE_H)
        return first_s, max(hours * 3600.0, first_s)
    except Exception:  # noqa: BLE001 -- a knob problem must never stop an escalation
        return _FIRST_DEFAULT_MIN * 60.0, _MAX_DEFAULT_H * 3600.0


# --------------------------------------------------------------------------------- process-wide toast schedule/worker
_TOAST_GUARD: Optional[FailBackSchedule] = None     # the one fail-back schedule shared by every escalator in the process
_GUARD_LOCK = threading.Lock()
_WORKER: Optional["TroubleshooterWorker"] = None    # the one bounded delivery thread, created on the first submit
_WORKER_LOCK = threading.Lock()
_WORKER_ATEXIT = False                              # once-flag for the worker's atexit drain
_SHARED_TS: Optional["HttpTroubleshooter"] = None   # HttpTroubleshooter.shared() cache
_SHARED_TS_BUILT = False                            # True once shared() built (the cache may hold None)
_SHARED_LOCK = threading.Lock()
_SHARED_BUILDER: "Optional[threading.Thread]" = None  # the worker building shared() for an on-loop caller

# Recovery bookkeeping (loop-safe: dictionary work only, under its own lock, never under the schedule lock, no disk).
RECOVERY_SUCCESSES = 3          # consecutive successes on a slot before its failure keys reset
TOAST_GLOBAL_MAX_PER_HOUR = 6   # delivered toasts per rolling hour, across every endpoint
RECOVERY_MAX_SLOTS = 1024       # recovery slots kept; the oldest is evicted past this
_GLOBAL_WINDOW_S = 3600.0


@dataclass
class _Slot:
    keys: "set[str]" = field(default_factory=set)    # every failure key that shares this slot
    streak: int = 0                                  # consecutive successes since the last failure on the slot
    generation: int = 0                              # bumped by each reset, so a queued toast can notice it is stale


_RECOVERY: "OrderedDict[tuple[str, str], _Slot]" = OrderedDict()   # (scope, family) -> slot
_GLOBAL_FIRES: "deque[float]" = deque(maxlen=TOAST_GLOBAL_MAX_PER_HOUR * 8)   # guard-clock times of recent fires
_RECOVERY_LOCK = threading.Lock()


def _build_guard(persist_path: Optional[Path], clock: Optional[Callable[[], float]]) -> FailBackSchedule:
    first_s, cap_s = _toast_schedule_params()
    guard = FailBackSchedule(first_s, 2.0, cap_s, clock=clock or time.time, persist_path=persist_path)
    if persist_path is not None:
        guard.load()
    return guard


def toast_guard() -> FailBackSchedule:
    """The process-wide toast schedule, built (and its file loaded) on first use.

    File I/O happens on the first call, so call it ONLY from the worker thread or inline CLI mode, never on the loop.
    """
    global _TOAST_GUARD
    guard = _TOAST_GUARD
    if guard is not None:
        return guard
    with _GUARD_LOCK:
        if _TOAST_GUARD is None:
            home = Path(os.environ.get("USERPROFILE", str(Path.home())))
            _TOAST_GUARD = _build_guard(home / ".secops-forge" / "toast-backoff.json", None)
        return _TOAST_GUARD


def reset_toast_state(persist_path: Optional[Path] = None, clock: Optional[Callable[[], float]] = None) -> None:
    """Replace the schedule with a new one (in memory when persist_path is None) and stop the worker. Test seam."""
    global _TOAST_GUARD, _WORKER
    guard = _build_guard(persist_path, clock)
    with _GUARD_LOCK:
        _TOAST_GUARD = guard
    with _WORKER_LOCK:
        worker, _WORKER = _WORKER, None
    with _RECOVERY_LOCK:
        _RECOVERY.clear()
        _GLOBAL_FIRES.clear()
    if worker is not None:
        worker.shutdown(2.0)


_STOP = object()


class TroubleshooterWorker:
    """One bounded background thread that runs toast/regulator side effects so the event loop never waits on them.

    The thread is a daemon on purpose: a non-daemon thread blocked on its queue stops interpreter exit before
    ``atexit`` runs, which hangs the CLI and the server. The atexit drain (``_drain_current_worker``) finishes queued jobs.
    """

    def __init__(self, maxsize: int = 64, name: str = "forge-toast-worker") -> None:
        self._q: "queue.Queue" = queue.Queue(maxsize=maxsize)
        self._name = name
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self._stopped = False
        self._overflow = False
        self.dropped = 0

    def submit(self, fn: Callable[[], None]) -> bool:
        """Queue ``fn`` without blocking. False when it was dropped (queue full) or the worker is shut down."""
        with self._lock:
            if self._stopped:
                return False
            if self._thread is None:
                self._thread = threading.Thread(target=self._run, name=self._name, daemon=True)
                self._thread.start()
            try:
                self._q.put_nowait(fn)
                return True
            except queue.Full:
                self.dropped += 1
                first = not self._overflow
                self._overflow = True
        if first:
            LOG.warning("troubleshooter queue full: dropping notifications until it drains. "
                        "Fix: none needed unless this repeats", extra={"ui_status": "suppress"})
        return False

    def _run(self) -> None:
        while True:
            job = self._q.get()
            try:
                if job is _STOP:
                    return
                try:
                    job()
                except Exception as exc:  # noqa: BLE001 -- one bad job never ends the worker
                    LOG.debug("troubleshooter job failed: %s", type(exc).__name__)
            finally:
                self._q.task_done()
            if self._q.empty():
                with self._lock:
                    self._overflow = False      # the overflow episode ends when the queue drains empty

    def drain(self, timeout_s: float = 5.0) -> bool:
        """Wait (bounded) until every queued job has finished; True when nothing is pending."""
        deadline = time.monotonic() + max(0.0, timeout_s)
        with self._q.all_tasks_done:
            while self._q.unfinished_tasks:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._q.all_tasks_done.wait(remaining)
        return True

    def shutdown(self, timeout_s: float = 2.0) -> bool:
        """Queue behind the pending jobs, then join (bounded). True when the thread ended."""
        deadline = time.monotonic() + max(0.0, timeout_s)
        with self._lock:
            self._stopped = True
            thread = self._thread
        if thread is None:
            return True
        try:
            self._q.put(_STOP, timeout=max(0.0, timeout_s))
        except queue.Full:
            return False
        thread.join(max(0.0, deadline - time.monotonic()))
        return not thread.is_alive()


def troubleshooter_worker() -> TroubleshooterWorker:
    """The process-wide worker, created lazily; its atexit drain is registered with the first worker."""
    global _WORKER, _WORKER_ATEXIT
    worker = _WORKER
    if worker is not None:
        return worker
    with _WORKER_LOCK:
        if _WORKER is None:
            _WORKER = TroubleshooterWorker()
            if not _WORKER_ATEXIT:
                _WORKER_ATEXIT = True
                # Registered now (not at import) so it runs BEFORE the log shutdown hooks registered earlier
                # (atexit is last-in-first-out): the final job's stderr banner and log lines are still written.
                atexit.register(_drain_current_worker)
        return _WORKER


def _drain_current_worker(timeout_s: float = 15.0) -> None:
    worker = _WORKER
    if worker is not None:
        try:
            worker.drain(timeout_s)
        except Exception:  # noqa: BLE001 -- exit-time hook must never raise
            pass


def _use_worker() -> bool:
    """True on the event-loop thread, or anywhere in the headless FORGE server process."""
    try:
        asyncio.get_running_loop()
        return True
    except RuntimeError:
        pass
    # shared.secrets is the only place the flag is set, so a process that never imported it cannot be headless.
    mod = sys.modules.get("shared.secrets")
    try:
        return bool(mod is not None and mod._headless_server_mode())
    except Exception:  # noqa: BLE001
        return False


def _run_side_effect(fn: Callable[[], None]) -> None:
    """Run ``fn`` inline (CLI) or hand it to the worker (loop thread / headless server)."""
    if not _use_worker():
        fn()
    else:
        troubleshooter_worker().submit(fn)


_GUID_SEG = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_HEX_SEG = re.compile(r"[0-9a-fA-F]{8,}")
_DIGIT_SEG = re.compile(r"[0-9]+")
# A GUID, or any run of 8+ hex characters optionally continued with -hex groups (covers a GUID cut by msg[:120]).
_HIDE_ID = re.compile(r"[0-9a-fA-F]{8,}(?:-[0-9a-fA-F]{1,12})*")
_CONTAINER_SEGS = frozenset({"subscriptions", "resourcegroups", "managementgroups", "tenants"})


def path_family(url: Optional[str]) -> "tuple[str, str]":
    """(host lowercased, path) of a URL with the query dropped and every id-like segment replaced by ``{id}``.

    The segment after ``subscriptions``, ``resourceGroups``, ``managementGroups`` or ``tenants`` is always replaced.
    """
    if not url:
        return "", ""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return "", ""
    segs: list[str] = []
    prev = ""
    for seg in parts.path.rstrip("/").split("/"):
        # the name after a container segment is free text (a management group is not hex), so it always collapses
        named = prev.lower() in _CONTAINER_SEGS and bool(seg)
        segs.append("{id}" if (named or _GUID_SEG.fullmatch(seg) or _HEX_SEG.fullmatch(seg)
                               or _DIGIT_SEG.fullmatch(seg)) else seg)
        prev = seg
    return host, "/".join(segs)


def toast_key(esc: Escalation) -> str:
    """The schedule key of an escalation: class, suspect value, scope (tenant, else host) and endpoint family."""
    host, path = path_family(esc.request_url)
    family = "*" if esc.error_class == ErrorClass.NETWORK_BROKEN else path
    scope = esc.tenant_id or host
    return "|".join([esc.error_class.value, esc.suspect_value or "", scope, family])


def _slot_of(esc: Escalation) -> "tuple[str, str]":
    """The recovery slot of an escalation: (tenant, else host) and endpoint family; one per host for network failures."""
    host, path = path_family(esc.request_url)
    return esc.tenant_id or host, "*" if esc.error_class == ErrorClass.NETWORK_BROKEN else path


def _global_room(now: float) -> bool:
    """True while fewer than TOAST_GLOBAL_MAX_PER_HOUR fires lie in the rolling hour ending at ``now``."""
    with _RECOVERY_LOCK:
        while _GLOBAL_FIRES and _GLOBAL_FIRES[0] <= now - _GLOBAL_WINDOW_S:
            _GLOBAL_FIRES.popleft()
        return sum(1 for t in _GLOBAL_FIRES if now - _GLOBAL_WINDOW_S < t <= now) < TOAST_GLOBAL_MAX_PER_HOUR


def _record_global_fire(now: float) -> None:
    with _RECOVERY_LOCK:
        _GLOBAL_FIRES.append(now)


class ToastEscalator:
    """Stderr banner + JSONL audit log + Windows toast (BurntToast or msg fallback).

    Repeats are governed by the process-wide ``toast_guard()`` schedule, not by any per-instance state, so every
    engine and every call shares one throttle. Delivery runs on the worker thread when a loop is running.
    """

    def __init__(self, cfg: EscalatorConfig):
        self.cfg = cfg

    def escalate(self, esc: Escalation) -> None:
        key, slot_id = toast_key(esc), _slot_of(esc)
        with _RECOVERY_LOCK:                          # dictionary work only: safe on the event loop
            slot = _RECOVERY.get(slot_id)
            if slot is None:
                slot = _RECOVERY[slot_id] = _Slot()
                while len(_RECOVERY) > RECOVERY_MAX_SLOTS:
                    _RECOVERY.popitem(last=False)     # evict the oldest slot
            else:
                _RECOVERY.move_to_end(slot_id)
            slot.keys.add(key)
            slot.streak = 0                           # a failure restarts the success streak
            gen = slot.generation
        _run_side_effect(partial(self._process, esc, slot_id, gen))

    def note_success(self, url: Optional[str], tenant_id: Optional[str]) -> int:
        """Count a success on the endpoint's slots; reset the failure keys of a slot after RECOVERY_SUCCESSES in a row.

        Loop-safe: dictionary work only, and the schedule/disk work is handed to ``_apply_resets``. Never creates a
        slot (successful endpoints must not evict the slots of real failures) and never raises. Returns the keys reset.
        """
        try:
            host, family = path_family(url)
            taken: set[str] = set()
            with _RECOVERY_LOCK:
                for slot_id in {(tenant_id or host, family), (host, "*")}:
                    slot = _RECOVERY.get(slot_id)
                    if slot is None:
                        continue
                    slot.streak += 1
                    if slot.streak >= RECOVERY_SUCCESSES and slot.keys:
                        taken |= slot.keys
                        slot.keys = set()
                        slot.streak = 0
                        slot.generation += 1          # a toast queued before this reset is now stale
            if taken:
                _run_side_effect(partial(self._apply_resets, taken))
            return len(taken)
        except Exception:  # noqa: BLE001 -- recovery bookkeeping must never break a request
            LOG.debug("note_success suppressed an unexpected error", exc_info=True)
            return 0

    def _apply_resets(self, keys: "set[str]") -> None:
        """Forget the keys' fail-back state and log one reset event each (worker thread, or inline in CLI mode)."""
        guard = toast_guard()
        for k in keys:
            guard.reset(k)
            self._append_record({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": "reset",
                "fail_back_key": FailBackSchedule.key_hash(k),
                "thread": threading.current_thread().name,
            })
        guard.save()

    def _process(self, esc: Escalation, slot_id: "Optional[tuple[str, str]]" = None, gen: int = 0) -> None:
        self._write_stderr(esc)
        key = toast_key(esc)
        slot_id = slot_id or _slot_of(esc)
        with _RECOVERY_LOCK:
            slot = _RECOVERY.get(slot_id)             # never indexed directly: the slot may have been evicted
            stale = slot is not None and slot.generation != gen
        delivered = False
        now = toast_guard().now() if self.cfg.enable_toast and not stale else 0.0
        if stale:
            channel = "recovered"           # a reset landed after this toast was queued: the endpoint is healthy again
        elif not self.cfg.enable_toast:
            channel = "log_only"            # PIM_TROUBLESHOOTER_NO_TOAST / dry-run: the operator's own opt-out
        elif not self._is_interactive_session():
            channel = "no_session"
        elif not _global_room(now):
            channel = "global_cap"          # does not consume the key's own window
        elif not toast_guard().allow(key):
            channel = "backoff"
        else:
            delivered, channel = self._fire_toast(esc)
            _record_global_fire(now)
            toast_guard().save()
        self._write_log(esc, delivered, channel, fail_back_key=FailBackSchedule.key_hash(key))

    def _write_stderr(self, esc: Escalation) -> None:
        try:
            print(
                f"[PIM-TROUBLESHOOTER] {esc.error_class.value} -- {esc.one_line}\n"
                f"                     Fix: {esc.fix_hint}",
                file=sys.stderr,
            )
        except Exception:  # pragma: no cover
            pass

    @staticmethod
    def _is_interactive_session() -> bool:
        """True only when a UI-capable session exists to receive a toast/msg popup.

        Session 0 (services, most scheduled-task configurations) has no desktop —
        both BurntToast (WinRT ToastNotifier) and msg.exe silently fail or land
        nowhere there. Detect via SESSIONNAME: unset/absent means non-interactive
        (session 0); anything else (Console, RDP-Txx) means a real desktop exists.
        Fails closed (treated as non-interactive) on any lookup error so a broken
        check never causes a wasted/misleading popup attempt.
        """
        if os.name != "nt":
            return False
        return bool(os.environ.get("SESSIONNAME"))

    def _write_log(self, esc: Escalation, toast_delivered: bool = False, delivery_channel: str = "log_only",
                   fail_back_key: Optional[str] = None) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "error_class": esc.error_class.value,
            "one_line": esc.one_line,
            "fix_hint": esc.fix_hint,
            "suspect_env_var": esc.suspect_env_var,
            "suspect_value": esc.suspect_value,
            "request_url": esc.request_url,
            "status": esc.status,
            "toast_delivered": toast_delivered,
            "delivery_channel": delivery_channel,
            "fail_back_key": fail_back_key,
            "thread": threading.current_thread().name,
        }
        self._append_record(record)

    def _append_record(self, record: dict) -> None:
        try:
            self.cfg.log_file.parent.mkdir(parents=True, exist_ok=True)
            with self.cfg.log_file.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
        except OSError as exc:
            LOG.warning("Could not append to %s: %s", self.cfg.log_file, exc)

    _BURNT_TOAST_SENTINEL = "BURNT_TOAST_FIRED"

    @staticmethod
    def toast_text(esc: Escalation) -> "tuple[str, str]":
        """(title, body) of the desktop toast, with every id (whole or cut by truncation) shown as ``(id hidden)``."""
        title = f"PIM Troubleshooter: {esc.error_class.value}"
        body = f"{esc.one_line}\n{esc.fix_hint}"
        return _HIDE_ID.sub("(id hidden)", title), _HIDE_ID.sub("(id hidden)", body)

    def _fire_toast(self, esc: Escalation) -> tuple[bool, str]:
        title, body = self.toast_text(esc)
        ps_script = (
            "if (Get-Module -ListAvailable -Name BurntToast) {"
            f" Import-Module BurntToast;"
            f" New-BurntToastNotification -Text {self._ps_quote(title)},{self._ps_quote(body)};"
            f" Write-Output '{self._BURNT_TOAST_SENTINEL}'"
            "}"
        )
        try:
            result = subprocess.run(
                ["powershell.exe", "-NoProfile", "-Command", ps_script],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if result.returncode == 0 and self._BURNT_TOAST_SENTINEL in result.stdout:
                return True, "burnt_toast"
        except (subprocess.TimeoutExpired, OSError, FileNotFoundError) as exc:
            LOG.debug("BurntToast path failed: %s", exc)

        try:
            # /TIME:0 = wait indefinitely for the operator to dismiss (msg.exe's
            # default has no persistence flag, so the popup does not stay on
            # screen). Confirmed live: msg.exe hands the popup to a separate
            # session process and returns control to the caller almost
            # immediately regardless of /TIME, so this does not risk hanging
            # this subprocess.run call (still bounded by timeout=5 defensively).
            result = subprocess.run(
                ["msg", "*", "/TIME:0", f"{title}: {body}"],
                capture_output=True, timeout=5, check=False,
            )
            if result.returncode == 0:
                return True, "msg_fallback"
        except (subprocess.TimeoutExpired, OSError, FileNotFoundError) as exc:
            LOG.debug("msg fallback failed: %s", exc)
        return False, "delivery_failed"

    @staticmethod
    def _ps_quote(s: str) -> str:
        return "'" + s.replace("'", "''") + "'"


@dataclass
class TroubleshooterConfig:
    env_file: Path
    state_file: Path
    log_file: Path
    disabled: bool = False
    dry_run: bool = False
    enable_toast: bool = True
    default_seconds: int = 60
    min_seconds: int = 30
    max_seconds: int = 600


class HttpTroubleshooter:
    """Facade. observe() / observe_exception() are the only entry points."""

    _regulator: Optional[IntervalRegulator]
    _escalator: Optional[ToastEscalator]

    def __init__(self, cfg: TroubleshooterConfig):
        self.cfg = cfg
        if cfg.disabled:
            self._regulator = None
            self._escalator = None
            return
        configure_module_logging(cfg.log_file)
        self._regulator = IntervalRegulator(RegulatorConfig(
            env_file=cfg.env_file,
            state_file=cfg.state_file,
            log_file=cfg.log_file,
            min_seconds=cfg.min_seconds,
            max_seconds=cfg.max_seconds,
            default_seconds=cfg.default_seconds,
            dry_run=cfg.dry_run,
        ))
        self._escalator = ToastEscalator(EscalatorConfig(
            log_file=cfg.log_file,
            enable_toast=cfg.enable_toast and not cfg.dry_run,
        ))

    @classmethod
    def shared(cls) -> "Optional[HttpTroubleshooter]":
        """The one troubleshooter of the process, built once with ``from_env()`` and cached (None included).

        Every PIM engine uses this, so the toast schedule, the regulator state and the module log are shared instead of
        rebuilt (and ``config.toml`` re-read) per engine. On a thread with a running event loop it never builds and
        never waits: it returns None WITHOUT caching and, if nothing is building yet, starts one worker thread to build
        it (``from_env()`` reads ``config.toml`` and creates the log folder), so the next call gets the instance.
        """
        global _SHARED_TS, _SHARED_TS_BUILT, _SHARED_BUILDER
        if _SHARED_TS_BUILT:
            return _SHARED_TS
        try:
            asyncio.get_running_loop()
            on_loop = True
        except RuntimeError:
            on_loop = False
        if on_loop:
            builder = _SHARED_BUILDER
            if builder is None or not builder.is_alive():
                try:
                    _SHARED_BUILDER = builder = threading.Thread(
                        target=cls.shared, name="forge-troubleshooter-build", daemon=True)
                    builder.start()
                except Exception:  # cannot start a thread: stay without a troubleshooter, retry on the next call
                    _SHARED_BUILDER = None
            return None
        _SHARED_LOCK.acquire()
        try:
            if not _SHARED_TS_BUILT:
                _SHARED_TS = cls.from_env()
                _SHARED_TS_BUILT = True
            return _SHARED_TS
        finally:
            _SHARED_LOCK.release()

    @classmethod
    def from_config(cls, cfg: "AppConfig") -> "HttpTroubleshooter":
        """Build using poll defaults from AppConfig (config.toml [poll] section)."""
        repo_root = Path(__file__).resolve().parent.parent
        utilities_dir = repo_root / "utilities"
        env_file = utilities_dir / "pim.env.bat"
        log_file = utilities_dir / "azure-pim-troubleshooter.log"
        state_file = (
            Path(os.environ.get("USERPROFILE", str(Path.home())))
            / ".secops-forge"
            / "state.json"
        )
        return cls(TroubleshooterConfig(
            env_file=env_file,
            state_file=state_file,
            log_file=log_file,
            disabled=os.environ.get("PIM_TROUBLESHOOTER_DISABLE", "0") == "1",
            dry_run=os.environ.get("PIM_TROUBLESHOOTER_DRYRUN", "0") == "1",
            enable_toast=os.environ.get("PIM_TROUBLESHOOTER_NO_TOAST", "0") != "1",
            default_seconds=cfg.poll.interval_seconds,
            min_seconds=cfg.poll.min_interval_seconds,
            max_seconds=cfg.poll.max_interval_seconds,
        ))

    @classmethod
    def from_env(cls) -> "HttpTroubleshooter":
        """Build using paths and defaults derived from the environment and config.toml."""
        from .config import load as _load
        try:
            cfg = _load()
        except Exception as exc:
            LOG.warning(
                "HttpTroubleshooter.from_env: config load failed (%s); falling back to "
                "hardcoded poll defaults (60/30/600).",
                exc,
            )
            cfg = None  # type: ignore[assignment]

        repo_root = Path(__file__).resolve().parent.parent
        utilities_dir = repo_root / "utilities"
        env_file = utilities_dir / "pim.env.bat"
        log_file = utilities_dir / "azure-pim-troubleshooter.log"
        state_file = (
            Path(os.environ.get("USERPROFILE", str(Path.home())))
            / ".secops-forge"
            / "state.json"
        )
        return cls(TroubleshooterConfig(
            env_file=env_file,
            state_file=state_file,
            log_file=log_file,
            disabled=os.environ.get("PIM_TROUBLESHOOTER_DISABLE", "0") == "1",
            dry_run=os.environ.get("PIM_TROUBLESHOOTER_DRYRUN", "0") == "1",
            enable_toast=os.environ.get("PIM_TROUBLESHOOTER_NO_TOAST", "0") != "1",
            default_seconds=cfg.poll.interval_seconds if cfg else 60,
            min_seconds=cfg.poll.min_interval_seconds if cfg else 30,
            max_seconds=cfg.poll.max_interval_seconds if cfg else 600,
        ))

    def observe(self, resp, ctx: dict) -> None:
        try:
            if is_expected_response(resp, ctx.get("expected_statuses")):
                LOG.debug("HTTP %d (%s) expected by the caller; not escalated", resp.status_code, error_code(resp))
                return
            if self.cfg.disabled:
                return
            cls = classify_response(resp)
            if cls is None:
                escalator = self._escalator
                if escalator is not None:
                    escalator.note_success(ctx.get("url"), ctx.get("tenant_id"))
                return
            if cls == ErrorClass.UNCLASSIFIED:
                return
            if cls == ErrorClass.RATE_LIMITED:
                # writes state.json and pim.env.bat and runs setx: never on the event loop
                _run_side_effect(partial(self._handle_rate_limited, resp, ctx))
            elif cls in (ErrorClass.SCOPE_MISSING, ErrorClass.TENANT_MISROUTED, ErrorClass.TOKEN_EXPIRED, ErrorClass.UPSTREAM_DOWN):
                self._escalate_class(cls, resp, ctx)
        except Exception:  # noqa: BLE001 — spec invariant: must never raise
            LOG.warning("observe() suppressed unexpected error", exc_info=True)

    def observe_exception(self, exc: BaseException, ctx: dict) -> None:
        try:
            if self.cfg.disabled:
                return
            escalator = self._escalator
            if escalator is None:
                return
            cls = classify_exception(exc)
            if cls != ErrorClass.NETWORK_BROKEN:
                return
            env_var = "HTTPS_PROXY or REQUESTS_CA_BUNDLE"
            msg = f"{type(exc).__name__}: {exc}"
            escalator.escalate(Escalation(
                error_class=cls,
                one_line=f"Network/TLS failure -- {msg[:120]}",
                fix_hint="Verify HTTPS_PROXY, REQUESTS_CA_BUNDLE, and corporate CA trust. Then rerun the command.",
                suspect_env_var=env_var,
                request_url=ctx.get("url"),
            ))
        except Exception:  # noqa: BLE001 — spec invariant: must never raise
            LOG.warning("observe_exception() suppressed unexpected error", exc_info=True)

    def _handle_rate_limited(self, resp, ctx: dict) -> None:
        regulator = self._regulator
        escalator = self._escalator
        if regulator is None or escalator is None:
            return
        decision = regulator.record_429(datetime.now(timezone.utc))
        if decision.direction == Direction.BUMP:
            persisted = regulator.apply_new_interval(decision.new_seconds)
            if persisted:
                fix_hint = (
                    "Persistent rate-limiting. PIM_POLL_INTERVAL_SECONDS has been raised "
                    "in pim.env.bat and HKCU\\Environment. Restart shell to pick up new "
                    "setx value or rely on file-sourced value next bootstrap."
                )
            else:
                fix_hint = (
                    "Rate-limit bump was decided but COULD NOT be persisted to pim.env.bat "
                    "(file locked, ACL, or read-only). Sidecar state still tracks the new "
                    "interval, but next shell will use the stale value. Edit "
                    "PIM_POLL_INTERVAL_SECONDS manually or rerun in an elevated shell."
                )
            escalator.escalate(Escalation(
                error_class=ErrorClass.RATE_LIMITED,
                one_line=f"Throttled -- bumped poll interval {decision.old_seconds}s -> {decision.new_seconds}s",
                fix_hint=fix_hint,
                suspect_env_var="PIM_POLL_INTERVAL_SECONDS",
                suspect_value=str(decision.new_seconds),
                request_url=ctx.get("url"),
                status=429,
            ))

    def _escalate_class(self, cls: ErrorClass, resp, ctx: dict) -> None:
        escalator = self._escalator
        if escalator is None:
            return
        url = ctx.get("url")
        tenant_id = ctx.get("tenant_id")
        if cls == ErrorClass.SCOPE_MISSING:
            escalator.escalate(Escalation(
                error_class=cls,
                one_line="Insufficient privileges or AuthorizationFailed",
                fix_hint=(
                    "The calling identity lacks the required role. For PIM operations "
                    "you typically need 'Privileged Role Administrator' (Graph) and "
                    "'User Access Administrator' or 'Owner' (ARM) on the target scope."
                ),
                suspect_env_var="AZURE_TENANT_IDS or role assignment",
                suspect_value=tenant_id,
                request_url=url,
                tenant_id=tenant_id,
                status=resp.status_code,
            ))
        elif cls == ErrorClass.TENANT_MISROUTED:
            escalator.escalate(Escalation(
                error_class=cls,
                one_line="Tenant not found at the called endpoint",
                fix_hint=(
                    "Tenant ID is wrong, or you are calling the wrong tenant's endpoint. "
                    "Check AZURE_TENANT_IDS in pim.env.bat or HKCU."
                ),
                suspect_env_var="AZURE_TENANT_IDS",
                suspect_value=tenant_id,
                request_url=url,
                tenant_id=tenant_id,
                status=resp.status_code,
            ))
        elif cls == ErrorClass.TOKEN_EXPIRED:
            escalator.escalate(Escalation(
                error_class=cls,
                one_line="Token expired or invalid",
                fix_hint=(
                    "Re-run run.ps1 --pim to refresh credentials via device-code or browser. "
                    "Credential auto-heal is planned for v2."
                ),
                request_url=url,
                tenant_id=tenant_id,
                status=resp.status_code,
            ))
        elif cls == ErrorClass.UPSTREAM_DOWN:
            escalator.escalate(Escalation(
                error_class=cls,
                one_line=f"Upstream {resp.status_code} -- existing retry will attempt recovery",
                fix_hint=(
                    "Microsoft endpoint returned 5xx. The in-flight retry will handle "
                    "transient cases. If this persists across runs, check Azure Service Health."
                ),
                request_url=url,
                tenant_id=tenant_id,
                status=resp.status_code,
            ))


def reset_shared_troubleshooter() -> None:
    """Forget the cached ``HttpTroubleshooter.shared()`` instance (test seam)."""
    global _SHARED_TS, _SHARED_TS_BUILT, _SHARED_BUILDER
    with _SHARED_LOCK:
        _SHARED_TS, _SHARED_TS_BUILT, _SHARED_BUILDER = None, False, None


def configure_module_logging(log_file: Path, level: int = logging.INFO) -> None:
    """Idempotent: attach a RotatingFileHandler the first time, no-op after."""
    from .log_queue import defer_handler, deferred_targets
    if any(isinstance(h, logging.handlers.RotatingFileHandler) for h in deferred_targets(LOG)):
        return
    log_file.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(
        str(log_file) + ".module",
        maxBytes=10 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    handler.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s %(message)s",
    ))
    defer_handler(LOG, handler)         # the write runs on a listener thread, never on the caller's (loop) thread
    LOG.setLevel(level)
