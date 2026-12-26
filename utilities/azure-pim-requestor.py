#!/usr/bin/env python3
"""pim-requestor.py – Activate all eligible Azure PIM roles for the signed-in user.

Covers:
  • Entra ID (directory) roles  – Microsoft Graph PIM API
  • Azure resource roles        – ARM PIM API (all accessible subscriptions)

For each eligible role the maximum allowed duration is read from the role's PIM
policy (Expiration_EndUser_Assignment rule) and used verbatim in the activation
request, so no manual guessing is needed.

─── Zscaler / corporate SSL inspection ────────────────────────────────────────
Zscaler replaces TLS certificates with its own CA during inspection.  Python's
requests library (and azure-identity, which uses it internally) will fail with
SSL errors unless the Zscaler CA is trusted.  This script resolves that in
priority order:

  1. --ca-bundle PATH    Explicit PEM file (highest priority).
  2. truststore          shared.http uses the OS certificate store (where
                         the Zscaler CA lives after GPO / MDM / Jamf deployment)
                         via truststore.SSLContext.  Install once with:
                             pip install truststore
  3. Env vars            REQUESTS_CA_BUNDLE or CURL_CA_BUNDLE already set.
  4. Common file paths   Well-known Zscaler CA locations on Linux/macOS.
  5. certifi defaults    Standard Python bundle (will fail if Zscaler is active).
  6. --no-verify-ssl     Last resort – disables verification entirely.
                         Never use in production.

Setting REQUESTS_CA_BUNDLE also makes azure-identity respect the same bundle
because azure-core (its HTTP layer) honours that environment variable.

─── Requirements ───────────────────────────────────────────────────────────────
    pip install azure-identity httpx truststore msal msal-extensions tomli

─── Usage examples ─────────────────────────────────────────────────────────────
    # Default: MSAL interactive browser (authorization code + PKCE).
    # Opens the system browser on first run; subsequent runs use the silent cache.
    # Admin users can grant PIM scope consent inline during sign-in.
    python pim-requestor.py --justification "SOC investigation #4321"

    # Explicit Zscaler CA bundle
    python pim-requestor.py --ca-bundle /etc/ssl/certs/proxy-root-ca.pem \
        --justification "IR runbook step 2"

    # Multi-tenant run
    python pim-requestor.py \
        --tenant-ids tenant-a-guid,tenant-b-guid \
        --justification "Tier-2 escalation"

    # Dry-run: list eligible roles without activating anything
    python pim-requestor.py --dry-run

─── Environment variables ──────────────────────────────────────────────────────
    AZURE_TENANT_IDS     Comma-separated AAD tenant IDs for multi-tenant runs
    AZURE_TENANT_ID      AAD tenant ID (single tenant; --tenant-ids or
                         AZURE_TENANT_IDS overrides it)
    AZURE_CLIENT_ID      App registration client ID (used by the default fallback
                         device-code flow only; ignored by explicit --browser or
                         --device-code unless --client-id is also passed)
    REQUESTS_CA_BUNDLE   Path to CA bundle PEM (recognised by requests + azure-identity)
    CURL_CA_BUNDLE       Alternate env var for the same purpose
    HTTPS_PROXY          Proxy URL (e.g. http://proxy.corp:8080) – picked up automatically

─── Exit codes ─────────────────────────────────────────────────────────────────
    0  All roles activated or already active
    1  One or more activation errors
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import dataclasses
import email.utils
import json
import logging
import logging.handlers
import os
import re
import sys
import uuid
import webbrowser
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Protocol, Tuple, Union, cast

import httpx
import msal
from pathlib import Path as _Path

from shared.config import load as load_config, ensure_secrets_loaded, load_bootstrap_identity, write_pim_request_delay, _bool_env  # noqa: E402
from shared.errors import describe_exception  # noqa: E402
from shared.http import make_client  # noqa: E402
from shared.auth import get_public_app, get_confidential_app, get_confidential_app_ephemeral, acquire_token_async, AuthError  # noqa: E402

from shared.troubleshooter import HttpTroubleshooter, is_expected_response  # noqa: E402
from shared.fail_back import TtlMemo  # noqa: E402


class _ConfigError(Exception):
    """Raised for startup configuration errors so main() can flush deferred logs before exiting."""

LOG = logging.getLogger(__name__)


def _log_failure(what: str, exc: BaseException, detail: str = "", level: int = logging.WARNING) -> None:
    """Warn about a swallowed failure via the shared router (raw STS text stays out of the ring)."""
    try:
        from shared.pim_engine import log_pim_failure  # lazy: pim_engine loads this module
    except Exception:  # noqa: BLE001 - never let logging break the CLI
        LOG.log(level, "%s failed: %s: %s %s", what, type(exc).__name__, exc, detail)
        return
    log_pim_failure(what, exc, detail=detail, level=level)


def _log_recovered(what: str) -> None:
    """The counterpart of ``_log_failure``: ``what`` completed without raising, so its ring issue clears."""
    try:
        from shared.pim_engine import log_pim_recovered  # lazy: pim_engine loads this module
        log_pim_recovered(what)
    except Exception:  # noqa: BLE001 - never let the ring break the CLI
        pass


GRAPH_BASE = "https://graph.microsoft.com/v1.0"
ARM_BASE   = "https://management.azure.com"
ARM_VER    = "2020-10-01"   # PIM schedule API version

# Max concurrent in-flight HTTP requests during activation. The process-wide
# semaphore _GLOBAL_HTTP_SEM (below) enforces this cap across ALL PIMActivator
# instances concurrently — i.e. the real cap is _MAX_HTTP_WORKERS, not N_tenants
# × _MAX_HTTP_WORKERS. Bump if your tenant has dozens of eligible roles; lower
# if you hit ARM throttling (HTTP 429).
_MAX_HTTP_WORKERS = 8
_GLOBAL_HTTP_SEM = asyncio.Semaphore(_MAX_HTTP_WORKERS)  # module-level: safe in Python ≥ 3.10

# HTTP methods the `request_delay` pacer staggers. The pacer exists as HTTP 429
# protection for ACTIVATION traffic — the non-idempotent, state-changing calls
# (Graph's `roleAssignmentScheduleRequests` POST especially: every POST creates a
# new request resource, so a retried write is a genuine duplication hazard).
# NOTE: this is not a fix for a role selected twice; api/pim.py::_select() guards that
# with seen_pairs. Writes stay paced because Graph's
# roleAssignmentScheduleRequests POST is non-idempotent BY API DESIGN -- every POST
# creates a new request resource -- so a retried write is a real, if undemonstrated,
# duplication hazard.
# Read-only GETs are idempotent,
# already bounded by `_GLOBAL_HTTP_SEM`, and already honour `Retry-After`.
#
# Reads are not paced: `_next_send_at` is a single monotonically-advancing cursor on
# the activator, so EVERY paced request — from every concurrent coroutine — reserves
# the next `request_delay` slot and throughput collapses to one request per
# delay-second regardless of concurrency. With dozens of roles and two ARM policy GETs
# each, that exceeds the FORGE client's 300 s budget before a single activation POST
# is sent.
#
# KNOWN CONSEQUENCE, accepted: the 429 counter and the +60 s auto-bump below sit
# OUTSIDE this gate, so a 429 on a now-unpaced GET still counts and can still bump
# `_request_delay` — but that delay now slows only writes. Read-side throttling
# therefore no longer self-mitigates by slowing reads down. It is still bounded by
# `_GLOBAL_HTTP_SEM` (8, module-level, process-wide across ALL activators, so a
# multi-tenant run does not multiply it) and every retry still honours
# `Retry-After` — which is the real backpressure contract, not the stagger.
#
# Set AZURE_PIM_PACE_READS=1 to restore the old pace-everything behaviour (an
# escape hatch for a genuine read-side throttling storm).
_PACED_METHODS = frozenset({"post", "put", "patch", "delete"})


def _pace_reads_too() -> bool:
    """True when the pacer should also stagger read-only GETs (legacy behaviour)."""
    return os.environ.get("AZURE_PIM_PACE_READS", "").strip().lower() in ("1", "true", "yes")


def _effective_request_delay(pim_cfg) -> float:
    """Return request_delay_seconds, ignoring a bump older than recovery_hours.

    fix-067: `write_pim_request_delay` (called from `_send_with_retry`'s 429
    auto-bump) persists to config.local.toml with no expiry of its own — a
    single 429 spike would otherwise tax every future run indefinitely, with
    zero visibility that the value is stale rather than currently accurate.
    `request_delay_bumped_at` is set alongside every bump; a missing/unparsable
    timestamp on a nonzero delay is treated as "manually set, keep it" (not
    stale) — only a bump whose OWN recorded age exceeds recovery_hours decays.
    A manually-set value with no timestamp never decays via this path.
    """
    delay = float(pim_cfg.request_delay_seconds or 0)
    if delay <= 0:
        return 0.0
    bumped_at = pim_cfg.request_delay_bumped_at or ""
    if not bumped_at:
        return delay  # no timestamp recorded — assume manually set, trust it
    try:
        ts = datetime.fromisoformat(bumped_at)
    except (ValueError, TypeError):
        return delay  # unparsable — fail toward trusting the configured value
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    age_hours = (datetime.now(timezone.utc) - ts).total_seconds() / 3600.0
    if age_hours > pim_cfg.recovery_hours:
        LOG.info(
            "request_delay_seconds=%.0fs bump is %.1fh old (> recovery_hours=%dh) "
            "— treating as stale, using 0s instead. Set it explicitly in "
            "config.local.toml if you need sustained write pacing.",
            delay, age_hours, pim_cfg.recovery_hours,
        )
        return 0.0
    return delay

_ALREADY_ACTIVE_CODES = frozenset({
    "RoleAssignmentExists",
    "RoleAssignmentRequestExists",
})

# HTTP 400 codes that mean a request is already in the approval queue.
# The script's job is to submit requests — these are success states, not errors.
_PENDING_REQUEST_CODES = frozenset({
    "PendingRoleAssignmentRequest",
})

_GLOBAL_READER_ROLE_DEF_ID = "f2ef992c-3afb-46b9-b7cf-a126ee74c451"

# ARM incremental-consent scope.  The specific user_impersonation path is required
# to trigger the consent dialog; .default only aggregates already-consented scopes
# and will not prompt for un-consented ones.  The double slash is required by the
# ARM API spec so the aud claim in the issued token matches management.azure.com/.
_ARM_CONSENT_SCOPE = "https://management.azure.com//user_impersonation"

# Graph delegated scopes accepted by POST /roleAssignmentScheduleRequests
# (action=selfActivate).  Any one satisfies the endpoint; warn at sign-in time when
# none are present.  Microsoft docs document two accepted scopes; the Graph API error
# response reports "2 alternate accepted scope(s)" (3 total), but the third is not
# identified in current documentation.  The two confirmed, documented accepted scopes:
#   RoleAssignmentSchedule.ReadWrite.Directory  (least-privileged)
#   RoleManagement.ReadWrite.Directory          (higher-privileged)
# Source: https://learn.microsoft.com/graph/api/rbacapplication-post-roleassignmentschedulerequests
_GRAPH_ACTIVATION_SCOPES: frozenset = frozenset({
    "RoleAssignmentSchedule.ReadWrite.Directory",
    "RoleManagement.ReadWrite.Directory",
})

# Bootstrap propagation delay moved to cfg.pim.bootstrap_propagation_seconds (default 30s).
# ARM RBAC propagation can take up to 10 minutes per Microsoft docs; 30s is a pragmatic
# default that avoids noisy 403s on slower tenants without adding excessive wall-clock time.
# Tune via [pim] bootstrap_propagation_seconds in config.local.toml for your environment.

# Common Zscaler CA file locations (Linux / macOS).
# Extend this list to match your org's deployment path.
_ZSCALER_CA_PATHS = [
    "/etc/ssl/certs/ZscalerRootCertificate-2048-SHA256.crt",
    "/etc/ssl/certs/ZscalerRootCA.pem",
    "/usr/local/share/ca-certificates/ZscalerRootCertificate.crt",
    "/etc/pki/ca-trust/source/anchors/ZscalerRootCertificate.crt",
    # macOS – certificate exported from Keychain
    "/Library/Application Support/Zscaler/ZscalerRootCertificate.pem",
    os.path.expanduser("~/ZscalerRootCertificate.pem"),
]


# ---------------------------------------------------------------------------
# SSL / Zscaler configuration
# ---------------------------------------------------------------------------

def configure_ssl(
    ca_bundle: Optional[str] = None,
    no_verify: bool = False,
) -> Union[str, bool]:
    """Determine the correct SSL verify value and set env vars for azure-identity.

    Returns:
        False          – verification disabled (--no-verify-ssl only)
        str (path)     – path to a PEM CA bundle (REQUESTS_CA_BUNDLE also set)
        True           – use shared.http's truststore SSLContext

    Note: shared.http handles OS trust store injection via truststore.SSLContext.
    configure_ssl only sets REQUESTS_CA_BUNDLE so azure-identity (azure-core)
    honours the same CA bundle for its own requests.
    """
    if no_verify:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        LOG.warning(
            "SSL VERIFICATION DISABLED – connections are not secure. "
            "Use --no-verify-ssl only for isolated testing."
        )
        return False

    # 1. Explicit path wins
    if ca_bundle:
        if not os.path.isfile(ca_bundle):
            raise FileNotFoundError(f"CA bundle not found: {ca_bundle}")
        _export_ca_env(ca_bundle)
        LOG.info("SSL: using explicit CA bundle: %s", ca_bundle)
        return ca_bundle

    # 2. Environment variables already pointing at a bundle
    for var in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE"):
        val = os.environ.get(var, "")
        if val and os.path.isfile(val):
            _export_ca_env(val)
            LOG.info("SSL: using CA bundle from $%s: %s", var, val)
            return val

    # 3. Well-known Zscaler CA paths on disk
    for path in _ZSCALER_CA_PATHS:
        if os.path.isfile(path):
            _export_ca_env(path)
            LOG.info("SSL: found Zscaler CA at: %s", path)
            return path

    # 4. shared.http will use the OS trust store via truststore.SSLContext
    LOG.debug("SSL: no custom CA configured – shared.http will use OS trust store.")
    return True


def _export_ca_env(path: str) -> None:
    """Set REQUESTS_CA_BUNDLE so azure-identity (azure-core) respects the same CA."""
    os.environ["REQUESTS_CA_BUNDLE"] = path
    os.environ["SSL_CERT_FILE"] = path


# ---------------------------------------------------------------------------
# Duration helpers
# ---------------------------------------------------------------------------

def iso_to_hours(duration: str) -> float:
    """Parse ISO-8601 duration string to fractional hours.

    Handles: PT8H, P1D, PT1H30M, P1DT2H, PT90M, etc.
    Returns 8.0 as a safe fallback when the string can't be parsed.
    """
    d         = int(m.group(1)) if (m := re.search(r"(\d+)D", duration)) else 0
    # Split on 'T' so the M/H regexes apply only to the time part.
    # Without this, a month designator (P1M) would be mistaken for minutes.
    time_part = duration.split("T", 1)[1] if "T" in duration else ""
    h         = int(m.group(1)) if (m := re.search(r"(\d+)H", time_part)) else 0
    mins      = int(m.group(1)) if (m := re.search(r"(\d+)M", time_part)) else 0
    total = d * 24 + h + mins / 60.0
    return total if total > 0 else 8.0


def hours_to_iso(hours: float) -> str:
    """Convert fractional hours to ISO-8601 duration, e.g. 8.5 → 'PT8H30M'."""
    h = int(hours)
    m = int(round((hours - h) * 60))
    return f"PT{h}H{m}M" if m else f"PT{h}H"


_ELIGIBILITY_SAFETY_MARGIN_HOURS = 0.083  # 5 minutes


def _cap_duration_to_eligibility(
    max_hours: float,
    end_date_time: Optional[str],
    role_label: str = "",
) -> float:
    """Return the activation duration capped at the remaining eligibility window.

    PIM rejects activation requests whose end time exceeds the eligible
    assignment's own expiry (HTTP 400 ExpirationRule).  When the eligibility
    has less remaining time than the policy maximum, cap the requested duration
    to (remaining_time - safety_margin) so the activation always fits inside
    the eligibility window.

    Args:
        max_hours:       Policy-allowed maximum activation duration (hours).
        end_date_time:   ISO-8601 UTC string from the eligibility record's
                         endDateTime (Graph) or properties.endDateTime (ARM).
                         None means the eligibility is permanent — no cap.
        role_label:      Display name used in the log message (optional).

    Returns:
        Capped duration in fractional hours (>= 0.25 h to avoid zero-length
        activations; original max_hours when end_date_time is None or past).
    """
    if not end_date_time:
        return max_hours  # permanent eligibility — no cap needed

    try:
        # Replace trailing Z with +00:00 so fromisoformat parses it as UTC.
        # Using .replace() rather than .rstrip("Z") + .replace(tzinfo=...) avoids
        # silently overriding a non-UTC offset that is occasionally present in
        # non-Graph sources.
        end_dt = datetime.fromisoformat(end_date_time.replace("Z", "+00:00"))
        if end_dt.tzinfo is None:
            end_dt = end_dt.replace(tzinfo=timezone.utc)
    except (ValueError, AttributeError):
        LOG.debug("Could not parse eligibility endDateTime '%s' for %s — using policy max.", end_date_time, role_label or "role")
        return max_hours

    now = datetime.now(timezone.utc)
    remaining_hours = (end_dt - now).total_seconds() / 3600.0
    if remaining_hours <= 0:
        # Already expired — let the activation proceed at max and fail naturally
        # (the API will return an appropriate error).
        return max_hours

    safe_hours = max(0.25, remaining_hours - _ELIGIBILITY_SAFETY_MARGIN_HOURS)
    if safe_hours < max_hours:
        LOG.info(
            "Capping activation for %s: policy_max=%.2fh remaining=%.2fh → %.2fh",
            role_label or "role", max_hours, remaining_hours, safe_hours,
        )
        return safe_hours
    return max_hours


# ---------------------------------------------------------------------------
# JWT helper (no-verify, stdlib only)
# ---------------------------------------------------------------------------

_ME_EXPECTED = {403: frozenset({"Authorization_RequestDenied"})}
_SCOPE_PROBE_EXPECTED = {403: frozenset({"Authorization_RequestDenied", "PermissionScopeNotGranted"})}

# "This account is a guest in this tenant, so GET /me returns 403", keyed `tid|oid`; stored only for the expected code.
_GUEST_ME_TTL_S = 4 * 3600.0
_GUEST_ME = TtlMemo(ttl_s=_GUEST_ME_TTL_S)


def _guest_me_key(claims: dict) -> Optional[str]:
    """``tid|oid`` when both are non-empty strings, else None (no key, no memo; also for non-object token claims)."""
    if not isinstance(claims, dict):
        return None
    tid, oid = claims.get("tid"), claims.get("oid")
    if isinstance(tid, str) and tid and isinstance(oid, str) and oid:
        return f"{tid}|{oid}"
    return None


def _jwt_claims(token: str) -> dict:
    """Decode the payload segment of a JWT without signature verification.

    Used only to extract the ``oid`` claim when Graph /me is unavailable
    (e.g. in a guest tenant).  Returns {} on any error so callers can safely
    check ``claims.get("oid")``.
    """
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return {}
        payload_seg = parts[1]
        # Restore base64url padding: JWT omits trailing '=' characters.
        padding = (-len(payload_seg)) % 4
        payload_bytes = base64.urlsafe_b64decode(payload_seg + "=" * padding)
        return json.loads(payload_bytes)
    except Exception:  # noqa: BLE001 — intentionally silent; callers check for oid
        return {}


# ---------------------------------------------------------------------------
# Async token provider adapters
# ---------------------------------------------------------------------------


class _AsyncTokenProvider(Protocol):
    """Protocol for async token acquisition used by PIMActivator."""
    async def get_token(self, scope: str) -> str: ...


class _MsalPublicTokenProvider:
    """Async token provider backed by a MSAL PublicClientApplication.

    Cross-tenant acquisition is achieved by the ``app`` ALREADY being built with
    the target tenant's authority (``get_public_app(tenant_id, ...)``), sharing
    the singleton DPAPI token cache.  ``acquire_token_silent`` is then called
    WITHOUT an ``authority`` kwarg: MSAL Python silently ignores that kwarg (it
    emits ``UserWarning: "We haven't decided how/if this method will accept
    authority parameter"`` and falls back to the app's own authority), so passing
    it never switched tenants — every per-tenant provider re-enumerated the home
    tenant.  The fix is one app per target tenant, no authority override.

    ``tenant_id`` is retained as metadata/labeling only (callers tag activators
    and the ARM-prefetch ``isinstance`` checks read ``_app``/``_preferred_username``);
    it is NOT consulted in ``get_token`` anymore.  For single-tenant calls it is
    None and the app's home authority is used.
    """

    def __init__(
        self,
        app: msal.PublicClientApplication,
        tenant_id: Optional[str] = None,
        preferred_username: Optional[str] = None,
    ) -> None:
        self._app = app
        self._tenant_id = tenant_id
        self._preferred_username = preferred_username

    async def get_token(self, scope: str) -> str:
        scopes = [scope]
        loop = asyncio.get_running_loop()

        def _acquire_sync() -> str:
            # NOTE: deliberately unfiltered. MSAL's get_accounts() groups cached
            # ACCOUNT records by home_account_id -- a guest/member in multiple
            # tenants gets ONE synthesized record whose ``username`` reflects
            # whichever realm was iterated last, not necessarily the home-tenant
            # UPN captured at login (self._preferred_username). Filtering by that
            # stale username can spuriously return [] even though a valid account
            # IS cached, raising a bogus "No cached account" AuthError. Every
            # other account lookup in this codebase (api/pim.py, shared/auth.py)
            # already uses get_accounts() unfiltered + accounts[0]; only one
            # home_account_id is ever legitimately cached at a time, so
            # username-based disambiguation serves no purpose here.
            accounts = self._app.get_accounts()
            if not accounts:
                raise AuthError(
                    f"No cached account for {scopes}. Re-run the script to sign in again."
                )
            # NO ``authority`` kwarg: acquire_token_silent ignores it (UserWarning)
            # and would re-use the app's own authority. Cross-tenant switching is
            # achieved by ``self._app`` already targeting the desired tenant (built
            # via get_public_app(tenant_id, ...)). See class docstring.
            # _with_error: plain acquire_token_silent returns None for ANY refresh
            # failure (invalid_grant, MFA/CA required...), hiding the real cause as
            # a bogus "cache_miss". None here still means a genuine cache miss.
            result = self._app.acquire_token_silent_with_error(scopes, account=accounts[0])
            if not result or "error" in result:
                err = (result or {}).get("error", "cache_miss")
                desc = (result or {}).get("error_description", "")
                raise AuthError(f"{err}: {desc}" if desc else f"Silent acquisition failed: {err}")
            return result["access_token"]

        return await loop.run_in_executor(None, _acquire_sync)


class _MsalConfidentialTokenProvider:
    """Async token provider backed by an MSAL ConfidentialClientApplication
    (client-credentials / service-principal flow).

    PIM-02: true-headless auth for scheduled PIM (Linux cron/systemd, or any
    unattended launcher with no interactive session). Unlike
    ``_MsalPublicTokenProvider`` (delegated user identity, requires a human to
    complete a browser or device-code prompt at least once), this path needs
    ZERO human interaction at any point -- ``acquire_token_async`` goes
    straight to ``acquire_token_for_client`` on a cache miss. Reuses the SAME
    MSAL ConfidentialClientApplication + ``acquire_token_async`` pattern
    already used for Defender's confidential-client auth
    (``kpi-reporting/defender-poll-to-csv.py``) -- no new auth mechanism is
    introduced. One deliberate difference: this path is built via
    ``shared.auth.get_confidential_app_ephemeral()`` (in-memory-only token
    cache), not the shared persisted ``get_confidential_app()`` -- see that
    function's docstring for why (plaintext token persistence on Linux).

    KNOWN GROUNDING GAP (flagged, not resolved here -- see PIM-02 report):
    whether Microsoft Entra PIM's ``selfActivate`` endpoint accepts an app-only
    (client-credentials) token for a service principal's OWN Entra directory-
    role eligibility is NOT verified against microsoft-docs or a live tenant.
    Azure RESOURCE (ARM) role PIM eligibility for a service principal is the
    well-documented, commonly-used case (see ``--no-arm``/``--no-entra`` at the
    CLI). Until Entra-role viability is confirmed, ``--service-principal`` runs
    print a startup warning recommending ``--no-entra`` unless already verified
    live against the target tenant.
    """

    def __init__(self, app: "msal.ConfidentialClientApplication") -> None:
        self._app = app

    async def get_token(self, scope: str) -> str:
        return await acquire_token_async(self._app, [scope])


# ---------------------------------------------------------------------------
# ARM eligible/active role deduplication
# ---------------------------------------------------------------------------

def _arm_role_def_guid(role_definition_id: str) -> str:
    """Return the bare role-definition GUID from a (possibly scope-qualified) ID.

    ARM's ``asTarget()`` filter re-qualifies a management-group-inherited role's
    ``roleDefinitionId`` under each *child subscription's* path, so the same role
    (same GUID) surfaces as N distinct ID strings differing only by the
    ``/subscriptions/<subid>`` prefix. Reducing to the trailing GUID lets dedup
    collapse those duplicates to a single request — without it, one MG-scoped
    role fires one activation per child subscription (1 success + N-1 benign 400s).
    """
    return role_definition_id.rsplit("/", 1)[-1]


def _dedup_arm_eligible_roles(
    collected: List[Tuple[str, dict]],
    skip_roles: "frozenset[str] | set[str]",
) -> List[Tuple[str, str, str, Optional[str]]]:
    """Collapse (sub_scope, eligibility-instance) pairs to unique activation targets.

    Dedups on ``(role-definition GUID, scope)`` so a management-group-inherited
    eligibility surfacing once per child subscription activates exactly once.
    Returns ``(role_id, role_name, scope, end_dt)`` for the first-seen instance —
    the subscription-qualified ``role_id`` is kept verbatim because Azure resolves
    built-in roles by GUID and ignores the path prefix on the activation PUT.
    """
    seen_keys: set = set()
    unique_roles: List[Tuple[str, str, str, Optional[str]]] = []
    for sub_scope, ea in collected:
        props: Any = ea.get("properties", {})
        role_id = props.get("roleDefinitionId", "")
        role_name = (
            props.get("expandedProperties", {})
                 .get("roleDefinition", {})
                 .get("displayName", role_id)
        )
        res_scope = props.get("scope", f"/{sub_scope}")
        end_dt = props.get("endDateTime")  # ISO-8601 UTC string or None (permanent)
        if role_id in skip_roles or role_name in skip_roles:
            LOG.debug("Skipping ARM role %s (%s) — in skip_roles", role_name, role_id)
            continue
        key = (_arm_role_def_guid(role_id), res_scope)
        if key not in seen_keys:
            seen_keys.add(key)
            unique_roles.append((role_id, role_name, res_scope, end_dt))
    return unique_roles


def _dedup_arm_active_roles(
    collected: List[Tuple[str, dict]],
) -> List[Tuple[str, dict]]:
    """Collapse (sub_id, active-assignment-instance) pairs to unique cancel targets.

    The deactivate-path twin of :func:`_dedup_arm_eligible_roles`. Keeps only
    ``Activated`` (JIT) assignments — permanent admin assignments are not
    cancellable — and dedups on ``(role-definition GUID, scope)`` so an
    MG-inherited active role surfacing per child subscription is cancelled once.
    """
    seen_keys: set = set()
    unique: List[Tuple[str, dict]] = []
    for sub_id, inst in collected:
        props: Any = inst.get("properties", {})
        if props.get("assignmentType") != "Activated":
            continue  # skip permanent admin assignments
        role_id = props.get("roleDefinitionId", "")
        res_scope = props.get("scope", f"/subscriptions/{sub_id}")
        key = (_arm_role_def_guid(role_id), res_scope)
        if key not in seen_keys:
            seen_keys.add(key)
            unique.append((sub_id, inst))
    return unique


# ---------------------------------------------------------------------------
# Core activator
# ---------------------------------------------------------------------------

class PIMActivator:
    """Wraps the Graph and ARM PIM APIs for eligible-role discovery + activation."""

    GRAPH_SCOPE = "https://graph.microsoft.com/.default"
    ARM_SCOPE   = "https://management.azure.com/.default"

    # Ordered list of explicit Graph scopes to probe when .default yields 403
    # PermissionScopeNotGranted on Entra eligibility listing (GET
    # roleEligibilityScheduleInstances).  ReadWrite is tried first because it is
    # more likely to have been consented alongside the activation scope; the
    # read-only scope is the fallback for the eligibility-listing GET itself.
    #
    # RoleAssignmentSchedule.ReadWrite.Directory + RoleManagement.Read.Directory are
    # tried first: they are the pair the web page asks for. This CLI also supports
    # multi-tenant runs against one AZURE_CLIENT_ID app made
    # multi-tenant, where each tenant's admin consents independently — a tenant that
    # granted a DIFFERENT (but still safe, read-only) scope than those
    # must still find a working fallback, so the other read-only candidates
    # are KEPT here. Only the two genuinely
    # dangerous scopes are permanently removed: RoleEligibilitySchedule.ReadWrite.Directory
    # and RoleManagement.ReadWrite.Directory — both admin-grant-only and
    # over-privileged, which leads to declined consent (AADSTS65004).
    # Probing an unconsented read-only scope is not a security issue (MSAL silently
    # fails a scope with no cached grant) and costs one extra round trip at most.
    GRAPH_ENTRA_READ_SCOPES: List[str] = [
        "https://graph.microsoft.com/RoleAssignmentSchedule.ReadWrite.Directory",
        "https://graph.microsoft.com/RoleManagement.Read.Directory",
        "https://graph.microsoft.com/RoleEligibilitySchedule.Read.Directory",
        "https://graph.microsoft.com/RoleManagement.Read.All",
    ]

    def __init__(
        self,
        credential,
        justification: str,
        client: httpx.AsyncClient,
        dry_run: bool = False,
        tenant_id: Optional[str] = None,
        bootstrap_role_def_id: str = _GLOBAL_READER_ROLE_DEF_ID,
        skip_roles: frozenset = frozenset(),
        request_delay_seconds: int = 0,
    ) -> None:
        self._token_provider        = credential
        self.justification          = justification
        self._client                = client
        self.dry_run                = dry_run
        self._tenant_id             = tenant_id
        self._bootstrap_role_def_id = bootstrap_role_def_id
        self._skip_roles            = skip_roles
        self.me: dict               = {}
        self._troubleshooter        = HttpTroubleshooter.shared()
        # Active Graph scope for Entra calls; updated by _probe_entra_scope_fallback
        self._active_graph_scope    = self.GRAPH_SCOPE

        # Per-request stagger delay.  Env var wins and disables auto-bump so
        # an operator can pin a fixed floor without the script adjusting it.
        _env_delay = os.environ.get("AZURE_PIM_REQUEST_DELAY", "").strip()
        if _env_delay:
            try:
                self._request_delay: float = max(0.0, float(_env_delay))
                self._auto_bump_enabled: bool = False
            except ValueError:
                LOG.warning(
                    "AZURE_PIM_REQUEST_DELAY=%r is not a valid number; "
                    "falling back to config value %d s.",
                    _env_delay, request_delay_seconds,
                )
                self._request_delay = float(request_delay_seconds)
                self._auto_bump_enabled = True
        else:
            self._request_delay = float(request_delay_seconds)
            self._auto_bump_enabled = True
        # Monotonic gate: next send must not start before this event-loop timestamp
        self._next_send_at: float = 0.0
        # Run-scoped 429 counter and one-bump guard
        self._run_429_count: int = 0
        # 429s seen on PACED (write) requests only — the auto-bump's trigger, since
        # `_request_delay` staggers writes alone. See _send_with_retry's 429 block.
        self._run_429_paced_count: int = 0
        # One-shot guard for the "reads are throttling but no longer staggered" warning.
        self._read_429_warned: bool = False
        self._delay_bumped_this_run: bool = False

    # ------------------------------------------------------------------
    # Token / header helpers
    # ------------------------------------------------------------------

    async def _g_headers(self) -> dict:
        token = await self._token_provider.get_token(self._active_graph_scope)
        return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    async def _a_headers(self) -> dict:
        token = await self._token_provider.get_token(self.ARM_SCOPE)
        return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    # ------------------------------------------------------------------
    # Paginated GET helpers
    # ------------------------------------------------------------------

    async def _graph_all(
        self, path: str, params: Optional[dict] = None, *, expected_statuses: Optional[Mapping[int, frozenset]] = None,
    ) -> List[dict]:
        url, results = f"{GRAPH_BASE}{path}", []
        while url:
            r = await self._send_with_retry(
                "get", url, headers=await self._g_headers(), params=params, expected_statuses=expected_statuses,
            )
            r.raise_for_status()
            d = r.json()
            results.extend(d.get("value", []))
            url    = d.get("@odata.nextLink")
            params = None
        return results

    async def _arm_all(
        self, url: str, params: Optional[dict] = None, *, expected_statuses: Optional[Mapping[int, frozenset]] = None,
    ) -> List[dict]:
        results = []
        while url:
            r = await self._send_with_retry(
                "get", url, headers=await self._a_headers(), params=params, expected_statuses=expected_statuses,
            )
            r.raise_for_status()
            d = r.json()
            results.extend(d.get("value", []))
            url    = d.get("nextLink")
            params = None
        return results

    # ------------------------------------------------------------------
    # Throttle-aware send
    # ------------------------------------------------------------------

    _RETRYABLE_STATUSES = (429, 503)
    _MAX_RETRY_SECONDS = 300.0
    _DEFAULT_MAX_RETRIES = 5

    async def _send_with_retry(
        self,
        method: str,
        url: str,
        max_retries: Optional[int] = None,
        *,
        expected_statuses: Optional[Mapping[int, frozenset]] = None,
        **kwargs,
    ) -> httpx.Response:
        """Execute ``self._client.METHOD(url, **kwargs)`` honoring throttle headers.

        On HTTP 429 (Too Many Requests) or 503 (Service Unavailable), reads the
        retry delay from response headers in this order:

          1. ``Retry-After-Ms`` / ``x-ms-retry-after-ms`` — ARM milliseconds integer
          2. ``Retry-After`` — RFC 7231 delta-seconds or HTTP-date

        Sleeps the indicated duration, then re-sends. Bounded by ``max_retries``
        (default 3) and capped at ``_MAX_RETRY_SECONDS`` per wait. If no
        parseable throttle header is present the response is returned immediately.

        Concurrent requests are bounded by ``_GLOBAL_HTTP_SEM`` (``_MAX_HTTP_WORKERS``).
        ``x-ms-request-id`` and correlation IDs are logged on every response at
        DEBUG level, and at WARNING on non-2xx responses, via
        ``_log_response_headers``.
        """
        retries = self._DEFAULT_MAX_RETRIES if max_retries is None else max_retries
        url_for_log = url
        resp: httpx.Response | None = None
        for attempt in range(retries + 1):
            # Stagger outgoing requests on first attempt only; retries already
            # honour Retry-After so they must not be delayed a second time.
            # Atomic in asyncio's single-threaded event loop — no lock needed.
            #
            # Only WRITE methods are paced (see _PACED_METHODS): the cursor below
            # serializes every paced request across all coroutines, so pacing the
            # read-only policy GETs made bulk activation unusable (fix-015).
            _paced = method.lower() in _PACED_METHODS or _pace_reads_too()
            if attempt == 0 and self._request_delay > 0 and _paced:
                loop = asyncio.get_running_loop()
                now = loop.time()
                target = self._next_send_at
                self._next_send_at = max(now, target) + self._request_delay
                gap = target - now
                if gap > 0:
                    await asyncio.sleep(gap)
            try:
                async with _GLOBAL_HTTP_SEM:
                    resp = await getattr(self._client, method)(url, **kwargs)
            except httpx.TransportError as exc:
                LOG.warning(
                    "Request failed: %s  method=%s url=%s",
                    describe_exception(exc), method.upper(), url_for_log,
                    extra={"ui_status": "suppress"},
                )
                if self._troubleshooter is not None:
                    try:
                        self._troubleshooter.observe_exception(exc, ctx={"url": str(url_for_log)})
                    except Exception:  # noqa: BLE001
                        pass
                raise
            assert resp is not None
            _log_response_headers(
                resp, context=str(url_for_log), expected=is_expected_response(resp, expected_statuses))
            if self._troubleshooter is not None:
                try:
                    self._troubleshooter.observe(resp, ctx={
                        "url": str(url_for_log),
                        "attempt": attempt,
                        "tenant_id": self._tenant_id,
                        "expected_statuses": expected_statuses,
                    })
                except Exception:  # noqa: BLE001 — must never break the request loop
                    LOG.debug("troubleshooter.observe raised — ignored", exc_info=True)
            if resp.status_code not in self._RETRYABLE_STATUSES:
                return resp
            # Count 429s and auto-bump the request delay once per run when
            # the threshold is reached and no env-var override is active.
            #
            # The BUMP is gated on 429s from PACED (write) requests only, because
            # `_request_delay` now staggers writes alone. Bumping it in response to
            # a read-side 429 would slow the requests that did NOT cause the
            # throttling while leaving the ones that did completely unpaced — and
            # the bump PERSISTS to config.local.toml, so a transient read burst
            # would permanently serialize future activation writes 60 s apart
            # (many minutes for a large role set) with zero effect on the reads responsible.
            # Signal and mitigation must target the same traffic.
            #
            # `_run_429_count` still counts EVERY 429 (reads included) — it is the
            # observability signal. Read-side throttling is handled reactively by
            # the Retry-After sleep below plus `_GLOBAL_HTTP_SEM`; if a tenant ever
            # throttles reads hard enough to need the stagger, AZURE_PIM_PACE_READS=1.
            if resp.status_code == 429:
                self._run_429_count += 1
                if _paced:
                    self._run_429_paced_count += 1
                elif self._run_429_count >= 3 and not self._read_429_warned:
                    self._read_429_warned = True
                    LOG.warning(
                        "%d HTTP 429(s) this run on read-only requests. These are "
                        "retried per Retry-After and bounded by the concurrency cap, "
                        "but the request-delay stagger no longer applies to reads. "
                        "Set AZURE_PIM_PACE_READS=1 to re-stagger reads if this persists.",
                        self._run_429_count,
                        extra={"ui_status": "suppress"},
                    )
                if (
                    self._auto_bump_enabled
                    and self._run_429_paced_count >= 3
                    and not self._delay_bumped_this_run
                ):
                    self._delay_bumped_this_run = True
                    self._request_delay += 60.0
                    new_seconds = int(self._request_delay)
                    saved = write_pim_request_delay(new_seconds)
                    LOG.warning(
                        "429 threshold reached on write requests (%d this run). "
                        "Request delay bumped to %d s%s.",
                        self._run_429_paced_count,
                        new_seconds,
                        " and persisted to config.local.toml" if saved else
                        " (config.local.toml write failed — change is session-only)",
                        extra={"ui_status": "suppress"},
                    )
            if attempt >= retries:
                LOG.warning(
                    "HTTP %d after %d retry attempt(s); giving up.  url=%s",
                    resp.status_code, retries, url_for_log,
                    extra={"ui_status": "suppress"},
                )
                return resp
            wait_s = _parse_retry_wait(resp.headers)
            if wait_s is None:
                LOG.warning(
                    "HTTP %d with no parseable throttle header (Retry-After / "
                    "Retry-After-Ms); not retrying.  url=%s",
                    resp.status_code, url_for_log,
                    extra={"ui_status": "suppress"},
                )
                return resp
            wait_s = max(1.0, min(wait_s, self._MAX_RETRY_SECONDS))
            LOG.warning(
                "Throttled (HTTP %d). wait=%.1fs  url=%s — retrying (attempt %d/%d).",
                resp.status_code, wait_s, url_for_log,
                attempt + 1, retries,
                extra={"ui_status": "suppress"},
            )
            await asyncio.sleep(wait_s)
        assert resp is not None  # loop runs at least once (retries >= 0)
        return resp

    # ------------------------------------------------------------------
    # Who am I?
    # ------------------------------------------------------------------

    async def load_me(self) -> None:
        token = await self._token_provider.get_token(self._active_graph_scope)
        # PIM-02 fix: GET /me is a DELEGATED-only Graph endpoint -- an app-only
        # (client-credentials) token has no signed-in user and Graph rejects the
        # call outright (commonly HTTP 400, not the 403 the guest-tenant branch
        # below handles). Every --service-principal run previously failed at this
        # exact call before any role activation was ever attempted. Skip the
        # network call for a confidential/app-only provider and derive identity
        # from the token's own oid claim instead -- the SAME derivation already
        # used below for the guest-tenant 403 fallback, just as the primary path
        # here rather than an error-triggered one.
        if isinstance(self._token_provider, _MsalConfidentialTokenProvider):
            claims = _jwt_claims(token)
            oid = claims.get("oid") or claims.get("appid") or claims.get("azp")
            if not oid:
                raise AuthError(
                    "Service-principal token has no oid/appid/azp claim -- "
                    "cannot derive the identity for PIM self-activation."
                )
            self.me = {"id": oid, "userPrincipalName": ""}
            LOG.info("Signed in as service principal (id: %s)", oid)
            return
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        claims = _jwt_claims(token)
        key = _guest_me_key(claims)
        if key and _GUEST_ME.get(key):
            self.me = {
                "id": claims["oid"],
                "userPrincipalName": claims.get("preferred_username") or claims.get("upn") or "",
            }
            LOG.debug("Graph /me skipped: this account is a guest in this tenant (memoised)")
            r = None
        else:
            r = await self._send_with_retry(
                "get", f"{GRAPH_BASE}/me", headers=headers, expected_statuses=_ME_EXPECTED,
            )
        if r is None:
            pass
        elif r.status_code == 200:
            self.me = r.json()
            if key:
                _GUEST_ME.discard(key)
        elif r.status_code == 403:
            # Guest tenants commonly return HTTP 403 Authorization_RequestDenied
            # on GET /me because the guest cannot read its own user object.
            # The access token's `oid` claim IS the principalId for PIM in that
            # tenant — derive the identity from the token payload instead.
            oid = claims.get("oid")
            if oid:
                upn = claims.get("preferred_username") or claims.get("upn") or ""
                self.me = {"id": oid, "userPrincipalName": upn}
                if key and is_expected_response(r, _ME_EXPECTED):
                    _GUEST_ME.put(key, True)
                LOG.info(
                    "Graph /me returned HTTP 403 (guest tenant); "
                    "using token oid as principalId.",
                )
            else:
                # 403 with no oid — cannot proceed.
                r.raise_for_status()
        else:
            # 429 (rate-limited), 503 (Graph outage), etc. — surface the real error
            # so callers can distinguish a Graph availability issue from an auth
            # failure.  Silently proceeding with JWT claims here would make the FORGE
            # UI appear authenticated while every subsequent PIM call fails with
            # opaque Graph errors.
            r.raise_for_status()
        LOG.info("Signed in as: %s  (id: %s)",
                 self.me.get("userPrincipalName") or self.me.get("mail") or self.me.get("id", "<unknown>"),
                 self.me.get("id", "<unknown>"))

    # ------------------------------------------------------------------
    # Entra ID (directory) role helpers
    # ------------------------------------------------------------------

    async def _entra_max_hours(self, role_def_id: str) -> float:
        """Return the max activation duration (hours) from the Entra role PIM policy."""
        try:
            assignments = await self._graph_all(
                "/policies/roleManagementPolicyAssignments",
                params={
                    "$filter": (
                        f"scopeId eq '/' and scopeType eq 'DirectoryRole' "
                        f"and roleDefinitionId eq '{role_def_id}'"
                    ),
                    "$expand": "policy($expand=rules)",
                },
            )
            _log_recovered("Could not fetch Entra role policy")
            for a in assignments:
                for rule in a.get("policy", {}).get("rules", []):
                    if (
                        rule.get("@odata.type")
                        == "#microsoft.graph.unifiedRoleManagementPolicyExpirationRule"
                        and rule.get("id") == "Expiration_EndUser_Assignment"
                    ):
                        return iso_to_hours(rule.get("maximumDuration", "PT8H"))
        except Exception as exc:
            _log_failure("Could not fetch Entra role policy", exc, detail=f"role={role_def_id}")
        return 8.0

    async def _list_entra_eligible_roles(self) -> List[dict]:
        """Return Entra PIM eligibilities for the signed-in user."""
        try:
            return await self._graph_all(
                "/roleManagement/directory/roleEligibilityScheduleInstances/"
                "filterByCurrentUser(on='principal')",
                params={"$expand": "roleDefinition"},
            )
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code if exc.response is not None else None
            if status not in (400, 404):
                raise

            LOG.debug(
                "Current-user Entra eligibility endpoint failed (%s); "
                "falling back to principalId filter.",
                _http_error_status(exc),
            )

        return await self._graph_all(
            "/roleManagement/directory/roleEligibilityScheduleInstances",
            params={
                "$filter": f"principalId eq '{self.me['id']}'",
                "$expand": "roleDefinition",
            },
        )

    async def _probe_entra_scope_fallback(self) -> bool:
        """Probe GRAPH_ENTRA_READ_SCOPES in order after a .default 403.

        Acquires a token for each explicit scope and makes a single-page probe
        call against the Entra eligibility endpoint.  On the first success,
        sets self._active_graph_scope so all subsequent _g_headers() calls use
        that scope, then returns True.  Returns False when all scopes fail.

        ReadWrite scopes are tried before read-only ones so the cached scope
        also works for the activation POST to roleAssignmentScheduleRequests.

        This probe only works when the token provider is MSAL-based
        (_MsalPublicTokenProvider), because incremental consent is an MSAL
        mechanism.  For Azure CLI sessions, AADSTS65002 blocks all Microsoft
        first-party app IDs from receiving Graph PIM scope tokens; no az login
        workaround exists.  Set AZURE_CLIENT_ID to a custom app with
        admin-consented PIM scopes to enable Entra role activation.
        Skip the probe entirely for non-MSAL providers.
        """
        if not isinstance(self._token_provider, _MsalPublicTokenProvider):
            LOG.debug(
                "Scope probe skipped: token provider is %s, not MSAL "
                "(az CLI sessions cannot receive Graph PIM scope tokens — "
                "AADSTS65002; set AZURE_CLIENT_ID to a custom app with "
                "admin-consented PIM scopes for Entra role activation).",
                type(self._token_provider).__name__,
            )
            return False

        probe_url = (
            f"{GRAPH_BASE}/roleManagement/directory/roleEligibilityScheduleInstances/"
            "filterByCurrentUser(on='principal')"
        )
        for scope in self.GRAPH_ENTRA_READ_SCOPES:
            short = scope.rsplit("/", 1)[-1]
            try:
                token = await self._token_provider.get_token(scope)
            except AuthError as exc:
                LOG.debug("Scope probe: no cached grant for %s (%s)", short, exc)
                continue
            except Exception as exc:
                _log_failure("Scope probe: unexpected error acquiring a Graph scope", exc, detail=f"scope={short}")
                continue
            else:
                _log_recovered("Scope probe: unexpected error acquiring a Graph scope")

            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            try:
                resp = await self._send_with_retry(
                    "get", probe_url,
                    headers=headers,
                    params={"$top": "1", "$expand": "roleDefinition"},
                    max_retries=0,
                    expected_statuses=_SCOPE_PROBE_EXPECTED,
                )
                resp.raise_for_status()
            except httpx.HTTPStatusError as exc:
                if exc.response is not None and exc.response.status_code == 403:
                    LOG.debug("Scope probe: %s → 403 (not granted)", short)
                    continue
                LOG.debug("Scope probe: %s → HTTP %s", short, getattr(exc.response, "status_code", "?"))
                continue
            except Exception as exc:
                LOG.debug("Scope probe: %s → %s", short, exc)
                continue

            read_only = "ReadWrite" not in short
            if read_only:
                LOG.warning(
                    "Entra scope fallback: '%s' is read-only — eligibility listing will "
                    "succeed but role activation will fail. Grant "
                    "RoleEligibilitySchedule.ReadWrite.Directory for full access.",
                    short,
                )
            else:
                LOG.info("Entra scope fallback: '%s' is granted — using this scope.", short)
            self._active_graph_scope = scope
            return True

        return False

    async def _bootstrap_entra_role(self, role_def_id: str, role_name: str) -> dict:
        """Activate a single Entra ID role unconditionally before eligibility discovery.

        Activating Global Reader gives the signed-in user directory read privileges
        (``microsoft.directory/privilegedIdentityManagement/allProperties/read``,
        ``roleAssignments/roleDefinitions`` read).  For delegated Graph auth these
        privileges intersect with the app's already-consented
        ``RoleManagement.*.Directory`` scope so the subsequent eligible-role
        discovery call succeeds.  Global Reader does not grant the app a Graph scope.
        Swallows errors (user may not be eligible on every tenant) and never raises.
        """
        LOG.info("Bootstrap: activating %s...", role_name)
        if self.dry_run:
            return {"role": role_name, "scope": "/", "max_hours": None, "status": "dry-run", "error_code": None}
        max_h = await self._entra_max_hours(role_def_id)
        body = {
            "action": "selfActivate",
            "principalId": self.me["id"],
            "roleDefinitionId": role_def_id,
            "directoryScopeId": "/",
            "justification": self.justification,
            "scheduleInfo": {
                "startDateTime": _utcnow(),
                "expiration": {"type": "afterDuration", "duration": hours_to_iso(max_h)},
            },
        }
        try:
            resp = await self._send_with_retry(
                "post",
                f"{GRAPH_BASE}/roleManagement/directory/roleAssignmentScheduleRequests",
                headers=await self._g_headers(),
                json=body,
            )
        except Exception as exc:
            LOG.debug("Bootstrap %s failed: %s", role_name, exc)
            return {"role": role_name, "scope": "/", "max_hours": max_h, "status": f"error: {_safe_exc_str(exc)}", "error_code": None}
        status = _parse_status(resp)
        LOG.info("  Bootstrap %s: %s", role_name, status)
        return {"role": role_name, "scope": "/", "max_hours": max_h, "status": status, "error_code": _extract_api_error_code(resp)}

    async def activate_entra_roles(self) -> List[dict]:
        """Discover and activate all eligible Entra ID roles in parallel."""
        LOG.info("--- Entra ID eligible roles ---")

        try:
            eligible = await self._list_entra_eligible_roles()
        except httpx.HTTPStatusError as _first_exc:
            if _first_exc.response is None or _first_exc.response.status_code != 403:
                status = _http_error_status(_first_exc)
                LOG.error("Cannot list Entra ID eligible roles: %s", status)
                return [{"role": "Entra ID eligible roles", "scope": "/", "status": status, "error_code": None}]

            # 403 — try each explicit Graph scope before giving up
            LOG.info(
                "Entra eligibility 403 on .default scope — probing %d alternate scope(s): %s",
                len(self.GRAPH_ENTRA_READ_SCOPES),
                ", ".join(s.rsplit("/", 1)[-1] for s in self.GRAPH_ENTRA_READ_SCOPES),
            )
            scope_found = False
            try:
                scope_found = await self._probe_entra_scope_fallback()
            except Exception as probe_exc:
                LOG.debug("Scope probe loop raised unexpectedly: %s", probe_exc)

            if not scope_found:
                status = _entra_forbidden_status(_first_exc)
                LOG.error(
                    "Cannot list Entra ID eligible roles: %s "
                    "(tried %d alternate scope(s) — ask your admin to grant one of: %s)",
                    status,
                    len(self.GRAPH_ENTRA_READ_SCOPES),
                    ", ".join(s.rsplit("/", 1)[-1] for s in self.GRAPH_ENTRA_READ_SCOPES),
                )
                return [{"role": "Entra ID eligible roles", "scope": "/", "status": status, "error_code": _extract_api_error_code(_first_exc.response) if _first_exc.response is not None else None}]

            try:
                eligible = await self._list_entra_eligible_roles()
            except httpx.HTTPStatusError as retry_exc:
                status = _entra_forbidden_status(retry_exc)
                LOG.error("Cannot list Entra ID eligible roles after scope fallback: %s", status)
                return [{"role": "Entra ID eligible roles", "scope": "/", "status": status, "error_code": _extract_api_error_code(retry_exc.response) if retry_exc.response is not None else None}]

        if not eligible:
            LOG.info("No eligible Entra roles.")
            return []

        LOG.info("Found %d eligible Entra role(s).", len(eligible))

        # Build discovery records: (role_id, role_name, scope, end_date_time)
        # Skip the bootstrap role (activated unconditionally before this call)
        # and any roles explicitly listed in skip_roles (by ID or display name).
        # endDateTime (flat field on the instance, None for permanent eligibility)
        # is carried through so activation can be capped to the remaining window.
        discovered: List[Tuple[str, str, str, Optional[str]]] = []
        for ea in eligible:
            rid = ea["roleDefinitionId"]
            rname = ea.get("roleDefinition", {}).get("displayName", rid)
            if rid == self._bootstrap_role_def_id:
                continue
            if rid in self._skip_roles or rname in self._skip_roles:
                LOG.debug("Skipping Entra role %s (%s) — in skip_roles", rname, rid)
                continue
            discovered.append((rid, rname, ea.get("directoryScopeId", "/"), ea.get("endDateTime")))

        # Parallel max-duration policy lookups.
        max_h_map: Dict[Tuple[str, str, str, Optional[str]], float] = await _parallel_map(
            discovered, lambda rec: self._entra_max_hours(rec[0]), default=8.0,
        )

        # Parallel activation HTTP calls.
        LOG.info("Submitting %d Entra activation request(s) in parallel...", len(discovered))

        async def _activate(rec: Tuple[str, str, str, Optional[str]]) -> dict:
            rid, rname, scope, end_dt = rec
            max_h = max_h_map.get(rec, 8.0)
            actual_h = _cap_duration_to_eligibility(max_h, end_dt, rname)
            if self.dry_run:
                return {"role": rname, "scope": scope, "max_hours": actual_h, "status": "dry-run", "error_code": None}
            body = {
                "action": "selfActivate",
                "principalId": self.me["id"],
                "roleDefinitionId": rid,
                "directoryScopeId": scope,
                "justification": self.justification,
                "scheduleInfo": {
                    "startDateTime": _utcnow(),
                    "expiration": {
                        "type": "afterDuration",
                        "duration": hours_to_iso(actual_h),
                    },
                },
            }
            try:
                resp = await self._send_with_retry(
                    "post",
                    f"{GRAPH_BASE}/roleManagement/directory/roleAssignmentScheduleRequests",
                    headers=await self._g_headers(),
                    json=body,
                )
            except Exception as exc:
                return {"role": rname, "scope": scope, "max_hours": actual_h, "status": f"error: {_safe_exc_str(exc)}", "error_code": None}
            return {"role": rname, "scope": scope, "max_hours": actual_h, "status": _parse_status(resp), "error_code": _extract_api_error_code(resp)}

        return await _parallel_list(discovered, _activate)

    # ------------------------------------------------------------------
    # Azure resource role helpers
    # ------------------------------------------------------------------

    async def _list_subscriptions(self) -> List[str]:
        items = await self._arm_all(
            f"{ARM_BASE}/subscriptions",
            params={"api-version": "2022-12-01"},
        )
        # Filter to subscriptions whose tenantId matches this activator's tenant so we
        # never query roleAssignmentScheduleInstances with a mis-matched token (which
        # causes ARM to return HTTP 500 — not 403 — for cross-tenant guest subs).
        # When self._tenant_id is None (untargeted run) accept all subs unchanged.
        if self._tenant_id:
            same_tenant = [
                i for i in items
                if i.get("tenantId", self._tenant_id) == self._tenant_id
            ]
            cross = len(items) - len(same_tenant)
            if cross:
                LOG.debug(
                    "Skipped %d cross-tenant subscription(s) (tenantId != %s).",
                    cross, self._tenant_id,
                )
            subs = [i["subscriptionId"] for i in same_tenant]
        else:
            subs = [i["subscriptionId"] for i in items]
        LOG.info("Found %d subscription(s).", len(subs))
        return subs

    async def _arm_max_hours(self, scope: str, role_def_id: str) -> float:
        """Return max activation duration (hours) from the ARM role PIM policy."""
        try:
            clean_scope = scope.lstrip("/")
            assignments = await self._arm_all(
                f"{ARM_BASE}/{clean_scope}/providers/"
                "Microsoft.Authorization/roleManagementPolicyAssignments",
                params={
                    "api-version": ARM_VER,
                    "$filter": f"roleDefinitionId eq '{role_def_id}'",
                },
            )
            _log_recovered("Could not fetch ARM role policy")
            for a in assignments:
                policy_id = a.get("properties", {}).get("policyId", "")
                if not policy_id:
                    continue
                pr = await self._send_with_retry(
                    "get",
                    f"{ARM_BASE}{policy_id}",
                    headers=await self._a_headers(),
                    params={"api-version": ARM_VER},
                )
                if not pr.is_success:
                    continue
                rules = pr.json().get("properties", {}).get("rules", [])
                for rule in rules:
                    if (
                        rule.get("ruleType") == "RoleManagementPolicyExpirationRule"
                        and rule.get("id") == "Expiration_EndUser_Assignment"
                    ):
                        return iso_to_hours(rule.get("maximumDuration", "PT8H"))
                LOG.debug(
                    "ARM policy for scope=%s role=%s had no Expiration_EndUser_Assignment rule "
                    "(%d rule(s) checked); using 8h default.",
                    scope, role_def_id, len(rules),
                )
        except Exception as exc:
            _log_failure("Could not fetch ARM role policy", exc, detail=f"role={role_def_id}")
        return 8.0

    async def activate_arm_roles(self) -> List[dict]:
        """Discover and activate all eligible Azure resource roles in parallel."""
        LOG.info("--- Azure resource eligible roles ---")

        # Single tenant-root ("/") query: root scope "/" → empty scope segment →
        # the path is "<ARM_BASE>//providers/...". This returns ALL eligible role
        # instances across every subscription, management group, and resource group
        # for the caller — including eligible-but-not-active subscriptions, which the
        # old per-subscription fan-out (driven by GET /subscriptions, which only
        # lists actively-accessible subs) missed entirely. Each instance carries its
        # own properties.scope; dedup still collapses any (role GUID, scope) dupes.
        try:
            instances = await self._arm_all(
                f"{ARM_BASE}//providers/"
                "Microsoft.Authorization/roleEligibilityScheduleInstances",
                params={"api-version": ARM_VER, "$filter": "asTarget()"},
            )
        except Exception as exc:  # noqa: BLE001 - log clearly; caller sees empty list
            LOG.error(
                "  ARM eligible-role enumeration failed at tenant root"
                " (%s: %s) — 0 ARM roles will be activated."
                " If this persists, check Conditional Access policies or ARM token scope.",
                type(exc).__name__, exc,
            )
            instances = []

        collected: List[Tuple[str, dict]] = [
            (ea.get("properties", {}).get("scope", ""), ea) for ea in instances
        ]

        unique_roles = _dedup_arm_eligible_roles(collected, self._skip_roles)

        LOG.info("Found %d unique eligible resource role(s) at tenant root.",
                 len(unique_roles))

        if not unique_roles:
            return []

        # Parallel max-duration policy lookups.
        max_h_map: Dict[Tuple[str, str, str, Optional[str]], float] = await _parallel_map(
            unique_roles, lambda rec: self._arm_max_hours(rec[2], rec[0]), default=8.0,
        )

        LOG.info("Submitting %d ARM activation request(s) in parallel...", len(unique_roles))

        async def _activate(rec: Tuple[str, str, str, Optional[str]]) -> dict:
            rid, rname, scope, end_dt = rec
            max_h = max_h_map.get(rec, 8.0)
            actual_h = _cap_duration_to_eligibility(max_h, end_dt, rname)
            if self.dry_run:
                return {"role": rname, "scope": scope, "max_hours": actual_h, "status": "dry-run", "error_code": None}
            req_name = str(uuid.uuid4())
            body = {
                "properties": {
                    "requestType": "SelfActivate",
                    "principalId": self.me["id"],
                    "roleDefinitionId": rid,
                    "scope": scope,
                    "justification": self.justification,
                    "scheduleInfo": {
                        "startDateTime": _utcnow(),
                        "expiration": {
                            "type": "AfterDuration",
                            "duration": hours_to_iso(actual_h),
                        },
                    },
                }
            }
            try:
                resp = await self._send_with_retry(
                    "put",
                    f"{ARM_BASE}/{scope.lstrip('/')}/providers/"
                    f"Microsoft.Authorization/roleAssignmentScheduleRequests/{req_name}",
                    headers=await self._a_headers(),
                    json=body,
                    params={"api-version": ARM_VER},
                )
            except Exception as exc:
                return {"role": rname, "scope": scope, "max_hours": actual_h, "status": f"error: {_safe_exc_str(exc)}", "error_code": None}
            return {"role": rname, "scope": scope, "max_hours": actual_h, "status": _parse_status(resp), "error_code": _extract_api_error_code(resp)}

        return await _parallel_list(unique_roles, _activate)

    # ------------------------------------------------------------------
    # Cancellation / deactivation
    # ------------------------------------------------------------------

    async def _list_active_entra_jit_roles(self) -> List[dict]:
        """Return active JIT Entra ID role assignment instances for the signed-in user.

        Filters to assignmentType == 'Activated' so permanent admin-assigned
        roles (assignmentType == 'Assigned') are left untouched.
        """
        try:
            return await self._graph_all(
                "/roleManagement/directory/roleAssignmentScheduleInstances/"
                "filterByCurrentUser(on='principal')",
                params={
                    "$filter": "assignmentType eq 'Activated'",
                    "$expand": "roleDefinition",
                },
            )
        except httpx.HTTPStatusError as exc:
            LOG.warning("Cannot list active Entra role instances: %s", _http_error_status(exc))
            return []

    async def _deactivate_entra_role(self, instance: dict) -> dict:
        """Deactivate a single JIT Entra ID role assignment.

        Posts a new roleAssignmentScheduleRequest with action=selfDeactivate.
        The /cancel sub-resource is NOT used here because it only accepts
        requests in Granted status — active provisioned roles need selfDeactivate.
        """
        role_id   = instance.get("roleDefinitionId", "")
        role_name = instance.get("roleDefinition", {}).get("displayName", role_id)
        scope     = instance.get("directoryScopeId", "/")

        if self.dry_run:
            return {"role": role_name, "scope": scope, "status": "dry-run (would cancel)", "error_code": None}

        body = {
            "action": "selfDeactivate",
            "principalId": self.me["id"],
            "roleDefinitionId": role_id,
            "directoryScopeId": scope,
            "justification": self.justification,
        }
        try:
            resp = await self._send_with_retry(
                "post",
                f"{GRAPH_BASE}/roleManagement/directory/roleAssignmentScheduleRequests",
                headers=await self._g_headers(),
                json=body,
            )
        except Exception as exc:
            return {"role": role_name, "scope": scope, "status": f"error: {_safe_exc_str(exc)}", "error_code": None}
        return {"role": role_name, "scope": scope, "status": _parse_cancel_status(resp), "error_code": _extract_api_error_code(resp)}

    async def cancel_entra_roles(self) -> List[dict]:
        """Discover and cancel all active JIT Entra ID role activations in parallel."""
        LOG.info("--- Cancelling Entra ID active role activations ---")
        instances = await self._list_active_entra_jit_roles()
        if not instances:
            LOG.info("No active JIT Entra ID role activations found.")
            return []
        LOG.info("Found %d active JIT Entra ID role(s) to cancel.", len(instances))
        return await _parallel_list(instances, self._deactivate_entra_role)

    async def _list_active_arm_jit_roles(self) -> List[Tuple[str, dict]]:
        """Return (subscription_id, instance) pairs for active JIT ARM roles.

        Iterates all accessible subscriptions and deduplicates on (role GUID,
        scope) so management-group-scoped roles that surface on multiple child
        subscriptions via asTarget() are cancelled exactly once — see
        _dedup_arm_active_roles.
        """
        subscriptions = await self._list_subscriptions()
        collected: List[Tuple[str, dict]] = []
        for sub_id in subscriptions:
            sub_scope = f"subscriptions/{sub_id}"
            _url = (
                f"{ARM_BASE}/{sub_scope}/providers/"
                "Microsoft.Authorization/roleAssignmentScheduleInstances"
            )
            _params = {"api-version": ARM_VER, "$filter": "asTarget()"}
            try:
                instances = await self._arm_all(_url, params=_params)
            except httpx.HTTPStatusError as exc:
                status_code = exc.response.status_code if exc.response is not None else 0
                if status_code == 500:
                    # Azure ARM PIM can return transient 500s on asTarget() — single
                    # retry with 2 s backoff before treating it as a real failure.
                    await asyncio.sleep(2.0)
                    try:
                        instances = await self._arm_all(_url, params=_params)
                    except httpx.HTTPStatusError as exc2:
                        status2 = exc2.response.status_code if exc2.response is not None else 0
                        detail = ""
                        if exc2.response is not None:
                            try:
                                detail = exc2.response.text[:200]
                            except Exception:  # noqa: BLE001
                                pass
                        LOG.error(
                            "ARM HTTP %d on sub %s (tenant %s): %s",
                            status2,
                            sub_id,
                            self._tenant_id or "unknown",
                            detail or str(exc2),
                        )
                        continue
                else:
                    LOG.warning(
                        "Cannot list ARM role instances for sub %s: %s", sub_id, exc
                    )
                    continue
            collected.extend((sub_id, inst) for inst in instances)

        return _dedup_arm_active_roles(collected)

    async def _deactivate_arm_role(self, sub_and_inst: Tuple[str, dict]) -> dict:
        """Deactivate a single JIT Azure resource role assignment.

        Issues a SelfDeactivate PUT to a new GUID-named request.
        linkedRoleEligibilityScheduleId is required by ARM to identify
        which active schedule to cancel — it comes from the instance listing.
        """
        _, inst    = sub_and_inst
        props      = inst.get("properties", {})
        role_id    = props.get("roleDefinitionId", "")
        role_name  = (
            props.get("expandedProperties", {})
                 .get("roleDefinition", {})
                 .get("displayName", role_id)
        )
        scope      = props.get("scope", "")
        linked_id  = props.get("linkedRoleEligibilityScheduleId", "")

        if self.dry_run:
            return {"role": role_name, "scope": scope, "status": "dry-run (would cancel)", "error_code": None}

        req_name = str(uuid.uuid4())
        body: dict = {
            "properties": {
                "requestType": "SelfDeactivate",
                "principalId": self.me["id"],
                "roleDefinitionId": role_id,
                "scope": scope,
                "justification": self.justification,
            }
        }
        if linked_id:
            body["properties"]["linkedRoleEligibilityScheduleId"] = linked_id

        try:
            resp = await self._send_with_retry(
                "put",
                f"{ARM_BASE}/{scope.lstrip('/')}/providers/"
                f"Microsoft.Authorization/roleAssignmentScheduleRequests/{req_name}",
                headers=await self._a_headers(),
                json=body,
                params={"api-version": ARM_VER},
            )
        except Exception as exc:
            return {"role": role_name, "scope": scope, "status": f"error: {_safe_exc_str(exc)}", "error_code": None}
        return {"role": role_name, "scope": scope, "status": _parse_cancel_status(resp), "error_code": _extract_api_error_code(resp)}

    async def cancel_arm_roles(self) -> List[dict]:
        """Discover and cancel all active JIT Azure resource role activations."""
        LOG.info("--- Cancelling ARM active role activations ---")
        pairs = await self._list_active_arm_jit_roles()
        if not pairs:
            LOG.info("No active JIT ARM resource role activations found.")
            return []
        LOG.info("Found %d unique active JIT ARM role(s) to cancel.", len(pairs))
        return await _parallel_list(pairs, self._deactivate_arm_role)

    async def cancel_all_roles(
        self,
        cancel_entra: bool = True,
        cancel_arm: bool = True,
    ) -> List[dict]:
        """Cancel all active JIT role activations across both identity planes.

        Discovers all self-activated (JIT) roles on the Graph (Entra ID) and
        ARM planes and submits selfDeactivate requests for each in parallel.
        Permanent admin-assigned roles are intentionally skipped via the
        assignmentType == 'Activated' filter — only roles this user activated
        themselves are cancelled.

        Args:
            cancel_entra: When False, skip Entra ID role cancellations.
            cancel_arm:   When False, skip Azure resource role cancellations.

        Returns:
            List of result dicts compatible with render_results_table().
        """
        mode = "DRY RUN — listing active JIT roles (no cancellations)" if self.dry_run else \
               "Cancelling all active JIT role activations"
        LOG.info("=== %s ===", mode)

        results: List[dict] = []

        if cancel_entra:
            try:
                results.extend(await self.cancel_entra_roles())
                _log_recovered("Entra role cancellation")
            except Exception as exc:
                _log_failure("Entra role cancellation", exc, level=logging.ERROR)
                results.append({
                    "role": "Entra ID roles", "scope": "/",
                    "status": f"error: {_safe_exc_str(exc)}",
                })

        if cancel_arm:
            try:
                results.extend(await self.cancel_arm_roles())
                _log_recovered("ARM role cancellation")
            except Exception as exc:
                _log_failure("ARM role cancellation", exc, level=logging.ERROR)
                results.append({
                    "role": "ARM roles", "scope": "all subscriptions",
                    "status": f"error: {_safe_exc_str(exc)}",
                })

        if not results:
            LOG.info("No active JIT role activations found — nothing to cancel.")

        return results


# ---------------------------------------------------------------------------
# Utility functions
# ---------------------------------------------------------------------------

def _safe_exc_str(exc: BaseException, limit: int = 240) -> str:
    """Return a bounded, bearer-token-scrubbed string representation of an exception.

    Prevents accidental credential leakage into the printed results table or
    log files when httpx transport exceptions embed the full request object.
    """
    text = describe_exception(exc)
    text = re.sub(r"Bearer\s+[A-Za-z0-9._\-+/=]{20,}", "Bearer <redacted>", text)
    return text[:limit]


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_retry_after(value: Optional[str]) -> Optional[float]:
    """Parse an HTTP Retry-After header value to seconds-from-now.

    Accepts either ``"<delta-seconds>"`` (RFC 7231 §7.1.3 numeric form) or
    ``"<HTTP-date>"`` (RFC 7231 §7.1.1.1). Returns the number of seconds to
    wait, or ``None`` if the header is missing or unparseable. Past-dated
    headers return ``0.0`` (retry immediately).
    """
    if not value:
        return None
    text = value.strip()
    if not text:
        return None
    # Numeric (delta-seconds) form.
    try:
        n = float(text)
        return max(0.0, n)
    except ValueError:
        pass
    # HTTP-date form.
    try:
        parsed = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    delta = (parsed - datetime.now(timezone.utc)).total_seconds()
    return max(0.0, delta)


def _parse_retry_wait(headers) -> Optional[float]:
    """Return seconds to wait from Microsoft API response headers.

    Checks in precedence order:
      1. ``Retry-After-Ms`` / ``x-ms-retry-after-ms`` — ARM integer milliseconds
      2. ``Retry-After``                                — RFC 7231 delta-seconds or HTTP-date

    Returns ``None`` when no parseable throttle signal is present.
    """
    for key in ("Retry-After-Ms", "x-ms-retry-after-ms"):
        raw = (headers.get(key) or "").strip()
        if raw:
            try:
                return max(0.0, float(raw) / 1000.0)
            except ValueError:
                pass
    return _parse_retry_after(headers.get("Retry-After"))


def _is_expected_non_success(
    resp: httpx.Response, err_code: Optional[str] = None
) -> bool:
    """True for non-2xx responses that are expected PIM idempotency signals.

    PIM activation is idempotent: re-requesting a role that is already active or
    already has a pending request returns HTTP 409, or HTTP 400 with an error code
    in ``_ALREADY_ACTIVE_CODES`` / ``_PENDING_REQUEST_CODES``. ``_parse_status``
    maps these to success states ('already-active' / 'already-requested'), so the
    observability layer must NOT treat them as errors — logging them at WARNING
    floods routine re-runs with false alarms and drowns out genuine failures.

    ``err_code`` may be passed in to avoid re-parsing the body when the caller has
    already extracted it.
    """
    if resp.status_code == 409:
        return True
    if resp.status_code == 400:
        code = err_code if err_code is not None else (_extract_api_error_code(resp) or "")
        return code in _ALREADY_ACTIVE_CODES or code in _PENDING_REQUEST_CODES
    return False


def _log_response_headers(resp: httpx.Response, context: str = "", expected: bool = False) -> None:
    """Audit key Microsoft API response headers for observability.

    At DEBUG: logs request/correlation IDs and rate-limit counters on every
    response so successful runs leave a traceable footprint. Expected PIM
    idempotency signals (benign 400 / 409 — see ``_is_expected_non_success``) are
    logged here too, because ``_parse_status`` treats them as success.

    At WARNING: escalates only for *genuine* non-2xx responses so request IDs for
    throttled or failed calls are always captured — they are the only identifiers
    Microsoft Support can correlate in their backend logs. The API error code is
    appended so a WARNING is self-diagnosing without a second look at the body.
    """
    h = resp.headers
    req_id   = h.get("x-ms-request-id")    or h.get("request-id")    or ""
    corr_id  = h.get("x-ms-correlation-request-id")                   or ""
    rl_reads = h.get("x-ms-ratelimit-remaining-subscription-reads")    or ""
    rl_writes= h.get("x-ms-ratelimit-remaining-subscription-writes")   or ""
    # Graph also returns a client-request-id echo
    client_req = h.get("client-request-id")                            or ""

    parts: List[str] = []
    if context:    parts.append(f"[{context}]")  # noqa: E701
    if req_id:     parts.append(f"request-id={req_id}")  # noqa: E701
    if corr_id:    parts.append(f"corr={corr_id[:8]}")  # noqa: E701
    if client_req and client_req != req_id:
        parts.append(f"client-req={client_req[:8]}")

    rl_parts: List[str] = []
    if rl_reads:   rl_parts.append(f"reads-left={rl_reads}")  # noqa: E701
    if rl_writes:  rl_parts.append(f"writes-left={rl_writes}")  # noqa: E701

    if resp.is_success:
        if LOG.isEnabledFor(logging.DEBUG):
            LOG.debug(
                "HTTP %d  %s",
                resp.status_code,
                "  ".join(parts + rl_parts) or "(no tracking headers)",
            )
        return

    # Non-2xx: surface the API error code so a WARNING is self-diagnosing, and
    # decide whether this is a genuine failure or an expected idempotency signal.
    err_code = _extract_api_error_code(resp) or ""
    if err_code:
        parts.append(f"code={err_code}")
    detail = "  ".join(parts + rl_parts) or "(no tracking headers)"

    if expected:
        # A status+code the caller handles on purpose (e.g. guest GET /me 403): DEBUG, not a WARNING.
        if LOG.isEnabledFor(logging.DEBUG):
            LOG.debug("HTTP %d (expected by the caller)  %s", resp.status_code, detail)
    elif _is_expected_non_success(resp, err_code):
        # Expected: role already active / already requested. _parse_status maps
        # this to a success state, so keep it at DEBUG, not WARNING.
        if LOG.isEnabledFor(logging.DEBUG):
            LOG.debug("HTTP %d (expected idempotency signal)  %s", resp.status_code, detail)
    else:
        LOG.warning("HTTP %d  %s", resp.status_code, detail, extra={"ui_status": "suppress"})


async def _parallel_list(items: List, fn: Callable) -> List:
    """Apply async ``fn`` to each item concurrently; return results in input order.

    Used to fan out HTTP requests during PIM activation. Exceptions from individual
    items are converted to error result dicts so a single failure doesn't sink the
    batch. Concurrency is bounded by the semaphore inside ``_send_with_retry``.
    """
    if not items:
        return []
    results = await asyncio.gather(*[fn(item) for item in items], return_exceptions=True)
    return [
        r if not isinstance(r, BaseException) else {"status": f"error: {r}", "error_code": None}
        for r in results
    ]


async def _parallel_map(items: List, fn: Callable, default=None) -> Dict:
    """Apply async ``fn`` to each item concurrently; return ``{item: result}``.

    Exceptions for any item resolve to ``default`` so callers can proceed.
    """
    if not items:
        return {}
    results = await asyncio.gather(*[fn(item) for item in items], return_exceptions=True)
    return {
        item: (results[i] if not isinstance(results[i], BaseException) else default)
        for i, item in enumerate(items)
    }


def _parse_status(resp: httpx.Response) -> str:
    if resp.status_code in (200, 201):
        # A created roleAssignmentScheduleRequest carries its real lifecycle state in
        # the body `status` field. Surface it so callers can distinguish an activated
        # role from one awaiting approval — both return 201, but only Provisioned/Granted
        # actually grant access. Empty/absent body status falls back to "requested"
        # (preserves the legacy contract for responses with no body).
        try:
            body_status = str((resp.json() or {}).get("status", "") or "").strip().lower()
        except (ValueError, KeyError):
            body_status = ""
        if body_status in ("provisioned", "granted"):
            return "activated"
        if body_status.startswith("pending"):   # PendingApproval, PendingProvisioning, …
            return "pending-approval"
        if body_status == "denied":
            return "denied"
        if body_status == "failed":
            return "failed"
        return "requested"
    if resp.status_code == 409:
        return "already-active"
    if resp.status_code == 400:
        try:
            code = resp.json().get("error", {}).get("code", "")
            if code in _ALREADY_ACTIVE_CODES:
                return "already-active"
            if code in _PENDING_REQUEST_CODES:
                return "already-requested"
        except (ValueError, KeyError):
            LOG.debug("Could not parse error JSON from response: %s", resp.text[:200])
    try:
        return _format_api_error(resp.status_code, resp.json().get("error", {}))
    except Exception:
        return _format_plain_error(resp.status_code, resp.text)


def _parse_cancel_status(resp: httpx.Response) -> str:
    """Like _parse_status but for selfDeactivate / cancel responses.

    200/201/204 are all valid success responses for deactivation requests —
    _parse_status would incorrectly label them 'requested'.
    """
    if resp.status_code in (200, 201, 204):
        return "cancelled"
    # 400 with RoleAssignmentExists means already inactive — treat as success.
    if resp.status_code == 400:
        try:
            code = resp.json().get("error", {}).get("code", "")
            if code in _ALREADY_ACTIVE_CODES or "NotFound" in code:
                return "already-inactive"
        except Exception:
            pass
    return _parse_status(resp)


def _extract_api_error_code(resp: httpx.Response) -> Optional[str]:
    """Return the API error code, promoting inner errorCode from embedded JSON in message."""
    try:
        err = resp.json().get("error", {})
        if not isinstance(err, dict):
            return None
        code = str(err.get("code") or err.get("errorCode") or "").strip()
        inner = _parse_embedded_error(str(err.get("message") or ""))
        if inner:
            code = str(inner.get("errorCode") or inner.get("code") or code).strip()
        return code or None
    except Exception:
        return None


def _format_api_error(status_code: int, err: object) -> str:
    if not isinstance(err, dict):
        return _format_plain_error(status_code, str(err))

    code = str(err.get("code") or err.get("errorCode") or "").strip()
    msg = str(err.get("message") or err.get("error_description") or "").strip()
    inner = _parse_embedded_error(msg)

    if inner:
        code = inner.get("errorCode") or inner.get("code") or code
        msg = inner.get("message") or msg
        missing = inner.get("missingPermissions")
        if missing:
            msg = _summarize_missing_permissions(missing)

    msg = _cleanup_error_message(msg)
    code_part = f": {code}" if code else ""
    return f"error {status_code}{code_part} - {msg}".rstrip(" -")


def _format_plain_error(status_code: int, text: str) -> str:
    embedded = _parse_embedded_error(text)
    if embedded:
        return _format_api_error(status_code, embedded)
    return f"error {status_code}: {_cleanup_error_message(text)}"


def _parse_embedded_error(value: str) -> Optional[dict]:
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
    missing = _extract_missing_permissions(message)
    if missing:
        parsed["missingPermissions"] = missing
    return parsed


def _extract_missing_permissions(message: str) -> str:
    marker = "missing permission scope "
    index = message.lower().find(marker)
    if index == -1:
        return ""
    permission_text = message[index + len(marker):].strip().rstrip(".")
    permissions = [part.strip() for part in permission_text.split(",") if part.strip()]
    return ", ".join(permissions)


def _summarize_missing_permissions(missing: str) -> str:
    permissions = [part.strip() for part in missing.split(",") if part.strip()]
    preferred = next(
        (p for p in permissions if p == "RoleEligibilitySchedule.Read.Directory"),
        permissions[0] if permissions else missing,
    )
    alternatives = max(len(permissions) - 1, 0)
    if alternatives:
        return f"Missing Graph scope: {preferred} ({alternatives} alternate accepted scope(s))"
    return f"Missing Graph scope: {preferred}"


def _cleanup_error_message(message: str, limit: int = 220) -> str:
    message = re.sub(r"\s+", " ", message or "").strip()
    message = message.replace("Authorization failed due to missing permission scope ", "Missing permission scope(s): ")
    if len(message) <= limit:
        return message
    return message[: limit - 3].rstrip() + "..."


def _http_error_status(exc: httpx.HTTPStatusError) -> str:
    """Return a compact API error summary suitable for the final table."""
    resp = exc.response
    if resp is None:
        return f"error: {exc}"

    try:
        return _format_api_error(resp.status_code, resp.json().get("error", {}))
    except Exception:
        pass

    return _format_plain_error(resp.status_code, resp.text)


def _entra_forbidden_status(exc: httpx.HTTPStatusError) -> str:
    base = _http_error_status(exc).rstrip(".")
    return (
        f"{base}. Also verify the user has a supported Entra admin/reader role. "
        "Use --no-entra to skip Entra roles."
    )


# Known placeholder values that must never reach the auth layer. These are
# textbook examples from .env.template / documentation and produce
# AADSTS90002 "Tenant not found" if used as a tenant ID.
_PLACEHOLDER_VALUES = frozenset({
    "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
    "12345678-1234-1234-1234-123456789abc",
    "00000000-0000-0000-0000-000000000000",
    "guid-here",
    "tenant-a-guid",
    "tenant-b-guid",
})


def _is_placeholder_value(value: str) -> bool:
    """Return True if value is a documented template/test placeholder."""
    if not value:
        return False
    return value.strip().lower() in _PLACEHOLDER_VALUES


def _split_tenant_values(values: List[Optional[str]]) -> List[str]:
    """Split comma/semicolon/whitespace tenant lists while preserving order."""
    tenants: List[str] = []
    seen = set()
    for value in values:
        for tenant in re.split(r"[,;\s]+", value or ""):
            tenant = tenant.strip()
            if tenant and tenant not in seen:
                tenants.append(tenant)
                seen.add(tenant)
    return tenants


_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def _validate_tenant_ids(tenants: List[str]) -> None:
    """Raise _ConfigError with a clear message if any tenant ID is invalid or a placeholder."""
    bad = [t for t in tenants if not _UUID_RE.match(t)]
    if bad:
        LOG.error(
            "Invalid tenant ID(s) — expected UUID format "
            "(xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx): %s",
            ", ".join(bad),
        )
        raise _ConfigError("Invalid tenant ID(s)")

    placeholders = [t for t in tenants if _is_placeholder_value(t)]
    if placeholders:
        LOG.error(
            "Refusing to authenticate against placeholder tenant ID(s): %s. "
            "Source the real value from .env and rerun .\\run.ps1 to reconcile "
            "the keyring and HKCU\\Environment, then open a new shell.",
            ", ".join(placeholders),
        )
        raise _ConfigError("Placeholder tenant ID(s)")


def _resolve_tenant_ids(args: argparse.Namespace) -> List[Optional[str]]:
    """Return the tenant IDs to process; None means Azure Identity default."""
    tenant_values = (
        args.tenant_ids
        or ([os.getenv("AZURE_TENANT_IDS")] if os.getenv("AZURE_TENANT_IDS") else [])
        or ([args.tenant_id] if args.tenant_id else [])
    )
    tenants = _split_tenant_values(tenant_values)
    _validate_tenant_ids(tenants)
    result: List[Optional[str]] = list(tenants) if tenants else [None]
    return result


def _load_tenant_name_map(max_slots: int = 100) -> Dict[str, str]:
    """Return {tenant_id_lowercase: friendly_name} from AZURE_TENANT_ID_MATCHER_N envs.

    Scans os.environ for sequential matcher slots and collects every pair where
    both the GUID and the name are present and non-empty. ``max_slots`` is an
    upper safety bound; scanning stops early once consecutive empty slots make
    further numbers very unlikely to be defined.
    """
    name_map: Dict[str, str] = {}
    consecutive_empty = 0
    for n in range(1, max_slots + 1):
        tid = os.environ.get(f"AZURE_TENANT_ID_MATCHER_{n}", "").strip()
        name = os.environ.get(f"AZURE_TENANT_ID_MATCHER_{n}_NAME", "").strip()
        if not tid and not name:
            consecutive_empty += 1
            # Stop early after 10 consecutive empty slots beyond the default 3.
            if n > 3 and consecutive_empty >= 10:
                break
            continue
        consecutive_empty = 0
        if tid and name and _UUID_RE.match(tid) and not _is_placeholder_value(tid):
            name_map[tid.lower()] = name
    return name_map


def _tenant_label(
    tenant_id: Optional[str],
    name_map: Optional[Dict[str, str]] = None,
) -> str:
    """Short tenant label for log lines and tables (friendly name when known)."""
    if not tenant_id:
        return "default"
    name = (name_map or {}).get(tenant_id.lower())
    return name or tenant_id


def _tenant_long_label(
    tenant_id: Optional[str],
    name_map: Optional[Dict[str, str]] = None,
) -> str:
    """Verbose tenant label used in section headers: 'Name (guid)' or just the guid."""
    if not tenant_id:
        return "default"
    name = (name_map or {}).get(tenant_id.lower())
    return f"{name} ({tenant_id})" if name else tenant_id


def _args_for_tenant(args: argparse.Namespace, tenant_id: Optional[str]) -> argparse.Namespace:
    tenant_args = argparse.Namespace(**vars(args))
    tenant_args.tenant_id = tenant_id
    return tenant_args


def _tag_results(
    results: List[dict],
    tenant_id: Optional[str],
    name_map: Optional[Dict[str, str]] = None,
) -> List[dict]:
    label = _tenant_label(tenant_id, name_map)
    for result in results:
        result.setdefault("tenant", label)
    return results


def _error_result(
    tenant_id: Optional[str],
    role: str,
    status: str,
    scope: str = "/",
    name_map: Optional[Dict[str, str]] = None,
) -> dict:
    return {
        "tenant": _tenant_label(tenant_id, name_map),
        "role": role,
        "scope": scope,
        "status": status,
        "error_code": None,
    }


def _table_value(value: object, width: Optional[int] = None) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if width and len(text) > width:
        return text[: width - 3].rstrip() + "..."
    return text


# ── Scope categorization ──────────────────────────────────────────────────────

def _categorize_scope(scope: Optional[str]) -> str:
    """Convert an ARM/Graph scope path into a short, human-readable category.

    Examples:
        /providers/Microsoft.Management/managementGroups/contoso-mg  → "Management Group: contoso-mg"
        /subscriptions/00000000-...                            → "Subscription: 00000000"
        /subscriptions/<sub>/resourceGroups/foo                → "Resource Group: foo"
        /                                                      → "Tenant"
    """
    if not scope or scope == "/":
        return "Tenant"
    s = scope.lower()
    parts = scope.strip("/").split("/")
    try:
        if "managementgroups" in s:
            i = [p.lower() for p in parts].index("managementgroups")
            return f"Management Group: {parts[i + 1]}"
        if "resourcegroups" in s:
            i = [p.lower() for p in parts].index("resourcegroups")
            return f"Resource Group: {parts[i + 1]}"
        if "subscriptions" in s:
            i = [p.lower() for p in parts].index("subscriptions")
            sub = parts[i + 1]
            return f"Subscription: {sub[:8]}"
    except (ValueError, IndexError):
        pass
    return scope


# ── ANSI color + pretty table ─────────────────────────────────────────────────

_ANSI = {
    "reset":  "\033[0m",
    "bold":   "\033[1m",
    "dim":    "\033[2m",
    "green":  "\033[32m",
    "red":    "\033[31m",
    "yellow": "\033[33m",
    "cyan":   "\033[36m",
}


def _enable_ansi_on_windows() -> None:
    """Enable virtual-terminal processing on Windows so ANSI escape codes render.

    No-op on non-Windows hosts and on older Windows versions that don't support
    the relevant console mode bit. Safe to call multiple times.
    """
    if os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        for handle_id in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            h = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_ulong()
            if kernel32.GetConsoleMode(h, ctypes.byref(mode)):
                kernel32.SetConsoleMode(h, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass


def _colors_enabled() -> bool:
    """Color output unless explicitly disabled or stdout isn't a TTY."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("PIM_NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _color(text: str, name: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{_ANSI[name]}{text}{_ANSI['reset']}"


def _format_length(max_hours: Optional[float]) -> str:
    if max_hours is None or max_hours == "-":
        return "-"
    try:
        h = float(max_hours)
    except (TypeError, ValueError):
        return str(max_hours)
    if h == int(h):
        return f"{int(h)}h"
    return f"{h:.1f}h"


def _display_status(internal_status: str) -> Tuple[str, str]:
    """Map an internal status string to a ``(display_text, color_key)`` pair.

    This is a DISPLAY-ONLY normalizer. It never modifies internal status values
    stored in result dicts; callers must use its output only for rendering.

    Live-outcome 3-state contract:
      active    (green)  <- internal: activated, already-active
      requested (yellow) <- internal: requested, already-requested
      error <code>: <msg> (red) <- any status starting with "error" (pass-through)

    Preview / deactivation pass-throughs (outside the 3-state contract):
      dry-run   (cyan)   <- dry-run mode; must never display as a live outcome
      cancelled (green)  <- selfDeactivate success
      already-inactive (green) <- deactivation idempotency signal
    """
    s = (internal_status or "").strip()
    s_lc = s.lower()
    # Live outcomes — active now
    if s_lc in ("activated", "already-active"):
        return "active", "green"
    # Live outcomes — submitted but pending propagation / approval
    if s_lc in ("requested", "already-requested"):
        return "requested", "yellow"
    # Awaiting an approver (PIM approval workflow) — submitted correctly, NOT yet active
    if s_lc == "pending-approval":
        return "pending approval", "yellow"
    # Approval denied / activation failed — distinct from a transport error
    if s_lc in ("denied", "failed"):
        return s, "red"
    # Errors — pass through the full text unchanged; only change color
    if s_lc.startswith("error"):
        return s, "red"
    # Preview mode — must not be confused with a live outcome
    if "dry-run" in s_lc:
        return s, "cyan"
    # Deactivation pass-throughs — green, text preserved
    if s_lc in ("cancelled", "already-inactive"):
        return s, "green"
    # Unknown / future statuses — show as-is, no color
    return s, ""


def _format_status(status: str, enabled: bool) -> Tuple[str, bool]:
    """Return (rendered_status, is_error). Color codes applied only if enabled.

    Delegates display text and color selection to ``_display_status`` so both
    paths share a single canonical mapping.
    """
    text, color_key = _display_status(status)
    is_error = color_key == "red"
    if color_key and color_key in _ANSI:
        return _color(text, color_key, enabled), is_error
    return text, is_error


def _visible_len(text: str) -> int:
    """Length of text ignoring ANSI escape sequences."""
    return len(re.sub(r"\033\[[0-9;]*m", "", text))


def _pad_right(text: str, width: int) -> str:
    pad = width - _visible_len(text)
    return text + (" " * pad if pad > 0 else "")


def _can_render_unicode_box() -> bool:
    """True if stdout's encoding can handle Unicode box-drawing characters."""
    enc = (getattr(sys.stdout, "encoding", "") or "").lower()
    if "utf" in enc:
        return True
    # Try a no-op encode of one representative character.
    try:
        "┌".encode(enc or "ascii")
        return True
    except (UnicodeEncodeError, LookupError):
        return False


def _reconfigure_stdout_utf8() -> None:
    """Best-effort: switch stdout to UTF-8 so box-drawing chars render on Windows."""
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Diagnostic guidance registry
# ---------------------------------------------------------------------------
# Each rule maps a regex (matched against any result row's `status` string and
# auth error messages) to structured guidance printed after the results table.
#
# run_now  — actionable for the CURRENT invocation (workarounds that work today)
# fix_later — root-cause resolution for future runs

@dataclasses.dataclass(frozen=True)
class _ErrorGuidance:
    title: str
    run_now: tuple
    fix_later: tuple


_DIAG_RULES: List[Tuple[re.Pattern, "_ErrorGuidance"]] = [

    # ── AADSTS65002: first-party app blocked from Graph PIM scopes ────────────
    (
        re.compile(r"AADSTS65002", re.I),
        _ErrorGuidance(
            title="AADSTS65002 — Microsoft first-party app ID cannot request Graph PIM scopes",
            run_now=(
                "Pass --no-entra to skip Entra ID roles and activate ARM resource roles only "
                "(ARM uses its own .default scope — unaffected by AADSTS65002).",
                "Pass --client-id <guid> if you have a custom app registered but AZURE_CLIENT_ID "
                "is not yet set in your environment.",
            ),
            fix_later=(
                "Register a custom public client app: Entra admin center → App registrations → "
                "New registration → Mobile and desktop application → redirect: http://localhost",
                "API permissions → Microsoft Graph → Delegated → add all three:",
                "  RoleEligibilitySchedule.ReadWrite.Directory (list eligible roles)",
                "  RoleAssignmentSchedule.ReadWrite.Directory  (activate roles — least privileged)",
                "  RoleManagement.ReadWrite.Directory          (read activation-duration policy)",
                "Click 'Grant admin consent for <tenant>'.",
                "Add to .env:  AZURE_CLIENT_ID=<new-app-client-id>  then run:  .\\run.ps1",
                "First run opens a browser for sign-in; subsequent runs use the MSAL cache at "
                "%USERPROFILE%\\.secops-forge\\token_cache.bin (silent, no prompt).",
            ),
        ),
    ),

    # ── AADSTS700016: app not found in tenant ─────────────────────────────────
    (
        re.compile(r"AADSTS700016", re.I),
        _ErrorGuidance(
            title="AADSTS700016 — App registration not found in target tenant",
            run_now=(
                "Pass --no-entra to skip Entra ID roles; ARM activations are unaffected.",
                "Pass --tenant-ids <single-guid> to isolate which tenant is failing.",
                "Run with --verbose to see the full AADSTS error message and tenant context.",
            ),
            fix_later=(
                "Option A — make AZURE_CLIENT_ID app multi-tenant: in its home tenant, "
                "change 'Supported account types' to 'Any Azure AD directory' and re-grant consent.",
                "Option B — register a separate single-tenant app in the failing tenant and "
                "use --client-id <that-app-guid> for runs targeting that tenant.",
                "Hardened tenants may also require explicit admin consent before the app is visible.",
            ),
        ),
    ),

    # ── AADSTS70043: ARM token expired (CA sign-in frequency) ────────────────
    (
        re.compile(r"AADSTS70043", re.I),
        _ErrorGuidance(
            title="AADSTS70043 — ARM refresh token expired (Conditional Access sign-in frequency)",
            run_now=(
                "Open a separate PowerShell window and run:  az login --tenant <tenant-id>",
                "Then re-run this script — the refreshed ARM session is picked up automatically.",
                "Or pass --device-code to force a fresh MSAL interactive sign-in inline.",
            ),
            fix_later=(
                "A Conditional Access sign-in frequency policy limits how long ARM tokens stay valid. "
                "This is intentional and cannot be bypassed without an admin policy change.",
                "For scheduled/automated runs: add  az login --tenant <id>  as the first step "
                "in your wrapper script or .\\run.ps1 invocation.",
                "For unattended automation without a browser: use a service principal with a "
                "client secret or certificate instead of a delegated user flow.",
            ),
        ),
    ),

    # ── AADSTS50076/50078/50074: MFA required ────────────────────────────────
    (
        re.compile(r"AADSTS5007[468]", re.I),
        _ErrorGuidance(
            title="AADSTS5007x — Multi-factor authentication required",
            run_now=(
                "Re-run the script — the interactive browser will prompt for MFA completion.",
                "If running headless (SSH / no browser): pass --device-code and authenticate "
                "at https://microsoft.com/devicelogin with the code shown in the terminal.",
            ),
            fix_later=(
                "Ensure your MFA method (Microsoft Authenticator, FIDO2 key, phone) is "
                "registered and healthy: https://mysignins.microsoft.com",
                "If running on a schedule, work with your identity team to establish a "
                "Conditional Access exclusion or use a managed identity / service principal "
                "with certificate auth instead of a delegated user flow.",
            ),
        ),
    ),

    # ── AADSTS53003: Conditional Access blocked ───────────────────────────────
    (
        re.compile(r"AADSTS53003|ConditionalAccessBlock", re.I),
        _ErrorGuidance(
            title="AADSTS53003 — Conditional Access policy blocked PIM activation",
            run_now=(
                "Re-run; the browser will redirect you to satisfy the CA policy "
                "(typically step-up MFA or compliant-device check).",
                "Pass --device-code if no browser is available; authenticate at "
                "https://microsoft.com/devicelogin.",
                "Pass --no-entra to skip Entra ID roles while the CA issue is investigated.",
            ),
            fix_later=(
                "Identify the blocking policy: Azure portal → Entra ID → Security → "
                "Conditional Access → Sign-in logs → filter by your UPN + this app client ID.",
                "Common causes:",
                "  • CA Authentication Context required on PIM — must complete step-up MFA first",
                "  • Compliant / hybrid-joined device required — sign in from a managed device",
                "  • IP/location restriction — ensure you are on a trusted network or VPN",
                "Work with your identity team; review the Conditional Access policy that applies to the role.",
            ),
        ),
    ),

    # ── AADSTS90002: tenant not found ────────────────────────────────────────
    (
        re.compile(r"AADSTS90002|TenantNotFound", re.I),
        _ErrorGuidance(
            title="AADSTS90002 — Tenant not found",
            run_now=(
                "Pass --dry-run to see which tenant GUIDs the script resolved without calling APIs.",
                "Run with --verbose to log the exact GUID that caused the failure.",
                "Verify the tenant GUID: Azure portal → Entra ID → Overview → Tenant ID.",
            ),
            fix_later=(
                "Correct the value in .env (AZURE_TENANT_ID / AZURE_TENANT_IDS) then run: .\\run.ps1",
                ".\\run.ps1 refreshes both HKCU\\Environment (persistent env vars) and the "
                "DPAPI keyring — open a new shell after it completes.",
            ),
        ),
    ),

    # ── PermissionScopeNotGranted / missing PIM Graph scope ──────────────────
    (
        re.compile(r"PermissionScopeNotGranted|RoleEligibilitySchedule|Missing Graph scope", re.I),
        _ErrorGuidance(
            title="403 PermissionScopeNotGranted — app lacks Graph PIM delegated scope",
            run_now=(
                "Pass --no-entra to skip Entra ID roles and still activate ARM resource roles.",
                "If you are a Global Admin: re-run without --no-entra and approve the consent "
                "prompt that appears in the browser sign-in flow.",
            ),
            fix_later=(
                "In Entra admin center → App registrations → <AZURE_CLIENT_ID app> → "
                "API permissions → Add a permission → Microsoft Graph → Delegated → add:",
                "  RoleAssignmentSchedule.ReadWrite.Directory  (required for activation — least privileged)",
                "  RoleEligibilitySchedule.ReadWrite.Directory (required for eligibility listing)",
                "  RoleManagement.ReadWrite.Directory          (required for policy reads)",
                "Click 'Grant admin consent for <tenant name>'.",
                "After granting: re-run with --verbose; look for 'MSAL: silent cache hit' — "
                "if absent, the cached token predates the consent and you must run once with "
                "--device-code to force a fresh token that includes the new scopes.",
                "See docs/api-permissions.md for permissions.",
            ),
        ),
    ),

    # ── ExpirationRule: duration exceeds policy ───────────────────────────────
    (
        re.compile(r"ExpirationRule|activation time exceeds|maximum.*duration|exceeds.*maximum", re.I),
        _ErrorGuidance(
            title="ExpirationRule — requested duration exceeds the PIM policy maximum",
            run_now=(
                "Pass --dry-run to see the max_hours column — confirm the script read the correct "
                "policy maximum. If it shows 8h but your policy is lower, the policy fetch failed.",
                "Run with --verbose; look for 'Could not fetch Entra/ARM role policy' warnings "
                "that indicate why the script fell back to the 8h default.",
            ),
            fix_later=(
                "Check the PIM policy: Azure portal → PIM → Settings → <role> → "
                "Maximum activation duration.",
                "If the policy fetch is failing, verify AZURE_CLIENT_ID has "
                "RoleManagement.Read permissions (needed to read unifiedRoleManagementPolicy).",
                "Tune bootstrap_propagation_seconds in config.local.toml if the policy is "
                "read before Global Reader propagates — a higher value gives more time.",
                "See the Microsoft Graph unifiedRoleManagementPolicyExpirationRule documentation.",
            ),
        ),
    ),

    # ── SubjectNotEligible ────────────────────────────────────────────────────
    (
        re.compile(r"SubjectNotEligible|not eligible|NoEligibleAssignment", re.I),
        _ErrorGuidance(
            title="SubjectNotEligible — no eligible assignment for this role at this scope",
            run_now=(
                "The role appeared in the eligibility listing but activation was rejected — "
                "eligibility may have expired between the listing and the activation call.",
                "Pass --dry-run; if the role no longer appears, its eligibility lapsed.",
                "To silence this role for future runs: add its display name or definition GUID to "
                "[pim] skip_roles in config.local.toml.",
            ),
            fix_later=(
                "Request a new eligible assignment from your Azure admin.",
                "Verify current status: Azure portal → PIM → My roles → Eligible assignments.",
            ),
        ),
    ),

    # ── SSL / Zscaler certificate error ───────────────────────────────────────
    (
        re.compile(r"SSL|certificate verify|unable to get local issuer|CERTIFICATE_VERIFY_FAILED", re.I),
        _ErrorGuidance(
            title="SSL certificate verification failed (Zscaler / corporate MITM proxy)",
            run_now=(
                "Pass --ca-bundle /path/to/ZscalerRootCA.pem (or your org's corporate CA bundle).",
                "To find the CA file on Windows: certmgr.msc → Trusted Root Certification "
                "Authorities → export the Zscaler root as Base-64 encoded X.509 (.pem).",
                "LAST RESORT / TESTING ONLY: pass --no-verify-ssl — never use in production.",
            ),
            fix_later=(
                "If a TLS-inspecting proxy is in the path, get its root CA certificate (PEM).",
                "Import it into the OS trust store so truststore.SSLContext "
                "picks it up automatically on every future run — no --ca-bundle needed.",
                "Set REQUESTS_CA_BUNDLE=/path/to/ca.pem in .env as a fallback for azure-identity.",
                "See .env.template ZSCALER_CA_BUNDLE / REQUESTS_CA_BUNDLE entries.",
            ),
        ),
    ),

    # ── Network connectivity ──────────────────────────────────────────────────
    (
        re.compile(r"ConnectError|ConnectionError|getaddrinfo|ProxyError|Cannot connect|NETWORK_BROKEN|NameResolutionError", re.I),
        _ErrorGuidance(
            title="Network error — cannot reach Microsoft identity or management endpoints",
            run_now=(
                "Check basic connectivity:  Test-NetConnection login.microsoftonline.com -Port 443",
                "If behind a proxy: pass --proxy http://proxy.corp:8080",
                "Run with --verbose for the full transport error chain.",
                "Try --device-code — some proxy configurations block browser redirect flows "
                "but allow outbound HTTPS to the device-code polling endpoint.",
            ),
            fix_later=(
                "Set HTTPS_PROXY=http://proxy.corp:8080 in .env for persistent proxy config.",
                "Ensure the host can reach (port 443):",
                "  login.microsoftonline.com   (MSAL / Azure AD token endpoint)",
                "  graph.microsoft.com          (Entra PIM API)",
                "  management.azure.com         (ARM PIM API)",
                "Behind a TLS-inspecting proxy, add its root CA to the OS trust store.",
            ),
        ),
    ),

    # ── InsufficientPrivileges ────────────────────────────────────────────────
    (
        re.compile(r"InsufficientPrivileges|AuthorizationFailed", re.I),
        _ErrorGuidance(
            title="InsufficientPrivileges — token lacks required permissions for this call",
            run_now=(
                "Run with --verbose to identify which API call returned 403.",
                "Pass --no-entra to skip Entra directory roles if those are the source.",
                "Pass --no-arm to skip Azure resource roles if those are the source.",
            ),
            fix_later=(
                "For Entra operations: confirm AZURE_CLIENT_ID app has Graph PIM delegated "
                "permissions and that admin consent has been granted (see PermissionScopeNotGranted guidance).",
                "For ARM operations: the signed-in user must have eligible PIM assignments — "
                "verify in Azure portal → PIM → Azure resources → Eligible assignments.",
                "Run with --dry-run to confirm the role eligibility listing succeeds before "
                "attempting activation.",
            ),
        ),
    ),

    # ── selfDeactivate / cancel errors ───────────────────────────────────────
    (
        re.compile(r"selfDeactivate|SelfDeactivate|RoleAssignmentScheduleRequest.*cancel|cancel.*roleAssignment", re.I),
        _ErrorGuidance(
            title="selfDeactivate request failed",
            run_now=(
                "Run --cancel --dry-run first to confirm there are active JIT activations to cancel.",
                "Run --cancel --verbose to see the full API response body.",
                "If the role already expired, it will show 'already-inactive' automatically.",
            ),
            fix_later=(
                "If cancellation fails with 400 RoleAssignmentDoesNotExist, the activation "
                "already expired or was cancelled by another session — this is benign.",
                "For ARM roles, confirm linkedRoleEligibilityScheduleId is present in the "
                "roleAssignmentScheduleInstances response (--verbose shows the raw payload).",
                "ARM deactivation requires the same token scopes as activation. Verify "
                "AZURE_CLIENT_ID app has RoleManagement.ReadWrite.Directory (Graph) and "
                "the user has the activated role in scope (ARM .default).",
            ),
        ),
    ),

    # ── Generic authentication failure ───────────────────────────────────────
    (
        re.compile(r"Authentication failed", re.I),
        _ErrorGuidance(
            title="Authentication failed — sign-in to tenant unsuccessful",
            run_now=(
                "Run with --verbose to see the full MSAL error code (look for AADSTS...).",
                "Try --device-code for a headless sign-in that avoids browser redirect issues.",
                "Try --tenant-ids <single-guid> to isolate which tenant is failing.",
                "Confirm AZURE_CLIENT_ID is set: run  echo $env:AZURE_CLIENT_ID  in PowerShell.",
            ),
            fix_later=(
                "Confirm AZURE_CLIENT_ID in .env is a CUSTOM app registration (not 04b07795... "
                "which is the Azure CLI first-party app — blocked for Graph PIM scopes).",
                "Verify the app's redirect URI includes http://localhost (required for "
                "interactive browser flow).",
                "Verify the app is registered in the target tenant or is multi-tenant.",
                "Run: .\\run.ps1  to reload secrets from .env into HKCU\\Environment and "
                "the DPAPI keyring, then open a new shell.",
                "Look up the AADSTS code in the Microsoft Entra error code reference.",
            ),
        ),
    ),
]


def _print_diagnostics(all_results: List[dict], colors: bool) -> None:
    """Print grouped run-now/fix-later guidance for every distinct error class in the results.

    Called after the results table and summary counts so the table output is
    never interrupted. Errors that match no rule get a fallback entry directing
    the user to --verbose.
    """
    error_rows = [
        r for r in all_results
        if (r.get("status") or "").lower().startswith("error")
    ]
    if not error_rows:
        return

    seen_guidances: List[_ErrorGuidance] = []
    unmatched_statuses: List[str] = []

    for row in error_rows:
        status = row.get("status", "")
        matched = False
        for pattern, guidance in _DIAG_RULES:
            if pattern.search(status):
                if guidance not in seen_guidances:
                    seen_guidances.append(guidance)
                matched = True
                break
        if not matched:
            compact = re.sub(r"\s+", " ", status).strip()[:120]
            if compact not in unmatched_statuses:
                unmatched_statuses.append(compact)

    if not seen_guidances and not unmatched_statuses:
        return

    uni = _can_render_unicode_box()
    line_char = "─" if uni else "-"
    bullet     = "•"
    arrow      = "▸" if uni else ">"

    sep_wide = _color(line_char * 68, "dim", colors)
    sep_thin = _color(line_char * 68, "dim", colors)

    print(f"\n{sep_wide}")
    print(_color("  Diagnostics", "cyan", colors))
    print(sep_wide)

    for g in seen_guidances:
        print(f"\n  {_color(g.title, 'yellow', colors)}")
        print(f"\n  {_color(f'{arrow} Run now (workarounds for this invocation):', 'bold', colors)}")
        for item in g.run_now:
            print(f"      {bullet} {item}")
        print(f"\n  {_color(f'{arrow} Fix later (root-cause resolution):', 'bold', colors)}")
        for item in g.fix_later:
            print(f"      {bullet} {item}")

    if unmatched_statuses:
        print(
            f"\n  {_color('Unclassified error(s) — run with --verbose for full detail:', 'dim', colors)}"
        )
        for u in unmatched_statuses:
            print(f"      {bullet} {u}")

    print(f"\n{sep_thin}\n")


def render_results_table(results: List[dict], show_tenant: bool = True) -> str:
    """Build a pretty table with columns: Tenant | Role | LENGTH | SCOPE | STATUS.

    STATUS column display (via ``_display_status``):
      * green  "active"     — internal ``activated`` / ``already-active``
      * yellow "requested"  — internal ``requested`` / ``already-requested``
      * red    "error ..."  — any internal ``error...`` status (text unchanged)
      * cyan   "dry-run"    — preview mode (no live change performed)
      * green  (text as-is) — deactivation outcomes: ``cancelled`` / ``already-inactive``
    """
    colors = _colors_enabled()

    columns = []
    if show_tenant:
        columns.append("Tenant")
    columns += ["Role", "LENGTH", "SCOPE", "STATUS"]

    rows: List[List[str]] = []
    for r in results:
        row: List[str] = []
        if show_tenant:
            row.append(_table_value(r.get("tenant", "default")))
        row.append(_table_value(r.get("role", "")))
        row.append(_format_length(r.get("max_hours")))
        row.append(_table_value(_categorize_scope(r.get("scope", ""))))
        status_text, _is_err = _format_status(r.get("status", ""), colors)
        row.append(status_text)
        rows.append(row)

    # Column widths from VISIBLE length (ignore ANSI codes)
    widths = [_visible_len(c) for c in columns]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], _visible_len(cell))

    # Choose box-drawing characters based on stdout encoding capability.
    if _can_render_unicode_box():
        tl, tr, bl, br = "┌", "┐", "└", "┘"
        tj, bj, lj, rj, xj = "┬", "┴", "├", "┤", "┼"
        h, v = "─", "│"
    else:
        tl = tr = bl = br = "+"
        tj = bj = lj = rj = xj = "+"
        h, v = "-", "|"

    top = tl + tj.join(h * (w + 2) for w in widths) + tr
    sep = lj + xj.join(h * (w + 2) for w in widths) + rj
    bot = bl + bj.join(h * (w + 2) for w in widths) + br

    header_cells = [
        _color(_pad_right(c, widths[i]), "bold", colors) for i, c in enumerate(columns)
    ]
    header_line = f"{v} " + f" {v} ".join(header_cells) + f" {v}"

    lines = [top, header_line, sep]
    for row in rows:
        cells = [_pad_right(cell, widths[i]) for i, cell in enumerate(row)]
        lines.append(f"{v} " + f" {v} ".join(cells) + f" {v}")
    lines.append(bot)
    return "\n".join(lines)


class _DeferredWarningHandler(logging.Handler):
    """Buffer WARNING records so they can be flushed as a block before the results table.

    Only handles WARNING — DEBUG/INFO/ERROR/CRITICAL all go directly to the stream
    handler and appear immediately.  This avoids the raw-write path for ERROR records
    that would otherwise create a second code path alongside the stream handler.
    """

    def __init__(self) -> None:
        super().__init__(level=logging.WARNING)
        self._records: List[logging.LogRecord] = []
        self._fmt = logging.Formatter("%(asctime)s  %(levelname)-7s  %(message)s")

    def emit(self, record: logging.LogRecord) -> None:
        self._records.append(record)

    def flush_deferred(self) -> None:
        if not self._records:
            return
        sys.stderr.write("\n-- Warnings from run --\n")
        for record in self._records:
            sys.stderr.write(self._fmt.format(record) + "\n")
        sys.stderr.flush()
        self._records.clear()


# Directory for the durable per-run log file (fix-066). Colocated with the
# MSAL token cache / heartbeat / troubleshooter sidecar under ~/.secops-forge —
# this is the one state dir every deployment mode (dev tree, installed dist,
# scheduled task) already resolves consistently regardless of cwd.
_LOG_DIR = _Path.home() / ".secops-forge" / "logs"
_LOG_FILE = _LOG_DIR / "pim-run.log"

# Loggers pinned to WARNING regardless of --verbose or the file handler's own
# level. These libraries log request/token internals at INFO/DEBUG that can
# include bearer-token-adjacent detail — never widen this list just to get
# "more verbose" file output (secrets never on disk in
# the clear). This is a floor, not a --verbose-tunable ceiling.
_QUIET_LOGGERS = ("azure", "azure.core", "azure.identity", "msal", "msal_extensions", "httpx")


def _configure_logging(verbose: bool) -> Optional[_DeferredWarningHandler]:
    root = logging.getLogger()
    root.setLevel(logging.DEBUG)  # handlers below gate their own effective level
    root.handlers.clear()

    fmt = logging.Formatter("%(asctime)s  %(levelname)-7s  %(message)s")
    stream = logging.StreamHandler(sys.stderr)
    stream.setFormatter(fmt)
    stream.setLevel(logging.DEBUG if verbose else logging.INFO)

    deferred: Optional[_DeferredWarningHandler] = None
    if not verbose:
        # Stream handler emits everything except WARNING (which goes to the
        # deferred buffer so it surfaces as a block after the results table).
        # ERROR and CRITICAL are intentionally immediate via the stream handler.
        class _ExcludeWarning(logging.Filter):
            def filter(self, record: logging.LogRecord) -> bool:  # noqa: A003
                return record.levelno != logging.WARNING
        stream.addFilter(_ExcludeWarning())
        deferred = _DeferredWarningHandler()
        # Mirror: deferred handler captures WARNING only; ERROR/CRITICAL go
        # directly to the stream handler above and must not appear twice.
        class _WarningOnly(logging.Filter):
            def filter(self, record: logging.LogRecord) -> bool:  # noqa: A003
                return record.levelno == logging.WARNING
        deferred.addFilter(_WarningOnly())
        root.addHandler(deferred)

    root.addHandler(stream)

    # Durable file handler (fix-066): unconditional, DEBUG, no filters — every
    # run (interactive or scheduled) leaves a full trace on disk regardless of
    # --verbose, so a scheduled-task run with no attached console (Task
    # Scheduler's stdout is not captured anywhere) is still diagnosable after
    # the fact. Deliberately outside the verbose/non-verbose filter split above:
    # copying either _ExcludeWarning or _WarningOnly onto this handler would
    # silently drop levels from the file — the same failure class this fix
    # exists to close. Never raises: a logging-directory failure (e.g. a
    # read-only profile) must not block PIM activation itself.
    try:
        _LOG_DIR.mkdir(parents=True, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            _LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8",
        )
        file_handler.setFormatter(fmt)
        file_handler.setLevel(logging.DEBUG)
        root.addHandler(file_handler)
    except OSError as exc:
        LOG.warning("Could not open durable log file %s: %s", _LOG_FILE, exc)

    # Azure SDK / MSAL / httpx INFO logging includes device-code token polling,
    # raw HTTP request/response lines, and (for httpx) an INFO line per request
    # that logs status codes ahead of this script's own success/failure
    # classification — pin to WARNING for BOTH the console and file handlers
    # (see _QUIET_LOGGERS) so an expected PIM idempotency signal (400
    # RoleAssignmentExists) never reads as an unclassified error in the log.
    for logger_name in _QUIET_LOGGERS:
        logging.getLogger(logger_name).setLevel(logging.WARNING)

    return deferred


def _print_device_code_prompt(
    verification_uri: str,
    user_code: str,
    expires_on,
    open_browser: bool = False,
) -> None:
    if open_browser:
        try:
            webbrowser.open(verification_uri)
        except Exception as exc:
            LOG.debug("Could not open browser automatically: %s", exc)

    expires = ""
    if expires_on:
        try:
            expires = f"  (expires {expires_on.astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')})"
        except Exception:
            expires = f"  (expires {expires_on})"

    print()
    print("Azure sign-in required")
    print(f"  Open: {verification_uri}")
    print(f"  Code: {user_code}{expires}")
    print()
    print("Waiting for authentication...", flush=True)


def _device_code_prompt_callback(open_browser: bool = False):
    def prompt_callback(verification_uri: str, user_code: str, expires_on) -> None:
        _print_device_code_prompt(
            verification_uri=verification_uri,
            user_code=user_code,
            expires_on=expires_on,
            open_browser=open_browser,
        )

    return prompt_callback


def _resolve_public_client_id(args: argparse.Namespace) -> str:
    """Return the MSAL public client ID: CLI flag > AZURE_CLIENT_ID env var.

    Exits with a clear error if neither is set — a custom public client app
    registration is required. Using Microsoft first-party app IDs (e.g. the
    Azure CLI app 04b07795...) fails with AADSTS700016 in hardened tenants.
    """
    client_id = args.client_id or os.getenv("AZURE_CLIENT_ID")
    if not client_id:
        LOG.error(
            "AZURE_CLIENT_ID is not set.\n"
            "\n"
            "Most likely cause: the OS keyring degraded (credential store reset or Windows\n"
            "password change) and lost the stored credentials from your .env.7z vault.\n"
            "\n"
            "  Quick fix — repopulate the keyring from the vault, then activate in your shell:\n"
            "    python set-host.py .env.7z\n"
            "    . .\\_activate.ps1\n"
            "\n"
            "If AZURE_CLIENT_ID has never been set, a custom public client app registration\n"
            "is required (Microsoft first-party app IDs fail with AADSTS700016 / AADSTS65002):\n"
            "  1. Entra admin center → register a new app (Mobile and desktop application).\n"
            "  2. Add redirect URI: http://localhost\n"
            "  3. Grant admin consent for delegated permissions:\n"
            "       RoleEligibilitySchedule.ReadWrite.Directory\n"
            "       RoleAssignmentSchedule.ReadWrite.Directory\n"
            "  4. Set AZURE_CLIENT_ID=<your-app-client-id> in your .env and re-run .\\run.ps1.\n"
            "\n"
            "  Pass --client-id <guid> to override for a single run."
        )
        raise _ConfigError("AZURE_CLIENT_ID is not set")
    return client_id


def _warn_missing_graph_scopes(access_token: str, client_id: str) -> None:
    """Decode Graph JWT scp claim and warn if no PIM activation scope is present.

    Called immediately after every Graph token acquisition so operators see the
    missing-permission gap before the run hits a 403 mid-activation.  Any one of
    _GRAPH_ACTIVATION_SCOPES is sufficient; warn only when all are absent.
    Purely diagnostic — never raises.
    """
    try:
        payload_b64 = access_token.split(".")[1]
        padding = (4 - len(payload_b64) % 4) % 4
        payload = json.loads(base64.b64decode(payload_b64 + "=" * padding))
        scp_tokens: set = set(payload.get("scp", "").split())
        if scp_tokens & _GRAPH_ACTIVATION_SCOPES:
            return  # at least one accepted scope is present
        LOG.warning(
            "Graph token has none of the required PIM activation scope(s).\n"
            "  Entra role activations will fail 403 PermissionScopeNotGranted.\n"
            "  Accepted (any one suffices): %s\n"
            "  Fix: App registrations -> %s -> API permissions\n"
            "    Add: Microsoft Graph -> Delegated -> RoleAssignmentSchedule.ReadWrite.Directory\n"
            "    Grant admin consent, then delete the token cache and re-run:\n"
            "    del %%USERPROFILE%%\\.secops-forge\\token_cache.bin",
            ", ".join(sorted(_GRAPH_ACTIVATION_SCOPES)),
            client_id,
        )
    except Exception:
        pass  # diagnostic only


def _acquire_arm_token_once(
    app: msal.PublicClientApplication,
    preferred_username: Optional[str],
    device_code: bool = False,
    no_interactive: bool = False,
) -> bool:
    """Acquire an ARM user_impersonation token — silent cache hit or incremental consent.

    Designed to run in a thread-pool executor.  Tries the silent MSAL cache first
    so repeated calls across tenants sharing the same PublicClientApplication are
    instant cache hits.  Falls back to an interactive browser or device-code flow
    when the token is not yet cached (i.e. 'Azure Service Management ->
    user_impersonation' has not been consented on the app registration).

    ``no_interactive=True`` (required for any unattended launcher) returns False
    immediately on a cache miss instead of calling ``acquire_token_interactive``,
    which blocks forever waiting for a browser window that can never render
    outside an attended session — same contract as
    ``_run_msal_interactive_flow``.

    Returns True when an ARM token is now in the MSAL cache, False on any failure.
    """
    # Unfiltered: see _MsalPublicTokenProvider.get_token() for why filtering by
    # preferred_username is unreliable (and unnecessary) across tenants.
    accounts = app.get_accounts()
    if accounts:
        silent = app.acquire_token_silent([_ARM_CONSENT_SCOPE], account=accounts[0])
        if silent and "access_token" in silent and "error" not in silent:
            LOG.debug("ARM: silent cache hit for user_impersonation.")
            return True

    if no_interactive:
        LOG.warning(
            "ARM token not in cache and --no-interactive is set — skipping "
            "incremental consent (would otherwise open a browser prompt). "
            "Re-authenticate via the FORGE WebUI to warm the ARM scope cache."
        )
        return False

    LOG.info(
        "ARM token not in cache — requesting incremental consent "
        "(Azure Service Management / user_impersonation)..."
    )
    if device_code:
        flow = app.initiate_device_flow(scopes=[_ARM_CONSENT_SCOPE])
        if "error" in flow:
            LOG.warning(
                "ARM device-code flow initiation failed: %s",
                flow.get("error_description", flow.get("error")),
            )
            return False
        LOG.info(
            "ARM consent: open https://microsoft.com/devicelogin and enter code: %s",
            flow.get("user_code", ""),
        )
        result = app.acquire_token_by_device_flow(flow)
    else:
        LOG.info("Opening browser for ARM incremental consent (user_impersonation)...")
        result = app.acquire_token_interactive(scopes=[_ARM_CONSENT_SCOPE])

    if result and "access_token" in result and "error" not in result:
        LOG.info("ARM incremental consent granted.")
        return True
    err  = (result or {}).get("error", "unknown")
    desc = (result or {}).get("error_description", "")
    LOG.warning(
        "ARM consent failed or declined: %s%s\n"
        "  Fix: App registrations -> API permissions\n"
        "    Add: Azure Service Management -> Delegated -> user_impersonation\n"
        "    Grant admin consent, then re-run.",
        err,
        f" — {desc}" if desc else "",
    )
    return False


def _run_msal_device_code_flow(
    app: msal.PublicClientApplication,
    scope: str,
    open_browser: bool = False,
) -> Optional[str]:
    """Initiate MSAL device-code flow synchronously, blocking until authenticated.

    Returns the ``preferred_username`` claim from the acquired token, or ``None``
    if the ID token does not include it (rare for interactive delegated flows).

    Designed to run in a thread-pool executor so it doesn't block the event loop.
    Raises RuntimeError if the flow cannot be initiated or authentication fails.
    """
    flow = app.initiate_device_flow(scopes=[scope])
    if "error" in flow:
        raise RuntimeError(
            f"Device code initiation failed: "
            f"{flow.get('error_description', flow.get('error'))}"
        )

    expires_on = None
    try:
        expires_on = datetime.fromtimestamp(flow["expires_at"], tz=timezone.utc)
    except Exception:
        pass

    _print_device_code_prompt(
        verification_uri=flow.get("verification_uri", "https://microsoft.com/devicelogin"),
        user_code=flow.get("user_code", ""),
        expires_on=expires_on,
        open_browser=open_browser,
    )

    result = app.acquire_token_by_device_flow(flow)
    if "error" in result:
        raise RuntimeError(
            f"Device code authentication failed: "
            f"{result.get('error_description', result.get('error'))}"
        )
    _warn_missing_graph_scopes(result.get("access_token", ""), app.client_id)
    return result.get("id_token_claims", {}).get("preferred_username")


def _build_shared_msal_public_app(
    args: argparse.Namespace,
    tenant_ids: List[str],
    cfg,
    name_map: Optional[Dict[str, str]] = None,
) -> msal.PublicClientApplication:
    """Create a shared MSAL PublicClientApplication for multi-tenant sign-in.

    Uses the "common" authority so the resulting refresh token can be exchanged
    for tokens in any tenant the user is a member or guest of.  The actual
    sign-in flow (interactive browser or device-code) is run separately by
    the caller after this function returns.
    """
    primary = tenant_ids[0]
    others = tenant_ids[1:]

    LOG.info(
        "Multi-tenant MSAL sign-in: primary=%s; cross-tenant=%s",
        _tenant_long_label(primary, name_map),
        ", ".join(_tenant_long_label(t, name_map) for t in others) if others else "(none)",
    )
    LOG.info(
        "You will sign in ONCE; tokens for the remaining %d tenant(s) "
        "will be acquired silently using your refresh token.",
        len(others),
    )

    return get_public_app("common", _resolve_public_client_id(args), cfg)


def _acquire_tenant_credential(
    args: argparse.Namespace,
    tenant_id: Optional[str],
    shared_app: Optional[msal.PublicClientApplication],
    graph_scope: str,
    cfg,
    preferred_username: Optional[str] = None,
) -> _AsyncTokenProvider:
    """Return an async token provider ready for use against ``tenant_id``.

    Called synchronously from a thread-pool executor inside _auth_tenant.

    Strategy:
      1. If a shared MSAL app is available and the tenant is non-None, attempt
         a cross-tenant silent token acquisition.  Success means no extra prompt.
      2. On any failure (user not a member/guest, CAP blocks silent flow, etc.)
         fall back to a per-tenant sign-in via _build_credential (browser,
         device-code, or a --no-interactive fast-fail, per args).
      3. With no shared app, build a per-tenant credential via _build_credential.
    """
    if shared_app is not None and tenant_id:
        # Build a per-tenant app (authority = target tenant) sharing the singleton
        # token cache. The shared_app's authority is "common", and passing
        # ``authority=`` to acquire_token_silent is silently IGNORED by MSAL Python
        # (it warns and uses the app's own authority), so probing the shared_app
        # always returned a HOME-tenant token. Probing a per-tenant app instead
        # exchanges the cached refresh token for a token actually scoped to
        # ``tenant_id``. See _MsalPublicTokenProvider docstring.
        tenant_app = get_public_app(tenant_id, shared_app.client_id, cfg)
        # Unfiltered: see _MsalPublicTokenProvider.get_token() for why filtering
        # by preferred_username is unreliable (and unnecessary) across tenants.
        accounts = tenant_app.get_accounts()
        if accounts:
            result = tenant_app.acquire_token_silent([graph_scope], account=accounts[0])
            if result and "access_token" in result:
                LOG.info("Acquired token for tenant %s via shared sign-in.", tenant_id)
                return _MsalPublicTokenProvider(tenant_app, tenant_id, preferred_username)
        LOG.warning(
            "Shared sign-in could not produce a token for tenant %s. "
            "Falling back to a per-tenant sign-in.",
            tenant_id,
        )

    tenant_args = _args_for_tenant(args, tenant_id)
    return _build_credential(tenant_args, cfg, graph_scope)


def _run_msal_interactive_flow(
    app: msal.PublicClientApplication,
    scope: str,
    no_interactive: bool = False,
) -> Optional[str]:
    """Authenticate interactively via authorization code + PKCE (opens a browser).

    Tries a silent cache hit first so re-runs after the first sign-in are prompt-free.
    On cache miss, opens the default system browser for the Microsoft login page.
    The user signs in and — if the app lacks pre-consented PIM scopes — an admin
    user can grant consent inline from the consent screen that appears.

    Returns the ``preferred_username`` claim from the acquired (or cached) token,
    or ``None`` if the ID token does not include it.

    Raises RuntimeError with an actionable message on any failure, including
    AADSTS65002 (Microsoft first-party app ID cannot request Graph PIM scopes —
    set AZURE_CLIENT_ID to a public client app registered in your own tenant).

    ``no_interactive=True`` (required for any unattended launcher — Task
    Scheduler, cron/systemd) raises immediately on a silent-cache miss instead
    of calling ``acquire_token_interactive``, which blocks forever waiting for
    a browser window that can never render outside an attended session.
    """
    for account in app.get_accounts():
        silent = app.acquire_token_silent([scope], account=account)
        if silent and "access_token" in silent:
            LOG.debug("MSAL: silent cache hit — skipping browser prompt.")
            _warn_missing_graph_scopes(silent["access_token"], app.client_id)
            claims = cast(dict, silent.get("id_token_claims") or {})
            return claims.get("preferred_username") or account.get("username")

    if no_interactive:
        raise RuntimeError(
            "MSAL silent token acquisition failed and --no-interactive is set — "
            "refusing to open a browser prompt. The cached token has expired or "
            "no account is cached. Re-authenticate via the FORGE WebUI (or run "
            "this script once interactively) before the next scheduled run."
        )

    LOG.info("Opening browser for Microsoft sign-in (authorization code flow)...")
    result = app.acquire_token_interactive(scopes=[scope])
    if not result or "error" in result:
        err  = (result or {}).get("error", "unknown")
        desc = (result or {}).get("error_description", "")
        if "AADSTS65002" in desc:
            raise RuntimeError(
                f"MSAL interactive sign-in failed ({err}): {desc}\n"
                "  Microsoft blocks first-party app IDs (e.g. default 04b07795 — Azure CLI)\n"
                "  from requesting Graph PIM delegated scope tokens (AADSTS65002).\n"
                "  Fix: set AZURE_CLIENT_ID in your .env to a public client app you\n"
                "  registered in your own tenant with the required PIM scope permissions."
            )
        raise RuntimeError(
            f"MSAL interactive sign-in failed ({err}): {desc or 'no description'}"
        )
    _warn_missing_graph_scopes(result["access_token"], app.client_id)
    result_claims = cast(dict, result.get("id_token_claims") or {})
    return result_claims.get("preferred_username")


def _build_credential(
    args: argparse.Namespace,
    cfg,
    scope: str,
) -> _AsyncTokenProvider:
    """Build and return an MSAL async token provider for a single tenant.

    Called synchronously from a thread-pool executor.  All blocking calls
    (MSAL interactive browser, device-code polling) are safe to run here.

    Default: MSAL authorization code + PKCE (interactive browser).
      • Opens the system browser on first run; subsequent runs are silent (cache).
      • Admin users can grant PIM scope consent inline during the sign-in flow.
    --device-code:        MSAL device code (headless / SSH-safe, still needs a human
                          to visit a URL once).
    --service-principal:  MSAL client-credentials (PIM-02: true-headless, zero
                          human interaction -- cron/systemd).
    --browser:            Explicit alias for the default interactive flow.
    """
    tenant_id = args.tenant_id or None

    if getattr(args, "service_principal", False):
        # PIM-02: true-headless service-principal (client-credentials) flow.
        # No cached account, no browser, no device code -- needs a CONCRETE
        # tenant (client-credentials has no "common"/multi-tenant authority
        # the way a delegated-user public client does).
        if not tenant_id:
            raise RuntimeError(
                "--service-principal requires a concrete tenant "
                "(--tenant-id / --tenant-ids / AZURE_TENANT_ID(S)) -- "
                "client-credentials auth has no 'common' authority."
            )
        sp_client_id, sp_client_secret = _resolve_service_principal_credentials()
        LOG.debug("Using MSAL client-credentials (service-principal) flow, "
                  "client ID %s, tenant %s.", sp_client_id, tenant_id)
        # Ephemeral (in-memory-only) cache, NOT the shared persisted one -- the
        # shared cache falls back to plaintext FilePersistence on Linux (no DPAPI
        # equivalent there), which would persist a live PIM-activation bearer
        # token to disk in the clear on exactly the headless Linux systemd/cron
        # hosts this flow targets. See get_confidential_app_ephemeral()'s docstring.
        app = get_confidential_app_ephemeral(tenant_id, sp_client_id, sp_client_secret, cfg)
        return _MsalConfidentialTokenProvider(app)

    client_id = _resolve_public_client_id(args)

    if args.device_code:
        # Explicit headless / SSH-safe device-code flow. --no-interactive is
        # rejected in combination with --device-code at argparse time (see
        # main()) — device-code still needs a human at a URL, so there is no
        # non-blocking behavior to fall back to here.
        LOG.debug("Using MSAL device-code flow with client ID %s.", client_id)
        app = get_public_app(tenant_id or "common", client_id, cfg)
        preferred_username = _run_msal_device_code_flow(app, scope, open_browser=False)
        return _MsalPublicTokenProvider(app, tenant_id, preferred_username)

    # Default (and --browser): MSAL authorization code + PKCE (interactive browser).
    # First run: opens system browser for sign-in + optional inline admin consent.
    # Subsequent runs: silent cache hit — no browser prompt.
    LOG.debug("Using MSAL interactive (authorization code) flow with client ID %s.", client_id)
    app = get_public_app(tenant_id or "common", client_id, cfg)
    preferred_username = _run_msal_interactive_flow(
        app, scope, no_interactive=getattr(args, "no_interactive", False)
    )
    return _MsalPublicTokenProvider(app, tenant_id, preferred_username)


def _resolve_service_principal_credentials() -> Tuple[str, str]:
    """Resolve the PIM-02 headless service-principal credential pair from os.environ.

    AZURE_PIM_RW_CLIENT_ID / AZURE_PIM_RW_CLIENT_SECRET -- deliberately NOT part
    of the secrets-rw.7z / unlock_rw() bundle: that bundle is Windows-DPAPI-only
    and unlock_rw() explicitly REFUSES non-interactive contexts (the exact
    cron/systemd case this flag exists for). Provide these via the OS
    environment at launch instead (systemd ``EnvironmentFile=``/
    ``LoadCredential=``, or a root-only cron env file); the doctrinal
    production home for a Linux/shared secret is a secret manager; this
    function only reads whatever is already in os.environ, it does not care
    how it got there.

    Exits via sys.exit (matching shared.config.getenv_required's contract) with
    an actionable message if either half is missing.
    """
    client_id = os.environ.get("AZURE_PIM_RW_CLIENT_ID", "").strip()
    client_secret = os.environ.get("AZURE_PIM_RW_CLIENT_SECRET", "").strip()
    if client_id and client_secret:
        return client_id, client_secret
    sys.exit(
        "[pim-requestor] --service-principal requires AZURE_PIM_RW_CLIENT_ID + "
        "AZURE_PIM_RW_CLIENT_SECRET in the environment. These are NOT delivered "
        "via secrets-rw.7z (unlock_rw() refuses non-interactive contexts) -- set "
        "them via systemd EnvironmentFile=, a root-only cron env file, or a "
        "secret manager, then re-run."
    )


# ---------------------------------------------------------------------------
# Phased multi-tenant execution helpers
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class _TenantContext:
    """Holds per-tenant state across the three execution phases."""
    tenant_id: Optional[str]
    client: httpx.AsyncClient
    pim: PIMActivator
    results: List[dict] = dataclasses.field(default_factory=list)
    name_map: Dict[str, str] = dataclasses.field(default_factory=dict)


async def _auth_tenant(
    args: argparse.Namespace,
    tenant_id: Optional[str],
    cfg,
    verify: Union[str, bool],
    shared_credential,
    tenant_name_map: Dict[str, str],
    preferred_username: Optional[str] = None,
) -> Union[_TenantContext, dict]:
    """Phase 1 — authenticate and identify the signed-in user for one tenant.

    Returns a _TenantContext on success or an error dict on failure.
    The caller owns the client and must close it via ctx.client.aclose().
    """
    tenant_label = _tenant_label(tenant_id, tenant_name_map)
    tenant_long  = _tenant_long_label(tenant_id, tenant_name_map)
    LOG.info("=== Auth: %s ===", tenant_long)

    if verify is False:
        client: httpx.AsyncClient = httpx.AsyncClient(
            verify=False,
            timeout=httpx.Timeout(
                float(cfg.http.read_timeout_seconds),
                connect=float(cfg.http.connect_timeout_seconds),
            ),
        )
    else:
        client = make_client(cfg)

    try:
        loop = asyncio.get_running_loop()
        token_provider: _AsyncTokenProvider = await loop.run_in_executor(
            None,
            lambda: _acquire_tenant_credential(
                args, tenant_id, shared_credential, PIMActivator.GRAPH_SCOPE, cfg,
                preferred_username,
            ),
        )
        # Pre-fetch ARM token during auth so Phase 3 activation finds it cached.
        # Skipped when shared_credential is set: the shared sign-in block already
        # pre-fetched the ARM token into the shared PublicClientApplication cache.
        if (
            not args.no_arm
            and shared_credential is None
            and isinstance(token_provider, _MsalPublicTokenProvider)
        ):
            try:
                await loop.run_in_executor(
                    None,
                    lambda: _acquire_arm_token_once(
                        token_provider._app,
                        token_provider._preferred_username,
                        args.device_code,
                        getattr(args, "no_interactive", False),
                    ),
                )
            except Exception as _arm_exc:
                LOG.warning("ARM token pre-fetch failed (non-fatal): %s", _arm_exc)
        pim = PIMActivator(
            credential=token_provider,
            justification=args.justification,
            client=client,
            dry_run=args.dry_run,
            tenant_id=tenant_id,
            bootstrap_role_def_id=cfg.pim.bootstrap_role_def_id,
            skip_roles=frozenset(cfg.pim.skip_roles),
            request_delay_seconds=cfg.pim.request_delay_seconds,
        )
        await pim.load_me()
        return _TenantContext(
            tenant_id=tenant_id,
            client=client,
            pim=pim,
            name_map=tenant_name_map,
        )
    except Exception as exc:
        await client.aclose()
        status = f"error: Authentication failed: {exc}"
        LOG.error("Authentication failed for tenant %s: %s", tenant_label, exc)
        return _error_result(tenant_id, "Tenant authentication", status, name_map=tenant_name_map)


async def _activate_remaining(ctx: _TenantContext, args: argparse.Namespace) -> None:
    """Phase 3 — activate all eligible Entra and ARM roles for one tenant.

    Results are appended to ctx.results; this function never raises.
    """
    tenant_id = ctx.tenant_id
    tenant_label = _tenant_label(tenant_id, ctx.name_map)
    pim = ctx.pim

    if not args.no_entra:
        entra_results: List[dict] = []
        try:
            entra_results = await pim.activate_entra_roles()
            ctx.results.extend(entra_results)
        except Exception as exc:
            status = f"error: Entra role processing failed: {exc}"
            LOG.error("Entra role processing failed for tenant %s: %s", tenant_label, exc)
            entra_results = [_error_result(
                tenant_id, "Entra ID eligible roles", status, name_map=ctx.name_map,
            )]
            ctx.results.append(entra_results[0])

    if not args.no_arm:
        try:
            ctx.results.extend(await pim.activate_arm_roles())
        except Exception as exc:
            status = f"error: Azure resource role processing failed: {exc}"
            LOG.error("Azure resource role processing failed for tenant %s: %s", tenant_label, exc)
            ctx.results.append(_error_result(
                tenant_id, "Azure resource eligible roles", status, name_map=ctx.name_map,
            ))


async def _cancel_remaining(ctx: _TenantContext, args: argparse.Namespace) -> None:
    """Cancel phase — deactivate all active JIT roles for one tenant.

    Drop-in replacement for _activate_remaining when --cancel is passed.
    Respects --no-entra and --no-arm, and --dry-run (lists without acting).
    Results are appended to ctx.results; this function never raises.
    """
    tenant_id    = ctx.tenant_id
    tenant_label = _tenant_label(tenant_id, ctx.name_map)
    LOG.info("=== Cancel: %s ===", _tenant_long_label(tenant_id, ctx.name_map))
    try:
        results = await ctx.pim.cancel_all_roles(
            cancel_entra=not args.no_entra,
            cancel_arm=not args.no_arm,
        )
        for r in results:
            r.setdefault("tenant", tenant_label)
        ctx.results.extend(results)
    except Exception as exc:
        LOG.error("Role cancellation failed for tenant %s: %s", tenant_label, exc)
        ctx.results.append(_error_result(
            tenant_id, "Role cancellation", f"error: {_safe_exc_str(exc)}",
            name_map=ctx.name_map,
        ))


async def _finalize_contexts(
    contexts: List["_TenantContext"],
    all_results: List[dict],
) -> None:
    """Tag results with their tenant label, collect them into all_results, close HTTP clients.

    Called identically by both the cancel and activation paths in main() so
    neither branch can accidentally omit the collect-and-close step.
    """
    for ctx in contexts:
        _tag_results(ctx.results, ctx.tenant_id, ctx.name_map)
        all_results.extend(ctx.results)
        try:
            await ctx.client.aclose()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _justification_gate(args: argparse.Namespace) -> Optional[int]:
    """Single entry check for BOTH the interactive CLI and the scheduled task (same ``main``).

    Strips the justification (so what is counted is what is sent) and returns exit code 2 after
    printing ONE standard line when it exceeds the shared maximum; None when acceptable.
    """
    from shared.pim_engine import justification_error, normalize_justification  # lazy: pim_engine loads this module
    args.justification = normalize_justification(args.justification)
    if getattr(args, "cancel", False) is True:
        return None  # cancelling is a safety action: a stored over-limit default must not block it (HEAD parity)
    msg = justification_error(args.justification)
    if msg:
        print(msg, file=sys.stderr)
        return 2
    return None


async def main() -> int:
    # BOOT-01 CLI parity: seed NON-SECRET Azure identity from plain app-packager.env first, so a
    # copied dist folder's PIM CLI has AZURE_CLIENT_ID/AZURE_TENANT_ID even when the password-mechanism
    # RO bundle can't auto-load unattended. Only-if-blank; a later vault/keyring value still wins.
    load_bootstrap_identity()
    await ensure_secrets_loaded()  # loads keyring → os.environ before argparse reads env defaults
    cfg = load_config()            # pure TOML I/O — safe before argparse and _configure_logging
    # fix-067: decay a stale request_delay_seconds bump (see _effective_request_delay)
    # in place, before it reaches any PIMActivator construction. This is the only
    # call site — every downstream read of cfg.pim.request_delay_seconds (the
    # per-tenant PIMActivator constructor call) already gets the decayed value.
    cfg.pim.request_delay_seconds = int(_effective_request_delay(cfg.pim))

    parser = argparse.ArgumentParser(
        description="Activate all eligible Azure PIM roles for the signed-in user.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Quick troubleshooting:\n"
            "  Auth issues      --verbose for full MSAL error codes; --device-code for headless\n"
            "  Entra 403        --no-entra skips directory roles; ARM roles still activate\n"
            "  SSL errors       --ca-bundle /path/to/ca.pem  or trust the proxy CA in the OS store\n"
            "  Custom timing    [pim] bootstrap_propagation_seconds in config.local.toml\n"
            "  Justification    PIM_JUSTIFICATION env var or [pim] default_justification in config.local.toml\n"
            "\n"
            "After each run, any errors in the results table are followed by a Diagnostics\n"
            "section with run-now workarounds and fix-later root-cause instructions.\n"
            "\n"
            "Zscaler: install 'truststore' (pip install truststore) for automatic OS\n"
            "certificate store integration, or pass --ca-bundle with the Zscaler CA."
        ),
    )

    # Azure identity
    parser.add_argument("--tenant-id", default=os.getenv("AZURE_TENANT_ID"),
                        metavar="GUID",
                        help="Azure AD tenant ID (or set AZURE_TENANT_ID).")
    parser.add_argument("--tenant-ids", action="append",
                        metavar="GUID[,GUID...]",
                        help=(
                            "Run against multiple Azure AD tenants in one command. "
                            "May be repeated or comma/semicolon/space separated; "
                            "overrides AZURE_TENANT_IDS, --tenant-id, "
                            "and AZURE_TENANT_ID."
                        ))
    parser.add_argument("--client-id",
                        metavar="GUID",
                        help=(
                            "Explicit app registration client ID. If omitted, explicit "
                            "--browser and --device-code flows use Azure Identity's "
                            "built-in public client ID."
                        ))
    parser.add_argument(
        "--justification",
        default=os.getenv("PIM_JUSTIFICATION") or cfg.pim.default_justification,
        help=(
            "Business justification recorded on every PIM request. "
            "Defaults to PIM_JUSTIFICATION env var, then [pim] default_justification "
            "in config.local.toml, then the built-in fallback string."
        ),
    )
    parser.add_argument("--dry-run", action="store_true",
                        help="List eligible roles without activating any.")
    parser.add_argument(
        "--cancel", action="store_true",
        help=(
            "Deactivate all active JIT role activations instead of activating new ones. "
            "Only self-activated (JIT) roles are affected — permanent admin assignments "
            "are left untouched. Combine with --dry-run to preview what would be cancelled. "
            "Respects --no-entra and --no-arm scope selectors."
        ),
    )

    # Auth flow
    auth_grp = parser.add_mutually_exclusive_group()
    auth_grp.add_argument("--device-code", action="store_true",
                          help=(
                              "Authenticate via device-code flow (headless / SSH). "
                              "Use when no browser is available. Default is interactive browser."
                          ))
    auth_grp.add_argument("--service-principal", action="store_true",
                          help=(
                              "PIM-02: true-headless client-credentials flow -- ZERO human "
                              "interaction, for scheduled PIM via Linux cron/systemd. "
                              "Requires a concrete tenant (--tenant-id/--tenant-ids or "
                              "AZURE_TENANT_ID(S)) and AZURE_PIM_RW_CLIENT_ID + "
                              "AZURE_PIM_RW_CLIENT_SECRET in the environment (provided by "
                              "systemd EnvironmentFile=/cron env, or a secret manager "
                              "-- NOT secrets-rw.7z, which requires an interactive "
                              "unlock_rw() prompt). Entra directory-role PIM self-activation "
                              "via a service principal's own eligibility is UNVERIFIED against "
                              "live Azure behaviour -- pass --no-entra unless you have "
                              "confirmed it works in your tenant."
                          ))
    parser.add_argument("--no-interactive", action="store_true",
                        help=(
                            "Fail fast on a silent-cache miss instead of falling back to "
                            "acquire_token_interactive (browser) or the device-code flow. "
                            "Required for any launcher with no attended session (Windows "
                            "Task Scheduler, systemd/cron) -- without this flag, a stale "
                            "MSAL cache causes the default/--device-code flows to block "
                            "indefinitely waiting for interactive input that can never "
                            "arrive. Incompatible with --device-code (also blocking); "
                            "not needed with --service-principal (never interactive)."
                        ))

    # SSL / Zscaler
    ssl_grp = parser.add_mutually_exclusive_group()
    ssl_grp.add_argument(
        "--ca-bundle", metavar="PATH",
        help=(
            "Path to a PEM CA bundle that includes the Zscaler root CA. "
            "Sets REQUESTS_CA_BUNDLE automatically so azure-identity also uses it."
        ),
    )
    ssl_grp.add_argument(
        "--no-verify-ssl", action="store_true",
        help=(
            "Disable SSL certificate verification entirely. "
            "INSECURE – use only in isolated test environments."
        ),
    )

    # Proxy
    parser.add_argument(
        "--proxy", metavar="URL",
        help=(
            "Explicit HTTPS proxy URL, e.g. http://proxy.corp:8080. "
            "If omitted, HTTPS_PROXY / HTTP_PROXY env vars are used automatically."
        ),
    )

    # Scope selectors
    parser.add_argument("--no-entra", action="store_true", default=None,
                        help=(
                            "Skip Entra ID (directory) role activation. "
                            "Note: Graph API is still called for user identity and "
                            "Global Reader bootstrap regardless of this flag -- "
                            "a valid Graph token is always required. "
                            "When absent, falls back to PIM_REQUEST_ENTRA env var "
                            "(default true; set to 0/false/no/off to disable)."
                        ))
    parser.add_argument("--no-arm", action="store_true", default=None,
                        help=(
                            "Skip Azure resource (ARM) role activation. "
                            "When absent, falls back to PIM_REQUEST_ARM env var "
                            "(default true; set to 0/false/no/off to disable). "
                            "Symmetric with --no-entra."
                        ))
    parser.add_argument("--strict-auth", action="store_true",
                        help=(
                            "Abort the entire run if any tenant fails Phase 1 "
                            "authentication. By default, failed tenants are skipped "
                            "and activation continues for the remaining tenants."
                        ))
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Enable DEBUG logging.")

    args = parser.parse_args()

    _rc = _justification_gate(args)
    if _rc is not None:
        return _rc

    if args.no_interactive and args.device_code:
        parser.error(
            "--no-interactive is incompatible with --device-code: device-code "
            "still blocks waiting for a human to visit a URL, which is exactly "
            "what --no-interactive exists to prevent in an unattended launcher. "
            "Use --service-principal for true zero-interaction auth instead."
        )

    # Resolve plane-toggle sentinel values (None = not passed by user).
    # PIM_REQUEST_* governs *activation* only — cancellation must always be able
    # to tear down access on both planes regardless of the activation toggle.
    # Therefore the env-var fallback is skipped in cancel mode; absent flags
    # remain False (cancel both planes) which is the safe default for cleanup.
    # Shared parse logic lives in shared.config._bool_env (same false-set:
    # "0", "false", "no", "off" -> disabled; anything else non-empty -> enabled).
    if not args.cancel:
        if args.no_entra is None:
            args.no_entra = not _bool_env("PIM_REQUEST_ENTRA", default=True)
        if args.no_arm is None:
            args.no_arm = not _bool_env("PIM_REQUEST_ARM", default=True)
    # In cancel mode, None -> False (cancel both planes); an explicitly-passed
    # --no-entra or --no-arm is still honoured for targeted deactivation.
    if args.no_entra is None:
        args.no_entra = False
    if args.no_arm is None:
        args.no_arm = False

    deferred_log = _configure_logging(args.verbose)

    if args.service_principal and not args.no_entra:
        LOG.warning(
            "--service-principal + Entra directory-role activation: whether "
            "selfActivate accepts an app-only token for a service principal's "
            "OWN Entra role eligibility is NOT verified against microsoft-docs "
            "or a live tenant (see PIM-02 grounding gap). Azure resource (ARM) "
            "role PIM eligibility for a service principal IS the documented, "
            "commonly-used case. If Entra activation fails or misbehaves here, "
            "re-run with --no-entra."
        )

    # Configure SSL before anything else so REQUESTS_CA_BUNDLE is set before
    # azure-identity credentials are constructed (they read it at import time
    # for some transports).
    try:
        verify = configure_ssl(
            ca_bundle=args.ca_bundle,
            no_verify=args.no_verify_ssl,
        )
    except FileNotFoundError as exc:
        LOG.error("%s", exc)
        if deferred_log:
            deferred_log.flush_deferred()
        return 1

    if args.proxy:
        cfg.proxy.https_proxy = args.proxy
        os.environ["HTTPS_PROXY"] = args.proxy
        LOG.info("HTTP proxy: %s", args.proxy)
    elif os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy"):
        proxy_val = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
        LOG.info("HTTP proxy (from env): %s", proxy_val)

    try:
        tenant_ids = _resolve_tenant_ids(args)
    except _ConfigError:
        if deferred_log:
            deferred_log.flush_deferred()
        return 1
    tenant_name_map = _load_tenant_name_map()
    if tenant_name_map:
        LOG.info(
            "Loaded %d tenant friendly-name mapping(s) from "
            "AZURE_TENANT_ID_MATCHER_N variables.",
            len(tenant_name_map),
        )
    if len(tenant_ids) > 1:
        LOG.info(
            "Running PIM workflow across %d tenant(s): %s",
            len(tenant_ids),
            ", ".join(_tenant_label(t, tenant_name_map) for t in tenant_ids),
        )

    # Single-sign-in optimisation for multi-tenant runs (both device-code and
    # interactive browser). Builds one MSAL PublicClientApplication with the
    # "common" authority, runs one sign-in prompt, then uses silent cross-tenant
    # token acquisition for each remaining tenant without a second prompt.
    #
    # Without this, Phase 1 fans out all tenants concurrently. For interactive
    # browser that means N simultaneous browser windows + localhost port races.
    # For device-code it means N sequential prompts, which are serialisable but
    # still worse than one shared prompt + silent acquisition.
    shared_credential: Optional[msal.PublicClientApplication] = None
    _shared_username: Optional[str] = None
    concrete_tenants: List[str] = [t for t in tenant_ids if t]
    if (
        len(concrete_tenants) > 1
        and len(concrete_tenants) == len(tenant_ids)
        and not args.service_principal
    ):
        # PIM-02: --service-principal never uses this shared PublicClientApplication
        # sign-in optimisation -- it is delegated-user (browser/device-code)
        # machinery. Per-tenant confidential-client credentials are built directly
        # in _build_credential() for every tenant via the normal Phase 1 fan-out.
        try:
            shared_app = _build_shared_msal_public_app(
                args, concrete_tenants, cfg, tenant_name_map,
            )
            loop = asyncio.get_running_loop()
            if args.device_code:
                _shared_username = await loop.run_in_executor(
                    None,
                    lambda: _run_msal_device_code_flow(
                        shared_app, PIMActivator.GRAPH_SCOPE, open_browser=False,
                    ),
                )
            else:
                # Interactive browser: run once to populate the MSAL cache so
                # Phase 1 concurrent tasks see a warm cache and skip the browser.
                _shared_username = await loop.run_in_executor(
                    None,
                    lambda: _run_msal_interactive_flow(
                        shared_app, PIMActivator.GRAPH_SCOPE,
                        no_interactive=getattr(args, "no_interactive", False),
                    ),
                )
            shared_credential = shared_app
            # Pre-fetch ARM token while the shared browser session is warm.
            # All per-tenant _MsalPublicTokenProvider instances share this same
            # PublicClientApplication, so a single cache-fill here lets every
            # tenant's activate_arm_roles call succeed silently in Phase 3.
            if not args.no_arm:
                try:
                    await loop.run_in_executor(
                        None,
                        lambda: _acquire_arm_token_once(
                            shared_app, _shared_username, args.device_code,
                            getattr(args, "no_interactive", False),
                        ),
                    )
                except Exception as _arm_exc:
                    LOG.warning("ARM token pre-fetch failed (non-fatal): %s", _arm_exc)
        except Exception as exc:
            LOG.warning(
                "Shared sign-in failed (%s); "
                "falling back to a separate prompt per tenant.", exc,
            )
            shared_credential = None

    all_results: List[dict] = []

    # Three-phase concurrent execution:
    #   Phase 1 — authenticate ALL tenants before any activation begins.
    #   Phase 2 — request Global Reader for ALL tenants, then a single
    #              global propagation sleep (avoids the activated/already-active
    #              race where one tenant sleeps and the other doesn't).
    #   Phase 3 — activate all eligible Entra and ARM roles concurrently.

    # ── Phase 1: Authenticate ──────────────────────────────────────────────
    LOG.info(
        "=== Phase 1: Authenticating %d tenant(s) ===",
        len(tenant_ids),
    )
    # When the shared sign-in failed and interactive browser mode is active,
    # serialise Phase 1 auth to prevent concurrent acquire_token_interactive
    # calls racing for the same http://localhost port. --service-principal has
    # no interactive flow at all (client-credentials), so there is no localhost
    # race to avoid -- concurrent per-tenant auth is safe and faster there.
    _serialise_phase1 = (
        shared_credential is None
        and not args.device_code
        and not args.service_principal
        and len(tenant_ids) > 1
    )
    if _serialise_phase1:
        LOG.warning(
            "Shared sign-in unavailable — serialising Phase 1 auth to avoid "
            "concurrent MSAL interactive flows racing for localhost (%d tenant(s)).",
            len(tenant_ids),
        )
        raw_auth: list = []
        for _tid in tenant_ids:
            raw_auth.append(await _auth_tenant(
                args, _tid, cfg, verify, None,
                tenant_name_map,
                preferred_username=_shared_username,
            ))
    else:
        raw_auth = await asyncio.gather(
            *[
                _auth_tenant(
                    args, tid, cfg, verify, shared_credential,
                    tenant_name_map,
                    preferred_username=_shared_username,
                )
                for tid in tenant_ids
            ],
            return_exceptions=True,
        )

    contexts: List[_TenantContext] = []
    _auth_failed_items: List[dict] = []
    for item in raw_auth:
        if isinstance(item, BaseException):
            LOG.error("Unexpected auth error: %s", item)
            err_dict = {"role": "unknown", "scope": "/", "status": f"error: {item}"}
            all_results.append(err_dict)
            _auth_failed_items.append(err_dict)
        elif isinstance(item, dict):
            all_results.append(item)
            _auth_failed_items.append(item)
        else:
            contexts.append(item)

    # ── Phase 1 summary ───────────────────────────────────────────────────
    # Always emit an explicit authenticated / failed breakdown so operators
    # know which tenants were cleared for activation BEFORE any roles are
    # requested.  Without this, auth failures are only visible in the final
    # results table, making it look like validation happened too late.
    _auth_ok_labels  = [_tenant_label(ctx.tenant_id, tenant_name_map) for ctx in contexts]
    _auth_fail_labels = [
        _table_value(item.get("tenant") or item.get("status") or "unknown")
        for item in _auth_failed_items
    ]
    if _auth_ok_labels and not _auth_fail_labels:
        LOG.info(
            "Phase 1 complete: all %d tenant(s) authenticated — %s.",
            len(_auth_ok_labels),
            ", ".join(_auth_ok_labels),
        )
    else:
        if _auth_ok_labels:
            LOG.info(
                "Phase 1 complete: %d/%d tenant(s) authenticated — proceeding: %s.",
                len(_auth_ok_labels),
                len(tenant_ids),
                ", ".join(_auth_ok_labels),
            )
        if _auth_fail_labels:
            LOG.error(
                "Phase 1: authentication FAILED for %d tenant(s) — these will "
                "be SKIPPED (use --strict-auth to abort on first failure): %s.",
                len(_auth_fail_labels),
                ", ".join(_auth_fail_labels),
            )

    if args.strict_auth and _auth_failed_items:
        LOG.error(
            "--strict-auth: aborting because %d tenant(s) failed Phase 1 "
            "authentication.  Fix the auth errors above and retry.",
            len(_auth_failed_items),
        )
        # Close any already-open clients before returning
        for ctx in contexts:
            try:
                await ctx.client.aclose()
            except Exception:
                pass
        if deferred_log:
            deferred_log.flush_deferred()
        return 1

    action_label = "cancel" if args.cancel else "activate"
    if not contexts:
        LOG.error("All tenant authentications failed — nothing to %s.", action_label)
    elif args.cancel:
        # ── Cancel path: skip Phase 2 (bootstrap not needed for deactivation) ─
        LOG.info(
            "=== Cancel: deactivating JIT roles for %d tenant(s) ===",
            len(contexts),
        )
        await asyncio.gather(
            *[_cancel_remaining(ctx, args) for ctx in contexts],
            return_exceptions=True,
        )
        await _finalize_contexts(contexts, all_results)
    else:
        # ── Phase 2: Bootstrap Global Reader ──────────────────────────────
        LOG.info(
            "=== Phase 2: Requesting Global Reader for %d tenant(s) ===",
            len(contexts),
        )
        bootstrap_raw = await asyncio.gather(
            *[
                ctx.pim._bootstrap_entra_role(
                    ctx.pim._bootstrap_role_def_id, "Global Reader",
                )
                for ctx in contexts
            ],
            return_exceptions=True,
        )

        any_newly_activated = False
        for ctx, result in zip(contexts, bootstrap_raw):
            if isinstance(result, BaseException):
                LOG.error("Bootstrap failed for tenant %s: %s", ctx.tenant_id, result)
                result = {
                    "role": "Global Reader",
                    "scope": "/",
                    "status": f"error: {result}",
                }
            if isinstance(result, dict) and result.get("status") in {"requested", "activated"}:
                any_newly_activated = True
            ctx.results.append(result)

        if any_newly_activated and not args.dry_run:
            LOG.info(
                "Waiting %ds for Global Reader to propagate across all tenants...",
                cfg.pim.bootstrap_propagation_seconds,
            )
            await asyncio.sleep(cfg.pim.bootstrap_propagation_seconds)

        # ── Phase 3: Activate remaining roles ─────────────────────────────
        LOG.info(
            "=== Phase 3: Activating eligible roles for %d tenant(s) ===",
            len(contexts),
        )
        await asyncio.gather(
            *[_activate_remaining(ctx, args) for ctx in contexts],
            return_exceptions=True,
        )

        await _finalize_contexts(contexts, all_results)

    # Flush buffered warnings before the table so progress output stays clean
    if deferred_log:
        deferred_log.flush_deferred()

    # Summary table — pretty, colored, parallel-execution friendly
    _enable_ansi_on_windows()
    _reconfigure_stdout_utf8()
    show_tenant = len(tenant_ids) > 1

    # Sort for stable output: tenant first, then role
    def _sort_key(r: dict):
        return (r.get("tenant", ""), r.get("role", ""))
    sorted_results = sorted(all_results, key=_sort_key)

    print()
    print(render_results_table(sorted_results, show_tenant=show_tenant))

    # Persist per-role results (fix-066): the WebUI's last-scheduled-run panel
    # and run-pim-scheduled.ps1's real --roles count both read this file — a
    # scheduled run has no attached console (Task Scheduler does not capture
    # stdout anywhere), so this table is otherwise lost the moment the process
    # exits. Never raises; a write failure here must not change the exit code.
    try:
        from shared.schedule import write_last_run_results
        write_last_run_results(sorted_results)
    except Exception as exc:  # noqa: BLE001
        LOG.debug("write_last_run_results failed (non-fatal): %s", exc)

    colors = _colors_enabled()
    n_errors    = sum(1 for r in all_results if (r.get("status") or "").lower().startswith("error"))
    # Entra 403 PermissionScopeNotGranted is an admin action, not a code defect — exit 0 when
    # it is the only failure class present (ARM roles activated = job done, Entra needs consent).
    n_fatal_errors = sum(
        1 for r in all_results
        if (r.get("status") or "").lower().startswith("error")
        and (r.get("error_code") or "").lower() != "permissionscopenotgranted"
    )
    n_cancelled = sum(1 for r in all_results if (r.get("status") or "").lower() == "cancelled")
    n_already   = sum(1 for r in all_results if (r.get("status") or "").lower() in ("already-active", "already-inactive"))
    n_dry       = sum(1 for r in all_results if "dry-run" in (r.get("status") or "").lower())
    # Footer counts bucket through _display_status so the summary can never
    # disagree with the per-row table (single canonical 3-state mapping).
    _disp_texts = [_display_status(r.get("status") or "")[0] for r in all_results]
    n_active    = sum(1 for d in _disp_texts if d == "active")
    n_requested = sum(1 for d in _disp_texts if d == "requested")

    print()
    if args.cancel:
        print(
            f"  Total: {len(all_results)}"
            f"  |  {_color('Cancelled', 'green', colors)}: {n_cancelled}"
            f"  |  {_color('Already inactive', 'green', colors)}: {n_already}"
            + (f"  |  {_color('Dry-run', 'cyan', colors)}: {n_dry}" if n_dry else "")
            + f"  |  {_color('Errors', 'red', colors)}: {n_errors}"
        )
    else:
        print(
            f"  Total: {len(all_results)}"
            f"  |  {_color('Active', 'green', colors)}: {n_active}"
            f"  |  {_color('Requested', 'yellow', colors)}: {n_requested}"
            + (f"  |  {_color('Dry-run', 'cyan', colors)}: {n_dry}" if n_dry else "")
            + f"  |  {_color('Errors', 'red', colors)}: {n_errors}"
        )

    if args.dry_run:
        verb = "cancellations" if args.cancel else "activations"
        print(f"\n  {_color(f'[DRY RUN – no {verb} were performed]', 'cyan', colors)}")

    _print_diagnostics(all_results, colors)

    return 0 if n_fatal_errors == 0 else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
