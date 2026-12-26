"""api/pim.py -- PIM activation routes (Entra ID + Azure ARM).

Thin HTTP adapter over the shared PIM engine (`shared.pim_engine.WebPIMActivator`),
which reuses the battle-tested enumeration/activation logic from
`utilities/azure-pim-requestor.py`. No PIM logic is reimplemented here.

Auth model: the web app owns an interactive sign-in (`POST /auth/login`) that
opens the system browser and populates the shared MSAL DPAPI token cache for both
the Graph and ARM audiences. All other routes use silent acquisition and return a
structured 401 (never a 500) when no usable cached account exists.

Activation safety: STAGE -> PAUSE -> SUBMIT. A request without `confirm: true`
runs as a dry-run and returns the payload that *would* be sent; the live POST/PUT
only happens with `confirm: true`. Nothing activates at launch.

Security: response bodies never contain access tokens or raw credentials.
"""
from __future__ import annotations

import asyncio
import copy
import functools
import json
import logging
import os
import re
import subprocess
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional, Sequence, cast

from fastapi import APIRouter, BackgroundTasks, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from shared import probe_gate
from shared import token_claims
from shared.auth import AuthError, get_public_app, has_cached_account, record_forge_user
from shared.errors import visible_exception
from shared.log_redact import redact_text
from shared.platform.user_probes import sign_in_tenant
from shared.config import AppConfig, load as load_config
from shared.config import load_pim_settings, save_pim_settings, write_pim_schedule
from shared.config import effective_schedule_times
from shared.config import TENANT_NAME_UNSET, tenant_display_name
from shared.http import make_client
from shared.pim_engine import WebPIMActivator
from shared.probe_gate import GATE
from shared.pim_engine import (
    ARM_LEAD, _carries_sts_detail, _cold_cache_ui_status, clear_ring_issue, clear_ring_issues, log_pim_failure, log_pim_recovered,
    MAX_JUSTIFICATION_CHARS, justification_error, normalize_justification, public_arm_note, scrub_note,
)
from shared.pim_engine import _MsalPublicTokenProvider  # re-exported engine class
from shared.schedule import is_stale, read_heartbeat, read_last_run_results
from shared.troubleshooter import (
    ErrorClass, classify_msal_result, extract_aadsts_code, msal_log_extra,
    taxonomy_label, translate_error, ui_status_for,
)

LOG = logging.getLogger(__name__)
router = APIRouter()

# Load non-secret config once; per-request file I/O avoided.
_CFG: AppConfig = load_config()

# ---------------------------------------------------------------------------
# Per-process TTL cache for /eligible enumeration.
# Key: "<username>:<tenant_id>:<plane_token>"
#      plane_token: "all" (both planes), "entra" (Entra-only), "arm" (ARM-only).
#      Single-tenant env reduces to "<user>:organizations:<plane_token>".
# Value: (cached_at: timezone-aware UTC, roles: list[dict], arm_error, arm_incomplete,
#         tenant_notes: list[dict] -- per-tenant enumeration failures, e.g. one-tenant auth
#         drop; MUST be carried through every cache hit so a stale/cached response
#         never silently loses the warning a live enumeration would have shown)
# TTL from env PIM_ELIGIBLE_CACHE_TTL (default 900 s).
# ---------------------------------------------------------------------------
_ELIGIBLE_CACHE: dict[
    str, tuple[datetime, list[dict], Optional[str], Optional[str], list[dict]]
] = {}

# ---------------------------------------------------------------------------
# Disk-backed eligible-role cache.
#
# Persists the last-known eligible role set to disk so roles appear immediately
# on app open (before the live ~2-3 min enumeration completes). The disk cache
# is served with stale=True and triggers a background re-enumeration; once that
# finishes the in-memory cache and disk file are both updated.
#
# File: ~/.secops-forge/pim-eligible-cache.json
# Format: {"version":1, "entries": {"<cache_key>": {"cached_at":…, "roles":[…], …}}}
# ---------------------------------------------------------------------------
_DISK_CACHE_PATH = (
    Path(os.environ.get("USERPROFILE", str(Path.home()))) / ".secops-forge" / "pim-eligible-cache.json"
)
# The disk mirror is read-modify-written from worker threads (asyncio.to_thread keeps a stalled host disk off the
# event loop), so every access to the file holds this lock: two writers would otherwise lose an entry and fight over
# the one shared ``.tmp`` path.
_DISK_CACHE_LOCK = threading.Lock()


def _disk_locked(fn):
    """Run ``fn`` holding ``_DISK_CACHE_LOCK`` (the three cache-file functions below)."""
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        with _DISK_CACHE_LOCK:
            return fn(*args, **kwargs)
    return wrapper


# Keys for which a background re-enumeration is currently running.
_REFRESH_IN_PROGRESS: set[str] = set()

# 10-06's pim-tenant cache-reset scope: keys tombstoned by an explicit reset so
# a background refresh already in flight for that key (started before the
# reset, finishing after it) does NOT silently re-populate the just-cleared
# entry a moment later (T-10-06-06). One-shot: _refresh_eligible_bg() consumes
# (discards) its own key's tombstone the first time it observes it, so a
# LEGITIMATE later refresh for the same key (after the reset) proceeds
# normally.
_RESET_TOMBSTONES: set[str] = set()

# ---------------------------------------------------------------------------
# gap-035: async SUBMIT activation jobs.
#
# roleAssignmentScheduleRequests writes are non-idempotent and MUST stay
# sequential (see `_activate_set()`) — several seconds per write, so minutes for a
# large role set. That exceeds the client's request timeout even
# though every write succeeds, so a live SUBMIT (`confirm=true`) is dispatched
# as a background job instead of running on the request path: POST /activate
# returns 202 + job_id immediately, and the client polls
# GET /activate/status/{job_id} for done/total progress and the final results.
#
# In-memory only (process-local, like _ELIGIBLE_CACHE) — a job does not need
# to survive a server restart; the UI simply loses its poll target, same as
# any other in-flight request across a restart.
#
# Job record shape: {job_id, status: running|complete|error, total, done,
# results, dry_run, error, started_at (UTC ISO-8601)}.
# ---------------------------------------------------------------------------
_ACTIVATE_JOBS: dict[str, dict[str, Any]] = {}
_ACTIVATE_JOBS_LOCK = asyncio.Lock()


_GUID_NAME = re.compile(r"^\s*[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\s*$", re.I)


def _drop_id_names(rows: list) -> list:
    """Old cache rows carry ``tenant_name == tenant_id``: blank a GUID-shaped name so the page shows "name not set"."""
    return [{**r, "tenant_name": ""} if isinstance(r, dict) and isinstance(r.get("tenant_name"), str)
            and _GUID_NAME.match(r["tenant_name"]) else r for r in rows]


@_disk_locked
def _load_disk_cache(
    cache_key: str,
) -> Optional[tuple[datetime, list[dict], Optional[str], Optional[str], list[dict]]]:
    """Load a cached entry from disk. Returns (cached_at, roles, arm_error, arm_incomplete,
    tenant_notes) or None. ``tenant_notes`` defaults to ``[]`` for entries written before
    this field existed (old on-disk format) -- never crash on a pre-upgrade cache file.

    Blocking disk I/O: async callers run it with ``asyncio.to_thread``."""
    if not _DISK_CACHE_PATH.exists():
        return None
    try:
        raw = json.loads(_DISK_CACHE_PATH.read_text(encoding="utf-8"))
        entry = (raw.get("entries") or {}).get(cache_key)
        if not entry:
            return None
        cached_at_str = entry.get("cached_at", "")
        if not cached_at_str:
            return None
        cached_at = datetime.fromisoformat(cached_at_str)
        if cached_at.tzinfo is None:
            cached_at = cached_at.replace(tzinfo=timezone.utc)
        # An entry written before the cause was dropped may still carry "(cause: ...)": scrub on load.
        notes = [{**n, "note": public_arm_note(n.get("note"))} if isinstance(n, dict) else n
                 for n in _drop_id_names(entry.get("tenant_notes", []))]
        return (
            cached_at,
            _drop_id_names(list(entry.get("roles", []))),
            public_arm_note(entry.get("arm_error")),
            entry.get("arm_incomplete"),
            notes,
        )
    except Exception as exc:  # noqa: BLE001 - disk cache is never authoritative; fail soft
        # The key is "<user>:<every tenant id>:<planes>" and the ring admits every WARNING: log the type only.
        LOG.warning("Disk cache read failed: %s", type(exc).__name__)
        LOG.debug("Disk cache read failed for key %r: %s", cache_key, exc)
        return None


@_disk_locked
def _save_disk_cache(
    cache_key: str,
    roles: list[dict],
    arm_error: Optional[str],
    arm_incomplete: Optional[str],
    tenant_notes: Optional[list[dict]] = None,
) -> None:
    """Atomically persist a cache entry to disk. Silently ignores all errors.

    Blocking disk I/O: async callers run it with ``asyncio.to_thread``."""
    try:
        _DISK_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        existing: dict = {}
        if _DISK_CACHE_PATH.exists():
            try:
                existing = json.loads(_DISK_CACHE_PATH.read_text(encoding="utf-8"))
            except Exception as exc:  # noqa: BLE001 - fall back to a fresh cache file
                LOG.warning(
                    "Existing disk cache at %s is unreadable/corrupt, overwriting: %s: %s",
                    _DISK_CACHE_PATH, type(exc).__name__, exc,
                )
        entries: dict = existing.get("entries") or {}
        entries[cache_key] = {
            "cached_at": datetime.now(timezone.utc).isoformat(),
            "roles": roles,
            "arm_error": arm_error,
            "arm_incomplete": arm_incomplete,
            "tenant_notes": tenant_notes or [],
        }
        data = {"version": 1, "entries": entries}
        tmp = _DISK_CACHE_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.replace(tmp, _DISK_CACHE_PATH)
        LOG.debug("Disk cache updated for key %r (%d role(s))", cache_key, len(roles))
    except Exception as exc:  # noqa: BLE001 - non-fatal
        LOG.warning("Disk cache write failed: %s", type(exc).__name__)   # the key holds the user and tenant ids: debug only
        LOG.debug("Disk cache write failed for key %r: %s", cache_key, exc)


@_disk_locked
def _remove_disk_cache_entries(cache_keys: "set[str]") -> None:
    """Atomically remove ``cache_keys`` from the on-disk eligible-role cache
    mirror. Mirrors ``_save_disk_cache()``'s read/tmp-write/``os.replace``
    pattern (10-06's pim-tenant reset scope: the disk mirror must be cleared
    alongside the in-memory dict, or the reset is undone on the next process
    start). Silently ignores all errors -- the disk cache is never
    authoritative."""
    if not cache_keys or not _DISK_CACHE_PATH.exists():
        return
    try:
        existing = json.loads(_DISK_CACHE_PATH.read_text(encoding="utf-8"))
        entries: dict = existing.get("entries") or {}
        changed = False
        for key in cache_keys:
            if entries.pop(key, None) is not None:
                changed = True
        if not changed:
            return
        data = {"version": existing.get("version", 1), "entries": entries}
        tmp = _DISK_CACHE_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.replace(tmp, _DISK_CACHE_PATH)
    except Exception as exc:  # noqa: BLE001 - disk cache is never authoritative
        LOG.warning(
            "Disk cache entry removal failed for %d key(s): %s: %s",
            len(cache_keys), type(exc).__name__, exc,
        )


def _clear_eligible_cache_memory(cache_keys: "set[str]") -> None:
    """10-06's pim-tenant cache-reset scope: remove ``cache_keys`` from the
    in-memory cache, the disk mirror, AND tombstone them so an in-flight
    background refresh (``_refresh_eligible_bg``, T-10-06-06) cannot silently
    re-populate a just-cleared key moments later -- a reset undone two seconds
    later would drive the operator right back to manual file deletion, which
    is exactly the workflow this endpoint exists to replace. The single
    narrow addition to this module that 10-06's cache-reset router needs
    (rather than reaching into the storage layout from the router itself).

    This is the in-memory half (no I/O): the disk mirror is removed by
    :func:`clear_eligible_cache_entries` / :func:`aclear_eligible_cache_entries`.
    """
    for key in cache_keys:
        _ELIGIBLE_CACHE.pop(key, None)
        _REFRESH_IN_PROGRESS.discard(key)
        _RESET_TOMBSTONES.add(key)
        GATE.invalidate(f"pim:enum:{key}")
    GATE.invalidate("pim:active")
    GATE.invalidate("pim:session:")  # a tenant reset re-reads the tenant set too


def clear_eligible_cache_entries(cache_keys: "set[str]") -> None:
    """Blocking form of :func:`aclear_eligible_cache_entries` (memory, tombstones AND the disk mirror)."""
    _clear_eligible_cache_memory(cache_keys)
    _remove_disk_cache_entries(cache_keys)


async def aclear_eligible_cache_entries(cache_keys: "set[str]") -> None:
    """:func:`clear_eligible_cache_entries` for async callers: memory and tombstones at once on the loop, the disk
    mirror in a worker thread so a stalled host disk never freezes the event loop."""
    _clear_eligible_cache_memory(cache_keys)
    await asyncio.to_thread(_remove_disk_cache_entries, cache_keys)


async def _gated_enumerate(
    cache_key: str, app, username: Optional[str], tenant_ids: list[str],
    name_map: dict[str, str], plane_tuple: tuple[str, ...], *, force: bool = False,
) -> tuple[tuple, bool]:
    """Enumerate eligible roles under ``GATE`` key ``pim:enum:<cache_key>`` (shared by ``/eligible``
    and the background refresh).

    Returns ``((roles, arm_error, arm_incomplete, tenant_notes), ran)``: a deep copy of the memoised
    value (so a request that decorates its roles never edits the memo) and whether THIS call ran the
    enumeration. An ``arm_error`` result counts as a failure (15/30/60 min backoff) and is replayed
    from memory only. The probe owns its client: the shared run outlives a cancelled leader.
    """
    ran = False

    async def _probe() -> tuple:
        nonlocal ran
        ran = True
        async with make_client(_CFG, timeout=_PIM_HTTP_TIMEOUT_S) as pclient:
            return await _enumerate_tenants(pclient, app, username, tenant_ids, name_map,
                                            defer_max_hours=True, planes=plane_tuple)

    raw = await GATE.call(f"pim:enum:{cache_key}", _probe, force=force, issue=_SESSION_ISSUE,
                          fail_if=lambda r: r[1] is not None)
    return copy.deepcopy(raw), ran


async def _refresh_eligible_bg(cache_key: str, plane_tuple: tuple[str, ...]) -> None:
    """Background task: re-enumerate eligible roles and update memory + disk cache.

    Called when a stale disk entry is served immediately; runs concurrently with
    the response delivery so the caller gets last-known roles instantly while the
    live data catches up in the background.
    """
    try:
        async with make_client(_CFG, timeout=_PIM_HTTP_TIMEOUT_S) as client:
            try:
                app, username, _base, tenant_ids, name_map, *_ = await _resolve_session(client)
            except (_AuthRequired, AuthError) as exc:
                _invalidate_auth_memos()
                LOG.info("Background PIM refresh: session unavailable (%s), skipping", exc)
                return
        (roles, arm_error, arm_incomplete, tenant_notes), ran = await _gated_enumerate(
            cache_key, app, username, tenant_ids, name_map, plane_tuple)
        # T-10-06-06: a reset (clear_eligible_cache_entries) that landed WHILE
        # this refresh was in flight tombstones cache_key -- honor it instead
        # of silently re-populating the entry the operator just cleared. The
        # tombstone is one-shot: consuming it here lets a LATER, legitimate
        # refresh for the same key proceed normally.
        if cache_key in _RESET_TOMBSTONES:
            _RESET_TOMBSTONES.discard(cache_key)
            LOG.info(
                "Background PIM cache refresh for key %r skipped -- key was "
                "reset while the refresh was in flight.", cache_key,
            )
            return
        if not ran:  # the memo or a concurrent run already served this key: do not bump its timestamp
            return
        if arm_error is None:
            # Only a healthy result enters the role cache (the gate holds and replays a failure):
            # an arm_error entry re-inserted after a sign-in/reset would be served for the whole TTL.
            _ELIGIBLE_CACHE[cache_key] = (datetime.now(timezone.utc), roles, arm_error, arm_incomplete,
                                          tenant_notes)
            await asyncio.to_thread(_save_disk_cache, cache_key, roles, arm_error, arm_incomplete, tenant_notes)
            LOG.info(
                "Background PIM cache refresh complete: %d role(s) for key %r",
                len(roles), cache_key,
            )
            log_pim_recovered("Background PIM cache refresh: ARM unavailable", issue="bg-refresh-arm")
            log_pim_recovered("Background PIM cache refresh", issue="bg-refresh")
        else:
            log_pim_failure("Background PIM cache refresh: ARM unavailable", arm_error, issue="bg-refresh-arm")
    except Exception as exc:  # noqa: BLE001 - background task must never crash the server
        log_pim_failure("Background PIM cache refresh", exc, issue="bg-refresh")
        LOG.debug("Background PIM cache refresh failed for key %r", cache_key)   # the key holds ids: never WARNING+
    finally:
        _REFRESH_IN_PROGRESS.discard(cache_key)

_GRAPH_DEFAULT = "https://graph.microsoft.com/.default"
_ARM_DEFAULT = "https://management.azure.com/.default"
# ARM interactive-consent scope. The double-slash //user_impersonation form is the
# proven-working scope used by utilities/azure-pim-requestor.py: it forces the issued
# token's aud claim to match the ARM API spec (management.azure.com/) so Azure resource
# PIM enumeration/activation succeeds. .default is used for the silent (cache-hit) path.
_ARM_CONSENT_SCOPE = "https://management.azure.com//user_impersonation"
# Delegated scopes requested at interactive sign-in. The AZURE_CLIENT_ID app must have
# admin consent for exactly these. RoleManagement.Read.Directory is
# the documented (higher-privilege) read permission accepted for BOTH
# roleEligibilityScheduleInstances and roleAssignmentScheduleInstances; asking for a
# scope the app has no consent for (for example the granular
# RoleEligibilitySchedule.Read.Directory) fails with AADSTS65004.
# RoleAssignmentSchedule.ReadWrite.Directory is the selfActivate/selfDeactivate floor.
# Do NOT add
# RoleEligibilitySchedule.ReadWrite / RoleManagement.ReadWrite — both authorize
# managing OTHER users' eligibility, need an admin grant, and make consent likely to be declined. ARM resource roles need no Graph permission (see _ARM_CONSENT_SCOPE).
# Refs: MS Learn list-roleEligibilityScheduleInstances / list-roleAssignmentScheduleInstances
# permission tables; ADR 2026-06-16-pim-least-privilege-scopes.md.
_GRAPH_PIM_SCOPES = [
    "https://graph.microsoft.com/RoleManagement.Read.Directory",
    "https://graph.microsoft.com/RoleAssignmentSchedule.ReadWrite.Directory",
]

# PIM operations enumerate roles across multiple tenants and can take 2–3 min.
# The global read_timeout_seconds (30 s) is too tight — override for all PIM routes.
_PIM_HTTP_TIMEOUT_S: float = float(os.environ.get("PIM_HTTP_TIMEOUT_SECONDS", "180"))

# 2026-10-13: shared.auth's MSAL apps have no HTTP-layer timeout wired into their
# internal `requests.Session` (get_public_app()/get_confidential_app() docstrings --
# CA-trust/proxy inherit automatically, but no timeout does). A single unreachable or
# slow-authority tenant's `acquire_token_silent()` can therefore hang indefinitely.
# auth_status() is a status CHIP endpoint (fix-029: "a status endpoint must never
# crash the chip") -- it must degrade a stuck tenant to an unhealthy entry, never let
# it block every OTHER tenant's (including the home tenant's) health from ever being
# reported. Bounds each per-tenant probe independently; they already run concurrently
# via asyncio.gather, so this caps total added latency at one timeout, not N of them.
_TENANT_STATUS_PROBE_TIMEOUT_S: float = float(
    os.environ.get("PIM_TENANT_STATUS_PROBE_TIMEOUT_SECONDS", "12")
)


# ---------------------------------------------------------------------------
# Auth plumbing
# ---------------------------------------------------------------------------

class _AuthRequired(Exception):
    pass


def _tenant() -> str:
    return sign_in_tenant(os.environ)   # the one shared default ("organizations"; whitespace-only counts as unset)


def _env_tenant_ids() -> list[str]:
    """Tenant GUIDs from AZURE_TENANT_IDS (comma-separated), trimmed, deduped-in-order."""
    raw = os.environ.get("AZURE_TENANT_IDS", "")
    seen: set[str] = set()
    out: list[str] = []
    for part in raw.split(","):
        tid = part.strip()
        if tid and tid.lower() not in seen:
            seen.add(tid.lower())
            out.append(tid)
    return out


def _client_id() -> str:
    return os.environ.get("AZURE_CLIENT_ID", "")


_SESSION_ISSUE = "pim-arm-signin-unavailable"
_APP_MEMO: dict = {}  # (tenant, client_id, token epoch) -> MSAL app; cleared by reset_pim_probe_state()


def _invalidate_auth_memos() -> None:
    """Forget the remembered auth/session probes so a 401 resync never reads a memoised "authenticated"."""
    GATE.invalidate("pim:auth:")
    GATE.invalidate("pim:session:")
    _AUTH_LAST.clear()


def reset_pim_probe_state() -> None:
    """Sign-in, sign-out and /api/auth/reset (msal): the old failure no longer describes the session.

    Drops every ``pim:`` memo and the MSAL apps, and clears the ARM issue UNCONDITIONALLY (non-gate
    emitters never clear it on their own), so the next failure logs one fresh line.
    """
    GATE.invalidate("pim:")
    _AUTH_LAST.clear()
    _APP_MEMO.clear()
    try:
        probe_gate._ring().clear_issue(_SESSION_ISSUE)
    except Exception as exc:  # noqa: BLE001 - a ring fault must not fail a sign-in
        LOG.debug("reset_pim_probe_state: could not clear %s: %s", _SESSION_ISSUE, type(exc).__name__)


def _auth_error(message: str, *, state: str = "unauthenticated") -> HTTPException:
    _invalidate_auth_memos()
    return HTTPException(
        status_code=401,
        detail={
            "message": message,
            "auth_state": state,
            "action": "Click 'Sign in' to authenticate with Microsoft Entra.",
        },
    )


def _memo_app(tenant_id: str):
    """One MSAL app per (tenant, client id, token epoch): constructing one may fetch authority metadata.

    The epoch (``token_claims.epoch()``, bumped by every lock/unlock) is part of the key so an app
    built before a lock is never reused: ``get_public_app`` stamps it for claim observation.
    """
    key = (tenant_id, _client_id(), token_claims.epoch())
    app = _APP_MEMO.get(key)
    if app is None:
        app = _APP_MEMO.setdefault(key, get_public_app(tenant_id, _client_id(), _CFG))
    return app


def _build_app():
    return _memo_app(_tenant())


def _is_home_tenant(tenant_id: Optional[str]) -> bool:
    """True when ``tenant_id`` resolves to the home/single-tenant authority.

    The home app (``_build_app`` -> authority ``_tenant()``) covers None (default
    single-tenant), the ``"organizations"`` alias, and an explicit home GUID. Any
    OTHER real GUID needs its OWN per-tenant app: passing ``authority=`` to
    ``acquire_token_silent`` is silently ignored by MSAL Python, so reusing the
    home app for a cross-tenant request returns HOME-tenant data. Building a
    per-tenant app (authority = target tenant) is the only mechanism that switches
    tenants off the one shared cached account.
    """
    if not tenant_id or tenant_id == "organizations":
        return True
    return tenant_id == _tenant()


def _build_tenant_app(tenant_id: str):
    """PublicClientApplication whose authority IS ``tenant_id`` (shared cache)."""
    return _memo_app(tenant_id)


async def _activator(
    client,
    *,
    justification: str = "",
    dry_run: bool = False,
    tenant_id: Optional[str] = None,
    app=None,
    username: Optional[str] = None,
    me: Optional[dict] = None,
) -> WebPIMActivator:
    """Build a WebPIMActivator backed by the cached MSAL account.

    Single-tenant default (``tenant_id=None``, ``app=None``) preserves the
    original behaviour: the home app's authority is used. For multi-tenant
    enumeration pass the home ``app`` plus a target ``tenant_id`` and the
    signed-in ``username`` — for a REAL non-home GUID this builds a PER-TENANT
    app (``get_public_app(tenant_id, ...)``, authority = target tenant, shared
    cache) and binds the provider to it. This is the only mechanism that actually
    switches tenants: MSAL Python silently IGNORES the ``authority`` kwarg on
    ``acquire_token_silent``, so the previous home-app-plus-authority approach
    re-enumerated the HOME tenant for every tenant.

    ``me`` (the memoised ``/me`` dict) skips ``load_me()``: no network call.

    Raises _AuthRequired when no usable cached account exists.
    """
    loop = asyncio.get_running_loop()
    if app is None:
        app = await loop.run_in_executor(None, _build_app)
    # Cross-tenant request → bind to a per-tenant app (home app cannot switch
    # tenants; the authority kwarg on acquire_token_silent is ignored by MSAL).
    if not _is_home_tenant(tenant_id):
        app = await loop.run_in_executor(None, _build_tenant_app, cast(str, tenant_id))
    accounts = app.get_accounts()
    if not accounts:
        raise _AuthRequired("No cached account -- sign in first.")
    provider = _MsalPublicTokenProvider(app, tenant_id, username)
    act = WebPIMActivator(
        credential=provider,
        justification=justification or "PIM activation via SECOPS FORGE",
        client=client,
        dry_run=dry_run,
        tenant_id=tenant_id,
    )
    if me is not None:
        act.me = me
        return act
    try:
        await act.load_me()  # validates the token; sets act.me
    except AuthError as exc:
        raise _AuthRequired(str(exc)) from exc
    return act


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------

def _last_known_tenant_set() -> list[str]:
    """Cheap, no-network approximation of the last-known discovered tenant set.

    ``/auth/status`` is polled (see its docstring), so it must never perform its
    own tenant discovery (the ARM ``/tenants`` call backing ``_discover_tenants()``
    is exactly the kind of expensive-on-every-poll operation this must avoid).
    Prefers ``AZURE_TENANT_IDS`` env (unioned with the home tenant) when set --
    zero network, authoritative operator configuration. Falls back to the tenant
    set embedded in the freshest ``_ELIGIBLE_CACHE`` key (the
    ``_cache_key_tenant_set()`` helper) when env is unset -- the last tenant set
    an actual live enumeration discovered. Falls back further to just the home
    tenant when neither source has anything (identical to the pre-gap-072
    single-tenant behaviour).
    """
    env_ids = _env_tenant_ids()
    home = _tenant()
    if env_ids:
        out = list(env_ids)
        if _looks_like_guid(home) and home.lower() not in {t.lower() for t in out}:
            out.append(home)
        return out
    candidates = [
        (entry[0], _cache_key_tenant_set(key)) for key, entry in _ELIGIBLE_CACHE.items()
    ]
    candidates = [(ts, s) for ts, s in candidates if s]
    if candidates:
        _, freshest_set = max(candidates, key=lambda c: c[0])
        return sorted(freshest_set)
    return [home] if home else []


def _tenant_issue_id(tid: Optional[str]) -> str:
    return f"auth-status-tenant-{(tid or '').lower()}"


def _tenant_phrase_for(tid: str, name_map: Optional[dict] = None) -> str:
    name = _named(tid, name_map)
    return f"tenant {name}" if name else "one tenant"


def _probe_issue(tid: Optional[str]) -> str:
    """Ring-issue key (not shown) of one tenant's status probe, so N tenants stay N separate lines."""
    return f"auth-status-probe-{(tid or '').lower()}"


def _named(tid: str, name_map: Optional[dict] = None) -> Optional[str]:
    """The tenant's friendly name (discovered, else configured), or None. Never the id."""
    return tenant_display_name(tid, name_map or {}) or tenant_display_name(tid)


def _tname(tid: str, name_map: Optional[dict] = None) -> str:
    """The name shown for a tenant: its friendly name, else the fixed neutral label. Never the id."""
    return _named(tid, name_map) or TENANT_NAME_UNSET


def _tenant_issue_extra(extra: dict, tid: Optional[str]) -> dict:
    """One Activity-Log issue per tenant: shown once, one reminder ~15 min later (not every 90 s)."""
    extra.pop("ui_concept", None)  # ui_issue takes the issue path; both would be ambiguous
    return {**extra, "ui_issue": _tenant_issue_id(tid), "ui_dedup_s": 900.0}


def _auth_key(tid: Optional[str]) -> str:
    """Gate key of one tenant's silent acquisition; ``None`` is the home tenant."""
    return f"pim:auth:{_tenant()}:{_client_id()}:{tid or 'home'}"


# Last DEFINITIVE answer per gate key: what a transient outcome keeps reporting. Dropped with the memos.
_AUTH_LAST: dict = {}
probe_gate.RESET_HOOKS.append(_AUTH_LAST.clear)
# A recognised MSAL error class (stale/consent/config/tenant ...) is definitive; an UNCLASSIFIED error is transient.


def _silent_view(result: Any) -> Optional[dict]:
    """What the memo keeps of an MSAL result: never the token itself, only the verdict and error."""
    if not isinstance(result, dict):
        return None
    if "access_token" in result:
        return {"access_token": "present"}
    return {k: result[k] for k in ("error", "error_description") if k in result}


def _is_transient(view: Optional[dict]) -> bool:
    """An error result no recognised class explains (network, 5xx, throttling ...)."""
    return bool(view and "error" in view and classify_msal_result(view) is ErrorClass.UNCLASSIFIED)


_SILENT_ISSUE = "auth-status-silent"


def _log_silent_failure(key: str, cause: str) -> None:
    """One line per REAL failed acquisition (called from inside the probe, never on a replay)."""
    log_pim_failure("auth_status silent acquisition", f"{cause}. Fix: check the network, then retry or sign in again",
                    issue=_SILENT_ISSUE)


async def _gated_silent(key: str, app: Any, account: Any, *, fresh: bool = False,
                        tid: Optional[str] = None) -> Optional[dict]:
    """The one silent acquisition of ``key``, at most once per interval (``fresh`` forces a run).

    The gate runs on the event loop; only the blocking MSAL call takes a pool thread (one per call,
    never waiting on another). A transient outcome (exception or non-definitive error) counts as a
    gate failure (15/30/60 min backoff, ``fresh`` still bypasses) and is logged once, here.
    """
    async def _probe() -> Optional[dict]:
        try:
            raw = await asyncio.to_thread(app.acquire_token_silent_with_error, [_GRAPH_DEFAULT], account=account)
        except Exception as exc:  # noqa: BLE001 - recorded by the gate as a failure, shown as "unknown"
            _log_silent_failure(key, visible_exception(exc).rstrip(" ."))
            raise
        view = _silent_view(raw)
        if _is_transient(view):
            _log_silent_failure(key, f"{view.get('error')}: {view.get('error_description', '')}".rstrip(": "))
        else:  # a REAL, definitive answer (never a replay: the gate does not run this on one)
            log_pim_recovered(issue=_SILENT_ISSUE)
            if tid and view and "access_token" in view:  # only this tenant's own sign-in recovers its issue
                clear_ring_issue(_tenant_issue_id(tid))
        return view

    return await GATE.call(key, _probe, force=fresh, issue=_SESSION_ISSUE, fail_if=_is_transient)


async def _silent_state(key: str, app: Any, account: Any, *, fresh: bool, tid: Optional[str] = None) -> tuple:
    """``(state, authenticated, view)``; state is authenticated | unauthenticated | unknown.

    unknown (exception, timeout, transient error) keeps the last definitive ``authenticated`` value
    (False when there is none) so a blip never flips a signed-in chip to "signed out".
    """
    try:
        view = await asyncio.wait_for(_gated_silent(key, app, account, fresh=fresh, tid=tid),
                                      timeout=_TENANT_STATUS_PROBE_TIMEOUT_S)
    except asyncio.TimeoutError:
        LOG.warning("auth_status: silent token acquisition timed out after %.0fs "
                    "(network/authority unreachable) -- reporting unknown instead of hanging",
                    _TENANT_STATUS_PROBE_TIMEOUT_S)
        return "unknown", _AUTH_LAST.get(key, False), None
    except Exception:  # noqa: BLE001 - already logged inside the probe
        return "unknown", _AUTH_LAST.get(key, False), None
    if _is_transient(view):
        return "unknown", _AUTH_LAST.get(key, False), view
    ok = bool(view and "access_token" in view)
    _AUTH_LAST[key] = ok
    return ("authenticated" if ok else "unauthenticated"), ok, view


def _tenant_prep(tid: str) -> tuple:
    """Blocking, local only: the tenant's MSAL app and its cached accounts."""
    app = _build_tenant_app(tid)
    return app, app.get_accounts()


def _tenant_entry(tid: str, name_map: dict[str, str], *, accounts: bool = True, state: str = "unauthenticated",
                  authenticated: bool = False, view: Optional[dict] = None, failed: bool = False) -> dict:
    """One tenant's ``/auth/status`` entry from the gathered facts (pure; logs the tenant's issue line)."""
    is_home = _is_home_tenant(tid)
    tenant_name = _tname(tid, name_map)
    entry: dict = {"tenant_id": tid, "tenant_name": tenant_name, "is_home": is_home,
                   "authenticated": authenticated, "state": state}

    def _mark_unhealthy(cls: ErrorClass, *, aadsts_code: Optional[str] = None) -> None:
        entry["class"] = cls.value
        entry["message"] = translate_error(cls, tenant_name=_named(tid, name_map), aadsts_code=aadsts_code)
        entry["aadsts_code"] = aadsts_code
        entry["error_label"] = taxonomy_label(cls)
        # gap-072 is scoped to NON-HOME tenants only -- the home tenant's own
        # staleness is already the pre-existing top-level `authenticated` signal.
        if not is_home:
            LOG.warning(
                "PIM auth/status: %s is unhealthy (%s)", _tenant_phrase_for(tid, name_map), cls.value,
                extra=_tenant_issue_extra(
                    msal_log_extra(cls, aadsts_code=aadsts_code), tid),
            )

    if failed:  # app build / account read raised
        entry["state"] = "unknown"
        if not is_home:
            _mark_unhealthy(ErrorClass.UNCLASSIFIED)
    elif not accounts:
        if not is_home:
            _mark_unhealthy(ErrorClass.MSAL_TENANT_STALE)
    elif state == "unauthenticated" and not is_home:
        if view and "error" in view:
            desc = view.get("error_description", "")
            _mark_unhealthy(classify_msal_result(view) or ErrorClass.UNCLASSIFIED,
                            aadsts_code=extract_aadsts_code(desc) or extract_aadsts_code(view.get("error", "")))
        else:
            _mark_unhealthy(ErrorClass.MSAL_TENANT_STALE)
    return entry


def _tenant_status_probe(
    tid: str, home_app: Any, home_accounts: list, name_map: dict[str, str],
) -> dict:
    """One NON-HOME tenant's ``/auth/status`` health entry, computed synchronously and ungated.

    ``auth_status`` itself uses ``_tenant_status`` (gated, on the event loop); this blocking form
    never raises: any exception (app build, ``get_accounts``, silent acquisition) is reported as an
    unhealthy entry (fix-029: a status endpoint must never crash the chip).
    """
    try:
        app, accounts = _tenant_prep(tid)
        if not accounts:
            return _tenant_entry(tid, name_map, accounts=False)
        # _with_error: plain acquire_token_silent returns None for every failure.
        view = _silent_view(app.acquire_token_silent_with_error([_GRAPH_DEFAULT], account=accounts[0]))
        ok = bool(view and "access_token" in view)
        return _tenant_entry(tid, name_map, state="authenticated" if ok else "unauthenticated",
                             authenticated=ok, view=view)
    except Exception as exc:  # noqa: BLE001 - fix-029: never let a per-tenant probe 500 this endpoint
        log_pim_failure("auth_status per-tenant probe", exc, issue=_probe_issue(tid),
                         detail=_tenant_phrase_for(tid, name_map))
        return _tenant_entry(tid, name_map, failed=True)


async def _tenant_status(tid: str, name_map: dict[str, str], *, fresh: bool) -> dict:
    """The gated per-tenant entry: local reads in a pool thread, the gate on the loop (no nested waits)."""
    try:
        app, accounts = await asyncio.to_thread(_tenant_prep, tid)
        log_pim_recovered(issue=_probe_issue(tid))
        if not accounts:  # never memoised: a later sign-in is seen at once
            return _tenant_entry(tid, name_map, accounts=False)
        state, ok, view = await _silent_state(_auth_key(tid), app, accounts[0], fresh=fresh, tid=tid)
        return _tenant_entry(tid, name_map, state=state, authenticated=ok, view=view)
    except Exception as exc:  # noqa: BLE001 - fix-029
        log_pim_failure("auth_status per-tenant probe", exc, issue=_probe_issue(tid),
                         detail=_tenant_phrase_for(tid, name_map))
        return _tenant_entry(tid, name_map, failed=True)


@router.get("/auth/status")
async def auth_status(fresh: bool = False) -> dict:
    """Report whether a usable cached account exists (no prompt), plus
    per-tenant silent-acquisition health for every tenant in the last-known
    discovered set (gap-072).

    Degrades gracefully: if the configured tenant/client is unusable (e.g. an invalid
    AZURE_TENANT_ID that fails MSAL authority discovery), report unauthenticated with the
    real client_id_set flag instead of a 500 — a status endpoint must never crash the chip.

    The three pre-existing top-level keys (``authenticated``, ``username``,
    ``client_id_set``) are unchanged in shape and semantics -- the frontend's
    existing ``pimAuth.authenticated``/``pimAuth.client_id_set`` reads stay
    load-bearing; 10-07 extends this chip, it does not replace it. The new
    ``tenants`` list's first element is always the home tenant, reusing the app/
    accounts/result already fetched for the top-level fields (no second call for
    the home tenant). See ``_last_known_tenant_set()`` for why this endpoint does
    NOT perform its own tenant discovery.

    ``get_accounts()`` (local) runs on every call; only the silent token acquisition is gated, once
    per tenant per 15 min under ``pim:auth:<tenant>:<client id>:<tid or home>`` (no account = no gate
    call, so nothing is memoised). ``fresh=1`` (UI resync, Retry, Re-authenticate) forces one run; a
    401, sign-in/out and reset drop the memos. A failed acquisition reports unauthenticated.
    """
    loop = asyncio.get_running_loop()
    if not has_cached_account():   # the local cache answers first: building an MSAL app fetches authority metadata
        return {"authenticated": False, "state": "unauthenticated", "username": None,
                "client_id_set": bool(_client_id()), "tenants": []}
    try:
        home_app = await loop.run_in_executor(None, _build_app)
        home_accounts = home_app.get_accounts()
    except Exception as exc:  # MSAL authority-discovery / config errors must not 500 the chip
        log_pim_failure("auth_status MSAL app build (check AZURE_TENANT_ID/CLIENT_ID)", exc)
        return {"authenticated": False, "state": "unknown", "username": None,
                "client_id_set": bool(_client_id()), "tenants": []}
    log_pim_recovered("auth_status MSAL app build (check AZURE_TENANT_ID/CLIENT_ID)")
    if not home_accounts:
        return {"authenticated": False, "state": "unauthenticated", "username": None,
                "client_id_set": bool(_client_id()), "tenants": []}
    state, authenticated, _view = await _silent_state(_auth_key(None), home_app, home_accounts[0], fresh=fresh)
    username = home_accounts[0].get("username")

    home_entry = {
        "tenant_id": _tenant(), "tenant_name": username or _tname(_tenant()),
        "is_home": True, "authenticated": authenticated, "state": state,
    }
    others = [tid for tid in _last_known_tenant_set() if not _is_home_tenant(tid)]
    name_map: dict[str, str] = {}

    async def _bounded_probe(tid: str) -> dict:
        try:
            return await asyncio.wait_for(
                _tenant_status(tid, name_map, fresh=fresh),
                timeout=_TENANT_STATUS_PROBE_TIMEOUT_S,
            )
        except asyncio.TimeoutError:
            tenant_name = _tname(tid, name_map)
            LOG.warning(
                "PIM auth/status: %s probe timed out after %.0fs -- reporting it "
                "unhealthy instead of blocking every other tenant's health (including "
                "the home tenant's own, already-computed, status)",
                _tenant_phrase_for(tid, name_map), _TENANT_STATUS_PROBE_TIMEOUT_S,
                extra=_tenant_issue_extra(msal_log_extra(ErrorClass.TENANT_PROBE_TIMEOUT), tid),
            )
            return {
                "tenant_id": tid, "tenant_name": tenant_name, "is_home": False,
                "authenticated": False, "state": "unknown",
                "class": ErrorClass.TENANT_PROBE_TIMEOUT.value,
                "message": translate_error(ErrorClass.TENANT_PROBE_TIMEOUT, tenant_name=_named(tid, name_map)),
                "error_label": taxonomy_label(ErrorClass.TENANT_PROBE_TIMEOUT),
            }

    tasks = [_bounded_probe(tid) for tid in others]
    other_results = await asyncio.gather(*tasks, return_exceptions=True) if tasks else []
    tenants: list[dict] = [home_entry]
    for tid, res in zip(others, other_results):
        if isinstance(res, BaseException):  # defensive: gather caught something _bounded_probe didn't
            tenants.append({
                "tenant_id": tid, "tenant_name": _tname(tid, name_map), "is_home": False,
                "authenticated": False,
                "class": ErrorClass.UNCLASSIFIED.value,
                "message": f"{type(res).__name__}: {res}",
            })
            continue
        tenants.append(res)

    return {
        "authenticated": authenticated,
        "state": state,
        "username": username,
        "client_id_set": bool(_client_id()),
        "tenants": tenants,
    }


@router.post("/auth/login")
async def auth_login() -> dict:
    """Interactive sign-in: opens the system browser, populates the token cache.

    Runs the blocking MSAL interactive flow in a thread executor so the event
    loop is never blocked.
    """
    if not _client_id():
        LOG.warning("auth_login rejected: AZURE_CLIENT_ID is not set")
        raise HTTPException(
            status_code=400,
            detail={
                "message": "AZURE_CLIENT_ID is not set. Configure a custom public-client "
                "app with admin-consented PIM scopes and http://localhost as a redirect URI.",
                "auth_state": "misconfigured",
            },
        )
    loop = asyncio.get_running_loop()
    app = await loop.run_in_executor(None, _build_app)

    def _interactive() -> dict:
        cached = False
        username: Optional[str] = None
        for acct in app.get_accounts():
            r = app.acquire_token_silent(_GRAPH_PIM_SCOPES, account=acct)
            if r and "access_token" in r:
                cached, username = True, acct.get("username")
                break
        if not cached:
            res = app.acquire_token_interactive(scopes=_GRAPH_PIM_SCOPES)
            if not res or "error" in res:
                err = (res or {}).get("error", "unknown")
                desc = (res or {}).get("error_description", "")
                # Raw STS text (Trace ID / Correlation ID / Timestamp) is preserved
                # HERE, server-side only, as lazy %s args -- it must never reach the
                # Activity Log unfiltered (fix-083). ui_status="suppress" overrides
                # RingBufferHandler's WARNING+ safety net (shared/log_ring.py) so
                # this raw-text record stays disk-only; the exception raised below
                # carries only the short, classified, human-facing translation.
                LOG.error(
                    "auth_login interactive flow failed: %s: %s",
                    err, desc,
                    extra={"ui_status": "suppress"},
                )
                cls = classify_msal_result(res) or ErrorClass.UNCLASSIFIED
                aadsts_code = extract_aadsts_code(desc)
                translated = translate_error(cls, aadsts_code=aadsts_code)
                LOG.error(  # the code rides in the structured aadsts_code field, not the ring text
                    translate_error(cls),
                    extra=msal_log_extra(cls, aadsts_code=aadsts_code, ui_status="fail"),
                )
                raise _AuthRequired(translated)
            claims = cast(dict, res.get("id_token_claims") or {})
            username = claims.get("preferred_username")
        # Incremental consent for the ARM audience so Azure resource roles enumerate.
        arm_ok = _ensure_arm_token(app)
        return {"cached": cached, "username": username, "arm": arm_ok}

    try:
        info = await loop.run_in_executor(None, _interactive)
    except _AuthRequired as exc:
        LOG.exception("auth_login interactive flow failed")
        raise HTTPException(
            status_code=401,
            detail={
                "message": str(exc),
                "auth_state": "failed",
                "action": "Confirm http://localhost is a registered redirect URI on the app "
                "registration and that you have PIM-eligible roles.",
            },
        )
    # Clear the eligible cache so the next /eligible call re-enumerates with the
    # fresh ARM token — prevents a stale "no ARM roles" result from surviving sign-in.
    _ELIGIBLE_CACHE.clear()
    reset_pim_probe_state()  # a new sign-in invalidates every remembered session/probe failure
    # Record the user only when the identity is explicit (interactive result) or the sole cached account; "" clears a stale user.
    record_forge_user(info.get("username") or "" if not info["cached"] or len(app.get_accounts()) == 1 else "")

    # -----------------------------------------------------------------------
    # Per-tenant bootstrap: discover non-home tenants and interactively sign
    # in to each that doesn't already have a cached token.
    #
    # Phase 2 (async, event loop): build the home activator and discover the
    # tenant set.  This consumes the home Graph token written by _interactive()
    # above and calls async Graph/ARM endpoints — it cannot run inside an
    # executor function.
    #
    # Phase 3 (blocking, executor): loop over non-home tenants, silent-then-
    # interactive per tenant, all MSAL calls are synchronous.
    # -----------------------------------------------------------------------
    tenant_results: list[dict] = []
    try:
        # Phase 2 — async tenant discovery.
        async with make_client(_CFG, timeout=_PIM_HTTP_TIMEOUT_S) as client:
            base_act = await _activator(client, app=app)
            # auth_login's per-tenant bootstrap doesn't need the gap-071 degraded
            # flag; splat-tolerant unpacking also keeps this call site compatible
            # with existing tests that mock _discover_tenants as a bare 2-tuple.
            tenant_ids, name_map, *_ = await _discover_tenants(client, base_act)

        # Filter to non-home tenants that need their own sign-in.
        cross_tenants = [
            (tid, _tname(tid, name_map))
            for tid in tenant_ids
            if not _is_home_tenant(tid)
        ]

        # Phase 3 — blocking per-tenant sign-in loop in executor.
        def _per_tenant_bootstrap() -> list[dict]:
            results: list[dict] = []
            for tid, tname in cross_tenants:
                app_t = _build_tenant_app(tid)
                record: dict = {"tenant_id": tid, "name": tname}
                # Try silent first.
                accts = app_t.get_accounts()
                silent_result = None
                if accts:
                    silent_result = app_t.acquire_token_silent(
                        _GRAPH_PIM_SCOPES, account=accts[0]
                    )
                if silent_result and "access_token" in silent_result:
                    # fix-062 follow-up: the cached-Graph-token path used to
                    # `continue` here WITHOUT ever calling _ensure_arm_token,
                    # unlike the home tenant (which always ensures ARM after
                    # BOTH its cached and interactive branches, see ~L423) and
                    # unlike this same loop's own interactive branch below
                    # (L497). A tenant whose Graph/PIM silent SSO already works
                    # (e.g. a second tenant) never got its ARM audience token attempted
                    # at all -- ARM enumeration later failed with "ARM sign-in
                    # unavailable" for a reason that was never actually tried.
                    # _ensure_arm_token tries silent first (only escalating to
                    # an interactive popup on a real cache miss), so calling it
                    # unconditionally here costs nothing when ARM is already
                    # silently obtainable.
                    arm_ok = _ensure_arm_token(app_t)
                    record["status"] = "cached"
                    record["arm"] = arm_ok
                    results.append(record)
                    continue
                # Silent failed — interactive sign-in for this tenant.
                try:
                    inter_result = app_t.acquire_token_interactive(
                        scopes=_GRAPH_PIM_SCOPES,
                        timeout_in_seconds=120,
                    )
                except Exception as exc:  # noqa: BLE001 - per-tenant failure is non-fatal
                    record["status"] = "failed"
                    record["error"] = type(exc).__name__
                    results.append(record)
                    continue
                if inter_result and "access_token" in inter_result:
                    arm_ok = _ensure_arm_token(app_t)
                    record["status"] = "signed_in"
                    record["arm"] = arm_ok
                else:
                    err = (inter_result or {}).get("error", "unknown")
                    record["status"] = "failed"
                    record["error"] = err
                results.append(record)
            return results

        if cross_tenants:
            tenant_results = await loop.run_in_executor(None, _per_tenant_bootstrap)

    except Exception as exc:  # noqa: BLE001 - discovery/bootstrap non-fatal; home succeeded
        # Any failure in per-tenant discovery or sign-in is non-fatal: the home
        # sign-in already succeeded and a 401 here would be misleading. Log and
        # return the home result with an empty tenants list so the caller knows
        # no cross-tenant bootstrapping occurred.
        log_pim_failure("Per-tenant bootstrap (home sign-in still valid)", exc)
    else:
        log_pim_recovered("Per-tenant bootstrap (home sign-in still valid)")
        # Only a sign-in where home AND every tenant signed in with ARM working ends the ARM error lines;
        # a tenant whose ARM step failed just filed its own issue and the loop must not erase it.
        if info.get("arm") and all(
            r.get("status") in ("cached", "signed_in") and r.get("arm") for r in tenant_results
        ):
            clear_ring_issues("pim-arm-error-")

    schedule_warm("sign-in")  # after the invalidation above: the warm reads a clean gate
    return {"authenticated": True, **info, "tenants": tenant_results}


_WARM_TASKS: "set[asyncio.Task]" = set()  # strong refs: a bare create_task can be garbage-collected mid-run


async def warm_pim(reason: str) -> bool:
    """The ONE eager first refresh (server start with a cached user token, or sign-in).

    Never unauthenticated: returns False at once, with no gate call and no network, when the local
    cache holds no account or no client id is set. Otherwise runs the same gated calls the browser
    makes, so a browser request arriving meanwhile shares them (single-flight). Never raises.
    """
    if not has_cached_account() or not _client_id():
        return False
    done = 0
    try:
        for plane in ("entra", "arm"):
            bg = BackgroundTasks()
            try:
                await list_eligible(bg, planes=plane)
                done += 1
            except HTTPException as exc:  # the route already told the browser story; keep a disk-only note
                LOG.info("eager PIM refresh (%s): HTTP %s", reason, exc.status_code, extra={"ui_status": "suppress"})
            finally:
                await _run_queued_refresh(bg)  # a queued stale-cache refresh must run, or its key stays wedged
        try:
            await list_active()
            done += 1
        except HTTPException as exc:
            LOG.info("eager PIM refresh (%s): HTTP %s", reason, exc.status_code, extra={"ui_status": "suppress"})
    except Exception as exc:  # noqa: BLE001 - startup/sign-in must never fail because of the warm
        log_pim_failure("Eager PIM refresh", exc)
        return False
    log_pim_recovered("Eager PIM refresh")
    return done > 0


async def _run_queued_refresh(bg: BackgroundTasks) -> None:
    """Run what ``list_eligible`` queued on ``bg`` (``_refresh_eligible_bg`` discards its own key in a finally)."""
    for task in bg.tasks:
        try:
            await task()
        except Exception as exc:  # noqa: BLE001 - the refresh logs its own failure; never fail the warm
            LOG.debug("eager PIM refresh: queued task failed (%s)", type(exc).__name__)
        finally:
            args = getattr(task, "args", ())
            if args and isinstance(args[0], str):
                _REFRESH_IN_PROGRESS.discard(args[0])  # even if the task was cancelled before its own finally


def schedule_warm(reason: str) -> None:
    """Fire ``warm_pim`` in the background; keeps the task referenced, never raises."""
    try:
        task = asyncio.get_running_loop().create_task(warm_pim(reason))
        _WARM_TASKS.add(task)
        task.add_done_callback(_WARM_TASKS.discard)
    except Exception as exc:  # noqa: BLE001 - no running loop etc.: skip the warm
        LOG.debug("schedule_warm skipped: %s", type(exc).__name__)


@router.post("/auth/logout")
async def auth_logout() -> dict:
    """Sign out: drop every cached MSAL account (clears the signed-in identity).

    MSAL ``remove_account`` evicts that account's tokens from the shared DPAPI
    cache, so the next /auth/status reports unauthenticated. Best-effort and
    idempotent — signing out when already signed out is a no-op success.
    """
    loop = asyncio.get_running_loop()
    app = await loop.run_in_executor(None, _build_app)

    def _remove() -> None:
        for acct in app.get_accounts():
            app.remove_account(acct)

    await loop.run_in_executor(None, _remove)
    # Stale eligibility/activation data must not outlive the identity it was read under.
    _ELIGIBLE_CACHE.clear()
    reset_pim_probe_state()
    return {"authenticated": False, "username": None, "client_id_set": bool(_client_id())}


_ARM_TOKEN_WHATS = ("ARM silent token acquisition", "ARM incremental consent (Azure resource roles will be unavailable)",
                    "ARM token acquisition (Azure resource roles will be unavailable)")


def _ensure_arm_token(app) -> bool:
    """Best-effort: ensure an ARM-audience token is cached (silent, else interactive).

    Tolerates failure — if the app registration lacks ARM (user_impersonation)
    consent the silent/interactive calls fail and Azure resource roles simply
    stay unavailable (surfaced via /eligible arm_available=false). Returns whether
    an ARM token is now available.
    """
    try:
        accts = app.get_accounts()
        if not accts:
            return False
        # _with_error so the failure branch below is reachable (plain silent -> None).
        arm = app.acquire_token_silent_with_error([_ARM_DEFAULT], account=accts[0])
        if arm and "access_token" in arm:
            for what in _ARM_TOKEN_WHATS:  # a working ARM token ends every way it could have failed
                log_pim_recovered(what)
            return True
        if arm:
            log_pim_failure(_ARM_TOKEN_WHATS[0], " ".join(redact_text(
                f"{arm.get('error', 'unknown')}: {arm.get('error_description', '')}"
            ).split())[:160])
        # Interactive consent uses the //user_impersonation form (matches the working CLI)
        # so the token aud resolves to the ARM API; .default can mis-resolve at consent time.
        arm = app.acquire_token_interactive(scopes=[_ARM_CONSENT_SCOPE])
        if arm and "access_token" in arm:
            for what in _ARM_TOKEN_WHATS[1:]:  # interactive consent worked: the silent attempt's issue is cleared too
                log_pim_recovered(what)
            return True
        err = (arm or {}).get("error", "unknown")
        desc = (arm or {}).get("error_description", "")
        log_pim_failure(_ARM_TOKEN_WHATS[1], f"{err}: {desc}")
        return False
    except Exception as exc:  # noqa: BLE001 - ARM optional
        log_pim_failure(_ARM_TOKEN_WHATS[2], exc)
        return False


# ---------------------------------------------------------------------------
# Settings helpers
# ---------------------------------------------------------------------------

def _role_key(role: dict) -> str:
    """Stable identifier for a role across requests: plane|roleDefId|scope."""
    return f"{role.get('plane')}|{role.get('role_definition_id')}|{role.get('scope')}"


def _match_key(role: dict) -> str:
    """Plane + bare role-def GUID + scope. Stable across the ARM scope-qualified
    roleDefinitionId variants, so an eligible row maps to its active instance."""
    rid = (role.get("role_definition_id") or "").rsplit("/", 1)[-1]
    return f"{role.get('plane')}|{rid}|{role.get('scope')}"


def _matches(role: dict, keys: list[str], names: list[str]) -> bool:
    return (
        _role_key(role) in keys
        or role.get("role_definition_id") in keys
        or role.get("display_name") in names
    )


def _decorate(roles: list[dict], settings: dict) -> list[dict]:
    """Attach id + ir/excluded flags from operator settings to each role."""
    for r in roles:
        r["id"] = _role_key(r)
        r["match_key"] = _match_key(r)
        r["ir"] = _matches(r, settings["ir_roles"], settings["ir_role_names"])
        r["excluded"] = _matches(r, settings["excluded_roles"], settings["excluded_role_names"])
    return roles


def _remaining_seconds(end_iso: Optional[str], now: datetime) -> Optional[int]:
    if not end_iso:
        return None
    try:
        end = datetime.fromisoformat(end_iso.replace("Z", "+00:00"))
        if end.tzinfo is None:
            end = end.replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return max(0, int((end - now).total_seconds()))


def _cap_hours(requested: Optional[float], max_h: float, eligibility_end: Optional[str]) -> float:
    """Cap an activation duration to the policy max and remaining eligibility."""
    hours = float(requested) if requested else max_h
    hours = min(hours, max_h)
    if eligibility_end:
        now = datetime.now(timezone.utc)
        rem = _remaining_seconds(eligibility_end, now)
        if rem is not None and rem > 0:
            hours = min(hours, rem / 3600.0)
    return max(0.0, round(hours, 2))


# ---------------------------------------------------------------------------
# Read routes
# ---------------------------------------------------------------------------

def _eligible_cache_ttl() -> int:
    """Return the eligible-enumeration TTL in seconds (env override, default 900)."""
    try:
        return max(0, int(os.environ.get("PIM_ELIGIBLE_CACHE_TTL", "900")))
    except ValueError:
        return 900


def _arm_policy_concurrency() -> int:
    """Max concurrent ARM policy GETs when pre-resolving deferred max-hours.

    Bounded, never unbounded: each deferred ARM role costs two ARM requests, and
    firing all of them at once invites 429s whose retry/backoff would erase the
    win. 8 keeps a selection of dozens of roles well inside the client's activation budget.
    """
    try:
        return max(1, int(os.environ.get("PIM_ARM_POLICY_CONCURRENCY", "8")))
    except ValueError:
        return 8


_GUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _looks_like_guid(value: str) -> bool:
    """True for a real tenant GUID; False for MSAL authority aliases
    ("organizations"/"common"/"consumers") and empty/blank values."""
    return bool(_GUID_RE.match((value or "").strip()))


async def _discover_tenants(
    client, base_act: WebPIMActivator
) -> tuple[list[str], dict[str, str], bool]:
    """Return (ordered tenant IDs, {tenant_id_lower: friendly_name}, degraded).

    Tenant set = UNION of:
      (a) ARM ``GET /tenants`` reachable tenants (best-effort — needs only an ARM
          token; any failure is tolerated and the union still covers the account
          via (b)/(c)),
      (b) ``AZURE_TENANT_IDS`` env (comma-separated),
      (c) the home tenant from the signed-in account (``_tenant()``).

    Deduped by lowercased tenant_id, preserving first-seen order (ARM names win).
    ``base_act`` is the home-authority activator used to call ARM ``/tenants``.

    ``degraded`` (gap-071) is ``True`` only when source (a) itself failed. The
    returned tenant set still falls back to (b)/(c) as before — this flag exists
    so a caller can tell "the ARM-discoverable tenants were genuinely this few"
    apart from "ARM /tenants hiccuped and a non-primary tenant may be silently
    missing from this set", the exact silent-shrink this method used to produce
    with zero signal.
    """
    name_map: dict[str, str] = {}
    ordered: list[str] = []
    degraded = False

    def _add(tid: str, name: Optional[str] = None) -> None:
        tid = (tid or "").strip()
        if not tid:
            return
        low = tid.lower()
        if name and low not in name_map:
            name_map[low] = name
        if low not in {t.lower() for t in ordered}:
            ordered.append(tid)

    # (a) ARM /tenants — best-effort. A mocked/credential-less activator (frozen
    # tests) or an ARM auth gap simply yields no ARM tenants; (b)/(c) still apply.
    try:
        for t in await base_act.discover_tenants():
            _add(t.get("tenant_id", ""), t.get("tenant_name"))
    except Exception as exc:  # noqa: BLE001 - discovery is best-effort; fall back to env+home
        degraded = True
        # Taxonomy-shaped envelope (checkpoint option-b): reuse the ONE place that
        # owns operator-facing copy (shared.troubleshooter) instead of a second,
        # ad-hoc string here -- TENANT_DEGRADED becomes a real producer of the
        # taxonomy's copy row rather than a mapped-in string. `ui_concept` lets
        # the ring buffer's 90s dedup collapse a poll-tick burst into one line.
        # Copy fit note: TENANT_DEGRADED's fixed template ("Tenant {tenant_name}'s
        # Azure resource roles are…") is written for ONE tenant; this failure is
        # about the discovery call itself, not one tenant, so no tenant_name is
        # supplied (falls back to the template's own "this tenant" default). The
        # exact wording for a discovery-level (as opposed to per-tenant) instance
        # of this class is still open for the TENANT_DEGRADED row; confirm the
        # concrete shape before adding one.
        translated = translate_error(ErrorClass.TENANT_DEGRADED)
        # Stale sign-in: raw to disk, one friendly deduped Activity-Log line; else the old line.
        sts = _carries_sts_detail(f"{type(exc).__name__}: {exc}")
        if not log_pim_failure("ARM /tenants discovery (falling back to env + home tenant)", exc,
                               fallback=sts) and not sts:
            LOG.warning(
                "ARM /tenants discovery failed; falling back to env + home tenant: %s (%s)",
                visible_exception(exc), translated,
                extra={
                    "ui_status": ui_status_for(ErrorClass.TENANT_DEGRADED),
                    "ui_concept": "pim-tenant-discovery-degraded",
                },
            )
    else:
        log_pim_recovered("ARM /tenants discovery (falling back to env + home tenant)")

    # (b) explicit env override / supplement.
    for tid in _env_tenant_ids():
        _add(tid)

    # (c) Home tenant fallback. _tenant() is the literal "organizations" alias when
    # AZURE_TENANT_ID is unset; as an MSAL authority it RESOLVES to the home tenant,
    # which any real tenant discovered via (a)/(b) already covers — so adding the alias
    # alongside real tenants enumerates the home tenant a SECOND time (duplicate roles,
    # the bug live-testing surfaced). Include the home tenant only when it is an explicit
    # GUID, or fall back to the alias solely when nothing else was discovered (single-
    # tenant / offline), preserving the "<user>:organizations:all" single-tenant key.
    home = _tenant()
    if _looks_like_guid(home):
        _add(home)
    elif not ordered:
        _add(home)

    return ordered, name_map, degraded


def _aggregate_cache_key(
    username: str,
    tenant_ids: Sequence[str],
    planes: tuple[str, ...] = ("entra", "arm"),
) -> str:
    """Cache key over identity + the (sorted, lowercased) discovered tenant set + planes.

    Reduces to ``"<user>:organizations:all"`` for a single home tenant with both
    planes requested — matching the Task-1 single-tenant key so the frozen perf
    tests' pre-populated literal keys still hit.

    Plane token: ``"all"`` (both planes), ``"entra"``, or ``"arm"``.
    """
    joined = ":".join(sorted({t.lower() for t in tenant_ids})) or _tenant()
    plane_token = "all" if set(planes) == {"entra", "arm"} else ":".join(sorted(planes))
    return f"{username}:{joined}:{plane_token}"


def _find_fresh_eligible_cache(
    username: str,
    ttl: int,
    now: datetime,
    plane_tokens: tuple[str, ...],
) -> Optional[tuple[datetime, list[dict], Optional[str], Optional[str], list[dict]]]:
    """Find a fresh (within ``ttl``) ``_ELIGIBLE_CACHE`` entry for ``username``
    whose plane token is one of ``plane_tokens``, tolerant of the tenant-set
    segment of the key (TD-11 part B).

    ``_aggregate_cache_key()``'s tenant-set segment comes from a LIVE, per-call
    ARM ``/tenants`` discovery (``_discover_tenants()``) that can legitimately
    return a different result on two calls made moments apart. An exact-key
    lookup keyed on that volatile segment can therefore MISS even though a
    fresh, correctly-tenant-tagged entry is sitting in the cache — forcing a
    needless re-enumeration whose freshly-discovered (possibly degraded, e.g.
    the ``"organizations"`` home-tenant fallback) tenant set then mis-attributes
    the activation. Matching on identity + plane alone (ignoring the tenant
    segment) reuses the correctly-tagged cached roles regardless of what this
    call's own tenant discovery returned. Prefers the freshest matching entry.
    """
    prefix = f"{username}:"
    best: Optional[tuple[datetime, list[dict], Optional[str], Optional[str], list[dict]]] = None
    for key, entry in _ELIGIBLE_CACHE.items():
        if not key.startswith(prefix):
            continue
        plane_token = key.rsplit(":", 1)[-1]
        if plane_token not in plane_tokens:
            continue
        cached_at = entry[0]
        if (now - cached_at).total_seconds() >= ttl:
            continue
        if best is None or cached_at > best[0]:
            best = entry
    return best


def _fresh_cache_entry_with_key(
    username: str,
    ttl: int,
    now: datetime,
    plane_tokens: tuple[str, ...],
) -> Optional[tuple[str, datetime]]:
    """Like ``_find_fresh_eligible_cache()`` but returns ``(key, cached_at)`` of
    the freshest match instead of the cached value.

    gap-071's cache-coverage write gate needs the matching entry's KEY (only the
    key encodes tenant-set coverage — see ``_aggregate_cache_key()``), which
    ``_find_fresh_eligible_cache()`` does not expose. Mirrors that function's
    exact filter criteria (prefix + plane_token match + within-TTL, freshest
    wins) so the two scans never diverge on what counts as "a match" — this is
    the same prefix-and-plane-token scan, just returning the key instead of the
    value, rather than a second independent scanner over ``_ELIGIBLE_CACHE``.
    """
    prefix = f"{username}:"
    best: Optional[tuple[str, datetime]] = None
    for key, entry in _ELIGIBLE_CACHE.items():
        if not key.startswith(prefix):
            continue
        plane_token = key.rsplit(":", 1)[-1]
        if plane_token not in plane_tokens:
            continue
        cached_at = entry[0]
        if (now - cached_at).total_seconds() >= ttl:
            continue
        if best is None or cached_at > best[1]:
            best = (key, cached_at)
    return best


def _cache_key_tenant_set(cache_key: str) -> set[str]:
    """Parse the (sorted, lowercased) tenant-set segment out of an aggregate
    cache key produced by ``_aggregate_cache_key()``.

    Key format: ``"<username>:<tenant1>:<tenant2>:...:<plane_token>"`` — tenant
    GUIDs and the plane token ("all"/"entra"/"arm") are all colon-free, so
    everything between the first and last colon is exactly the tenant-ID list
    (this holds even for the degraded single-tenant "organizations" segment).
    Defensive: returns an empty set for a key that doesn't have the expected
    shape rather than raising.
    """
    parts = cache_key.split(":")
    if len(parts) < 3:
        return set()
    return set(parts[1:-1])


def _should_skip_cache_write(cache_key: str, ttl: int, now: datetime) -> bool:
    """gap-071: refuse to let a smaller-tenant-coverage enumeration overwrite a
    fresher, larger-coverage cache entry under the same identity + plane key.

    True = skip the write (an existing FRESH entry under a DIFFERENT key covers
    a STRICTLY LARGER tenant set than ``cache_key`` would write). An entry
    covering the SAME or a SMALLER tenant set does not block the write, and a
    stale entry (past TTL) never blocks it either — ``_fresh_cache_entry_with_key``
    only ever considers within-TTL entries. Call this ONCE, before mutating
    ``_ELIGIBLE_CACHE`` for ``cache_key`` — calling it AFTER the in-memory write
    would find the just-written entry as its own freshest match and never skip.
    """
    if ttl <= 0:
        return False
    parts = cache_key.split(":")
    if len(parts) < 3:
        return False
    username, plane_token = parts[0], parts[-1]
    new_coverage = set(parts[1:-1])
    existing = _fresh_cache_entry_with_key(username, ttl, now, (plane_token,))
    if existing is None:
        return False
    existing_key, _cached_at = existing
    if existing_key == cache_key:
        return False  # this IS the entry being refreshed -- always allow
    existing_coverage = _cache_key_tenant_set(existing_key)
    if existing_coverage > new_coverage:  # strict superset
        LOG.info(
            "gap-071: skipping eligible-cache write for key %r -- existing fresh "
            "entry %r covers a strictly larger tenant set (%d vs %d); a smaller-"
            "coverage enumeration must not shadow a larger-coverage one.",
            cache_key, existing_key, len(existing_coverage), len(new_coverage),
        )
        return True
    return False


async def _resolve_session(
    client, *, force: bool = False,
) -> tuple[Any, Optional[str], WebPIMActivator, list[str], dict[str, str], bool]:
    """Cheap pre-flight: build the home activator, then discover the tenant set.

    Returns ``(app, username, base_act, tenant_ids, name_map,
    tenant_discovery_degraded)``. Used by the /eligible route to compute the
    cache key BEFORE the expensive per-tenant enumeration runs (so a cache hit
    avoids enumerating entirely). ``tenant_discovery_degraded`` (gap-071) is
    ``True`` when this call's own ARM ``/tenants`` discovery failed -- callers
    that surface it (currently /eligible and /active only) should treat the
    returned tenant set as possibly smaller than the true reachable set.

    The discovery runs through ``GATE`` (key ``pim:session:<tenant>:<client id>``): inside the
    15 minute interval only plain data is replayed and ``base_act`` is rebuilt from it with no
    network call. ``force=True`` (operator actions, ``fresh=1``) bypasses the memo and any
    remembered failure. The tenant set stays frozen until the interval ends or sign-in/out,
    a reset or a 401 invalidates it.
    """
    loop = asyncio.get_running_loop()
    app = await loop.run_in_executor(None, _build_app)

    async def _probe() -> dict:
        # The shared run outlives a cancelled leader (the gate shields it), so it owns its client:
        # a request's client would be closed under a joiner. Built via _activator so the frozen
        # tests' patch.object(pim, "_activator", ...) still intercepts it.
        async with make_client(_CFG, timeout=_PIM_HTTP_TIMEOUT_S) as pclient:
            act = await _activator(pclient, app=app)
            me = dict(act.me or {})
            tenant_ids, name_map, degraded = await _discover_tenants(pclient, act)
        return {"username": me.get("userPrincipalName") or me.get("id"), "me": me,
                "tenant_ids": list(tenant_ids), "name_map": dict(name_map),
                "tenant_discovery_degraded": bool(degraded)}

    data = await GATE.call(f"pim:session:{_tenant()}:{_client_id()}", _probe,
                           force=force, issue=_SESSION_ISSUE,
                           fail_if=lambda d: bool(d.get("tenant_discovery_degraded")))
    # Always this request's own client and no network call: the probe's client is closed by now.
    base_act = await _activator(client, app=app, me=dict(data["me"]))
    return (app, data["username"], base_act, list(data["tenant_ids"]), dict(data["name_map"]),
            data["tenant_discovery_degraded"])


async def _enumerate_tenants(
    client, app, username: Optional[str], tenant_ids: list[str],
    name_map: dict[str, str], *, defer_max_hours: bool = True,
    planes: tuple[str, ...] = ("entra", "arm"),
) -> tuple[list[dict], Optional[str], Optional[str], list[dict]]:
    """Enumerate eligible roles across ``tenant_ids`` concurrently.

    Returns ``(roles, arm_error, arm_incomplete, tenant_notes)``:
      - ``roles`` — every eligible role, each tagged with ``tenant_id`` +
        ``tenant_name`` (duplicate instances within a tenant preserved),
      - ``arm_error`` — set only when ARM is unavailable in EVERY enumerated
        tenant (preserves the single-tenant ``arm_available`` contract),
      - ``arm_incomplete`` — first per-sub partial-failure note seen,
      - ``tenant_notes`` — ``[{tenant_id, tenant_name, note}]`` for tenants
        skipped on a per-tenant failure (never fatal).

    ``planes`` controls which enumeration paths run per-tenant.  When
    ``planes=("entra",)``, the ARM enumeration paths inside
    ``WebPIMActivator.list_eligible`` are completely skipped — the call is fast.
    When both planes are requested (default), existing behaviour is preserved and
    ``list_eligible`` is called without the ``planes`` kwarg so frozen tests'
    custom fakes (which only accept ``defer_max_hours``) remain compatible.

    Per-tenant auth is SILENT only (sign-in already happened via /auth/login).
    """
    _both_planes = set(planes) == {"entra", "arm"}

    def _name(tid: str) -> str:
        return _tname(tid, name_map)

    async def _per_tenant(tid: str) -> dict:
        """Enumerate one tenant. Returns a result dict (never raises out)."""
        try:
            act = await _activator(client, tenant_id=tid, app=app, username=username)
            if _both_planes:
                # Call without ``planes`` kwarg — preserves compat with frozen
                # test fakes whose signatures only accept ``defer_max_hours``.
                roles = await act.list_eligible(defer_max_hours=defer_max_hours)
            else:
                roles = await act.list_eligible(
                    defer_max_hours=defer_max_hours, planes=planes
                )
        except Exception as exc:  # noqa: BLE001 - skip-with-note, never sink the batch
            # A stale sign-in's raw cause stays on disk; the HTTP note is the fixed phrase.
            stale = log_pim_failure("Per-tenant eligible enumeration", exc, fallback=False)
            return {"tenant_id": tid, "error": ARM_LEAD if stale else scrub_note(_engine_safe_exc(exc))}
        for r in roles:
            r["tenant_id"] = tid
            r["tenant_name"] = _name(tid)
        return {
            "tenant_id": tid,
            "roles": roles,
            "arm_error": public_arm_note(act.arm_error),
            "arm_incomplete": act.arm_incomplete,
        }

    results = await asyncio.gather(
        *(_per_tenant(tid) for tid in tenant_ids), return_exceptions=True
    )

    roles: list[dict] = []
    tenant_notes: list[dict] = []
    arm_errors: list[Optional[str]] = []
    arm_incomplete: Optional[str] = None
    for tid, res in zip(tenant_ids, results):
        if isinstance(res, BaseException):  # defensive: gather caught something
            tenant_notes.append({"tenant_id": tid, "tenant_name": _name(tid),
                                 "note": type(res).__name__})
            continue
        if "error" in res:
            tenant_notes.append({"tenant_id": tid, "tenant_name": _name(tid),
                                 "note": res["error"]})
            continue
        roles.extend(res["roles"])
        arm_errors.append(res["arm_error"])
        if res["arm_error"]:
            # PARTIAL ARM failure: this tenant's ARM enumeration failed while the
            # tenant itself enumerated successfully (Entra succeeded, or ARM
            # failed for a reason that doesn't raise out of list_eligible — e.g.
            # a per-tenant MSAL silent-acquisition failure caught inside
            # ``_eligible_arm``). Fix-062: previously this was silently dropped
            # whenever at least one OTHER tenant's ARM plane succeeded, because
            # the old aggregate-only ``arm_error`` was set solely when EVERY
            # tenant failed — a single-tenant ARM outage in a multi-tenant
            # enumeration produced zero diagnostic signal anywhere (API response,
            # activity log) while silently returning 0 ARM roles for that tenant.
            # Surface it as a tenant_note unconditionally so it's visible even
            # when the aggregate arm_error stays None.
            tenant_notes.append({"tenant_id": tid, "tenant_name": _name(tid),
                                 "note": f"ARM: {res['arm_error']}"})
        if arm_incomplete is None and res["arm_incomplete"]:
            arm_incomplete = res["arm_incomplete"]

    # ARM is "unavailable" only if EVERY enumerated tenant reported arm_error
    # (preserves the single-tenant arm_available contract). A partial (some-
    # tenants-only) ARM failure is NOT reflected here — it's already surfaced
    # per-tenant in tenant_notes above.
    arm_error: Optional[str] = None
    if arm_errors and all(e is not None for e in arm_errors):
        arm_error = next(e for e in arm_errors if e is not None)

    return roles, arm_error, arm_incomplete, tenant_notes


def _engine_safe_exc(exc: BaseException) -> str:
    """Compact, secret-free description of a per-tenant failure for the note."""
    return visible_exception(exc)


@router.get("/eligible")
async def list_eligible(
    background_tasks: BackgroundTasks,
    fresh: bool = False,
    planes: Optional[str] = None,
) -> dict:
    """List eligible Entra + ARM roles with policy max-duration and operator tags.

    ``planes`` query param controls which enumeration path(s) run:
    - absent / ``both`` — both Entra and ARM (default; back-compat).
    - ``entra`` — Entra roles only; ARM enumeration is completely skipped (fast).
    - ``arm`` — ARM roles only; Entra enumeration is completely skipped.

    ARM per-role policy GETs are deferred (skipped at list time; fetched lazily at
    activation time) to cut single-tenant latency from ~318s to ~110s.

    Results are cached per-account + tenant + plane selection with a TTL (default
    900 s; env ``PIM_ELIGIBLE_CACHE_TTL``). Pass ``?fresh=1`` to bypass the cache.
    Entra-only and ARM-only results are cached under distinct keys from the
    combined result, so fetching ``?planes=entra`` never serves a stale ``?planes=arm``
    response and vice-versa.

    Disk persistence: the last-known roles are saved to
    ``~/.secops-forge/pim-eligible-cache.json`` after every successful live
    enumeration. On app open (in-memory cache empty), the disk entry is served
    immediately with ``stale=true`` while a background re-enumeration runs. This
    means roles appear in the UI instantly without waiting for the full network
    round-trip.
    """
    # Normalise planes param → tuple used in engine + cache key.
    _valid = {"entra", "arm"}
    if planes is None or planes.lower() in ("", "both", "all"):
        plane_tuple: tuple[str, ...] = ("entra", "arm")
    elif planes.lower() in _valid:
        plane_tuple = (planes.lower(),)
    else:
        LOG.warning("get_eligible rejected invalid planes param: %r", planes)
        raise HTTPException(status_code=422,
                            detail=f"planes must be 'entra', 'arm', or absent; got {planes!r}")

    settings = load_pim_settings(_CFG)
    ttl = _eligible_cache_ttl()
    now = datetime.now(timezone.utc)
    async with make_client(_CFG, timeout=_PIM_HTTP_TIMEOUT_S) as client:
        try:
            # Cheap pre-flight: validate session + discover the tenant set so the
            # cache key is known BEFORE the expensive per-tenant enumeration.
            (app, username, _base, tenant_ids,
             name_map, tenant_discovery_degraded) = await _resolve_session(client, force=fresh)
        except (_AuthRequired, AuthError) as exc:
            raise _auth_error(str(exc))

        # Cache key: authenticated identity + the (sorted) discovered tenant set
        # + plane selection.  In a single-home-tenant env with both planes this
        # reduces to "<user>:organizations:all".
        cache_key = _aggregate_cache_key(username or "unknown", tenant_ids, plane_tuple)

        # -----------------------------------------------------------------------
        # Cache lookup order:
        #   1. In-memory cache (fresh within TTL) → return immediately, stale=False
        #   2. Disk cache (from a previous process/session) → populate in-memory,
        #      return immediately with stale=True, kick background re-enumeration
        #   3. No cache or fresh=True → synchronous live enumeration
        # -----------------------------------------------------------------------
        if not fresh and ttl > 0:
            cached = _ELIGIBLE_CACHE.get(cache_key)

            # If in-memory empty, try the disk cache (previous session's result).
            if cached is None:
                disk = await asyncio.to_thread(_load_disk_cache, cache_key)
                if disk is not None:
                    _ELIGIBLE_CACHE[cache_key] = disk  # warm in-memory from disk
                    cached = disk
                    LOG.debug("Loaded eligible roles from disk cache for key %r", cache_key)

            if cached is not None:
                (cached_at, cached_roles, cached_arm_error,
                 cached_arm_incomplete, cached_tenant_notes) = cached
                age = (now - cached_at).total_seconds()

                if age < ttl:
                    # In-TTL hit — serve normally.
                    arm_note = cached_arm_error or cached_arm_incomplete
                    return {
                        "eligible": _decorate(list(cached_roles), settings),
                        "count": len(cached_roles),
                        "arm_available": cached_arm_error is None,
                        "arm_note": arm_note,
                        # gap: a cached response must carry the SAME per-tenant
                        # failure warnings a live enumeration would have shown
                        # (e.g. one-tenant auth drop) -- a hardcoded [] here silently
                        # masked exactly this class of failure once cached.
                        "tenant_notes": cached_tenant_notes,
                        "cached": True,
                        "stale": False,
                        "planes": list(plane_tuple),
                        "request_entra": bool(settings.get("request_entra", True)),
                        "request_arm": bool(settings.get("request_arm", True)),
                        # gap-071: reflects THIS call's live tenant-discovery outcome
                        # (discovery always runs fresh in _resolve_session(), even on
                        # a role-cache hit) -- never a cached/stale value.
                        "tenant_discovery_degraded": tenant_discovery_degraded,
                    }

                # Stale hit (past TTL — typically the disk entry on first app open).
                # Serve the last-known roles immediately and start a background
                # refresh so the UI doesn't block on the 2-3 min enumeration.
                # No new run while the gate remembers a failure (or a fresh success) for this key.
                if (cache_key not in _REFRESH_IN_PROGRESS
                        and GATE.state(f"pim:enum:{cache_key}")["next_try_in_s"] <= 0):
                    _REFRESH_IN_PROGRESS.add(cache_key)
                    background_tasks.add_task(_refresh_eligible_bg, cache_key, plane_tuple)
                    LOG.info(
                        "Serving stale eligible cache (age=%.0fs) for key %r; "
                        "background refresh started.",
                        age, cache_key,
                    )
                arm_note = cached_arm_error or cached_arm_incomplete
                return {
                    "eligible": _decorate(list(cached_roles), settings),
                    "count": len(cached_roles),
                    "arm_available": cached_arm_error is None,
                    "arm_note": arm_note,
                    "tenant_notes": cached_tenant_notes,
                    "cached": True,
                    "stale": True,
                    "planes": list(plane_tuple),
                    "request_entra": bool(settings.get("request_entra", True)),
                    "request_arm": bool(settings.get("request_arm", True)),
                    "tenant_discovery_degraded": tenant_discovery_degraded,
                }

        try:
            # ARM per-role policy GETs deferred: ~200s saved at list time.
            (roles, arm_error, arm_incomplete, tenant_notes), ran = await _gated_enumerate(
                cache_key, app, username, tenant_ids, name_map, plane_tuple, force=fresh)
        except (_AuthRequired, AuthError) as exc:
            GATE.invalidate(f"pim:enum:{cache_key}")  # a sign-in problem is not remembered as an ARM failure
            raise _auth_error(str(exc))

    arm_note = arm_error or arm_incomplete

    # Cache the enumerated role list; _decorate runs per-call so operator ir/excluded settings
    # take effect without a cache flush. An arm_error result lives only in the gate's in-memory
    # memo (15 min, then 15/30/60 min backoff): it is never written to the role cache or to disk,
    # so a post-consent re-enumeration is not blocked by a stale "no ARM roles" entry.
    #
    # gap-071 cache-coverage gate: computed ONCE, BEFORE either the in-memory or
    # disk write, using the tenant set THIS write would cover. Both writes are
    # skipped together on the same decision -- computing the gate AFTER the
    # in-memory write would find the just-written entry as its own freshest
    # match and never trigger (see _should_skip_cache_write()'s docstring).
    # A joiner of a cancelled leader (ran False) fills a MISSING entry, aged by the memo, so
    # _activate_set does not enumerate ungated for the next 15 min.
    if ttl > 0 and arm_error is None and (ran or cache_key not in _ELIGIBLE_CACHE):
        stamp = now if ran else now - timedelta(seconds=max(0.0, GATE.state(f"pim:enum:{cache_key}")["age_s"] or 0.0))
        if not _should_skip_cache_write(cache_key, ttl, datetime.now(timezone.utc)):
            _ELIGIBLE_CACHE[cache_key] = (stamp, copy.deepcopy(roles), arm_error, arm_incomplete, tenant_notes)
            await asyncio.to_thread(_save_disk_cache, cache_key, roles, arm_error, arm_incomplete, tenant_notes)

    return {
        "eligible": _decorate(roles, settings),
        "count": len(roles),
        "arm_available": arm_error is None,
        "arm_note": arm_note,
        "tenant_notes": tenant_notes,
        "cached": not ran,
        "stale": False,
        "planes": list(plane_tuple),
        "request_entra": bool(settings.get("request_entra", True)),
        "request_arm": bool(settings.get("request_arm", True)),
        "tenant_discovery_degraded": tenant_discovery_degraded,
    }


async def _list_active_all_tenants(
    client, app, username: Optional[str], tenant_ids: list[str],
    name_map: dict[str, str], *, justification: str = "",
) -> tuple[list[dict], list[dict]]:
    """Aggregate active (self-activated) roles across every tenant.

    Returns ``(active_roles, tenant_notes)``; each active role is tagged with
    ``tenant_id`` + ``tenant_name`` so the deactivation path can route it back
    to an activator bound to its own tenant. Per-tenant failures are skipped with
    a note, never fatal.
    """
    def _name(tid: str) -> str:
        return _tname(tid, name_map)

    async def _per_tenant(tid: str) -> dict:
        try:
            act = await _activator(client, justification=justification,
                                   tenant_id=tid, app=app, username=username)
            active = await act.list_active()
        except Exception as exc:  # noqa: BLE001 - skip-with-note, never sink the batch
            stale = log_pim_failure("Per-tenant active-role listing", exc, fallback=False)
            return {"tenant_id": tid, "error": ARM_LEAD if stale else scrub_note(_engine_safe_exc(exc))}
        for a in active:
            a["tenant_id"] = tid
            a["tenant_name"] = _name(tid)
        result: dict = {"tenant_id": tid, "active": active}
        if act.active_arm_error:
            # gap-070: ARM plane dropped while Entra succeeded -- a result can now
            # contribute BOTH to active_roles AND to tenant_notes (previously
            # structurally impossible: a result contributed to exactly one).
            # Taxonomy-shaped envelope (checkpoint option-b): "class"/"message" are
            # the first-class fields, sourced from shared.troubleshooter's single
            # taxonomy so TENANT_DEGRADED is a real producer of the copy, not a
            # mapped-in string. "note" is kept as an alias of "message" so the
            # already-shipped fix-062 tenant_notes renderer (which reads only
            # `.note`) keeps working unchanged until 10-07 lands a class/message-
            # aware renderer -- this is a brand-new note kind (no prior "note" text
            # existed for this case), so choosing the canonical translate_error()
            # copy for it is not a behavioural regression for anything shipped.
            msg = translate_error(ErrorClass.TENANT_DEGRADED, tenant_name=_named(tid, name_map))
            result["note"] = {
                "tenant_id": tid,
                "tenant_name": _name(tid),
                "class": ErrorClass.TENANT_DEGRADED.value,
                "message": msg,
                "note": msg,
            }
        return result

    results = await asyncio.gather(
        *(_per_tenant(tid) for tid in tenant_ids), return_exceptions=True
    )
    active_roles: list[dict] = []
    tenant_notes: list[dict] = []
    for tid, res in zip(tenant_ids, results):
        if isinstance(res, BaseException):
            tenant_notes.append({"tenant_id": tid, "tenant_name": _name(tid),
                                 "note": type(res).__name__})
            continue
        if "error" in res:
            tenant_notes.append({"tenant_id": tid, "tenant_name": _name(tid),
                                 "note": res["error"]})
            continue
        active_roles.extend(res["active"])
        if res.get("note"):
            tenant_notes.append(res["note"])
    return active_roles, tenant_notes


_ACTIVE_KEY = "pim:active"


def _drop_active_memo_after_write() -> None:
    """Any live write ATTEMPT (success, no-change, partial or failure) may have changed the active
    set, and a not_active/empty outcome proves the memo wrong: drop the memoised /active list.
    The MEMO only: a still-failing listing keeps its Activity-Log issue (only a real success clears it)."""
    GATE.invalidate(_ACTIVE_KEY, clear_issues=False)


@router.get("/active")
async def list_active(fresh: bool = False) -> dict:
    """List currently-active (self-activated) roles with accurate remaining time.

    The listing runs through ``GATE`` (key ``pim:active``): inside the 15 min interval the raw
    ``(active, tenant_notes, degraded)`` is replayed with no network call; a degraded result
    (non-empty ``tenant_notes``) counts as a failure for backoff. ``fresh=1`` (UI Retry,
    sign-in, manual refresh) bypasses the memo and any remembered failure.
    """
    async with make_client(_CFG, timeout=_PIM_HTTP_TIMEOUT_S) as client:
        try:
            (app, username, _base, tenant_ids,
             name_map, tenant_discovery_degraded) = await _resolve_session(client, force=fresh)
            ran = False

            async def _probe() -> tuple:
                nonlocal ran
                ran = True
                # The shared run outlives a cancelled leader, so it owns its client (as in _resolve_session).
                async with make_client(_CFG, timeout=_PIM_HTTP_TIMEOUT_S) as pclient:
                    a, n = await _list_active_all_tenants(pclient, app, username, tenant_ids, name_map)
                return a, n, tenant_discovery_degraded

            raw = await GATE.call(_ACTIVE_KEY, _probe, force=fresh, issue=_SESSION_ISSUE,
                                  fail_if=lambda r: bool(r[1]))
            active, tenant_notes, tenant_discovery_degraded = copy.deepcopy(raw)  # never mutate the memo
        except (_AuthRequired, AuthError) as exc:
            # Cold MSAL cache is recoverable re-auth, not "never signed in".
            raise _auth_error(
                str(exc),
                state=("reauth_required" if _cold_cache_ui_status(exc)
                       and _cold_cache_ui_status(exc).get("ui_status") == "suppress"
                       else "unauthenticated"))
    now = datetime.now(timezone.utc)
    age = GATE.state(_ACTIVE_KEY)["age_s"]
    for a in active:
        a["id"] = _role_key(a)
        a["match_key"] = _match_key(a)
        a["remaining_seconds"] = _remaining_seconds(a.get("end_date_time"), now)
    return {
        "active": active,
        "count": len(active),
        "tenant_notes": tenant_notes,
        "tenant_discovery_degraded": tenant_discovery_degraded,
        "checked_at": (now - timedelta(seconds=max(0.0, age or 0.0))).isoformat(),
        "cached": not ran,
    }


# ---------------------------------------------------------------------------
# Activation routes (STAGE -> PAUSE -> SUBMIT)
# ---------------------------------------------------------------------------

class _RoleSel(BaseModel):
    id: Optional[str] = None
    hours: Optional[float] = None
    # Cross-tenant disambiguator. Entra BUILT-IN directory roles share the same
    # template roleDefinitionId AND scope "/" across tenants, so their id
    # (plane|roleDefId|scope) collides between tenants. When the UI sends
    # tenant_id, only the matching tenant's instance is selected — preventing a
    # single selection from activating in BOTH directories. None (legacy / single-
    # tenant clients) falls back to match-by-id-alone.
    tenant_id: Optional[str] = None


def _require_valid_justification(text: object, *, grandfathered: object = None) -> object:
    """Normalize (strip) then validate; return the stripped value, which callers MUST forward.

    Raises 422 (one standard line, before any network call) when it is too long. A value equal
    to ``grandfathered`` (an already-stored value the operator is not changing) is not rejected.
    """
    text = normalize_justification(text)
    if grandfathered is not None and text == normalize_justification(grandfathered):
        return text
    msg = justification_error(text)
    if msg:
        LOG.debug("justification rejected: %s", msg)
        raise HTTPException(status_code=422, detail=msg)
    return text


class ActivateRequest(BaseModel):
    justification: str
    roles: list[_RoleSel] = []
    dry_run: bool = True
    confirm: bool = False


class IRRequest(BaseModel):
    justification: str
    dry_run: bool = True
    confirm: bool = False


class RevokeAllRequest(BaseModel):
    confirm: bool = False


async def _resolve_max_hours(act: WebPIMActivator, role: dict) -> float:
    """Return the true policy max for a role, fetching lazily for deferred ARM roles.

    Entra roles always have a resolved ``max_duration_hours`` (the bulk map runs at
    list time).  ARM roles enumerated with ``defer_max_hours=True`` carry
    ``max_duration_hours=None`` and ``max_deferred=True``; fetch the real max now.
    Falls back to 8.0 if the fetch fails.
    """
    max_h = role.get("max_duration_hours")
    if max_h is not None:
        return float(max_h)
    # Deferred ARM role — fetch the true policy max at activation time.
    if role.get("plane") == "arm":
        try:
            fetched = await act._arm_max_hours(role["scope"], role["role_definition_id"])
            log_pim_recovered("Fetch of ARM policy max (defaulting to 8h)")
            return float(fetched)
        except Exception as exc:  # noqa: BLE001 - fall back to conservative default
            log_pim_failure("Fetch of ARM policy max (defaulting to 8h)", exc,
                            detail=f"{role.get('display_name')} scope={role.get('scope')}")
            return 8.0
    # Entra should never be deferred, but guard defensively.
    return 8.0


async def _activate_set(
    justification: str,
    selector: Callable[[list[dict]], Sequence[tuple[dict, Optional[float]]]],
    *,
    confirm: bool,
    duration_hours: Optional[float],
    require_full_coverage: bool = False,
    on_progress: Optional[Callable[[int, int], None]] = None,
) -> dict:
    """Shared activation core. ``selector(eligible)`` returns (role, requested_hours) list.

    ``on_progress(done, total)``, when given, is invoked synchronously after each
    role in the per-role activation loop finishes (success or error) — gap-035's
    async SUBMIT job uses this to report done/total progress while the sequential
    writes run off the request path. Never allowed to raise into the activation
    loop; a callback failure is swallowed.

    Uses ``defer_max_hours=True`` to enumerate eligible roles quickly (skipping
    per-role ARM policy GETs).  The true policy max for any ARM role marked
    ``max_deferred=True`` is fetched lazily here, before ``_cap_hours`` runs, so
    the cap is always applied against the real max — never None.

    ``require_full_coverage``: set True by callers whose ``selector`` filters
    ``eligible`` in place and can never emit a ``_not_eligible`` stub for a role
    it didn't see (e.g. ``activate_ir()``'s "whatever is currently IR-tagged"
    selection). For those callers the gap-015 stub-plane retry below has nothing
    to detect — a role missing because its plane was never enumerated simply
    vanishes from ``eligible``, and therefore from ``results``, with zero
    signal. When True, any plane not already covered by a fresh cache hit is
    topped up unconditionally, before the first ``selector()`` call, sacrificing
    the TD-11 no-needless-re-enumeration optimization for this (infrequent,
    break-glass) caller in exchange for correctness.
    """
    if not justification.strip():
        LOG.warning("activate rejected: justification is required")
        raise HTTPException(status_code=422, detail="justification is required")
    settings = load_pim_settings(_CFG)
    is_dry = not confirm
    async with make_client(_CFG, timeout=_PIM_HTTP_TIMEOUT_S) as client:
        try:
            # Pre-flight session + tenant discovery. Splat-tolerant: this call site
            # doesn't need the gap-071 degraded flag (only /eligible and /active do).
            app, username, _base, tenant_ids, name_map, *_ = await _resolve_session(client, force=True)
        except (_AuthRequired, AuthError) as exc:
            raise _auth_error(str(exc))
        # Re-use cached eligible roles when fresh (same key as /eligible GET) to avoid
        # a full re-enumeration on every activate call.  The common path is
        # page-load → select → activate, so the cache is typically warm.
        # Also check single-plane cache entries: the UI may have loaded eligible
        # roles via ?planes=entra (plane token "entra") and/or ?planes=arm (plane
        # token "arm") as two SEPARATE calls (FORGE's loadPimData() does exactly
        # this — see docs/app-prototype.html — and never issues a combined-planes
        # request, so a combined ":all" cache entry is often never populated at
        # all). TD-11 part B: match on identity + plane only (NOT an exact key
        # including this call's own freshly-discovered tenant_ids) — tenant
        # discovery is a live per-call ARM operation that can legitimately
        # diverge between the /eligible call that populated the cache and this
        # activate call, and an exact-key miss would otherwise force a
        # re-enumeration whose (possibly degraded) tenant set mis-attributes
        # the activation. See _find_fresh_eligible_cache().
        #
        # gap-015: an entra-only cache hit must NEVER stand in for the arm plane
        # too. An entra-only enumeration never queries ARM at all, so its
        # arm_error/arm_incomplete are always None — reusing it wholesale as "the
        # eligible set" silently drops every ARM role from matching with no
        # failure signal whatsoever (reported "not-eligible", not
        # "arm-unavailable"). Track exactly which plane(s) a cache hit actually
        # covers; only enumerate a plane fresh when nothing at all was cached for
        # it, or when the selector turns out to actually need it (see the
        # stub-plane retry below) — never eagerly, so a caller that only wants an
        # Entra role still avoids the (possibly 100s+) ARM enumeration.
        ttl = _eligible_cache_ttl()
        now_dt = datetime.now(timezone.utc)
        eligible: list[dict] = []
        arm_error: Optional[str] = None
        arm_incomplete: Optional[str] = None
        # Per-tenant enumeration-failure notes (e.g. one-tenant auth drop) collected across
        # every cache hit + top-up in this call, surfaced to the caller so an
        # activation-time failure is never silent (gap: previously discarded).
        tenant_notes: list[dict] = []
        covered_planes: set[str] = set()
        if ttl > 0:
            _all_hit = _find_fresh_eligible_cache(username or "unknown", ttl, now_dt, ("all",))
            if _all_hit is not None:
                _cat, _cr, _ce, _ci, _ctn = _all_hit
                eligible = list(_cr)
                arm_error, arm_incomplete = _ce, _ci
                tenant_notes.extend(_ctn)
                covered_planes = {"entra", "arm"}
                LOG.debug("activate: serving %d eligible roles from combined cache", len(eligible))
            else:
                for _plane in ("entra", "arm"):
                    _hit = _find_fresh_eligible_cache(username or "unknown", ttl, now_dt, (_plane,))
                    if _hit is None:
                        continue
                    _cat, _cr, _ce, _ci, _ctn = _hit
                    eligible.extend(_cr)
                    arm_error = arm_error or _ce
                    arm_incomplete = arm_incomplete or _ci
                    tenant_notes.extend(_ctn)
                    covered_planes.add(_plane)
                if covered_planes:
                    LOG.debug(
                        "activate: serving %d eligible roles from per-plane cache (%s)",
                        len(eligible), sorted(covered_planes),
                    )

        async def _top_up(planes: tuple[str, ...]) -> None:
            """Enumerate exactly ``planes`` fresh and fold the results in."""
            nonlocal arm_error, arm_incomplete
            try:
                _new, _ae, _ai, _tn = await _enumerate_tenants(
                    client, app, username, tenant_ids, name_map,
                    defer_max_hours=True, planes=planes)
            except (_AuthRequired, AuthError) as exc:
                raise _auth_error(str(exc))
            eligible.extend(_new)
            tenant_notes.extend(_tn)
            covered_planes.update(planes)
            if "arm" in planes:
                arm_error = arm_error or _ae
                arm_incomplete = arm_incomplete or _ai
            # Persist this enumeration under the same key `/eligible` uses, so the
            # live SUBMIT that follows a STAGE reuses it instead of paying the full
            # (2-3 min) multi-tenant enumeration a second time. Previously `_top_up`
            # dropped its result on the floor: STAGE enumerated, discarded, then
            # SUBMIT enumerated again — two full costs inside one operator action.
            # Mirrors list_eligible()'s guard: an arm_error result is never cached,
            # so a post-consent re-enumeration isn't blocked by a stale "no ARM
            # roles" entry.
            if ttl > 0 and not ("arm" in planes and _ae is not None):
                _k = _aggregate_cache_key(username or "unknown", tenant_ids, planes)
                _now = datetime.now(timezone.utc)
                # gap-071 cache-coverage gate (same discipline as list_eligible()'s
                # write site): computed BEFORE either write, so a smaller-coverage
                # top-up never shadows an existing fresher, larger-coverage entry.
                if not _should_skip_cache_write(_k, ttl, _now):
                    _ELIGIBLE_CACHE[_k] = (_now, _new, _ae, _ai, _tn)
                    await asyncio.to_thread(_save_disk_cache, _k, _new, _ae, _ai, _tn)

        if not covered_planes:
            # Nothing at all was cached and fresh — same as the old `if not
            # eligible:` fallback: run the normal (both-planes) enumeration.
            await _top_up(tuple(sorted({"entra", "arm"})))
        elif require_full_coverage:
            # gap-015 mirror direction: a partial cache hit (e.g. :arm fresh,
            # :entra expired) is not enough for a stubless selector — top up
            # whatever plane(s) aren't covered yet, unconditionally, so a role
            # on the uncovered plane never silently disappears from `eligible`.
            _uncovered = tuple(sorted({"entra", "arm"} - covered_planes))
            if _uncovered:
                await _top_up(_uncovered)
        _decorate(eligible, settings)
        chosen = selector(eligible)

        # gap-015: a `_not_eligible` stub whose id encodes a plane this call
        # never actually enumerated (because a same-identity cache entry for a
        # DIFFERENT plane looked "fresh enough" to serve) is a false negative,
        # not a genuine ineligibility. Top up exactly the plane(s) implicated
        # and re-select before reporting anything as not-eligible.
        _missing = {"entra", "arm"} - covered_planes
        _stub_planes = {
            p for p in _missing
            if any(
                r.get("_not_eligible") and str(r.get("id") or "").startswith(f"{p}|")
                for r, _ in chosen
            )
        }
        if _stub_planes:
            await _top_up(tuple(sorted(_stub_planes)))
            _decorate(eligible, settings)
            chosen = selector(eligible)

        # A role must be activated through an activator bound to ITS OWN tenant —
        # routing a tenant-B role through a tenant-A activator hits the wrong
        # directory. Build (lazily, once) one activator per distinct tenant_id of
        # the chosen roles. Roles with no tenant_id (single-tenant callers / the
        # frozen tests' fakes) route to the default (home-authority) activator.
        act_cache: dict[Optional[str], WebPIMActivator] = {}

        async def _act_for(tenant_id: Optional[str]) -> WebPIMActivator:
            if tenant_id not in act_cache:
                act_cache[tenant_id] = await _activator(
                    client, justification=justification, dry_run=is_dry,
                    tenant_id=tenant_id, app=app, username=username,
                )
            return act_cache[tenant_id]

        # Plane toggles: gate activation, never enumeration.
        _entra_enabled: bool = bool(settings.get("request_entra", True))
        _arm_enabled: bool = bool(settings.get("request_arm", True))

        # gap-023 root cause: every role carrying `max_deferred=True` costs two
        # sequential ARM round-trips in `_resolve_max_hours()` (policy-assignment
        # list + policy GET). Run inline in the per-role loop below, a large ARM-role
        # selection can burn minutes here *before the first activation POST* — the
        # client aborts mid-STAGE, `onConfirm` never fires, and nothing is ever
        # submitted (the reported "times out, nothing activates").
        #
        # These are read-only GETs on the ARM audience (`_a_headers()`); unlike the
        # Graph path they never touch the activator's `_active_graph_scope` probe
        # state, so they are safe to overlap. Resolve them up-front, bounded.
        #
        # Results land in a CALL-LOCAL map, never written back onto the role dicts:
        # `eligible` is a shallow copy, so its role dicts are the very objects held
        # by `_ELIGIBLE_CACHE`. Mutating them would (a) race between two concurrent
        # activate requests sharing the cache entry, and (b) persist a value past
        # this call. (b) is the dangerous half: `_arm_max_hours()` does NOT raise on
        # a failed policy GET -- it logs and returns a conservative 8.0h DEFAULT --
        # so a write-back cannot distinguish a real 8h max from a defaulted one, and
        # would cache 8.0h for a role whose true policy max is lower, making
        # `_cap_hours()` request more elevation time than policy allows on every
        # later call in the TTL. Recomputing per call costs one bounded concurrent
        # sweep (about a second per role); correctness wins over that.
        _resolved: dict[str, float] = {}

        def _prefetch_key(role: dict) -> str:
            return f"{role.get('tenant_id') or ''}|{role.get('id') or ''}"

        _prefetch = [
            role for role, _ in chosen
            if _arm_enabled
            and role.get("plane") == "arm"
            and not role.get("_not_eligible")
            and not role.get("excluded")
            and role.get("max_duration_hours") is None
        ]
        if _prefetch:
            # Build one activator per tenant serially first: `_act_for()` is a lazy
            # read-modify-write on `act_cache` and would race under gather().
            _acts: dict[Optional[str], WebPIMActivator] = {}
            for _role in _prefetch:
                _tid = _role.get("tenant_id")
                if _tid in _acts:
                    continue
                try:
                    _acts[_tid] = await _act_for(_tid)
                except (_AuthRequired, AuthError):
                    continue  # the per-role loop below reports this as an error

            _sem = asyncio.Semaphore(_arm_policy_concurrency())

            async def _prefetch_max(role: dict) -> None:
                act = _acts.get(role.get("tenant_id"))
                if act is None:
                    return
                async with _sem:
                    _resolved[_prefetch_key(role)] = await _resolve_max_hours(act, role)

            await asyncio.gather(
                *(_prefetch_max(r) for r in _prefetch), return_exceptions=True
            )
            LOG.debug("activate: pre-resolved %d deferred ARM policy max(es)", len(_prefetch))

        results: list[dict[str, Any]] = []

        # Role/resource + PASS/FAIL/WARN status is the only per-role signal the Web
        # UI Activity Log needs (gap-062-adjacent request) — the full per-field
        # result (error text, hours, error_code) stays in the API response /
        # on-disk transcript. STAGE (dry-run) previews are silent here; only a
        # live SUBMIT (confirm=True / not is_dry) produces a real pass/fail.
        _STATUS_UI = {
            "activated": "pass", "requested": "pass", "already-active": "pass",
            "already-requested": "pass",
            "pending-approval": "warn", "excluded": "warn", "plane-disabled": "warn",
            "denied": "fail", "failed": "fail", "error": "fail",
            "not-eligible": "fail", "arm-unavailable": "fail",
        }

        def _log_role_result(role: dict, result: dict) -> None:
            if is_dry:
                return
            status = str(result.get("status", ""))
            ui_status = _STATUS_UI.get(status, "warn")
            name = role.get("display_name") or role.get("id") or "<unknown role>"
            LOG.log(
                logging.WARNING if ui_status == "fail" else logging.INFO,
                "%s: %s", name, status,
                extra={"ui_status": ui_status},
            )

        async def _process_one(role: dict, requested: Optional[float]) -> None:
            if role.get("_not_eligible"):
                # TD-11 part A: a requested role with zero matches in the
                # eligible set used internally — explicit status, never a
                # silent omission from `results`.
                # gap-014: an ARM role can fail to match here not because it's
                # genuinely ineligible but because ARM enumeration itself
                # errored/partially-failed for this call (arm_error /
                # arm_incomplete from either the cache entry or the fresh
                # _enumerate_tenants call above). Surfacing that distinctly
                # stops the caller from reading a transient enumeration
                # failure as "this role was revoked".
                _rid = str(role.get("id") or "")
                _arm_issue = (arm_error or arm_incomplete) if _rid.startswith("arm|") else None
                _res = {"id": role["id"], "display_name": role["display_name"],
                        "tenant_id": role.get("tenant_id"),
                        "status": "arm-unavailable" if _arm_issue else "not-eligible",
                        "message": _arm_issue or "Requested role not found in the current eligible set"}
                results.append(_res)
                _log_role_result(role, _res)
                return
            if role.get("excluded"):
                _res = {"id": role["id"], "display_name": role["display_name"],
                        "status": "excluded"}
                results.append(_res)
                _log_role_result(role, _res)
                return
            _plane = role.get("plane", "")
            if _plane == "entra" and not _entra_enabled:
                _res = {"id": role["id"], "display_name": role["display_name"],
                        "status": "plane-disabled"}
                results.append(_res)
                _log_role_result(role, _res)
                return
            if _plane == "arm" and not _arm_enabled:
                _res = {"id": role["id"], "display_name": role["display_name"],
                        "status": "plane-disabled"}
                results.append(_res)
                _log_role_result(role, _res)
                return
            try:
                act = await _act_for(role.get("tenant_id"))
            except (_AuthRequired, AuthError) as exc:
                _res = {"id": role["id"], "display_name": role["display_name"],
                        "plane": role["plane"], "scope_label": role["scope_label"],
                        "status": "error", "message": str(exc)}
                results.append(_res)
                _log_role_result(role, _res)
                return
            # Resolve the policy max before capping — deferred ARM roles carry None
            # until fetched here; passing None to _cap_hours raises TypeError.
            try:
                # Served from the bounded concurrent sweep above when this role was
                # prefetched; only a role the sweep skipped (or that arrived after
                # it) pays the sequential two-round-trip resolve here.
                _pk = _prefetch_key(role)
                true_max = (
                    _resolved[_pk] if _pk in _resolved
                    else await _resolve_max_hours(act, role)
                )
                hours = _cap_hours(
                    requested if requested is not None else duration_hours,
                    true_max,
                    role.get("eligibility_end"),
                )
                res = await act.activate_one(
                    role["plane"], role["role_definition_id"], role["scope"], hours
                )
            except Exception as exc:  # noqa: BLE001 - non-fatal; preserve partial results
                _res = {"id": role["id"], "display_name": role["display_name"],
                        "plane": role.get("plane", ""),
                        "scope_label": role.get("scope_label", ""),
                        "tenant_id": role.get("tenant_id"),
                        "status": "error",
                        "message": f"{type(exc).__name__}: {exc}"}
                results.append(_res)
                _log_role_result(role, _res)
                return
            _res = {"id": role["id"], "display_name": role["display_name"],
                    "plane": role["plane"], "scope_label": role["scope_label"],
                    "tenant_id": role.get("tenant_id"),
                    "tenant_name": role.get("tenant_name"), **res}
            results.append(_res)
            _log_role_result(role, _res)

        # Sequential BY DESIGN: roleAssignmentScheduleRequests is non-idempotent,
        # so per-role writes must never be parallelized (minutes of server-side time
        # for a large role set — that cost is why gap-035's async job/poll contract exists;
        # it is not something to "fix" by adding concurrency here).
        _total = len(chosen)
        for _idx, (role, requested) in enumerate(chosen, start=1):
            await _process_one(role, requested)
            if on_progress is not None:
                try:
                    on_progress(_idx, _total)
                except Exception:  # noqa: BLE001 - progress reporting must never break activation
                    LOG.debug("on_progress callback raised; ignoring", exc_info=True)
    if not is_dry:
        _drop_active_memo_after_write()
    return {"results": results, "dry_run": is_dry, "tenant_notes": tenant_notes}


@router.post("/activate")
async def activate(req: ActivateRequest, background_tasks: BackgroundTasks) -> Any:
    """Activate selected roles, each at its policy max (or per-role override).

    ``confirm=false`` (STAGE / dry-run) stays synchronous: 200,
    ``{"results": [...], "dry_run": true}``. ``confirm=true`` (live SUBMIT) is
    dispatched as a background job (gap-035 — see the _ACTIVATE_JOBS module
    comment) and returns 202, ``{"job_id", "status", "total", "done"}``
    immediately; poll ``GET /activate/status/{job_id}`` for progress/results.
    """
    # Each selection is (id, tenant_id, hours). A selection with tenant_id=None
    # matches any tenant's instance of that id (legacy/single-tenant); a selection
    # with tenant_id matches ONLY that tenant's instance — so a cross-tenant
    # duplicate id activates exactly the intended directory, never both.
    justification = _require_valid_justification(req.justification)
    wanted = [(r.id, r.tenant_id, r.hours) for r in req.roles if r.id]

    def _select(eligible: list[dict]):
        # TD-11 part A: the original version of this loop only walked `eligible`
        # and appended a match when found — a `wanted` entry with NO match in
        # `eligible` (e.g. the eligible set used internally has drifted from
        # what the caller last saw) silently produced nothing, so that role
        # never reached _activate_set()'s per-role status loop at all. Track
        # which `wanted` entries matched (the original match/collect logic is
        # UNCHANGED — one tenant_id=None selection can still match multiple
        # eligible entries across tenants) and append an explicit stub for any
        # that matched zero entries, so _activate_set() can emit a status for it.
        out = []
        matched = [False] * len(wanted)
        # A wanted[i] with sel_tid=None is intentionally allowed to match
        # multiple DISTINCT-tenant eligible entries (fan-out activation across every
        # tenant the role is eligible in). But if `eligible` ever contains two entries
        # for the SAME (role id, tenant_id) pair -- which would mean a double PIM
        # submission with no client retry involved -- there must be a guard against
        # matching wanted[i] twice for that identical pair. Dedup on (wanted-index,
        # actual tenant_id) so a true duplicate collapses to one activate_one() call
        # while cross-tenant fan-out (different tenant_id per match) still works.
        seen_pairs: set[tuple[int, Optional[str]]] = set()
        for role in eligible:
            for i, (sel_id, sel_tid, sel_hours) in enumerate(wanted):
                if role["id"] == sel_id and (sel_tid is None
                                             or role.get("tenant_id") == sel_tid):
                    pair = (i, role.get("tenant_id"))
                    if pair in seen_pairs:
                        continue
                    seen_pairs.add(pair)
                    out.append((role, sel_hours))
                    matched[i] = True
                    break
        for i, (sel_id, sel_tid, sel_hours) in enumerate(wanted):
            if not matched[i]:
                out.append(({
                    "id": sel_id,
                    "display_name": sel_id,
                    "tenant_id": sel_tid,
                    "_not_eligible": True,
                }, sel_hours))
        return out

    settings = load_pim_settings(_CFG)
    default_h = settings["default_duration_hours"] or None  # 0 => use policy max

    if not req.confirm:
        # STAGE / dry-run — fast (no live writes); stays synchronous, unchanged
        # response contract (200, {"results": [...], "dry_run": true}).
        return await _activate_set(justification, _select, confirm=False,
                                   duration_hours=default_h)

    # Live SUBMIT (confirm=true) — gap-035: dispatch as a background job and
    # return 202 immediately. See the _ACTIVATE_JOBS module comment.
    job_id = str(uuid.uuid4())
    job: dict[str, Any] = {
        "job_id": job_id,
        "status": "running",
        "total": len(wanted),
        "done": 0,
        "results": [],
        "dry_run": False,
        "error": None,
        "tenant_notes": [],
        "started_at": datetime.now(timezone.utc).isoformat(),
    }
    _ACTIVATE_JOBS[job_id] = job

    def _on_progress(done: int, total: int) -> None:
        job["done"] = done
        job["total"] = total

    async def _run_job() -> None:
        try:
            result = await _activate_set(
                justification, _select, confirm=True,
                duration_hours=default_h, on_progress=_on_progress,
            )
        except HTTPException as exc:
            job["status"] = "error"
            job["error"] = exc.detail if isinstance(exc.detail, str) else json.dumps(exc.detail)
        except Exception as exc:  # noqa: BLE001 - background job must never crash the server
            LOG.exception("Async PIM activation job %s failed", job_id)
            job["status"] = "error"
            job["error"] = f"{type(exc).__name__}: {exc}"
        else:
            async with _ACTIVATE_JOBS_LOCK:
                job["results"] = result.get("results", [])
                job["dry_run"] = result.get("dry_run", False)
                job["tenant_notes"] = result.get("tenant_notes", [])
                job["done"] = job["total"]
                job["status"] = "complete"

    background_tasks.add_task(_run_job)
    return JSONResponse(status_code=202, content={
        "job_id": job_id, "status": "running", "total": job["total"], "done": 0,
    })


@router.get("/activate/status/{job_id}")
async def activate_status(job_id: str) -> dict:
    """Poll target for an async SUBMIT job started by ``POST /activate`` (gap-035)."""
    job = _ACTIVATE_JOBS.get(job_id)
    if job is None:
        LOG.warning("activate_status: unknown job_id %r", job_id)
        raise HTTPException(status_code=404, detail=f"Unknown activation job_id: {job_id}")
    return {
        "job_id": job["job_id"],
        "status": job["status"],
        "total": job["total"],
        "done": job["done"],
        "results": job["results"],
        "dry_run": job["dry_run"],
        "error": job["error"],
        "tenant_notes": job.get("tenant_notes", []),
        "started_at": job["started_at"],
    }


@router.post("/activate-ir")
async def activate_ir(req: IRRequest) -> dict:
    """Activate only IR-tagged roles for the configured IR duration (default 4h)."""
    justification = _require_valid_justification(req.justification)
    settings = load_pim_settings(_CFG)
    ir_hours = float(settings["ir_duration_hours"] or 4)

    def _select(eligible: list[dict]):
        return [(role, ir_hours) for role in eligible if role.get("ir") and not role.get("excluded")]

    return await _activate_set(justification, _select, confirm=req.confirm,
                               duration_hours=ir_hours, require_full_coverage=True)


# ---------------------------------------------------------------------------
# Deactivation routes
# ---------------------------------------------------------------------------

class _DeactivateSel(BaseModel):
    id: str
    # Cross-tenant disambiguator (see _RoleSel.tenant_id). None → match by id alone.
    tenant_id: Optional[str] = None


class DeactivateRequest(BaseModel):
    # ``ids`` (bare match_keys) is the legacy/single-tenant contract. ``selections``
    # lets a multi-tenant UI disambiguate a match_key that collides across tenants
    # (Entra built-in directory roles share template id + scope "/"). When both are
    # present they are merged; a selection's tenant_id pins the deactivation to the
    # active instance in THAT tenant.
    ids: list[str] = []
    selections: list[_DeactivateSel] = []
    justification: str = "Deactivated via SECOPS FORGE"


@router.post("/deactivate")
async def deactivate(req: DeactivateRequest) -> dict:
    """Deactivate selected active roles (resolved against the live active list)."""
    justification = _require_valid_justification(req.justification)
    async with make_client(_CFG, timeout=_PIM_HTTP_TIMEOUT_S) as client:
        try:
            # Splat-tolerant: deactivate() doesn't need the gap-071 degraded flag.
            app, username, _base, tenant_ids, name_map, *_ = await _resolve_session(client, force=True)
            active, tenant_notes = await _list_active_all_tenants(
                client, app, username, tenant_ids, name_map,
                justification=justification)
        except (_AuthRequired, AuthError) as exc:
            raise _auth_error(str(exc))
        # Key on match_key (plane|bare-GUID|scope) — the same id the UI sends. Keying
        # on the full role_definition_id would miss ARM (scope-qualified) deactivations.
        # Multimap (not 1:1) because an Entra built-in role's match_key collides across
        # tenants; a plain dict would silently drop all but the last tenant's instance.
        by_key: dict[str, list[dict]] = {}
        for a in active:
            by_key.setdefault(_match_key(a), []).append(a)

        # Each active role carries its own tenant_id; deactivate it through an
        # activator bound to THAT tenant (built lazily, once per tenant).
        act_cache: dict[Optional[str], WebPIMActivator] = {}

        async def _act_for(tenant_id: Optional[str]) -> WebPIMActivator:
            if tenant_id not in act_cache:
                act_cache[tenant_id] = await _activator(
                    client, justification=justification,
                    tenant_id=tenant_id, app=app, username=username,
                )
            return act_cache[tenant_id]

        # Merge legacy ids (tenant unspecified) with tenant-pinned selections.
        wanted: list[tuple[str, Optional[str]]] = (
            [(rid, None) for rid in req.ids]
            + [(s.id, s.tenant_id) for s in req.selections]
        )

        results: list[dict[str, Any]] = []
        try:  # the live listing above reached the engine: invalidate whatever the per-role outcomes
            for rid, sel_tid in wanted:
                candidates = by_key.get(rid, [])
                if sel_tid is not None:
                    candidates = [a for a in candidates if a.get("tenant_id") == sel_tid]
                if not candidates:
                    results.append({"id": rid, "status": "not_active"})
                    continue
                for a in candidates:  # tenant-pinned -> 1; legacy -> all instances of id
                    try:
                        act = await _act_for(a.get("tenant_id"))
                    except (_AuthRequired, AuthError) as exc:
                        results.append({"id": rid, "display_name": a["display_name"],
                                        "tenant_id": a.get("tenant_id"),
                                        "status": "error", "message": str(exc)})
                        continue
                    res = await act.deactivate_one(
                        a["plane"], a["role_definition_id"], a["scope"],
                        linked_eligibility_id=a.get("linked_eligibility_id", ""),
                    )
                    results.append({"id": rid, "display_name": a["display_name"],
                                    "tenant_id": a.get("tenant_id"), **res})
        finally:
            _drop_active_memo_after_write()
    return {"results": results, "tenant_notes": tenant_notes}


@router.post("/revoke-all")
async def revoke_all(req: Optional[RevokeAllRequest] = None) -> dict:
    """Emergency: deactivate ALL self-activated roles (Entra + ARM) in every tenant.

    STAGE -> PAUSE -> SUBMIT: ``confirm=false`` (default) returns a dry-run preview
    of what would be cancelled.  The HTML confirmation dialog sets ``confirm=true``
    after the user types 'REVOKE' — that is the live execution path.
    """
    is_dry = req is None or not req.confirm
    async with make_client(_CFG, timeout=_PIM_HTTP_TIMEOUT_S) as client:
        try:
            # Splat-tolerant: revoke_all() doesn't need the gap-071 degraded flag.
            app, username, _base, tenant_ids, name_map, *_ = await _resolve_session(client, force=True)
        except (_AuthRequired, AuthError) as exc:
            raise _auth_error(str(exc))

        async def _revoke(tid: str) -> list[dict]:
            try:
                act = await _activator(
                    client, justification="Emergency revoke via SECOPS FORGE",
                    tenant_id=tid, app=app, username=username,
                    dry_run=is_dry)
                out = await act.cancel_all_roles()
            except Exception as exc:  # noqa: BLE001 - per-tenant failure is skip-with-note
                return [{"tenant_id": tid, "tenant_name": _tname(tid, name_map),
                         "status": "error", "message": _engine_safe_exc(exc)}]
            for r in out:
                r["tenant_id"] = tid
                r["tenant_name"] = _tname(tid, name_map)
            return out

        per_tenant = await asyncio.gather(
            *(_revoke(tid) for tid in tenant_ids), return_exceptions=True
        )
    results: list[dict] = []
    for res in per_tenant:
        if isinstance(res, BaseException):
            results.append({"status": "error", "message": type(res).__name__})
        else:
            results.extend(res)
    if not is_dry:
        _drop_active_memo_after_write()
    return {"results": results, "dry_run": is_dry}


# ---------------------------------------------------------------------------
# Settings routes
# ---------------------------------------------------------------------------

@router.get("/settings")
async def get_settings() -> dict:
    cur = load_pim_settings(_CFG)
    return {**cur, "max_justification_chars": MAX_JUSTIFICATION_CHARS,
            "default_justification_too_long": justification_error(cur.get("default_justification")) is not None}


@router.put("/settings")
async def put_settings(body: dict) -> dict:
    from api.secrets import rw_is_unlocked  # noqa: PLC0415
    if not rw_is_unlocked():
        LOG.debug("put_settings rejected: RW is locked")
        raise HTTPException(status_code=409, detail="RW is locked — unlock RW credentials before changing PIM settings")
    if body.get("default_justification") is not None:
        # An unchanged stored default (possibly saved before the cap) must not block other saves.
        body = {**body, "default_justification": _require_valid_justification(
            body["default_justification"],
            grandfathered=load_pim_settings(_CFG).get("default_justification"))}
    saved = save_pim_settings(body, _CFG)
    return {**saved, "max_justification_chars": MAX_JUSTIFICATION_CHARS,
            "default_justification_too_long": justification_error(saved.get("default_justification")) is not None}


# ---------------------------------------------------------------------------
# Schedule routes
# ---------------------------------------------------------------------------

# Path to the pim-schedule.ps1 manager; resolved once at import time.
_SCHED_SCRIPT: Path = Path(__file__).resolve().parents[1] / "scripts" / "pim-schedule.ps1"

# HH:MM validation — 24-hour, zero-padded.
_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def _run_pim_schedule(*ps_args: str) -> Optional[dict]:
    """Shell out to pim-schedule.ps1 and return parsed JSON or None on any failure.

    Uses powershell.exe with -NonInteractive -NoProfile to avoid prompts/profiles.
    Non-zero exit code or any exception degrades gracefully → caller gets None.
    Always called via loop.run_in_executor to avoid blocking the async event loop.
    """
    cmd = [
        "powershell.exe",
        "-NonInteractive",
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", str(_SCHED_SCRIPT),
    ] + list(ps_args)
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30,
        )
        raw = result.stdout.strip()
        if not raw:
            return None
        # PowerShell 5.1 may emit a UTF-8 BOM; strip it defensively.
        raw = raw.lstrip("﻿")
        return json.loads(raw)
    except Exception as exc:  # noqa: BLE001 — degrade to None on any failure
        LOG.warning("pim-schedule.ps1 invocation failed: %s: %s", type(exc).__name__, exc)
        return None


def _schedule_payload() -> dict:
    """Build the GET /schedule response shape.

    Sources:
    - Desired config (enabled/time/justification/planes): fresh load_config().pim.*
    - Task registration state: pim-schedule.ps1 -Action Status
    - Heartbeat staleness: shared.schedule.read_heartbeat() + is_stale()
    - Per-role last-run detail: shared.schedule.read_last_run_results() (fix-066)
      — azure-pim-requestor.py's own results table, written every run so the
      WebUI can show real per-role status/error_code instead of only an
      aggregate exit code. Absent for any run that predates fix-066 or that
      failed before reaching the summary stage (e.g. auth failure) — the
      heartbeat's exit_code/detail remain the authoritative pass/fail signal.

    Never raises — degrades to None/false for the OS-derived fields on any failure.
    """
    # Always fresh-load: a PUT may have just written config.local.toml.
    cfg = load_config()
    pim = cfg.pim

    # Shell out for live Task Scheduler state.
    status = _run_pim_schedule("-Action", "Status")

    registered: Optional[bool] = status.get("registered") if status else None
    last_run: Optional[str] = status.get("last_run_time") if status else None
    last_result: Optional[Any] = status.get("last_task_result") if status else None
    next_run: Optional[str] = status.get("next_run_time") if status else None

    hb = read_heartbeat()
    stale = is_stale(hb)

    last_run_results = read_last_run_results()
    last_run_roles = last_run_results.get("results") if last_run_results else None
    last_run_roles_timestamp = last_run_results.get("timestamp") if last_run_results else None

    # PIM-03: "times" is the multi-time list (falls back to [schedule_time] when
    # schedule_times is unset); "time" is kept as times[0] so existing frontend
    # JS reading the single legacy field keeps working unchanged.
    times = effective_schedule_times(pim)

    return {
        "enabled": pim.schedule_enabled,
        "time": times[0],
        "times": times,
        "justification": pim.schedule_justification,
        "planes": pim.schedule_planes,
        "registered": registered,
        "last_run": last_run,
        "last_result": last_result,
        "next_run": next_run,
        "heartbeat_stale": stale,
        "last_run_roles": last_run_roles,
        "last_run_roles_timestamp": last_run_roles_timestamp,
    }


@router.get("/schedule")
async def get_schedule() -> dict:
    """Return the current schedule config + live Task Scheduler state + heartbeat status.

    Never throws — OS-derived fields degrade to None when the task is absent or
    PowerShell cannot be reached.
    """
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _schedule_payload)


class ScheduleUpdateRequest(BaseModel):
    enabled: bool
    time: str
    justification: Optional[str] = None
    planes: Optional[str] = None
    # PIM-03: optional list of HH:MM times for multiple daily activation windows.
    # Omitted/empty -> legacy single-time behaviour (times = [time]). Present ->
    # multi-time scheduling; `time` is still required by the model for back-compat
    # callers but is ignored in favour of times[0] when `times` is given.
    times: Optional[list[str]] = None


@router.put("/schedule")
async def put_schedule(body: ScheduleUpdateRequest) -> dict:
    """Persist schedule settings and register / unregister the Windows Scheduled Task.

    Validates ``time``/``times`` (HH:MM 24-hour) before any write.  Inherits the
    current ``justification`` and ``planes`` when the caller omits them (never
    blanks them out).  Returns the same shape as GET /schedule.

    PIM-03: when ``times`` is a non-empty list, every entry is validated and the
    task is registered with one trigger per time (multi-time daily schedule).
    When ``times`` is omitted/empty, behaviour is identical to the pre-PIM-03
    single-``time`` contract.
    """
    from api.secrets import rw_is_unlocked  # noqa: PLC0415
    if not rw_is_unlocked():
        LOG.debug("put_schedule rejected: RW is locked")
        raise HTTPException(status_code=409, detail="RW is locked — unlock RW credentials before changing PIM schedule")

    sched_justification = _require_valid_justification(body.justification)
    times = [t for t in (body.times or []) if t] or [body.time]
    for t in times:
        if not _TIME_RE.match(t):
            LOG.warning("put_schedule rejected invalid time value: %r", t)
            raise HTTPException(
                status_code=422,
                detail=f"time must be HH:MM (24-hour, zero-padded); got {t!r}",
            )

    # Inherit current config values for optional fields that were omitted.
    cfg_now = load_config()
    pim_now = cfg_now.pim
    justification = sched_justification if sched_justification is not None else pim_now.schedule_justification
    planes = body.planes if body.planes is not None else pim_now.schedule_planes

    # Persist to config.local.toml (atomic write inside write_pim_schedule).
    # Legacy callers (no `times` field) hit the EXACT pre-PIM-03 call shape —
    # write_pim_schedule's `times` kwarg is omitted entirely, not passed as
    # None, so existing call-signature assertions in tests/test_api_schedule.py
    # keep passing unchanged. Multi-time callers pass `times=` explicitly.
    _write_kwargs: dict[str, Any] = {
        "enabled": body.enabled,
        "time": times[0],
        "justification": justification,
        "planes": planes,
    }
    if body.times:
        _write_kwargs["times"] = times
    ok = write_pim_schedule(**_write_kwargs)
    if not ok:
        LOG.warning("write_pim_schedule failed — config not persisted")

    # Apply the task registration change immediately (via executor — subprocess.run blocks).
    # Legacy single-time callers get the exact pre-PIM-03 "-Time <value>" invocation;
    # multi-time callers get "-Times <comma-list>" (one trigger per entry, same task).
    loop = asyncio.get_running_loop()
    if body.enabled:
        if body.times:
            await loop.run_in_executor(
                None, _run_pim_schedule, "-Action", "Register", "-Times", ",".join(times),
            )
        else:
            await loop.run_in_executor(
                None, _run_pim_schedule, "-Action", "Register", "-Time", times[0],
            )
    else:
        await loop.run_in_executor(None, _run_pim_schedule, "-Action", "Unregister")

    # Return the post-write schedule state (reads the freshly-written config).
    return await loop.run_in_executor(None, _schedule_payload)
