"""api/auth_reset.py -- unified auth/PIM-cache recovery endpoint.

``POST /api/auth/reset`` gives the operator ONE place to recover from auth-cache
staleness, replacing the hand-rolled workflow of deleting ``token_cache.bin`` and
the DPAPI keyring entries. Four scopes, each with the SAME preview-then-confirm
safety gate (stage, pause, submit):

  - ``msal``            -- evict every cached MSAL account (sign-out-and-clear).
  - ``ro``               -- lock the RO credential tier.
  - ``rw``               -- lock the RW credential tier.
  - ``pim-tenant:{id}``  -- clear ONE tenant's cached PIM eligible/active roles
                            (D-02, operator-locked) without touching sign-in,
                            RO, RW, or any OTHER tenant's cache entries.

A request with ``confirm: false`` (the default) is a PREVIEW: it reports what
WOULD be cleared and mutates nothing. Only ``confirm: true`` performs the clear.
One route with an explicit marker -- not two routes -- keeps the preview and the
action provably describing the same operation.

Every confirm appends exactly one audit event via ``shared/audit.py``, naming the
scope and the actor; no response body (preview or confirm) ever carries a
credential value, token, or claim.

Delegates rather than reimplements: MSAL eviction goes through
``api.pim``'s existing app builder + ``remove_account()``
(never a raw ``token_cache.bin`` delete/truncate, which would race MSAL's own
persisted-cache write cycle); RO/RW locking calls ``api.secrets``'s existing
``/lock-ro``/``/lock-rw`` route functions so the idle-timer reset and status
bookkeeping happen exactly once, in one place.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

import api.pim as pim
import api.secrets as secrets_api
from shared import secrets as shared_secrets
from shared.audit import AuditEvent, append_audit_event, current_actor
from shared.auth import cache_path
from shared.troubleshooter import ErrorClass, classify_exception, translate_error, ui_status_for

# Note: every branch in this router raises/returns plain exceptions, never an
# MSAL ``acquire_token_*`` RESULT DICT (the shape ``classify_msal_result()``
# classifies) -- no branch here calls ``acquire_token_*`` directly. If a
# future scope needs that path, classify the dict via
# ``shared.troubleshooter.classify_msal_result()`` before falling back to
# ``classify_exception()`` below.

LOG = logging.getLogger(__name__)
router = APIRouter()

_BARE_SCOPES = {"msal", "ro", "rw"}
_PIM_TENANT_PREFIX = "pim-tenant:"


class ResetBody(BaseModel):
    """Request body for ``POST /api/auth/reset``.

    ``confirm`` defaults to ``False`` -- preview is the default. Only an
    explicit ``true`` performs the destructive action.
    """

    scope: str
    confirm: bool = False


def _invalid_scope_error(scope: str) -> HTTPException:
    return HTTPException(
        status_code=400,
        detail={
            "message": (
                f"Unrecognized scope {scope!r}. Valid scopes: "
                "msal, ro, rw, pim-tenant:{tenant_id}."
            ),
        },
    )


def _parse_scope(raw: str) -> tuple[str, Optional[str]]:
    """Parse and validate a scope string into ``(kind, tenant_id)``.

    ``kind`` is one of ``"msal"``/``"ro"``/``"rw"``/``"pim_tenant"``.
    ``tenant_id`` is set only for the ``pim_tenant`` kind. Raises
    ``HTTPException(400)`` for anything unrecognized, or a ``pim-tenant:``
    suffix that fails the GUID check -- nothing is cleared for either failure.
    The tenant's presence in the KNOWN tenant set is checked separately by
    ``_validate_known_tenant()`` (it needs live process state this pure parser
    should not reach into).
    """
    scope = (raw or "").strip()
    if scope in _BARE_SCOPES:
        return scope, None
    if scope.startswith(_PIM_TENANT_PREFIX):
        tenant_id = scope[len(_PIM_TENANT_PREFIX):].strip()
        if not pim._looks_like_guid(tenant_id):
            raise HTTPException(
                status_code=400,
                detail={"message": "tenant reset failed: the tenant id is not a valid GUID. "
                                   "Fix: pick the tenant from the menu"},
            )
        return "pim_tenant", tenant_id
    raise _invalid_scope_error(scope)


def _known_tenant_ids() -> set[str]:
    """Union of env-configured tenants, the home tenant, and the tenant segments
    parsed out of ``_ELIGIBLE_CACHE``'s keys (lowercased).

    A well-formed ``pim-tenant:{id}`` GUID must be IN this set to be accepted
    (T-10-06-02) -- prevents a well-formed-but-arbitrary GUID from driving
    per-tenant MSAL app construction against an unrelated authority.
    """
    ids = {t.lower() for t in pim._env_tenant_ids()}
    home = pim._tenant()
    if pim._looks_like_guid(home):
        ids.add(home.lower())
    for key in pim._ELIGIBLE_CACHE:
        ids |= pim._cache_key_tenant_set(key)
    return ids


def _validate_known_tenant(tenant_id: str) -> None:
    if tenant_id.lower() not in _known_tenant_ids():
        raise HTTPException(
            status_code=400,
            detail={"message": "tenant reset failed: the tenant is not a recognized tenant. "
                                   "Fix: pick the tenant from the menu"},
        )


def _record_reset_audit(scope_label: str, tenant_id: Optional[str], count: int) -> None:
    """Append exactly one ``reset``-kind audit event (shared/audit.py). Carries
    only the scope label, the tenant id (pim-tenant only), the actor, and a
    count -- never a username, token, or claim."""
    append_audit_event(AuditEvent(
        event_type="reset",
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        tier=scope_label,
        action_id=tenant_id,
        actor=current_actor(),
        key_count=count,
    ))


def _classified_error(exc: Exception, *, operation: str) -> HTTPException:
    """Classify + translate an unexpected exception into a structured 4xx/5xx --
    never a raw traceback or upstream error string (fix-083's rule, extended to
    this endpoint's own error handling). The untranslated detail is
    logged server-side only (``ui_status=suppress``); only the translated line
    reaches the ring-buffer/Activity Log."""
    cls = classify_exception(exc)
    LOG.error(
        "auth_reset %s failed: %s: %s", operation, type(exc).__name__, exc,
        extra={"ui_status": "suppress"},
    )
    translated = translate_error(cls, detail=operation)
    LOG.error(
        translated,
        extra={"ui_status": ui_status_for(cls), "ui_concept": f"auth-reset-{operation}"},
    )
    status = 400 if cls != ErrorClass.UNCLASSIFIED else 500
    return HTTPException(status_code=status, detail={"message": translated})


async def _reset_msal(confirm: bool) -> dict[str, Any]:
    """The ``msal`` scope: evict every cached MSAL account.

    Confirm builds the home app through ``api.pim``'s existing builder (so the
    frozen tests' ``patch.object(pim, "_build_app", ...)`` still intercepts it --
    never an inline MSAL app construction), then iterates
    ``app.get_accounts()`` calling ``app.remove_account()`` on each -- exactly
    what ``auth_logout()`` does, plus preview and audit. The stale eligible-role
    cache is cleared the same way ``auth_logout()`` does: stale role data must
    not outlive the identity it was read under. The cache FILE at
    ``shared.auth.cache_path()`` is never deleted or truncated:
    ``remove_account()`` operates through the cache object MSAL itself uses for
    in-memory consistency, and a file-level operation would race its own write
    cycle.

    The resolved cache path is reported in BOTH preview and confirm responses --
    gap-074's observability landing in the recovery surface, per the
    requirement that this endpoint's design be the single diagnostic-and-recovery
    surface for cache staleness, not a separate ad-hoc fix.
    """
    loop = asyncio.get_running_loop()
    app = await loop.run_in_executor(None, pim._build_app)
    accounts = app.get_accounts()
    usernames = [a.get("username") for a in accounts]
    resolved_path = str(cache_path())

    if not confirm:
        return {
            "scope": "msal",
            "confirmed": False,
            "would_clear": {"account_count": len(accounts), "usernames": usernames},
            "cache_path": resolved_path,
        }

    def _remove_all() -> None:
        for acct in accounts:
            app.remove_account(acct)

    await loop.run_in_executor(None, _remove_all)
    # Stale eligibility/activation data must not outlive the identity it was
    # read under -- mirrors auth_logout()'s own post-removal cache clear.
    pim._ELIGIBLE_CACHE.clear()
    pim.reset_pim_probe_state()  # the remembered session described the identity just removed
    _record_reset_audit("msal", None, len(accounts))
    return {
        "scope": "msal",
        "confirmed": True,
        "cleared": {"account_count": len(accounts), "usernames": usernames},
        "cache_path": resolved_path,
    }


def _pim_tenant_cache_keys(tenant_id: str) -> "set[str]":
    """``_ELIGIBLE_CACHE`` keys whose tenant-set segment (10-04's
    ``_cache_key_tenant_set()``) contains ``tenant_id``. Shared by preview and
    confirm so the two paths never diverge on what counts as a match --
    mirrors the existing ``_fresh_cache_entry_with_key()``/
    ``_find_fresh_eligible_cache()`` mirrored-scan pattern in api/pim.py.
    """
    low = tenant_id.lower()
    return {
        key for key in pim._ELIGIBLE_CACHE
        if low in pim._cache_key_tenant_set(key)
    }


async def _reset_pim_tenant(tenant_id: str, confirm: bool) -> dict[str, Any]:
    """The ``pim-tenant:{id}`` scope (D-02): clear only the cache entries
    covering ``tenant_id`` -- MSAL sign-in, RO, RW, and every OTHER tenant's
    cache entries are left untouched. D-02's whole value is that this scope is
    narrower than ``msal``: an operator whose tenant B roles look wrong should
    not lose their Microsoft sign-in to fix it.
    """
    matching = _pim_tenant_cache_keys(tenant_id)
    scope_label = f"pim-tenant:{tenant_id}"

    if not confirm:
        return {
            "scope": scope_label,
            "confirmed": False,
            "would_clear": {"cache_entry_count": len(matching)},
        }

    await pim.aclear_eligible_cache_entries(matching)
    _record_reset_audit("pim-tenant", tenant_id, len(matching))
    return {
        "scope": scope_label,
        "confirmed": True,
        "cleared": {"cache_entry_count": len(matching)},
    }


async def _reset_tier(tier: str, confirm: bool) -> dict[str, Any]:
    """The ``ro``/``rw`` scopes: delegate to the SAME lock path
    ``api/secrets.py``'s ``/lock-ro``/``/lock-rw`` routes call, rather than
    reimplementing eviction -- a second eviction implementation is precisely
    the class of bug ``fix-084`` was filed against. Calling the route
    functions directly (not just ``shared.secrets.lock_ro()``/``lock_rw()``)
    means the idle-timer reset and status bookkeeping in ``api/secrets.py``
    happen too, exactly once, in one place -- a bare ``shared.secrets``
    call would clear the credentials but leave the module-level unlock
    timestamp stale.

    Reports key NAMES (never values) at the SAME disclosure level
    ``api/secrets.py``'s existing ``/ro-status``/``/rw-status`` routes already
    use -- matching their disclosure level, not widening it. An already-locked
    tier previews and confirms as a clean zero, never an error: an operator
    reaching for the reset button is already confused, and an error response
    for "there was nothing to clear" teaches them the feature is broken.
    """
    keys = (
        shared_secrets.ro_injected_keys() if tier == "ro"
        else shared_secrets.rw_injected_keys()
    )

    if not confirm:
        return {
            "scope": tier,
            "confirmed": False,
            "would_clear": {"key_count": len(keys), "key_names": list(keys)},
        }

    if tier == "ro":
        await secrets_api.lock_ro()
    else:
        await secrets_api.lock_rw()
    _record_reset_audit(tier, None, len(keys))
    return {
        "scope": tier,
        "confirmed": True,
        "cleared": {"key_count": len(keys), "key_names": list(keys)},
    }


@router.post("/reset")
async def reset_scope(body: ResetBody) -> dict[str, Any]:
    """Preview-then-confirm reset across the four D-02 scopes.

    ``confirm=false`` (the default) previews what would be cleared and mutates
    nothing; ``confirm=true`` performs the clear. Any scope-parsing/validation
    failure raises before any branch runs, so nothing is ever cleared as a
    side effect of a rejected request. Any OTHER unexpected exception inside a
    branch is classified + translated (never a raw traceback or upstream
    error string) and re-raised as a structured 4xx/5xx.
    """
    kind, tenant_id = _parse_scope(body.scope)
    if kind == "pim_tenant":
        assert tenant_id is not None
        _validate_known_tenant(tenant_id)

    try:
        if kind == "msal":
            return await _reset_msal(body.confirm)
        if kind == "pim_tenant":
            assert tenant_id is not None
            return await _reset_pim_tenant(tenant_id, body.confirm)
        return await _reset_tier(kind, body.confirm)
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001 -- classify+translate, never a raw traceback
        raise _classified_error(exc, operation=f"reset ({body.scope})") from exc
