"""call_addon — the single in-process invocation path for every AddonSpec.run().

Validates params, injects the framework-reserved kwargs (dry_run / input_text /
script_text / job_id), routes legacy report() progress to ctx.progress, converts a
legacy SystemExit (getenv_required, sys.exit refusals) into AddonExecutionError so
it can never escape into the server's event loop, and always closes ctx's clients.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
from typing import Any, Mapping, Optional, Sequence

from shared.config import TENANT_NAME_UNSET, TENANT_UUID_RE, tenant_name_map
from shared.platform import tenancy
from shared.progress import progress_sink

from .context import AddonContext, MissingCredentialsError
from .params import validate_params
from .spec import AddonSpec

LOG = logging.getLogger("addons")


class AddonExecutionError(RuntimeError):
    """The addon (or legacy code it called) aborted via SystemExit."""


async def call_addon(
    spec: AddonSpec,
    ctx: AddonContext,
    *,
    params: Optional[Mapping[str, Any]],
    dry_run: Optional[bool] = None,
    input_text: Optional[str] = None,
    script_text: Optional[str] = None,
    job_id: Optional[str] = None,
) -> Any:
    try:
        kwargs = validate_params(spec, params)
        ctx.require(spec.requires)
        if spec.tier in ("rw", "auto_rw"):
            if dry_run is None:
                raise ValueError(f"{spec.id}: write-tier addon called without an explicit dry_run")
            kwargs["dry_run"] = bool(dry_run)
        if spec.input is not None:
            kwargs["input_text"] = input_text
        if spec.script is not None:
            kwargs["script_text"] = script_text
        if spec.job_id_kwarg and job_id:
            kwargs[spec.job_id_kwarg] = job_id
        ctx.job_id = job_id
        with progress_sink(ctx.progress):
            try:
                if spec.fan_out == "workspace":
                    return await _fan_out_workspaces(spec, ctx, kwargs)
                return await spec.run(ctx, **kwargs)
            except SystemExit as exc:
                raise AddonExecutionError(f"{spec.id} aborted: {exc.code}") from exc
    finally:
        await ctx.aclose()


_FAN_OUT_CONCURRENCY = 4


def _names(ctx: Any = None) -> Mapping[str, str]:
    """``{tenant_id.lower(): friendly name}`` from the context's env (the live env when it carries none)."""
    env = getattr(ctx, "env", None)
    return tenant_name_map(env if isinstance(env, Mapping) and env else os.environ)


def _where(ws: tenancy.WorkspaceRef, names: Optional[Mapping[str, str]] = None) -> str:
    """How a workspace is named in a line: its tenant's friendly name and its own ``name`` -- never an id.
    ``tenant <name> workspace <name>``; each part falls back to a neutral word (``one tenant``, ``workspace``)."""
    name = tenancy.tenant_label(ws.tenant_id, (names or {}).get(ws.tenant_id.lower()))
    tenant = f"tenant {name}" if name else "one tenant"
    wname = (ws.name or "").strip()
    if not wname or TENANT_UUID_RE.match(wname) or wname.lower() in (ws.workspace_id.lower(), ws.tenant_id.lower()):
        return f"{tenant} workspace"       # a workspace name that is an id is no name
    return f"{tenant} workspace {wname}"


def workspace_phrase(ctx: Any, ws: tenancy.WorkspaceRef) -> str:
    """The id-free way for an addon to name ``ws`` in a warning: ``tenant <name> workspace <name>`` (neutral words
    when unnamed), with the tenant name read from the context's own env."""
    return _where(ws, _names(ctx))


def _ws_failure(ws: tenancy.WorkspaceRef, exc: BaseException, names: Optional[Mapping[str, str]] = None) -> str:
    """One ``what failed: cause. Fix: action`` line naming the tenant and workspace (never an id)."""
    return tenancy.describe(
        _where(ws, names), error=exc, tenant_id=ws.tenant_id,
        tenant_name=(names or {}).get(ws.tenant_id.lower()),
    )


_ARM_TARGET_FIELDS = ("subscriptionId", "resourceGroup", "name")


def arm_workspace_target(ctx: Any) -> tuple[str, str, str]:
    """``(subscription, resource group, workspace name)`` for an ARM-based read addon: the
    fan-out workspace's own when it carries all three (``SENTINEL_WORKSPACES`` entry fields),
    else the legacy env values (``AZURE_SUBSCRIPTION_ID`` / ``SENTINEL_RESOURCE_GROUP`` /
    ``SENTINEL_WORKSPACE_NAME``) -- but only when the run covers at most one workspace. With two
    or more, an incomplete entry never borrows the env workspace: its own (possibly empty)
    parts are returned, so ``warn_workspace`` names exactly what is missing."""
    ws = getattr(ctx, "workspace", None)
    if ws is not None and ws.subscription_id and ws.resource_group and ws.name:
        return ws.subscription_id, ws.resource_group, ws.name
    if ws is not None and len(ctx.workspaces()) > 1:
        return ws.subscription_id or "", ws.resource_group or "", ws.name or ""
    return (
        os.environ.get("AZURE_SUBSCRIPTION_ID", ""),
        os.environ.get("SENTINEL_RESOURCE_GROUP", ""),
        os.environ.get("SENTINEL_WORKSPACE_NAME", ""),
    )


def warn_workspace(
    ctx: Any, *, error: Optional[BaseException] = None, target: Sequence[str] = ()
) -> None:
    """Fan-out only (``ctx.workspace`` set; otherwise a no-op): append ONE one-line warning for
    this workspace to ``ctx.warnings`` -- the described ``error``, else the empty parts of the
    ARM ``target`` triple. For addons that tolerate a failure and return a partial result."""
    ws = getattr(ctx, "workspace", None)
    if ws is None:
        return
    if error is not None:
        ctx.warnings.append(_ws_failure(ws, error, _names(ctx)))
        return
    missing = ", ".join(n for n, v in zip(_ARM_TARGET_FIELDS, target) if not v)
    ctx.warnings.append(
        f"{_where(ws, _names(ctx))} failed: "
        f"no {missing} for this workspace. "
        "Fix: use tenant=workspaceGuid,subscriptionId,resourceGroup,name in SENTINEL_WORKSPACES"
    )


def _selected_tenants(spec: AddonSpec, kwargs: Mapping[str, Any]) -> set[str]:
    """Tenants picked via the addon's OWN ``tenant_ids`` param (only when it declares one)."""
    if not any(p.name == "tenant_ids" for p in spec.params):
        return set()
    return {t.lower() for t in re.split(r"[,;\s]+", str(kwargs.get("tenant_ids") or "")) if t}


def _merge_rows(spec: AddonSpec, per_ws: list[tuple[tenancy.WorkspaceRef, Any]]) -> list[dict]:
    """Concatenate row lists in workspace order with Tenant + Workspace columns prepended
    (suffixed ``_2``... when the addon already emits a column of that name)."""
    taken: set[str] = set()
    for _, rows in per_ws:
        for r in rows:
            taken.update(r)

    def free(base: str) -> str:
        name, n = base, 1
        while name in taken:
            n += 1
            name = f"{base}_{n}"
        return name

    tcol, wcol = free("Tenant"), free("Workspace")
    return [
        {tcol: ws.tenant_id, wcol: ws.workspace_id, **r}
        for ws, rows in per_ws for r in rows
    ]


_SKIP_LABEL_CAP = 3  # the skip INFO names at most this many pair labels, then "(+N more)"


def _drop_absent_pairs(
    spec: AddonSpec, ctx: AddonContext, wss: list[tenancy.WorkspaceRef]
) -> list[tenancy.WorkspaceRef]:
    """Pre-skip (design 2026-10-17): drop every workspace whose (credential, tenant) pair SPN
    discovery recorded as absent BEFORE any sign-in, and say so in ONE INFO line (pair labels,
    no ``ctx.warnings`` entry). Mirrors ``derive_for_workspace``: the Sentinel pair, and the
    Sentinel ARM pair when the parent ctx holds an ARM client. If every workspace is dropped the
    run fails with one line (same shape as "all workspaces failed")."""
    kept: list[tenancy.WorkspaceRef] = []
    skipped: list[tuple[str, str]] = []
    for ws in wss:
        hit = ctx._absent_pair("sentinel", ws.tenant_id)
        if hit is None and ctx.sentinel_arm is not None:
            hit = ctx._absent_pair("sentinel_arm", ws.tenant_id)
        if hit is None:
            kept.append(ws)
        else:
            skipped.append(hit)
    if skipped:
        names = _names(ctx)
        labels = sorted({tenancy.tenant_label(t, names.get(t.lower())) or TENANT_NAME_UNSET for _c, t in skipped})
        shown, more = labels[:_SKIP_LABEL_CAP], len(labels) - _SKIP_LABEL_CAP
        LOG.info("%s: skipped %d workspace(s), the app is not in their tenant: %s%s. "
                 "Fix: an admin installs the app there; the absence lasts until the SPN state file is reset.",
                 spec.id, len(skipped), ", ".join(shown), f" (+{more} more)" if more > 0 else "",
                 extra={"ui_status": "warn"})  # ring admits only ui_status-marked INFO (log_ring.py)
    if not kept:
        first = skipped[0][1]
        raise AddonExecutionError(str(tenancy.SpnNotInTenantError(
            first, more=len(skipped) - 1, tenant_name=_names(ctx).get(first.lower()))))
    return kept


async def _fan_out_workspaces(spec: AddonSpec, ctx: AddonContext, kwargs: dict[str, Any]) -> Any:
    """AddonSpec.fan_out == "workspace": run ``spec.run`` once per configured workspace.

    0 workspaces, or one legacy ``SENTINEL_WORKSPACE_ID``: run once on the unmodified ctx
    (today's behaviour, byte-identical). One explicit workspace: run once on its derived ctx.
    Two or more: run each on its derived ctx (at most 4 at a time), merge the row lists, and
    record every per-workspace failure as a one-line ``ctx.warnings`` entry. One workspace's
    failure never suppresses another's rows; if all fail, raise the first warning (+N more).
    """
    try:
        wss = ctx.workspaces()
    except tenancy.TenancyError as exc:
        raise AddonExecutionError(str(exc)) from exc
    picked = _selected_tenants(spec, kwargs)
    if picked and wss:
        wss = [w for w in wss if w.tenant_id.lower() in picked]
        if not wss:
            raise AddonExecutionError(
                f"{spec.id}: no workspace is configured for the selected tenants. "
                "Fix: add tenant=<workspaceId> to SENTINEL_WORKSPACES."
            )
    if not wss or (len(wss) == 1 and wss[0].source == "legacy"):
        return await spec.run(ctx, **kwargs)
    if len(wss) == 1:
        try:
            derived = ctx.derive_for_workspace(wss[0])
        except tenancy.TenancyError as exc:
            raise AddonExecutionError(_ws_failure(wss[0], exc, _names(ctx))) from exc
        return await spec.run(derived, **kwargs)

    wss = _drop_absent_pairs(spec, ctx, wss)
    sem = asyncio.Semaphore(_FAN_OUT_CONCURRENCY)

    async def one(ws: tenancy.WorkspaceRef) -> Any:
        async with sem:
            derived = ctx.derive_for_workspace(ws)  # a Lighthouse path under app-only raises here
            try:
                return await spec.run(derived, **kwargs)
            except SystemExit as exc:  # never let it reach the event loop from a gathered task
                raise AddonExecutionError(f"{spec.id} aborted: {exc.code}") from exc

    outcomes = await asyncio.gather(*(one(w) for w in wss), return_exceptions=True)
    ok: list[tuple[tenancy.WorkspaceRef, Any]] = []
    failures: list[tuple[tenancy.WorkspaceRef, BaseException]] = []
    for ws, out in zip(wss, outcomes):
        if isinstance(out, asyncio.CancelledError):
            raise out
        if isinstance(out, BaseException):
            failures.append((ws, out))
            continue
        rows = [] if out is None else out
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            raise AddonExecutionError(
                f"{spec.id}: output cannot be merged across workspaces. "
                "Fix: set fan_out only on row-returning addons."
            )
        ok.append((ws, rows))
    names = _names(ctx)
    warnings = [_ws_failure(ws, exc, names) for ws, exc in failures]
    if not ok:
        missing = next((e for _, e in failures if isinstance(e, MissingCredentialsError)), None)
        if missing is not None:
            raise missing  # a credential gap is not tenant-specific: same path as without fan-out
        raise AddonExecutionError(f"{warnings[0]} (+{len(warnings) - 1} more)")
    ctx.warnings.extend(warnings)
    return _merge_rows(spec, ok)
