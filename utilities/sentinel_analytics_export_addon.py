"""ADDON wrapper for utilities/sentinel-analytics-export.py — Sentinel analytics rule export.

Returns a list of manifest-entry dicts (one per exported rule) rather than writing
JSON files to disk.  This is the in-process counterpart to the CLI's --output-dir
behaviour; callers that need file output should invoke the CLI directly.

Missing credentials: requires=("sentinel_arm",) makes call_addon raise MissingCredentialsError
before run(). run() still returns [] when the
required ARM environment variables are absent.

Fan-out (fan_out="workspace"): each workspace runs on its own tenant's ARM client, targeting the
subscription / resource group / name carried by its SENTINEL_WORKSPACES entry
(tenant=workspaceGuid,subscriptionId,resourceGroup,name). A missing target or a failed export is
one ``ctx.warnings`` line for that workspace; the other workspaces' rows are still returned.

Required env vars outside fan-out (same as the CLI):
    AZURE_SUBSCRIPTION_ID       Azure subscription GUID
    SENTINEL_RESOURCE_GROUP     Resource group containing the Sentinel workspace
    SENTINEL_WORKSPACE_NAME     Log Analytics workspace resource name (not the GUID)
"""
from __future__ import annotations

from shared.addons.dispatch import arm_workspace_target, warn_workspace
from shared.addons.spec import AddonSpec, ParamSpec
from shared.sentinel_xdr.export import (
    build_manifest, fetch_rules, select_rules, strip_system_fields, tag_diverged_rules,
)


async def run(ctx, *, include_diverged: bool = False, scope: str = "custom"):
    """Return manifest entries from the injected read-only ARM client."""
    select_rules([], scope, include_diverged)
    if ctx.sentinel_arm is None:
        return []
    sub, rg, ws_name = arm_workspace_target(ctx)  # the fan-out workspace's own, else the env values
    if not sub or not rg or not ws_name:
        ctx.log.warning("sentinel-analytics-export: source subscription, resource group, and workspace are required")
        warn_workspace(ctx, target=(sub, rg, ws_name))
        return []
    try:
        rules = await fetch_rules(ctx.sentinel_arm, sub, rg, ws_name)
        if include_diverged:
            await tag_diverged_rules(ctx.sentinel_arm, rules, sub, rg, ws_name)
        selected = select_rules(rules, scope, include_diverged)
        return build_manifest([strip_system_fields(rule) for rule in selected])
    except Exception as exc:
        ctx.log.error("sentinel-analytics-export: export failed: %s", exc)
        warn_workspace(ctx, error=exc)
        return []


ADDON = AddonSpec(
    id="sentinel-analytics-export",
    title="Sentinel Analytics Export",
    category="kpi",
    run=run,
    summary=(
        "Export custom Sentinel analytics rules by default, or all deployed rules when requested, as manifest entries. "
        "READ-ONLY — requires Microsoft Sentinel Reader RBAC on the source resource group."
    ),
    creds="SENTINEL_RO_CLIENT_ID + SENTINEL_RO_CLIENT_SECRET (falls back to DEFENDER_RO, then DEFENDER_RW)",
    tier="ro",
    requires=("sentinel_arm",),
    fan_out="workspace",
    params=(
        ParamSpec("scope", "enum", "Export scope", choices=("custom", "all"), default="custom"),
        ParamSpec(
            "include_diverged",
            "bool",
            "Include template-derived rules with diverged queries",
            default=False,
            help=(
                "When True, also includes rules cloned from a built-in template "
                "whose KQL query differs from the live template."
            ),
        ),
    ),
)
