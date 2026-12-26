"""Read-only Sentinel to XDR translation addon."""
from __future__ import annotations

from pathlib import Path

from shared.addons.dispatch import arm_workspace_target, warn_workspace
from shared.addons.spec import AddonSpec, ParamSpec
from shared.sentinel_xdr.bridge import bridge_rules, new_run_id


async def run(ctx, validate_target: bool = False):
    if ctx.sentinel_arm is None:
        return []
    sub, rg, ws = arm_workspace_target(ctx)  # the fan-out workspace's own, else the env values
    if not (sub and rg and ws):
        ctx.log.warning("sentinel-analytics-bridge: source subscription, resource group, and workspace are required")
        warn_workspace(ctx, target=(sub, rg, ws))
        return []
    fan = getattr(ctx, "workspace", None)  # fan-out: validate against THIS workspace's tenant
    graph = (ctx.client_for("graph", fan.tenant_id) if fan else ctx.client("graph")) if validate_target else None
    run_id = new_run_id()
    manifest = await bridge_rules(
        ctx.sentinel_arm, sub, rg, ws, Path("outputs/sentinel-xdr") / run_id,
        graph=graph,
        target_tenant_id=(fan.tenant_id if fan else ctx.tenant_id()) if validate_target else None)
    return [{**row, "run_id": run_id} for row in manifest["rules"]]


ADDON = AddonSpec(
    id="sentinel-analytics-bridge", title="Sentinel Analytics Bridge", category="utility",
    run=run, summary="Translate all deployed Sentinel analytics queries to local XDR KQL files.",
    creds="SENTINEL_RO_CLIENT_ID + SENTINEL_RO_CLIENT_SECRET", tier="ro",
    requires=("sentinel_arm",),
    fan_out="workspace",
    params=(ParamSpec("validate_target", "bool", "Validate with Defender hunting", default=False),),
)
