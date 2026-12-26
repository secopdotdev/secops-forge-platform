#!/usr/bin/env python3
"""Export all deployed Sentinel analytics rules as XDR KQL and a validated manifest."""
from __future__ import annotations

import argparse
import asyncio
from pathlib import Path


from shared.addons.context import AddonContext
from shared.config import ensure_secrets_loaded, getenv_required, load as load_config
from shared.sentinel_xdr.bridge import bridge_rules, new_run_id


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=None,
                        help="New run folder (default: outputs/sentinel-xdr/<UTC-run-id>)")
    parser.add_argument("--validate-target", action="store_true",
                        help="Run each translated query against read-only Defender hunting")
    return parser.parse_args()


async def main() -> int:
    args = parse_args()
    await ensure_secrets_loaded()
    sub = getenv_required("AZURE_SUBSCRIPTION_ID")
    rg = getenv_required("SENTINEL_RESOURCE_GROUP")
    ws = getenv_required("SENTINEL_WORKSPACE_NAME")
    ctx = await AddonContext.from_env(load_config(), tier="ro")
    try:
        if ctx.sentinel_arm is None:
            raise RuntimeError("Sentinel ARM credentials are missing")
        if args.validate_target and ctx.graph is None:
            raise RuntimeError("Graph client is required for target validation")
        folder = args.output_dir or Path("outputs/sentinel-xdr") / new_run_id()
        options = {"graph": ctx.graph, "target_tenant_id": ctx.tenant_id()} if args.validate_target else {}
        result = await bridge_rules(ctx.sentinel_arm, sub, rg, ws, folder, **options)
        print(f"Bridge complete: {result['summary']['translated']} queries, {len(result['rules'])} rules in {folder}")
        return 0 if result["summary"]["errors"] == 0 else 1
    finally:
        await ctx.aclose()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
