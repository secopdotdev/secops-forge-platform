#!/usr/bin/env python3
"""sentinel-analytics-import — Cross-tenant import of Sentinel analytics rules (DRY-RUN default).

Reads ARM-envelope rule JSON files produced by sentinel-analytics-export.py
(from outputs/azure/*.json) and STAGES them into a destination tenant's
Sentinel workspace.

NON-DESTRUCTIVE DEFAULT: by default this script performs ZERO HTTP writes.
It prints a structured plan (STAGE output) for each rule without calling any
API.  Pass --submit to flip into live-write mode.

LIVE WRITES REQUIRE --submit: the submit path acquires an ARM token using
SENTINEL_DEST_RW_CLIENT_ID/SECRET and issues one ARM PUT per rule.  This
path is gated behind --submit; review the dry-run plan before you use it.


Cross-tenant handling:
  - id / etag / systemData / lastModifiedUtc already stripped by the exporter.
  - workspace("X") references in KQL queries are rewritten to the destination
    workspace name.
  - Automation rule / Logic App resource IDs embedded in the rule body are
    DETECTED and FLAGGED in the plan (they need separate cross-tenant handling).
  - GUID policy: --preserve-guids (default) keeps the source rule GUID for
    idempotent re-import; --new-guids generates a fresh UUID4 per rule.

Required RBAC on DESTINATION workspace/resource group:
    Microsoft Sentinel Contributor
    (Azure built-in; assign at resource-group level)

Environment variables (destination):
    SENTINEL_DEST_TENANT_ID             Required. AAD tenant ID of the destination.
    SENTINEL_DEST_SUBSCRIPTION_ID       Required. Destination Azure subscription GUID.
    SENTINEL_DEST_RESOURCE_GROUP        Required. Resource group in the destination.
    SENTINEL_DEST_WORKSPACE_NAME        Required. Log Analytics workspace resource NAME
                                        (not the GUID — the name shown in the portal).
    SENTINEL_DEST_RW_CLIENT_ID          Required (submit only). Confidential-client app ID
                                        with Microsoft Sentinel Contributor on dest RG.
    SENTINEL_DEST_RW_CLIENT_SECRET      Required (submit only). Client secret.

ARM scope used for token acquisition (submit path only):
    https://management.azure.com/.default

API version:
    2025-09-01  (Microsoft.SecurityInsights/alertRules)

Usage:
    python utilities/sentinel-analytics-import.py
    python utilities/sentinel-analytics-import.py --input-dir outputs/azure
    python utilities/sentinel-analytics-import.py --submit          # LIVE WRITES
    python utilities/sentinel-analytics-import.py --new-guids
    python utilities/sentinel-analytics-import.py --help
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import re
import uuid
from pathlib import Path
from typing import Any

from shared.addons.cli import execute
from shared.config import load as load_config, getenv_required, ensure_secrets_loaded
from shared.secrets import unlock_rw
from shared.platform.arm import ArmClient

LOG = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

API_VERSION   = "2025-09-01"

RESOURCE_TYPE = "Microsoft.SecurityInsights/alertRules"

# Pattern for workspace() references in KQL (single or double quotes)
_WS_REF_RE = re.compile(r"""workspace\s*\(\s*(['"])(.*?)\1\s*\)""", re.IGNORECASE)

# Sentinel-style Logic App / playbook ARM resource ID pattern
_LOGIC_APP_RE = re.compile(
    r"/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Logic/workflows/[^/\s\"']+",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# URL helpers
# ---------------------------------------------------------------------------

def _rule_put_path(sub: str, rg: str, ws: str, rule_id: str) -> str:
    """Return the ARM PUT path (relative) for a specific alert rule."""
    return (
        f"/subscriptions/{sub}/resourceGroups/{rg}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{ws}"
        f"/providers/{RESOURCE_TYPE}/{rule_id}"
        f"?api-version={API_VERSION}"
    )


# ---------------------------------------------------------------------------
# KQL workspace() reference rewriting
# ---------------------------------------------------------------------------

def rewrite_workspace_refs(query: str, *, dest_ws_name: str) -> str:
    """Rewrite all workspace("X") references in *query* to workspace("dest_ws_name").

    Handles both single-quoted workspace('X') and double-quoted workspace("X").
    Handles whitespace variations: workspace ( "X" ) is valid KQL syntax.
    Returns the query unchanged if no workspace() references are present.
    """
    if not query or "workspace" not in query.lower():
        return query

    def _replace(m: re.Match) -> str:
        quote = m.group(1)
        return f'workspace({quote}{dest_ws_name}{quote})'

    return _WS_REF_RE.sub(_replace, query)


# ---------------------------------------------------------------------------
# Automation / Logic App resource ID detection
# ---------------------------------------------------------------------------

def detect_linked_resource_ids(props: dict[str, Any]) -> list[str]:
    """Walk *props* and return any Logic App / playbook ARM resource IDs found.

    These are subscription-scoped ARM resource IDs that are invalid cross-tenant
    (the Logic App doesn't exist in the destination subscription).  They are
    detected here so the import plan can flag them for manual handling.

    Returns a list of unique resource ID strings found in the rule properties.
    """
    found: set[str] = set()
    _walk_for_logic_apps(props, found)
    return sorted(found)


def _walk_for_logic_apps(obj: Any, found: set[str]) -> None:
    """Recursively walk a JSON-parsed object and collect Logic App resource IDs."""
    if isinstance(obj, str):
        for m in _LOGIC_APP_RE.finditer(obj):
            found.add(m.group(0))
    elif isinstance(obj, dict):
        for v in obj.values():
            _walk_for_logic_apps(v, found)
    elif isinstance(obj, list):
        for item in obj:
            _walk_for_logic_apps(item, found)


# ---------------------------------------------------------------------------
# Plan building
# ---------------------------------------------------------------------------

def _build_rule_plan(
    resource: dict[str, Any],
    *,
    dest_sub: str,
    dest_rg: str,
    dest_ws: str,
    dest_ws_name: str,
    preserve_guids: bool,
) -> dict[str, Any]:
    """Build a single-rule import plan dict (no I/O).

    Returns a dict describing the intended PUT: target_url, effective rule name
    (GUID), the rewritten query, any linked Logic App IDs that need flagging,
    and whether workspace() refs were rewritten.
    """
    source_name: str = resource.get("name", "")
    if preserve_guids:
        target_name = source_name
    else:
        target_name = str(uuid.uuid4())

    props: dict[str, Any] = dict(resource.get("properties", {}))
    display_name: str = props.get("displayName", source_name)
    original_query: str = props.get("query", "")

    rewritten_query = rewrite_workspace_refs(original_query, dest_ws_name=dest_ws_name)
    workspace_refs_rewritten = (rewritten_query != original_query)

    # Detect linked Logic App / playbook IDs
    linked_ids = detect_linked_resource_ids(props)

    # Build the rule body for PUT (strip any residual read-only fields)
    rule_body: dict[str, Any] = {
        "type": resource.get("type", RESOURCE_TYPE),
        "apiVersion": API_VERSION,
        "name": target_name,
        "kind": resource.get("kind", ""),
        "properties": {**props, "query": rewritten_query},
    }
    # Remove any leftover read-only fields that shouldn't be in PUT body
    for field in ("id", "etag", "systemData", "lastModifiedUtc"):
        rule_body.pop(field, None)
        rule_body.get("properties", {}).pop(field, None)

    target_path = _rule_put_path(dest_sub, dest_rg, dest_ws, target_name)

    return {
        "source_name": source_name,
        "target_name": target_name,
        "dest_ws_name": dest_ws_name,
        "display_name": display_name,
        "kind": resource.get("kind", ""),
        "target_path": target_path,
        "workspace_refs_rewritten": workspace_refs_rewritten,
        "linked_resource_ids": linked_ids,
        "rule_body": rule_body,
    }


# ---------------------------------------------------------------------------
# Plan printing (stdout only — no file writes)
# ---------------------------------------------------------------------------

def _print_plan_entry(plan: dict[str, Any], index: int, total: int) -> None:
    """Print one rule's STAGE plan entry to stdout."""
    prefix = f"[{index}/{total}] STAGE"
    print(f"{prefix}  {plan['display_name']!r}  ({plan['kind']})")
    print(f"       Source GUID : {plan['source_name']}")
    print(f"       Target GUID : {plan['target_name']}")
    print(f"       Target Path : {plan['target_path']}")

    if plan["workspace_refs_rewritten"]:
        print(f"       workspace() refs rewritten -> \"{plan['dest_ws_name']}\" (dest workspace)")

    if plan["linked_resource_ids"]:
        print(
            f"       WARN: {len(plan['linked_resource_ids'])} linked Logic App / playbook "
            "resource ID(s) detected — these are subscription-scoped and need separate "
            "cross-tenant handling:"
        )
        for rid in plan["linked_resource_ids"]:
            print(f"         - {rid}")

    print()


# ---------------------------------------------------------------------------
# Core orchestrator (testable, no argparse / main)
# ---------------------------------------------------------------------------

# TODO: move the constant from task 39 to SENTINEL_RESOURCE_GROUP + _rule_put_url
async def run_import(
    *,
    input_dir: Path,
    dest_sub: str,
    dest_rg: str,
    dest_ws: str,
    dest_ws_name: str,
    dry_run: bool,
    preserve_guids: bool,
    arm_client: ArmClient | None,
) -> int:
    """Read ARM-envelope rule files from *input_dir*, build a plan, and execute it.

    In dry-run mode (dry_run=True):
      - No HTTP calls are made.  The *arm_client* argument is unused.
      - A STAGE plan is printed to stdout for each rule.

    In submit mode (dry_run=False):
      - *arm_client* must be provided.
      - Each rule is PUT to the destination workspace via ARM.

    Returns 0 on success, non-zero on error.
    """
    # Enumerate rule JSON files; skip _manifest.json
    json_files = sorted(
        f for f in input_dir.glob("*.json") if f.name != "_manifest.json"
    )

    if not json_files:
        LOG.info("No rule JSON files found in %s", input_dir)
        print(f"DRY-RUN  No rule files found in {input_dir}")
        return 0

    # Parse all envelopes first (fail fast on malformed input)
    envelopes: list[dict[str, Any]] = []
    for path in json_files:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            LOG.error("Failed to parse %s: %s", path.name, exc)
            return 1
        envelopes.append(data)

    # Extract the single resource from each ARM envelope
    plans: list[dict[str, Any]] = []
    for data in envelopes:
        resources = data.get("resources", [])
        if not resources:
            LOG.warning("Envelope has no resources[] entry — skipping")
            continue
        resource = resources[0]
        plan = _build_rule_plan(
            resource,
            dest_sub=dest_sub,
            dest_rg=dest_rg,
            dest_ws=dest_ws,
            dest_ws_name=dest_ws_name,
            preserve_guids=preserve_guids,
        )
        plans.append(plan)

    total = len(plans)

    if dry_run:
        # ----------------------------------------------------------------
        # DRY-RUN: print plan only — ZERO HTTP writes
        # The raising mock in tests will surface any regression here.
        # ----------------------------------------------------------------
        print(
            f"DRY-RUN  {total} rule(s) staged to "
            f"{dest_sub}/{dest_rg}/{dest_ws}  (no writes performed)"
        )
        print()
        for i, plan in enumerate(plans, start=1):
            _print_plan_entry(plan, i, total)

        print(
            f"STAGE complete — {total} rule(s) planned.  "
            "Pass --submit to execute against the destination workspace."
        )
        return 0

    # ----------------------------------------------------------------
    # SUBMIT: issue one ARM PUT per rule
    # NOTE: This path is gated behind --submit and is NOT run this cycle.
    #       It is mock-tested only (test_submit_calls_put_once_per_rule).
    # ----------------------------------------------------------------
    assert arm_client is not None, "arm_client required for submit mode"

    errors = 0

    for i, plan in enumerate(plans, start=1):
        path = plan["target_path"]
        body = plan["rule_body"]
        display = plan["display_name"]
        LOG.info("[%d/%d] PUT %s  (%s)", i, total, display, path)

        try:
            resp = await arm_client.put(path, json=body)
            resp.raise_for_status()
            LOG.info("  → %d OK", resp.status_code)
        except Exception as exc:
            LOG.error(
                "PUT failed for rule %r: %s",
                display,
                exc,
            )
            errors += 1

    if errors:
        LOG.warning("%d/%d rule(s) failed to import.", errors, total)
        return 1

    print(f"Import complete — {total} rule(s) written to {dest_sub}/{dest_rg}/{dest_ws}")
    return 0


# ---------------------------------------------------------------------------
# run() — shared.addons.cli.execute() entry point
# ---------------------------------------------------------------------------

async def run(
    ctx,
    *,
    input_dir: Path,
    dest_sub: str,
    dest_rg: str,
    dest_ws: str,
    dest_ws_name: str,
    dry_run: bool,
    preserve_guids: bool,
) -> int:
    """Dry-run needs zero credentials/clients. Submit calls ctx.ensure_rw() once,
    then builds the ArmClient via ctx.client("sentinel_dest_arm", write=True) --
    tenant/credentials resolved internally from SENTINEL_DEST_TENANT_ID /
    SENTINEL_DEST_RW_CLIENT_ID / SENTINEL_DEST_RW_CLIENT_SECRET, exactly as the
    manual get_confidential_app + ArmClient.from_app pair did before. The client
    is owned (built + closed) by the AddonContext -- no manual `async with`."""
    if dry_run:
        return await run_import(
            input_dir=input_dir,
            dest_sub=dest_sub,
            dest_rg=dest_rg,
            dest_ws=dest_ws,
            dest_ws_name=dest_ws_name,
            dry_run=True,
            preserve_guids=preserve_guids,
            arm_client=None,
        )

    await ctx.ensure_rw()
    arm_client = ctx.client("sentinel_dest_arm", write=True)

    try:
        return await run_import(
            input_dir=input_dir,
            dest_sub=dest_sub,
            dest_rg=dest_rg,
            dest_ws=dest_ws,
            dest_ws_name=dest_ws_name,
            dry_run=False,
            preserve_guids=preserve_guids,
            arm_client=arm_client,
        )
    except Exception as exc:
        LOG.error(
            "ARM API call failed: %s",
            exc,
        )
        return 1


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Import Sentinel analytics rules from ARM-envelope JSON files into a "
            "destination workspace.  Default: DRY-RUN (zero HTTP writes).  "
            "Pass --submit to perform live PUTs.  "
            "Required RBAC on destination: Microsoft Sentinel Contributor."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        "--input-dir",
        default="outputs/azure",
        help="Directory containing per-rule ARM-envelope JSON files "
             "(default: outputs/azure).",
    )

    # Submit / dry-run toggle — mutually exclusive for clarity
    mode_group = p.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--submit",
        action="store_true",
        default=False,
        help=(
            "Execute live ARM PUT for each rule into the destination workspace. "
            "Requires SENTINEL_DEST_RW_CLIENT_ID / SENTINEL_DEST_RW_CLIENT_SECRET. "
            "Without --submit, the script prints the plan only (dry-run, zero writes)."
        ),
    )
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Explicit dry-run flag (default behaviour; included for scripting clarity).",
    )

    # GUID policy — mutually exclusive
    guid_group = p.add_mutually_exclusive_group()
    guid_group.add_argument(
        "--preserve-guids",
        action="store_true",
        default=False,
        help=(
            "Keep the source rule GUID as the destination rule name "
            "(idempotent re-import — same rule, same GUID). "
            "Default when neither flag is specified."
        ),
    )
    guid_group.add_argument(
        "--new-guids",
        action="store_true",
        default=False,
        help=(
            "Generate a fresh UUID4 for each imported rule "
            "(fresh copy — new rule alongside any existing one with the old GUID)."
        ),
    )

    return p.parse_args(argv)


async def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)-7s  %(message)s")

    # argparse BEFORE secrets — --help must exit 0 without touching keyring
    args = _parse_args()

    dry_run: bool = not args.submit  # default is dry-run; --submit flips it

    # preserve_guids default = True (safer for migration — stable rule identity)
    preserve_guids: bool = not args.new_guids

    input_dir = Path(args.input_dir)
    if not input_dir.exists():
        LOG.error("Input directory does not exist: %s", input_dir.resolve())
        return 1

    # Load secrets — required for submit mode; harmless in dry-run but keeps
    # the env-var check consistent.  For dry-run we only need non-secret config.
    await ensure_secrets_loaded()
    cfg = load_config()

    dest_sub      = getenv_required("SENTINEL_DEST_SUBSCRIPTION_ID")
    dest_rg       = getenv_required("SENTINEL_DEST_RESOURCE_GROUP")
    # SENTINEL_DEST_WORKSPACE_NAME is the resource NAME (not GUID)
    dest_ws_name  = getenv_required("SENTINEL_DEST_WORKSPACE_NAME")
    # We use workspace NAME for both the ARM path and the KQL rewrite target
    dest_ws       = dest_ws_name

    # dry-run needs zero credentials/unlock; --submit gates RW creds behind the
    # shared operator passphrase (secrets-rw.7z), unlocked lazily inside run()
    # via ctx.ensure_rw() only on the live-write path.
    return await execute(
        run,
        tier="rw",
        unlock=unlock_rw,
        unlock_at="lazy",
        params={
            "input_dir": input_dir,
            "dest_sub": dest_sub,
            "dest_rg": dest_rg,
            "dest_ws": dest_ws,
            "dest_ws_name": dest_ws_name,
            "dry_run": dry_run,
            "preserve_guids": preserve_guids,
        },
        platforms=(),
        cfg=cfg,
        finish=lambda code: code,
    )


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped.")
        raise SystemExit(0)
