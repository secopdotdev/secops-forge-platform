#!/usr/bin/env python3
"""sentinel-analytics-export — Export Sentinel analytics rules to ARM-template envelopes.

Reads analytics rules from the ARM management plane and writes one ARM-template
JSON file per selected rule into the output directory, plus a _manifest.json index.

READ-ONLY: this script never creates, updates, or deletes Sentinel resources.

Required RBAC role on the SOURCE workspace/resource group:
    Microsoft Sentinel Reader
    (Azure built-in; assign at resource-group level for both LA workspace +
    SecurityInsights resource coverage)

Environment variables:
    AZURE_SUBSCRIPTION_ID         Required. Source Azure subscription GUID.
    SENTINEL_RESOURCE_GROUP       Required. Resource group name that contains the
                                  Log Analytics workspace.
    SENTINEL_WORKSPACE_NAME       Required. The Log Analytics workspace RESOURCE NAME
                                  (the name shown under "Workspace name" in the Azure
                                  portal, e.g. "my-sentinel-workspace").
                                  Distinct from SENTINEL_WORKSPACE_ID, which holds the
                                  workspace GUID used by data-plane (KQL/LA) scripts.
    DEFENDER_TENANT_ID            Required. AAD tenant ID (falls back to AZURE_TENANT_ID)
    SENTINEL_RO_CLIENT_ID         Required. Read-only confidential-client app ID
                                  (falls back to DEFENDER_RO_CLIENT_ID)
    SENTINEL_RO_CLIENT_SECRET     Required. Client secret
                                  (falls back to DEFENDER_RO_CLIENT_SECRET)

ARM scope used for token acquisition:
    https://management.azure.com/.default

API version:
    2025-09-01  (Microsoft.SecurityInsights/alertRules)

Usage:
    python utilities/sentinel-analytics-export.py
    python utilities/sentinel-analytics-export.py --output-dir exports/sentinel
    python utilities/sentinel-analytics-export.py --include-diverged
    python utilities/sentinel-analytics-export.py --help
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Run with the shared package installed, or use PYTHONPATH=. from the repository root.

from shared.config import load as load_config, getenv_required, ensure_secrets_loaded
from shared.addons.context import AddonContext
from shared.platform.arm import ArmClient
from shared.sentinel_xdr.export import export_rules, select_rules

LOG = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

API_VERSION     = "2025-09-01"

# Kinds that are user-authorable and can be round-tripped across workspaces.
EXPORTABLE_KINDS = frozenset({"Scheduled", "NRT", "MicrosoftSecurityIncidentCreation"})

# Top-level fields stripped before writing (read-only / workspace-specific).
_STRIP_TOP = frozenset({"id", "etag", "systemData"})

# Properties-level fields stripped before writing.
_STRIP_PROPS = frozenset({"lastModifiedUtc"})

ARM_SCHEMA = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"
RESOURCE_TYPE = "Microsoft.SecurityInsights/alertRules"


# ---------------------------------------------------------------------------
# HTTP helpers — testable surface functions
# ---------------------------------------------------------------------------

def _alert_rules_path(sub: str, rg: str, ws: str) -> str:
    """Return the ARM list path (relative) for the given subscription / resource-group / workspace."""
    return (
        f"/subscriptions/{sub}/resourceGroups/{rg}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{ws}"
        f"/providers/Microsoft.SecurityInsights/alertRules"
    )


def _rule_template_path(sub: str, rg: str, ws: str, template_id: str) -> str:
    """Return the ARM path (relative) for a specific alert-rule template."""
    return (
        f"/subscriptions/{sub}/resourceGroups/{rg}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{ws}"
        f"/providers/Microsoft.SecurityInsights/alertRuleTemplates/{template_id}"
    )


async def list_alert_rules(
    arm_client: ArmClient,
    sub: str,
    rg: str,
    ws: str,
) -> list[dict[str, Any]]:
    """Paginate the ARM alertRules list endpoint and return all raw rule dicts."""
    path = f"{_alert_rules_path(sub, rg, ws)}?api-version={API_VERSION}"
    rules: list[dict[str, Any]] = []

    async for item in arm_client.paginate(path):
        rules.append(item)

    LOG.info("Fetched %d total alert rules from ARM.", len(rules))
    return rules


async def fetch_rule_template(
    arm_client: ArmClient,
    sub: str,
    rg: str,
    ws: str,
    template_id: str,
) -> dict[str, Any] | None:
    """Fetch a single alert-rule template; return None on any error (404, etc.)."""
    path = f"{_rule_template_path(sub, rg, ws, template_id)}?api-version={API_VERSION}"
    try:
        resp = await arm_client.get(path)
        resp.raise_for_status()
        return resp.json()
    except Exception as exc:
        LOG.debug("Template %s fetch failed: %s", template_id, exc)
        return None


# ---------------------------------------------------------------------------
# Rule classification and field-manipulation helpers
# ---------------------------------------------------------------------------

def is_custom(rule: dict[str, Any]) -> bool:
    """Return True when the rule was created from scratch (alertRuleTemplateName is null)."""
    return rule.get("properties", {}).get("alertRuleTemplateName") is None


def is_diverged_from_template(
    rule: dict[str, Any],
    template: dict[str, Any] | None,
) -> bool:
    """Minimal divergence check: compare the rule query against the template query.

    Returns True when the queries differ OR when the template could not be fetched.
    A None template is treated as diverged (unable to confirm; include it).
    """
    if template is None:
        return True  # can't confirm; treat as diverged
    rule_query: str = rule.get("properties", {}).get("query", "")
    tmpl_query: str = template.get("properties", {}).get("query", "")
    return rule_query.strip() != tmpl_query.strip()


def filter_rules(
    rules: list[dict[str, Any]],
    *,
    include_diverged: bool,
) -> list[dict[str, Any]]:
    """Compatibility wrapper for the shared custom selection."""
    return select_rules(rules, "custom", include_diverged)


def strip_system_fields(rule: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of rule with id/etag/systemData and properties.lastModifiedUtc removed."""
    cleaned = {k: v for k, v in rule.items() if k not in _STRIP_TOP}
    if "properties" in cleaned:
        props = dict(cleaned["properties"])
        for field in _STRIP_PROPS:
            props.pop(field, None)
        # Remove internal diverge-tagging field
        props.pop("_diverged", None)
        cleaned["properties"] = props
    return cleaned


def to_arm_envelope(rule: dict[str, Any]) -> dict[str, Any]:
    """Wrap a stripped rule dict in a minimal ARM deployment template envelope."""
    resource: dict[str, Any] = {
        "type": rule.get("type", RESOURCE_TYPE),
        "apiVersion": API_VERSION,
        "name": rule.get("name", ""),
        "kind": rule.get("kind", ""),
        "properties": rule.get("properties", {}),
    }
    return {
        "$schema": ARM_SCHEMA,
        "contentVersion": "1.0.0.0",
        "resources": [resource],
    }


# ---------------------------------------------------------------------------
# KQL table-reference extraction
# ---------------------------------------------------------------------------

# Tables that are KQL built-ins / operators, not data-source tables.
_KQL_BUILTINS = frozenset({
    "let", "where", "project", "extend", "summarize", "count", "top",
    "take", "sort", "order", "join", "union", "print", "search",
    "datatable", "materialize", "evaluate", "invoke", "mv-expand",
    "parse", "range", "reduce", "render", "serialize",
})


def extract_kql_table_refs(query: str) -> list[str]:
    """Extract likely data-source table names from a KQL query string.

    Handles:
    - Leading table: ``SigninLogs | where ...``
    - union operator: ``union SigninLogs, AzureActivity | take 10``

    Returns a sorted list of unique names that look like real tables
    (start with an uppercase letter, not a KQL keyword).
    """
    if not query:
        return []
    tables: set[str] = set()

    # First non-blank line is the "from" clause
    first_line = re.split(r"[|\n]", query.strip())[0].strip()

    # Detect `union T1, T2, ...` at the start of the first segment
    union_m = re.match(r"union\s+(?:withsource\s*=\s*\w+\s*,\s*)?(.+)", first_line, re.IGNORECASE)
    if union_m:
        # Parse comma-separated table list (stop at `|` or end)
        targets = re.split(r"[|\n]", union_m.group(1))[0]
        for token in re.split(r"[\s,]+", targets):
            token = token.strip()
            if token and token[0].isupper() and token.lower() not in _KQL_BUILTINS:
                tables.add(token)
    else:
        # Plain leading table name
        leading = first_line.split()[0] if first_line else ""
        if leading and leading[0].isupper() and leading.lower() not in _KQL_BUILTINS:
            tables.add(leading)

    return sorted(tables)


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------

def build_manifest(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build the _manifest.json entry list from a list of stripped rules."""
    entries: list[dict[str, Any]] = []
    for rule in rules:
        props = rule.get("properties", {})
        query: str = props.get("query", "")
        entries.append(
            {
                "name": rule.get("name", ""),
                "kind": rule.get("kind", ""),
                "guid": rule.get("name", ""),  # ARM name = GUID for alert rules
                "displayName": props.get("displayName", ""),
                "custom": props.get("alertRuleTemplateName") is None,
                "kql_table_refs": extract_kql_table_refs(query),
            }
        )
    return entries


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

async def run_export(
    arm_client: ArmClient,
    sub: str,
    rg: str,
    ws: str,
    output_dir: Path,
    *,
    include_diverged: bool = False,
    scope: str = "custom",
) -> int:
    """Core export logic: fetch, tag, select, strip, write.  Returns number of rules written.

    Every ARM call goes through ``ArmClient`` (``paginate`` / ``get``), so the shared
    transport's token handling and next-link origin checks apply.
    """
    select_rules([], scope, include_diverged)  # validates scope / divergence combination
    output_dir.mkdir(parents=True, exist_ok=True)

    raw_rules = await list_alert_rules(arm_client, sub, rg, ws)

    # Tag template-derived rules with divergence info when --include-diverged
    if include_diverged:
        for rule in raw_rules:
            template_id = rule.get("properties", {}).get("alertRuleTemplateName")
            if template_id is not None:
                tmpl = await fetch_rule_template(arm_client, sub, rg, ws, template_id)
                rule.setdefault("properties", {})["_diverged"] = is_diverged_from_template(rule, tmpl)

    selected = select_rules(raw_rules, scope, include_diverged)
    LOG.info(
        "Retained %d/%d rules after selection (scope=%s, include_diverged=%s).",
        len(selected), len(raw_rules), scope, include_diverged,
    )
    stripped = [strip_system_fields(r) for r in selected]

    # Write one ARM-envelope JSON per rule
    for rule in stripped:
        dest = output_dir / f"{rule.get('name', 'unknown')}.json"
        _atomic_write_json(dest, to_arm_envelope(rule))
        LOG.info("  Wrote %s", dest)

    # Write manifest
    manifest = {
        "exported_at_utc": datetime.now(timezone.utc).isoformat(),
        "rules": build_manifest(stripped),
    }
    manifest_path = output_dir / "_manifest.json"
    _atomic_write_json(manifest_path, manifest)
    LOG.info("Manifest → %s (%d rules)", manifest_path, len(stripped))

    return len(stripped)


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    """Write JSON atomically via a temp file + os.replace (crash-safe)."""
    import os
    import tempfile

    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        "w",
        dir=path.parent,
        delete=False,
        suffix=".tmp",
        encoding="utf-8",
    ) as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        tmp_path = f.name
    try:
        os.replace(tmp_path, path)
    except Exception:
        try:
            Path(tmp_path).unlink(missing_ok=True)
        except Exception:
            pass
        raise


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Export Sentinel analytics rules to ARM-template envelopes. "
            "READ-ONLY — no write operations performed. "
            "Required RBAC: Microsoft Sentinel Reader on the source resource group."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        "--output-dir",
        default="outputs/azure",
        help="Directory to write per-rule JSON files (default: outputs/azure).",
    )
    p.add_argument("--scope", choices=("custom", "all"), default="custom",
                   help="Export custom rules (default) or every deployed analytics rule.")
    p.add_argument(
        "--include-diverged",
        action="store_true",
        default=False,
        help=(
            "Additionally include template-derived rules whose KQL query differs "
            "from the live template at /alertRuleTemplates/{id}. "
            "Fetches one extra GET per template-derived rule."
        ),
    )
    return p.parse_args()


async def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)-7s  %(message)s")
    args = _parse_args()
    if args.scope == "all" and args.include_diverged:
        LOG.error("--include-diverged applies only to --scope custom")
        return 2
    await ensure_secrets_loaded()
    sub = getenv_required("AZURE_SUBSCRIPTION_ID")
    rg = getenv_required("SENTINEL_RESOURCE_GROUP")
    ws = getenv_required("SENTINEL_WORKSPACE_NAME")
    ctx = await AddonContext.from_env(load_config(), tier="ro")
    try:
        if ctx.sentinel_arm is None:
            LOG.error("Sentinel ARM credentials or tenant ID are missing")
            return 1
        result = await export_rules(
            ctx.sentinel_arm, sub, rg, ws, Path(args.output_dir),
            scope=args.scope, include_diverged=args.include_diverged,
        )
    except Exception as exc:
        LOG.error("ARM API call failed: %s", exc)
        return 1
    finally:
        await ctx.aclose()
    print(f"Export complete — {result['count']} rule(s) written to {Path(args.output_dir).resolve()}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped.")
        raise SystemExit(0)
