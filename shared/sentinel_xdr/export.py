"""Read and export deployed Sentinel analytics rules through ARM."""
from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


from shared.platform.arm import ArmClient

API_VERSION = "2025-09-01"
ARM_SCHEMA = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"
RESOURCE_TYPE = "Microsoft.SecurityInsights/alertRules"
_BUILTINS = frozenset({"let", "where", "project", "extend", "summarize", "count", "top", "take", "sort", "order", "join", "union", "print", "search", "datatable", "materialize", "evaluate", "invoke", "mv-expand", "parse", "range", "reduce", "render", "serialize"})


def alert_rules_path(sub: str, rg: str, ws: str) -> str:
    return (f"/subscriptions/{sub}/resourceGroups/{rg}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{ws}"
            "/providers/Microsoft.SecurityInsights/alertRules")


def template_path(sub: str, rg: str, ws: str, template_id: str) -> str:
    return alert_rules_path(sub, rg, ws).removesuffix("/alertRules") + f"/alertRuleTemplates/{template_id}"


async def fetch_rules(arm: ArmClient, sub: str, rg: str, ws: str) -> list[dict]:
    """Fetch all pages and order by ARM rule name for reproducible output."""
    rules = [rule async for rule in arm.paginate(alert_rules_path(sub, rg, ws), params={"api-version": API_VERSION})]
    return sorted(rules, key=lambda rule: str(rule.get("name", "")).casefold())


def select_rules(rules: list[dict], scope: str, include_diverged: bool = False) -> list[dict]:
    """Select all deployed rules or custom rules plus confirmed diverged clones."""
    if scope not in {"custom", "all"} or (scope == "all" and include_diverged):
        raise ValueError("invalid export scope and divergence combination")
    if scope == "all":
        return list(rules)
    return [rule for rule in rules
            if rule.get("properties", {}).get("alertRuleTemplateName") is None
            or (include_diverged and rule.get("properties", {}).get("_diverged") is True)]


def is_diverged_from_template(rule: dict, template: dict | None) -> bool:
    if template is None:
        return True
    return str(rule.get("properties", {}).get("query") or "").strip() != str(template.get("properties", {}).get("query") or "").strip()


async def tag_diverged_rules(arm: ArmClient, rules: list[dict], sub: str, rg: str, ws: str) -> None:
    """Check template queries on every template-derived rule; missing templates diverge."""
    for rule in rules:
        template_id = rule.get("properties", {}).get("alertRuleTemplateName")
        if template_id is None:
            continue
        response = await arm.get(template_path(sub, rg, ws, template_id), params={"api-version": API_VERSION})
        if response.status_code == 404:
            template = None
        else:
            response.raise_for_status()
            template = response.json()
        rule.setdefault("properties", {})["_diverged"] = is_diverged_from_template(rule, template)


def strip_system_fields(rule: dict) -> dict:
    cleaned = {key: value for key, value in rule.items() if key not in {"id", "etag", "systemData"}}
    if "properties" in cleaned:
        props = dict(cleaned["properties"])
        props.pop("lastModifiedUtc", None)
        props.pop("_diverged", None)
        cleaned["properties"] = props
    return cleaned


def to_arm_envelope(rule: dict) -> dict:
    return {"$schema": ARM_SCHEMA, "contentVersion": "1.0.0.0", "resources": [{
        "type": rule.get("type", RESOURCE_TYPE), "apiVersion": API_VERSION,
        "name": rule.get("name", ""), "kind": rule.get("kind", ""),
        "properties": rule.get("properties", {}),
    }]}


def extract_kql_table_refs(query: str) -> list[str]:
    if not query:
        return []
    first = re.split(r"[|\n]", query.strip())[0].strip()
    match = re.match(r"union\s+(?:withsource\s*=\s*\w+\s*,\s*)?(.+)", first, re.IGNORECASE)
    tokens = re.split(r"[\s,]+", match.group(1)) if match else first.split()[:1]
    return sorted({token for token in tokens if token and token[0].isupper() and token.lower() not in _BUILTINS})


def build_manifest(rules: list[dict]) -> list[dict]:
    entries = []
    for rule in rules:
        props = rule.get("properties", {})
        entries.append({"name": rule.get("name", ""), "kind": rule.get("kind", ""),
                        "guid": rule.get("name", ""), "displayName": props.get("displayName", ""),
                        "custom": props.get("alertRuleTemplateName") is None,
                        "kql_table_refs": extract_kql_table_refs(props.get("query") or "")})
    return entries


def _atomic_write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, suffix=".tmp", encoding="utf-8") as file:
        json.dump(data, file, indent=2, ensure_ascii=False)
        temp_path = Path(file.name)
    try:
        os.replace(temp_path, path)
    finally:
        temp_path.unlink(missing_ok=True)


async def export_rules(arm: ArmClient, sub: str, rg: str, ws: str, output_dir: Path, *, scope: str = "custom", include_diverged: bool = False) -> dict:
    """Write selected rules as ARM envelopes and return summary plus manifest rows."""
    select_rules([], scope, include_diverged)
    rules = await fetch_rules(arm, sub, rg, ws)
    if include_diverged:
        await tag_diverged_rules(arm, rules, sub, rg, ws)
    selected = [strip_system_fields(rule) for rule in select_rules(rules, scope, include_diverged)]
    output_dir.mkdir(parents=True, exist_ok=True)
    for rule in selected:
        _atomic_write_json(output_dir / f"{rule.get('name', 'unknown')}.json", to_arm_envelope(rule))
    entries = build_manifest(selected)
    _atomic_write_json(output_dir / "_manifest.json", {
        "exported_at_utc": datetime.now(timezone.utc).isoformat(), "rules": entries,
    })
    return {"count": len(selected), "fetched": len(rules), "entries": entries}
