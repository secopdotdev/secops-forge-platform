"""Tests for utilities/sentinel-analytics-export.py.

Coverage:
  - list_alert_rules: two-page pagination via nextLink
  - filter_rules: keeps custom Scheduled; drops template-derived + non-exportable kinds
  - filter_rules --include-diverged: includes tagged-diverged template-derived rules
  - strip_system_fields: removes id, etag, systemData, properties.lastModifiedUtc
  - to_arm_envelope: correct ARM schema wrapper
  - extract_kql_table_refs: leading table token extracted
  - build_manifest: shape, custom flag, kql_table_refs
  - run_export (orchestrator): writes per-rule files + _manifest.json; correct filtering
  - is_diverged_from_template: query diff triggers True; match triggers False; None template → True
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# ---------------------------------------------------------------------------
# Module import via importlib (hyphenated script name)
# ---------------------------------------------------------------------------

_SCRIPT = Path(__file__).resolve().parent.parent / "utilities" / "sentinel-analytics-export.py"
_spec = importlib.util.spec_from_file_location("sentinel_analytics_export", _SCRIPT)
assert _spec and _spec.loader
_mod = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("sentinel_analytics_export", _mod)
_spec.loader.exec_module(_mod)

# Convenience aliases
list_alert_rules           = _mod.list_alert_rules
filter_rules               = _mod.filter_rules
strip_system_fields        = _mod.strip_system_fields
to_arm_envelope            = _mod.to_arm_envelope
extract_kql_table_refs     = _mod.extract_kql_table_refs
build_manifest             = _mod.build_manifest
run_export                 = _mod.run_export
is_diverged_from_template  = _mod.is_diverged_from_template
fetch_rule_template        = _mod.fetch_rule_template


# ---------------------------------------------------------------------------
# Regression test: ArmClient import
# ---------------------------------------------------------------------------

def test_uses_arm_client_not_manual_msal():
    """Regression: sentinel-analytics-export must use ArmClient, not manual MSAL + httpx."""
    source = _SCRIPT.read_text(encoding="utf-8")
    assert "from shared.platform.arm import ArmClient" in source, \
        "Script must import ArmClient from shared.platform.arm (Task 39 migration)"


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------

def _make_rule(
    name: str,
    kind: str = "Scheduled",
    template_name: str | None = None,
    query: str = "SigninLogs | take 1",
    display_name: str = "Test Rule",
) -> dict:
    rule: dict = {
        "id": f"/subscriptions/sub/resourceGroups/rg/providers/M.O/workspaces/ws/"
              f"providers/Microsoft.SecurityInsights/alertRules/{name}",
        "name": name,
        "type": "Microsoft.SecurityInsights/alertRules",
        "kind": kind,
        "etag": '"abc123"',
        "systemData": {
            "createdBy": "user@example.com",
            "createdAt": "2024-01-01T00:00:00Z",
        },
        "properties": {
            "displayName": display_name,
            "alertRuleTemplateName": template_name,
            "query": query,
            "lastModifiedUtc": "2024-06-01T10:00:00Z",
            "enabled": True,
            "severity": "High",
        },
    }
    return rule


def _make_mock_response(body: dict) -> MagicMock:
    resp = MagicMock()
    resp.raise_for_status = MagicMock()
    resp.json.return_value = body
    return resp


# ---------------------------------------------------------------------------
# list_alert_rules — pagination
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_list_alert_rules_two_pages():
    """list_alert_rules follows nextLink and accumulates all rules."""
    rule1 = _make_rule("g1")
    rule2 = _make_rule("g2")

    arm_client = MagicMock()
    async def paginate_mock(path):
        yield rule1
        yield rule2
    arm_client.paginate = paginate_mock

    rules = await list_alert_rules(arm_client, "sub1", "rg1", "ws1")
    assert len(rules) == 2
    assert rules[0]["name"] == "g1"
    assert rules[1]["name"] == "g2"


@pytest.mark.asyncio
async def test_list_alert_rules_single_page_no_nextlink():
    """list_alert_rules stops when nextLink is absent."""
    rule = _make_rule("only-rule")

    arm_client = MagicMock()
    async def paginate_mock(path):
        yield rule
    arm_client.paginate = paginate_mock

    rules = await list_alert_rules(arm_client, "sub", "rg", "ws")
    assert len(rules) == 1


@pytest.mark.asyncio
async def test_list_alert_rules_empty_workspace():
    """list_alert_rules returns [] when workspace has no rules."""
    arm_client = MagicMock()
    async def paginate_mock(path):
        return
        yield  # unreachable, just to make it a generator
    arm_client.paginate = paginate_mock

    rules = await list_alert_rules(arm_client, "sub", "rg", "ws")
    assert rules == []


# ---------------------------------------------------------------------------
# filter_rules
# ---------------------------------------------------------------------------

def test_filter_rules_keeps_custom_scheduled():
    rules = [_make_rule("g1", kind="Scheduled", template_name=None)]
    out = filter_rules(rules, include_diverged=False)
    assert len(out) == 1
    assert out[0]["name"] == "g1"


def test_filter_rules_drops_template_derived():
    rules = [_make_rule("g2", kind="Scheduled", template_name="tmpl-abc")]
    out = filter_rules(rules, include_diverged=False)
    assert out == []


def test_filter_rules_keeps_custom_fusion():
    rules = [_make_rule("custom-fusion", kind="Fusion", template_name=None, query="")]
    assert [rule["name"] for rule in filter_rules(rules, include_diverged=False)] == ["custom-fusion"]


def test_filter_rules_drops_fusion():
    rules = [_make_rule("g3", kind="Fusion", template_name="fusion-tmpl")]
    out = filter_rules(rules, include_diverged=False)
    assert out == []


def test_filter_rules_drops_ml_behavior_analytics():
    rules = [_make_rule("g4", kind="MLBehaviorAnalytics", template_name="ml-tmpl")]
    out = filter_rules(rules, include_diverged=False)
    assert out == []


def test_filter_rules_keeps_nrt_custom():
    rules = [_make_rule("g5", kind="NRT", template_name=None)]
    out = filter_rules(rules, include_diverged=False)
    assert len(out) == 1


def test_filter_rules_keeps_msic_custom():
    rules = [_make_rule("g6", kind="MicrosoftSecurityIncidentCreation", template_name=None)]
    out = filter_rules(rules, include_diverged=False)
    assert len(out) == 1


def test_filter_rules_mixed_set():
    """Standard task fixture: 1 custom Scheduled + 1 template-derived + 1 Fusion → only g1."""
    rules = [
        _make_rule("g1", kind="Scheduled", template_name=None),
        _make_rule("g2", kind="Scheduled", template_name="tmpl-x"),
        _make_rule("g3", kind="Fusion", template_name="fusion-tmpl"),
    ]
    out = filter_rules(rules, include_diverged=False)
    assert len(out) == 1
    assert out[0]["name"] == "g1"


# ---------------------------------------------------------------------------
# filter_rules --include-diverged
# ---------------------------------------------------------------------------

def test_filter_rules_include_diverged_tagged_true():
    """include_diverged=True includes template-derived rule tagged _diverged=True."""
    rule = _make_rule("g7", kind="Scheduled", template_name="tmpl-y")
    rule["properties"]["_diverged"] = True
    out = filter_rules([rule], include_diverged=True)
    assert len(out) == 1
    assert out[0]["name"] == "g7"


def test_filter_rules_include_diverged_tagged_false():
    """include_diverged=True still excludes template-derived rule tagged _diverged=False."""
    rule = _make_rule("g8", kind="Scheduled", template_name="tmpl-z")
    rule["properties"]["_diverged"] = False
    out = filter_rules([rule], include_diverged=True)
    assert out == []


def test_filter_rules_include_diverged_custom_always_included():
    """Custom rules (templateName=null) are always included regardless of include_diverged."""
    rule = _make_rule("g9", kind="Scheduled", template_name=None)
    out = filter_rules([rule], include_diverged=True)
    assert len(out) == 1


# ---------------------------------------------------------------------------
# is_diverged_from_template
# ---------------------------------------------------------------------------

def test_is_diverged_from_template_none_template_returns_true():
    rule = _make_rule("x", query="SigninLogs | take 1")
    assert is_diverged_from_template(rule, None) is True


def test_is_diverged_from_template_same_query_returns_false():
    rule = _make_rule("x", query="SigninLogs | take 1")
    template = {"properties": {"query": "SigninLogs | take 1"}}
    assert is_diverged_from_template(rule, template) is False


def test_is_diverged_from_template_different_query_returns_true():
    rule = _make_rule("x", query="AzureActivity | take 5")
    template = {"properties": {"query": "SigninLogs | take 1"}}
    assert is_diverged_from_template(rule, template) is True


# ---------------------------------------------------------------------------
# strip_system_fields
# ---------------------------------------------------------------------------

def test_strip_system_fields_removes_top_level():
    rule = _make_rule("g1")
    assert "id" in rule
    assert "etag" in rule
    assert "systemData" in rule
    stripped = strip_system_fields(rule)
    assert "id" not in stripped
    assert "etag" not in stripped
    assert "systemData" not in stripped


def test_strip_system_fields_removes_last_modified_utc():
    rule = _make_rule("g1")
    assert "lastModifiedUtc" in rule["properties"]
    stripped = strip_system_fields(rule)
    assert "lastModifiedUtc" not in stripped["properties"]


def test_strip_system_fields_removes_internal_diverge_tag():
    rule = _make_rule("g1", template_name="tmpl")
    rule["properties"]["_diverged"] = True
    stripped = strip_system_fields(rule)
    assert "_diverged" not in stripped["properties"]


def test_strip_system_fields_preserves_other_properties():
    rule = _make_rule("g1", display_name="Keep Me", query="SecurityEvent | take 1")
    stripped = strip_system_fields(rule)
    assert stripped["properties"]["displayName"] == "Keep Me"
    assert stripped["properties"]["query"] == "SecurityEvent | take 1"
    assert stripped["name"] == "g1"
    assert stripped["kind"] == "Scheduled"


# ---------------------------------------------------------------------------
# to_arm_envelope
# ---------------------------------------------------------------------------

def test_to_arm_envelope_schema_and_version():
    rule = strip_system_fields(_make_rule("g1"))
    env = to_arm_envelope(rule)
    assert env["$schema"] == "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"
    assert env["contentVersion"] == "1.0.0.0"
    assert len(env["resources"]) == 1


def test_to_arm_envelope_resource_fields():
    rule = strip_system_fields(_make_rule("g1", kind="Scheduled"))
    env = to_arm_envelope(rule)
    res = env["resources"][0]
    assert res["type"] == "Microsoft.SecurityInsights/alertRules"
    assert res["apiVersion"] == "2025-09-01"
    assert res["name"] == "g1"
    assert res["kind"] == "Scheduled"


def test_to_arm_envelope_no_id_or_etag():
    """Envelope resources must NOT contain id or etag."""
    rule = strip_system_fields(_make_rule("g1"))
    env = to_arm_envelope(rule)
    res = env["resources"][0]
    assert "id" not in res
    assert "etag" not in res
    assert "systemData" not in res


# ---------------------------------------------------------------------------
# extract_kql_table_refs
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("query,expected", [
    ("SigninLogs | take 1", ["SigninLogs"]),
    ("SecurityEvent | where EventID == 4624", ["SecurityEvent"]),
    ("", []),
    ("union SigninLogs, AzureActivity | take 10", ["AzureActivity", "SigninLogs"]),
])
def test_extract_kql_table_refs(query: str, expected: list[str]):
    assert extract_kql_table_refs(query) == expected


# ---------------------------------------------------------------------------
# build_manifest
# ---------------------------------------------------------------------------

def test_build_manifest_shape():
    rules = [strip_system_fields(_make_rule("guid-1", query="SigninLogs | take 1"))]
    manifest = build_manifest(rules)
    assert len(manifest) == 1
    entry = manifest[0]
    assert entry["name"] == "guid-1"
    assert entry["kind"] == "Scheduled"
    assert entry["guid"] == "guid-1"
    assert entry["custom"] is True
    assert "SigninLogs" in entry["kql_table_refs"]


def test_build_manifest_custom_flag_false_for_template_derived():
    rule = strip_system_fields(_make_rule("guid-2", template_name="tmpl-abc"))
    manifest = build_manifest([rule])
    assert manifest[0]["custom"] is False


# ---------------------------------------------------------------------------
# run_export — end-to-end orchestrator (mocked client)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_exports_only_custom_scheduled(tmp_path):
    """Spec fixture: 2-page response with 1 custom Scheduled, 1 template-derived, 1 Fusion.
    Only the custom rule should be written; no etag/systemData/id in output.
    _manifest.json should list exactly 1 rule.
    """
    rules = [
        {
            "id": "/sub/rg/ws/alertRules/g1",
            "kind": "Scheduled",
            "name": "g1",
            "etag": "etag-val",
            "type": "Microsoft.SecurityInsights/alertRules",
            "systemData": {"createdBy": "user@x.com"},
            "properties": {
                "alertRuleTemplateName": None,
                "query": "SigninLogs | take 1",
                "displayName": "custom",
                "lastModifiedUtc": "2024-06-01T00:00:00Z",
            },
        },
        {
            "kind": "Scheduled",
            "name": "g2",
            "type": "Microsoft.SecurityInsights/alertRules",
            "properties": {
                "alertRuleTemplateName": "tmpl-x",
                "query": "x",
                "displayName": "template-derived",
            },
        },
        {
            "kind": "Fusion",
            "name": "g3",
            "type": "Microsoft.SecurityInsights/alertRules",
            "properties": {"alertRuleTemplateName": "fusion-tmpl"},
        }
    ]

    arm_client = MagicMock()
    async def paginate_mock(path):
        for rule in rules:
            yield rule
    arm_client.paginate = paginate_mock

    n = await run_export(
        arm_client,
        sub="sub1",
        rg="rg1",
        ws="ws1",
        output_dir=tmp_path,
        include_diverged=False,
    )

    # Only g1 written
    assert n == 1
    written_jsons = list(tmp_path.glob("*.json"))
    rule_files = [f for f in written_jsons if f.name != "_manifest.json"]
    assert len(rule_files) == 1
    assert rule_files[0].name == "g1.json"

    # Written JSON must NOT contain etag, systemData, id, lastModifiedUtc
    data = json.loads(rule_files[0].read_text(encoding="utf-8"))
    resource = data["resources"][0]
    assert "etag" not in resource
    assert "systemData" not in resource
    assert "id" not in resource
    assert "lastModifiedUtc" not in resource.get("properties", {})

    # ARM envelope fields present
    assert data["$schema"].startswith("https://schema.management.azure.com")
    assert data["contentVersion"] == "1.0.0.0"

    # Manifest has exactly 1 rule
    manifest_data = json.loads((tmp_path / "_manifest.json").read_text(encoding="utf-8"))
    assert len(manifest_data["rules"]) == 1
    assert manifest_data["rules"][0]["name"] == "g1"
    assert manifest_data["rules"][0]["custom"] is True
    assert "exported_at_utc" in manifest_data


@pytest.mark.asyncio
async def test_run_export_include_diverged(tmp_path):
    """--include-diverged: diverged template-derived rule included; non-diverged excluded."""
    # Rule with template, query differs from template → diverged
    diverged_rule = {
        "id": "/sub/rg/ws/alertRules/g-div",
        "kind": "Scheduled",
        "name": "g-div",
        "etag": "e1",
        "type": "Microsoft.SecurityInsights/alertRules",
        "systemData": {},
        "properties": {
            "alertRuleTemplateName": "tmpl-div",
            "query": "SecurityEvent | where EventID == 4624",
            "displayName": "diverged",
            "lastModifiedUtc": "2024-01-01T00:00:00Z",
        },
    }
    # Rule with template, query SAME as template → not diverged
    unedited_rule = {
        "id": "/sub/rg/ws/alertRules/g-same",
        "kind": "Scheduled",
        "name": "g-same",
        "etag": "e2",
        "type": "Microsoft.SecurityInsights/alertRules",
        "systemData": {},
        "properties": {
            "alertRuleTemplateName": "tmpl-same",
            "query": "Heartbeat | take 5",
            "displayName": "unedited",
            "lastModifiedUtc": "2024-01-01T00:00:00Z",
        },
    }

    # Template for g-div returns DIFFERENT query (diverged)
    tmpl_div = {"properties": {"query": "SigninLogs | take 1"}}
    # Template for g-same returns SAME query
    tmpl_same = {"properties": {"query": "Heartbeat | take 5"}}

    arm_client = MagicMock()
    async def paginate_mock(path):
        yield diverged_rule
        yield unedited_rule
    arm_client.paginate = paginate_mock

    async def get_mock(path):
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        if "tmpl-div" in path:
            resp.json.return_value = tmpl_div
        elif "tmpl-same" in path:
            resp.json.return_value = tmpl_same
        return resp
    arm_client.get = get_mock

    n = await run_export(
        arm_client,
        sub="sub1",
        rg="rg1",
        ws="ws1",
        output_dir=tmp_path,
        include_diverged=True,
    )

    assert n == 1
    rule_files = [f for f in tmp_path.glob("*.json") if f.name != "_manifest.json"]
    assert len(rule_files) == 1
    assert rule_files[0].name == "g-div.json"


@pytest.mark.asyncio
async def test_run_export_empty_workspace(tmp_path):
    """Export from an empty workspace writes only _manifest.json with 0 rules."""
    arm_client = MagicMock()
    async def paginate_mock(path):
        return
        yield  # unreachable, just to make it a generator
    arm_client.paginate = paginate_mock

    n = await run_export(arm_client, "sub", "rg", "ws", tmp_path)
    assert n == 0
    manifest = json.loads((tmp_path / "_manifest.json").read_text())
    assert manifest["rules"] == []


@pytest.mark.asyncio
async def test_run_export_output_dir_created(tmp_path):
    """run_export creates the output dir if it doesn't exist."""
    arm_client = MagicMock()
    async def paginate_mock(path):
        return
        yield  # unreachable, just to make it a generator
    arm_client.paginate = paginate_mock

    subdir = tmp_path / "nested" / "output"
    assert not subdir.exists()
    await run_export(arm_client, "sub", "rg", "ws", subdir)
    assert subdir.exists()
    assert (subdir / "_manifest.json").exists()
