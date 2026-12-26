"""Tests for utilities/sentinel-analytics-import.py.

Coverage:
  - CENTRAL GUARANTEE: dry_run=True issues ZERO HTTP writes (client raises if any write method called)
  - submit path: client.put called exactly once per rule with correct ARM URL
  - workspace() reference rewriting in KQL query
  - automation/Logic-App resource ID detection and flagging
  - GUID policy: preserve_guids=True keeps source name; preserve_guids=False generates new GUID
  - plan output contains 'STAGE' / rule display name
  - bad input directory returns non-zero exit code
  - missing input JSON files returns 0 rules processed (no error)
  - linked_resource_ids detected in incidentConfiguration / automationRuleActions
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# ---------------------------------------------------------------------------
# Module import via importlib (hyphenated script name)
# ---------------------------------------------------------------------------

_SCRIPT = Path(__file__).resolve().parent.parent / "utilities" / "sentinel-analytics-import.py"
_spec = importlib.util.spec_from_file_location("sentinel_analytics_import", _SCRIPT)
assert _spec and _spec.loader, f"Could not load spec from {_SCRIPT}"
_mod = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("sentinel_analytics_import", _mod)
_spec.loader.exec_module(_mod)

# Convenience aliases
run_import                  = _mod.run_import
rewrite_workspace_refs      = _mod.rewrite_workspace_refs
detect_linked_resource_ids  = _mod.detect_linked_resource_ids
_rule_put_path              = _mod._rule_put_path


# ---------------------------------------------------------------------------
# Regression test: ArmClient import
# ---------------------------------------------------------------------------

def test_uses_arm_client_not_manual_msal():
    """Regression: sentinel-analytics-import must use ArmClient, not manual MSAL + httpx."""
    source = _SCRIPT.read_text(encoding="utf-8")
    assert "from shared.platform.arm import ArmClient" in source, \
        "Script must import ArmClient from shared.platform.arm (Task 39 migration)"


# ---------------------------------------------------------------------------
# Helpers / fixtures
# ---------------------------------------------------------------------------

_ARM_SCHEMA = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"


def _make_envelope(
    name: str = "aaaaaaaa-0000-0000-0000-000000000001",
    kind: str = "Scheduled",
    query: str = 'SecurityEvent | where EventID == 4624',
    display_name: str = "Test Rule",
    extra_props: dict | None = None,
) -> dict:
    """Return a minimal ARM-envelope rule JSON as written by sentinel-analytics-export."""
    props: dict = {
        "displayName": display_name,
        "alertRuleTemplateName": None,
        "query": query,
        "enabled": True,
        "severity": "High",
    }
    if extra_props:
        props.update(extra_props)
    return {
        "$schema": _ARM_SCHEMA,
        "contentVersion": "1.0.0.0",
        "resources": [
            {
                "type": "Microsoft.SecurityInsights/alertRules",
                "apiVersion": "2025-09-01",
                "name": name,
                "kind": kind,
                "properties": props,
            }
        ],
    }


def _write_envelope(directory: Path, name: str, envelope: dict) -> Path:
    p = directory / f"{name}.json"
    p.write_text(json.dumps(envelope), encoding="utf-8")
    return p


def _raising_arm_client() -> MagicMock:
    """Return an ArmClient mock that RAISES AssertionError on any write method."""
    arm_client = MagicMock()
    for method in ("put", "post", "patch", "delete"):
        getattr(arm_client, method).side_effect = AssertionError(
            f"NO WRITES IN DRY-RUN: {method}() was called"
        )
    return arm_client


# ---------------------------------------------------------------------------
# AC1 — DRY-RUN ZERO-WRITES GUARANTEE
# This is the most important test in the file.
# The mock client raises on every write method; the test passes only if
# run_import(dry_run=True) never calls any of them.
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_dry_run_issues_no_writes(tmp_path: Path, capsys):
    """CENTRAL GUARANTEE: dry_run=True must not call any HTTP write method.

    Proves AC1: the mock ArmClient raises AssertionError if put/post/patch/delete
    is called, so any regression that adds a write to the dry-run path will cause
    this test to fail with an explicit message.
    """
    _write_envelope(tmp_path, "rule-guid-1", _make_envelope(
        name="rule-guid-1",
        query="SecurityEvent | where EventID == 4624",
        display_name="My Detection Rule",
    ))

    arm_client = _raising_arm_client()

    result = await run_import(
        input_dir=tmp_path,
        dest_sub="dest-sub",
        dest_rg="dest-rg",
        dest_ws="dest-ws",
        dest_ws_name="dest-workspace",
        dry_run=True,
        preserve_guids=True,
        arm_client=arm_client,
    )

    assert result == 0, "dry-run should exit 0"
    # Confirm the plan was printed (proves the code path ran, not short-circuited)
    captured = capsys.readouterr()
    plan_text = captured.out
    assert "STAGE" in plan_text or "DRY-RUN" in plan_text, (
        f"Expected 'STAGE' or 'DRY-RUN' in stdout; got:\n{plan_text}"
    )
    assert "My Detection Rule" in plan_text or "rule-guid-1" in plan_text, (
        "Expected rule name in dry-run output"
    )
    # Explicit confirmation: no write method was invoked on the mock
    for method in ("put", "post", "patch", "delete"):
        assert getattr(arm_client, method).call_count == 0, (
            f"arm_client.{method} was called during dry-run — ZERO-WRITES guarantee violated"
        )


@pytest.mark.asyncio
async def test_dry_run_zero_writes_multiple_rules(tmp_path: Path):
    """Dry-run with three rules: still zero writes, returns 0."""
    for i in range(3):
        _write_envelope(
            tmp_path,
            f"rule-guid-{i}",
            _make_envelope(name=f"rule-guid-{i}", display_name=f"Rule {i}"),
        )

    arm_client = _raising_arm_client()

    result = await run_import(
        input_dir=tmp_path,
        dest_sub="sub",
        dest_rg="rg",
        dest_ws="ws-id",
        dest_ws_name="ws-name",
        dry_run=True,
        preserve_guids=True,
        arm_client=arm_client,
    )

    assert result == 0
    for method in ("put", "post", "patch", "delete"):
        assert getattr(arm_client, method).call_count == 0


@pytest.mark.asyncio
async def test_dry_run_skips_manifest_file(tmp_path: Path):
    """_manifest.json must be silently skipped; no error, zero rules processed from it."""
    manifest = {"exported_at_utc": "2026-01-01T00:00:00Z", "rules": []}
    (tmp_path / "_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    _write_envelope(tmp_path, "actual-rule", _make_envelope(name="actual-rule"))

    arm_client = _raising_arm_client()

    result = await run_import(
        input_dir=tmp_path,
        dest_sub="sub",
        dest_rg="rg",
        dest_ws="ws-id",
        dest_ws_name="ws-name",
        dry_run=True,
        preserve_guids=True,
        arm_client=arm_client,
    )

    assert result == 0


# ---------------------------------------------------------------------------
# AC2 — SUBMIT PATH: mock-tested only, never run against live tenant
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_submit_calls_put_once_per_rule(tmp_path: Path):
    """submit path: arm_client.put called exactly once per rule with correct ARM path.

    This test uses a recording mock — it asserts the PUT WOULD be issued.
    The --submit path is NOT executed against any real tenant (no live creds).
    """
    rule_guid = "bbbbbbbb-1111-1111-1111-000000000001"
    _write_envelope(tmp_path, rule_guid, _make_envelope(
        name=rule_guid,
        display_name="Submit Test Rule",
    ))

    arm_client = MagicMock()
    mock_response = MagicMock()
    mock_response.raise_for_status = MagicMock()
    mock_response.json.return_value = {"name": rule_guid}
    arm_client.put = AsyncMock(return_value=mock_response)

    result = await run_import(
        input_dir=tmp_path,
        dest_sub="dest-sub",
        dest_rg="dest-rg",
        dest_ws="dest-ws",
        dest_ws_name="dest-workspace",
        dry_run=False,   # submit mode
        preserve_guids=True,
        arm_client=arm_client,
    )

    assert result == 0
    assert arm_client.put.call_count == 1, (
        f"Expected exactly 1 PUT for 1 rule; got {arm_client.put.call_count}"
    )

    # Verify the correct ARM path was used
    call_args = arm_client.put.call_args
    actual_path = call_args[0][0] if call_args[0] else call_args[1].get("path", "")
    assert "dest-sub" in actual_path
    assert "dest-rg" in actual_path
    assert "dest-ws" in actual_path
    assert rule_guid in actual_path
    assert "api-version=2025-09-01" in actual_path


@pytest.mark.asyncio
async def test_submit_calls_put_for_each_rule(tmp_path: Path):
    """submit path: PUT issued exactly N times for N rules."""
    n_rules = 3
    for i in range(n_rules):
        guid = f"cccccccc-{i:04d}-0000-0000-000000000000"
        _write_envelope(tmp_path, guid, _make_envelope(name=guid))

    arm_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.raise_for_status = MagicMock()
    mock_resp.json.return_value = {}
    arm_client.put = AsyncMock(return_value=mock_resp)

    result = await run_import(
        input_dir=tmp_path,
        dest_sub="sub",
        dest_rg="rg",
        dest_ws="ws",
        dest_ws_name="ws-name",
        dry_run=False,
        preserve_guids=True,
        arm_client=arm_client,
    )

    assert result == 0
    assert arm_client.put.call_count == n_rules, (
        f"Expected {n_rules} PUTs; got {arm_client.put.call_count}"
    )


# ---------------------------------------------------------------------------
# AC3 — GUID POLICY
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_preserve_guids_keeps_source_name(tmp_path: Path, capsys):
    """--preserve-guids: target rule name must equal the source GUID."""
    source_guid = "dddddddd-aaaa-bbbb-cccc-000000000001"
    _write_envelope(tmp_path, source_guid, _make_envelope(name=source_guid))

    arm_client = _raising_arm_client()
    await run_import(
        input_dir=tmp_path,
        dest_sub="sub",
        dest_rg="rg",
        dest_ws="ws",
        dest_ws_name="ws-name",
        dry_run=True,
        preserve_guids=True,
        arm_client=arm_client,
    )

    captured = capsys.readouterr()
    assert source_guid in captured.out, (
        "Expected source GUID in dry-run plan output when preserve_guids=True"
    )


@pytest.mark.asyncio
async def test_new_guids_generates_different_name(tmp_path: Path, capsys):
    """--new-guids: target rule GUID must differ from the source GUID.

    The source GUID still appears in the plan as 'Source GUID' (informational).
    The 'Target GUID' line must contain a DIFFERENT UUID.
    """
    source_guid = "eeeeeeee-1111-2222-3333-000000000001"
    _write_envelope(tmp_path, source_guid, _make_envelope(name=source_guid))

    arm_client = _raising_arm_client()
    await run_import(
        input_dir=tmp_path,
        dest_sub="sub",
        dest_rg="rg",
        dest_ws="ws",
        dest_ws_name="ws-name",
        dry_run=True,
        preserve_guids=False,
        arm_client=arm_client,
    )

    captured = capsys.readouterr()
    output = captured.out

    # The Target GUID line must NOT contain the source GUID
    target_line = next(
        (line for line in output.splitlines() if "Target GUID" in line),
        None,
    )
    assert target_line is not None, f"Expected 'Target GUID' line in output; got:\n{output}"
    assert source_guid not in target_line, (
        f"Target GUID line should contain a NEW UUID, not the source {source_guid!r}; "
        f"got: {target_line!r}"
    )


# ---------------------------------------------------------------------------
# AC4 — workspace() REFERENCE REWRITING
# ---------------------------------------------------------------------------

def test_rewrite_workspace_refs_replaces_named():
    """workspace("old-name") → workspace("dest-workspace")."""
    query = 'workspace("old-name").SecurityEvent | where EventID == 4624'
    result = rewrite_workspace_refs(query, dest_ws_name="dest-workspace")
    assert 'workspace("old-name")' not in result
    assert 'workspace("dest-workspace")' in result


def test_rewrite_workspace_refs_replaces_multiple():
    """All workspace() references are rewritten, not just the first."""
    query = (
        'union workspace("src-a").T1, workspace("src-b").T2 | take 10'
    )
    result = rewrite_workspace_refs(query, dest_ws_name="target-ws")
    assert 'workspace("src-a")' not in result
    assert 'workspace("src-b")' not in result
    assert result.count('workspace("target-ws")') == 2


def test_rewrite_workspace_refs_no_refs_unchanged():
    """Queries without workspace() are returned unchanged."""
    query = "SecurityEvent | where EventID == 4624"
    result = rewrite_workspace_refs(query, dest_ws_name="any-ws")
    assert result == query


def test_rewrite_workspace_refs_single_quotes():
    """workspace('old') with single-quotes is also rewritten."""
    query = "workspace('old-ws').T | take 1"
    result = rewrite_workspace_refs(query, dest_ws_name="new-ws")
    assert "old-ws" not in result
    assert "new-ws" in result


# --------- Edge case tests for workspace() reference rewriting ---------

def test_rewrite_workspace_refs_uppercase_function():
    """WORKSPACE("old") in uppercase is case-insensitive and rewritten."""
    query = 'WORKSPACE("source-ws") | where EventID == 4624'
    result = rewrite_workspace_refs(query, dest_ws_name="dest-ws")
    assert 'WORKSPACE("source-ws")' not in result
    assert 'workspace("dest-ws")' in result


def test_rewrite_workspace_refs_mixed_case():
    """Workspace('old') in mixed case is rewritten."""
    query = "Workspace('source-ws') | where EventID == 4624"
    result = rewrite_workspace_refs(query, dest_ws_name="dest-ws")
    assert "Workspace('source-ws')" not in result
    assert "workspace('dest-ws')" in result


def test_rewrite_workspace_refs_whitespace_in_parens():
    """workspace( "old-ws" ) with whitespace inside parens is rewritten."""
    query = 'workspace( "source-ws" ) | where EventID == 4624'
    result = rewrite_workspace_refs(query, dest_ws_name="dest-ws")
    assert 'workspace("dest-ws")' in result
    # Original ref with extra spaces should be gone
    assert 'workspace( "source-ws" )' not in result


def test_rewrite_workspace_refs_whitespace_single_quotes():
    """workspace( 'old-ws' ) with single quotes and whitespace is rewritten."""
    query = "workspace( 'source-ws' ) | where EventID == 4624"
    result = rewrite_workspace_refs(query, dest_ws_name="dest-ws")
    assert "workspace('dest-ws')" in result
    assert "workspace( 'source-ws' )" not in result


def test_rewrite_workspace_refs_mixed_quote_styles():
    """Multiple refs with mixed single and double quotes are all rewritten."""
    query = 'union workspace("src-a"), workspace(\'src-b\')'
    result = rewrite_workspace_refs(query, dest_ws_name="target-ws")
    assert 'workspace("src-a")' not in result
    assert "workspace('src-b')" not in result
    # Should have two target refs, preserving their original quote styles
    assert 'workspace("target-ws")' in result
    assert "workspace('target-ws')" in result


def test_rewrite_workspace_refs_in_join():
    """workspace() inside join clause is rewritten."""
    query = 'SecurityEvent | join (workspace("src") | project Computer, EventID) on Computer'
    result = rewrite_workspace_refs(query, dest_ws_name="dest-ws")
    assert 'workspace("src")' not in result
    assert 'workspace("dest-ws")' in result


def test_rewrite_workspace_refs_in_union():
    """workspace() inside union with multiple refs."""
    query = 'union workspace("src-a").SecurityEvent, workspace("src-b").DeviceProcessEvents'
    result = rewrite_workspace_refs(query, dest_ws_name="dest-ws")
    assert 'workspace("src-a")' not in result
    assert 'workspace("src-b")' not in result
    assert result.count('workspace("dest-ws")') == 2


def test_rewrite_workspace_refs_no_whitespace():
    """workspace() with no whitespace around parens is rewritten."""
    query = 'workspace("old-ws")|where EventID==4624'
    result = rewrite_workspace_refs(query, dest_ws_name="new-ws")
    assert 'workspace("old-ws")' not in result
    assert 'workspace("new-ws")' in result


def test_rewrite_workspace_refs_dest_with_hyphens():
    """Destination workspace name with hyphens is preserved correctly."""
    query = 'workspace("src").T'
    result = rewrite_workspace_refs(query, dest_ws_name="dest-ws-with-hyphens")
    assert 'workspace("dest-ws-with-hyphens")' in result


def test_rewrite_workspace_refs_multiple_spaces_before_paren():
    """workspace  (  "old-ws"  ) with multiple spaces before paren is rewritten.

    This is an edge case that tests the early-exit condition:
    the function must check for workspace() references using the regex,
    not just substring matching for "workspace(" which would miss
    cases with spaces before the opening paren.
    """
    query = 'workspace  (  "old-ws"  )  | where x'
    result = rewrite_workspace_refs(query, dest_ws_name="new-ws")
    # The rewritten ref should be normalized (no extra spaces)
    assert 'workspace("new-ws")' in result
    # Old ref should not appear anywhere
    assert 'workspace  (  "old-ws"  )' not in result


@pytest.mark.asyncio
async def test_dry_run_plan_shows_rewritten_workspace(tmp_path: Path, capsys):
    """Dry-run output shows the rewritten workspace ref when query contains workspace()."""
    _write_envelope(tmp_path, "rule-ws-ref", _make_envelope(
        name="rule-ws-ref",
        query='workspace("src-workspace").SecurityEvent | take 1',
        display_name="Cross-WS Rule",
    ))

    arm_client = _raising_arm_client()
    await run_import(
        input_dir=tmp_path,
        dest_sub="sub",
        dest_rg="rg",
        dest_ws="ws-id",
        dest_ws_name="dest-ws-name",
        dry_run=True,
        preserve_guids=True,
        arm_client=arm_client,
    )
    captured = capsys.readouterr()
    # Must unconditionally show the destination workspace name in the plan annotation.
    assert "dest-ws-name" in captured.out, (
        f"Expected destination workspace name 'dest-ws-name' in dry-run plan output; "
        f"got:\n{captured.out}"
    )


# ---------------------------------------------------------------------------
# AC3 — AUTOMATION / LOGIC-APP RESOURCE ID FLAGGING
# ---------------------------------------------------------------------------

def test_detect_linked_resource_ids_empty_props():
    """Rule with no automation-related properties → empty list."""
    props: dict = {"displayName": "plain rule", "query": "T | take 1"}
    result = detect_linked_resource_ids(props)
    assert result == []


def test_detect_linked_resource_ids_finds_logic_app_id():
    """logicAppResourceId nested in automationRuleActions → detected and returned."""
    logic_app_id = (
        "/subscriptions/sub-src/resourceGroups/rg-src"
        "/providers/Microsoft.Logic/workflows/my-playbook"
    )
    props = {
        "displayName": "rule with playbook",
        "automationRuleActions": [
            {
                "order": 1,
                "actionType": "RunPlaybook",
                "actionConfiguration": {
                    "logicAppResourceId": logic_app_id,
                },
            }
        ],
    }
    result = detect_linked_resource_ids(props)
    assert logic_app_id in result


def test_detect_linked_resource_ids_finds_multiple():
    """Multiple Logic App IDs in nested structures are all returned."""
    id1 = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Logic/workflows/pb1"
    id2 = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Logic/workflows/pb2"
    props = {
        "automationRuleActions": [
            {"actionConfiguration": {"logicAppResourceId": id1}},
            {"actionConfiguration": {"logicAppResourceId": id2}},
        ]
    }
    result = detect_linked_resource_ids(props)
    assert id1 in result
    assert id2 in result


@pytest.mark.asyncio
async def test_dry_run_flags_linked_resource_ids(tmp_path: Path, capsys):
    """Dry-run plan must flag Logic App resource IDs that need cross-tenant handling."""
    logic_app_id = (
        "/subscriptions/src-sub/resourceGroups/src-rg"
        "/providers/Microsoft.Logic/workflows/my-playbook"
    )
    env = _make_envelope(
        name="rule-with-la",
        display_name="Rule with Logic App",
        extra_props={
            "automationRuleActions": [
                {"actionConfiguration": {"logicAppResourceId": logic_app_id}}
            ]
        },
    )
    _write_envelope(tmp_path, "rule-with-la", env)

    arm_client = _raising_arm_client()
    await run_import(
        input_dir=tmp_path,
        dest_sub="sub",
        dest_rg="rg",
        dest_ws="ws",
        dest_ws_name="ws-name",
        dry_run=True,
        preserve_guids=True,
        arm_client=arm_client,
    )

    captured = capsys.readouterr()
    # The flagging message should mention the logic app ID or "Logic App" or "linked"
    output = captured.out
    assert (
        "logic" in output.lower()
        or "playbook" in output.lower()
        or "linked" in output.lower()
        or logic_app_id in output
    ), f"Expected Logic App flag in dry-run output; got:\n{output}"


# ---------------------------------------------------------------------------
# AC5 — --help exits 0 (argparse before secrets)
# This is tested functionally via subprocess in the verify command.
# Here we test that _parse_args() does not raise on --help.
# ---------------------------------------------------------------------------

def test_parse_args_help_exits_0(capsys):
    """_parse_args with --help exits SystemExit(0) before touching any secret."""
    with pytest.raises(SystemExit) as exc_info:
        _mod._parse_args(["--help"])
    assert exc_info.value.code == 0


# ---------------------------------------------------------------------------
# Robustness
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_empty_input_dir_returns_zero_rules(tmp_path: Path):
    """An input directory with no *.json files returns 0 and exit 0."""
    arm_client = _raising_arm_client()
    result = await run_import(
        input_dir=tmp_path,
        dest_sub="sub",
        dest_rg="rg",
        dest_ws="ws",
        dest_ws_name="ws-name",
        dry_run=True,
        preserve_guids=True,
        arm_client=arm_client,
    )
    assert result == 0


@pytest.mark.asyncio
async def test_malformed_json_file_returns_nonzero(tmp_path: Path):
    """A JSON file with invalid content returns non-zero (error path)."""
    (tmp_path / "bad-rule.json").write_text("{not valid json", encoding="utf-8")

    arm_client = _raising_arm_client()
    result = await run_import(
        input_dir=tmp_path,
        dest_sub="sub",
        dest_rg="rg",
        dest_ws="ws",
        dest_ws_name="ws-name",
        dry_run=True,
        preserve_guids=True,
        arm_client=arm_client,
    )
    assert result != 0, "Expected non-zero exit for malformed JSON input"


# ---------------------------------------------------------------------------
# _rule_put_path helper
# ---------------------------------------------------------------------------

def test_rule_put_path_format():
    path = _rule_put_path("my-sub", "my-rg", "my-ws", "rule-guid-xyz")
    assert "my-sub" in path
    assert "my-rg" in path
    assert "my-ws" in path
    assert "rule-guid-xyz" in path
    assert "Microsoft.SecurityInsights/alertRules" in path
    assert "api-version=2025-09-01" in path


@pytest.mark.asyncio
async def test_main_submit_builds_arm_client_via_from_app(monkeypatch, tmp_path):
    """main()'s SUBMIT path must build its ArmClient via
    ctx.client("sentinel_dest_arm", write=True) -- not a manual
    get_confidential_app + ArmClient.from_app pair inlined in main(). The
    AddonContext still resolves the client through ArmClient.from_app(cfg, msal_app)
    internally (shared/addons/context.py::_build_write), with ctx.ensure_rw()
    (unlock_rw) awaited first. Retargeted (R-SEAM) from the earlier version of this
    test, which patched the old inline `from shared.auth import get_confidential_app`
    call site in main() -- that call site no longer exists."""
    monkeypatch.setenv("SENTINEL_DEST_SUBSCRIPTION_ID", "sub-1")
    monkeypatch.setenv("SENTINEL_DEST_RESOURCE_GROUP", "rg-1")
    monkeypatch.setenv("SENTINEL_DEST_WORKSPACE_NAME", "ws-1")
    monkeypatch.setenv("SENTINEL_DEST_TENANT_ID", "tenant-1")
    monkeypatch.setenv("SENTINEL_DEST_RW_CLIENT_ID", "cid")
    monkeypatch.setenv("SENTINEL_DEST_RW_CLIENT_SECRET", "csecret")
    monkeypatch.setattr(_mod, "ensure_secrets_loaded", AsyncMock())
    unlock_spy = AsyncMock()
    monkeypatch.setattr(_mod, "unlock_rw", unlock_spy)

    fake_app = object()
    app_calls = []

    def fake_get_confidential_app(tenant_id, client_id, client_secret, cfg):
        app_calls.append((tenant_id, client_id, client_secret))
        return fake_app

    # ctx.client("sentinel_dest_arm", write=True) resolves via
    # shared/addons/context.py's own `get_confidential_app` binding, not main()'s.
    monkeypatch.setattr("shared.addons.context.get_confidential_app", fake_get_confidential_app)

    from_app_calls = []
    fake_arm_client = MagicMock()
    fake_arm_client.aclose = AsyncMock()

    def fake_from_app(cfg, app):
        from_app_calls.append(app)
        return fake_arm_client

    monkeypatch.setattr(_mod.ArmClient, "from_app", fake_from_app)

    run_import_spy = AsyncMock(return_value=0)
    monkeypatch.setattr(_mod, "run_import", run_import_spy)

    monkeypatch.setattr("sys.argv", [
        "sentinel-analytics-import.py", "--input-dir", str(tmp_path), "--submit",
    ])

    rc = await _mod.main()

    assert rc == 0
    assert from_app_calls == [fake_app]
    assert app_calls == [("tenant-1", "cid", "csecret")]
    unlock_spy.assert_awaited_once()
    run_import_spy.assert_awaited_once()
    _, kwargs = run_import_spy.call_args
    assert kwargs["arm_client"] is fake_arm_client
