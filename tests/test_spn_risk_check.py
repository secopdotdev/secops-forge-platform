"""Tests for investigations/spn-risk-check.py (HUNT-06 SPN/workload-identity risk).

Coverage: get_service_principal / get_application / get_app_role_assignments /
get_federated_credentials $filter construction and value-list extraction;
resolve_role_value caching (one resource lookup per distinct resourceId, not per
assignment); collect_risk_inputs end-to-end wiring; app_id-not-found -> None.

Hermetic — httpx.AsyncClient mocked, no network.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def _import_module():
    script = Path(__file__).resolve().parent.parent / "investigations" / "spn-risk-check.py"
    spec = importlib.util.spec_from_file_location("spn_risk_check", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_get_client(json_data_by_call: list[dict]) -> MagicMock:
    """AsyncClient whose .get() returns each json_data_by_call entry in call order."""
    responses = []
    for data in json_data_by_call:
        resp = MagicMock()
        resp.json.return_value = data
        resp.raise_for_status = MagicMock()
        responses.append(resp)
    client = MagicMock()
    client.get = AsyncMock(side_effect=responses)
    return client


# ---------------------------------------------------------------------------
# get_service_principal / get_application
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_get_service_principal_found():
    mod = _import_module()
    sp = {"id": "sp-1", "appId": "app-1", "displayName": "MyApp"}

    # Create a mock GraphClient with get method
    mock_graph = MagicMock()
    resp = MagicMock()
    resp.json.return_value = {"value": [sp]}
    resp.raise_for_status = MagicMock()
    mock_graph.get = AsyncMock(return_value=resp)

    result = await mod.get_service_principal(mock_graph, "app-1")
    assert result == sp
    _, kwargs = mock_graph.get.call_args
    assert "app-1" in kwargs["params"]["$filter"]


@pytest.mark.asyncio
async def test_get_service_principal_not_found_returns_none():
    mod = _import_module()
    mock_graph = MagicMock()
    resp = MagicMock()
    resp.json.return_value = {"value": []}
    resp.raise_for_status = MagicMock()
    mock_graph.get = AsyncMock(return_value=resp)
    result = await mod.get_service_principal(mock_graph, "app-missing")
    assert result is None


@pytest.mark.asyncio
async def test_get_application_returns_first_value():
    mod = _import_module()
    app = {"id": "obj-1", "appId": "app-1", "passwordCredentials": []}
    mock_graph = MagicMock()
    resp = MagicMock()
    resp.json.return_value = {"value": [app]}
    resp.raise_for_status = MagicMock()
    mock_graph.get = AsyncMock(return_value=resp)
    result = await mod.get_application(mock_graph, "app-1")
    assert result == app


# ---------------------------------------------------------------------------
# get_app_role_assignments / get_federated_credentials
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_get_app_role_assignments_returns_value_list():
    mod = _import_module()
    assignments = [{"appRoleId": "role-1", "resourceId": "res-1"}]
    mock_graph = MagicMock()
    resp = MagicMock()
    resp.json.return_value = {"value": assignments}
    resp.raise_for_status = MagicMock()
    mock_graph.get = AsyncMock(return_value=resp)
    result = await mod.get_app_role_assignments(mock_graph, "sp-1")
    assert result == assignments


@pytest.mark.asyncio
async def test_get_federated_credentials_returns_value_list():
    mod = _import_module()
    fics = [{"name": "ci", "issuer": "https://token.actions.githubusercontent.com"}]
    mock_graph = MagicMock()
    resp = MagicMock()
    resp.json.return_value = {"value": fics}
    resp.raise_for_status = MagicMock()
    mock_graph.get = AsyncMock(return_value=resp)
    result = await mod.get_federated_credentials(mock_graph, "obj-1")
    assert result == fics


# ---------------------------------------------------------------------------
# resolve_role_value — caching
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_resolve_role_value_resolves_and_caches():
    mod = _import_module()
    app_roles = {"appRoles": [{"id": "role-1", "value": "Directory.ReadWrite.All"}]}
    mock_graph = MagicMock()
    resp = MagicMock()
    resp.json.return_value = app_roles
    resp.raise_for_status = MagicMock()
    mock_graph.get = AsyncMock(return_value=resp)
    cache: dict = {}
    value = await mod.resolve_role_value(mock_graph, "res-1", "role-1", cache)
    assert value == "Directory.ReadWrite.All"
    assert "res-1" in cache
    assert mock_graph.get.call_count == 1

    # Second lookup for the SAME resourceId must NOT re-fetch — cache hit.
    value2 = await mod.resolve_role_value(mock_graph, "res-1", "role-1", cache)
    assert value2 == "Directory.ReadWrite.All"
    assert mock_graph.get.call_count == 1   # unchanged


@pytest.mark.asyncio
async def test_resolve_role_value_unknown_role_id_returns_empty_string():
    mod = _import_module()
    app_roles = {"appRoles": [{"id": "role-1", "value": "User.Read.All"}]}
    mock_graph = MagicMock()
    resp = MagicMock()
    resp.json.return_value = app_roles
    resp.raise_for_status = MagicMock()
    mock_graph.get = AsyncMock(return_value=resp)
    cache: dict = {}
    value = await mod.resolve_role_value(mock_graph, "res-1", "role-does-not-exist", cache)
    assert value == ""


# ---------------------------------------------------------------------------
# collect_risk_inputs — end-to-end wiring
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_collect_risk_inputs_not_found_returns_none():
    mod = _import_module()
    mock_graph = MagicMock()
    resp = MagicMock()
    resp.json.return_value = {"value": []}  # get_service_principal -> not found
    resp.raise_for_status = MagicMock()
    mock_graph.get = AsyncMock(return_value=resp)
    result = await mod.collect_risk_inputs(mock_graph, "app-missing", {})
    assert result is None


@pytest.mark.asyncio
async def test_collect_risk_inputs_full_chain():
    mod = _import_module()
    sp = {"id": "sp-1", "appId": "app-1", "displayName": "MyApp"}
    assignment = {"appRoleId": "role-1", "resourceId": "res-1"}
    app_roles = {"appRoles": [{"id": "role-1", "value": "Application.ReadWrite.All"}]}
    application = {"id": "obj-1", "appId": "app-1", "passwordCredentials": [{"keyId": "k1", "endDateTime": None}]}
    fics = [{"name": "ci", "issuer": "https://token.actions.githubusercontent.com", "subject": "repo:x:ref:refs/heads/main"}]

    # Call order inside collect_risk_inputs: get_service_principal, get_app_role_assignments,
    # resolve_role_value (fetches app_roles), get_application, get_federated_credentials
    responses = [
        {"value": [sp]},
        {"value": [assignment]},
        app_roles,
        {"value": [application]},
        {"value": fics},
    ]

    mock_graph = MagicMock()
    async def get_side_effect(*args, **kwargs):
        resp = MagicMock()
        resp.json.return_value = responses.pop(0)
        resp.raise_for_status = MagicMock()
        return resp

    mock_graph.get = AsyncMock(side_effect=get_side_effect)
    result = await mod.collect_risk_inputs(mock_graph, "app-1", {})
    assert result is not None
    sp_out, assignments_out, password_creds_out, fics_out = result
    assert sp_out == sp
    assert assignments_out[0]["role_value"] == "Application.ReadWrite.All"
    assert password_creds_out == [{"keyId": "k1", "endDateTime": None}]
    assert fics_out == fics


# ---------------------------------------------------------------------------
# _parse_args
# ---------------------------------------------------------------------------

def test_parse_args_app_ids():
    mod = _import_module()
    import sys as _sys
    old = _sys.argv
    try:
        _sys.argv = ["spn-risk-check.py", "--app-ids", "a,b"]
        args = mod._parse_args()
    finally:
        _sys.argv = old
    assert args.app_ids == "a,b"


def test_parse_args_requires_source():
    mod = _import_module()
    import sys as _sys
    old = _sys.argv
    try:
        _sys.argv = ["spn-risk-check.py"]
        with pytest.raises(SystemExit):
            mod._parse_args()
    finally:
        _sys.argv = old


# ---------------------------------------------------------------------------
# GraphClient import requirement
# ---------------------------------------------------------------------------

def test_imports_graph_client():
    """Verify that the script imports GraphClient from shared.platform."""
    source = (Path(__file__).resolve().parent.parent / "investigations" / "spn-risk-check.py").read_text()
    assert "from shared.platform.graph import GraphClient" in source or "from shared.platform import GraphClient" in source
