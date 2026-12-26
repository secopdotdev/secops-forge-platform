"""Tests for the close-incidents AddonSpec."""
import sys
from unittest.mock import AsyncMock, MagicMock, create_autospec

import pytest

from shared.addons.context import AddonContext
from shared.addons.dispatch import call_addon
from shared.addons.inputs import AddonInputError
from shared.addons.registry import discover_addon_tree

T1 = "00000000-0000-0000-0000-000000000001"
# Valid filter: a single leaf node with at least one condition (empty "children" []
# fails validate_tree's leaf-count guard; use a concrete leaf instead).
PARAMS = {"filter": '{"field": "severity", "operator": "eq", "value": "high"}',
          "classification": "falsePositive",
          "determination": "other"}


def test_close_incidents_addon_registered():
    addons = {a.id: a for a in discover_addon_tree()}
    assert "close-incidents" in addons
    assert addons["close-incidents"].category == "response"
    assert addons["close-incidents"].tier == "rw"


def _addon():
    return {a.id: a for a in discover_addon_tree()}["close-incidents"]


def _m():
    return sys.modules[_addon().run.__module__]


def _ctx():
    return AddonContext(env={"DEFENDER_RO_CLIENT_ID": "ro", "DEFENDER_RO_CLIENT_SECRET": "ros",
                             "DEFENDER_RW_CLIENT_ID": "rw", "DEFENDER_RW_CLIENT_SECRET": "rws",
                             "DEFENDER_TENANT_ID": T1})


@pytest.mark.asyncio
async def test_stage_uses_ro_creds_and_emits_composite_target_ids(monkeypatch):
    m = _m()
    seen = {}

    # STAGE resolves credentials via resolve_app_credentials() (as STAGE does),
    # which reads real os.environ -- not ctx.env. In production these are always
    # identical (no production call site passes execute()/AddonContext.from_env a
    # custom env=; see above), so _ctx()'s env={...} dict alone
    # (matching this test's earlier ctx.creds()-based STAGE path) no longer
    # reaches resolve_app_credentials -- set the same values in real os.environ too.
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "ro")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "ros")

    async def stage(cfg, cid, csec, tenants, tree, payload, *, row_limit):
        seen.update(cid=cid, tenants=tenants)
        return [{"tenant_id": T1, "incident_id": "7", "status": "dry-run"}]
    monkeypatch.setattr(m._module, "stage_incidents", stage)
    rows = await call_addon(_addon(), _ctx(), params={**PARAMS, "tenant_ids": T1}, dry_run=True)
    assert seen == {"cid": "ro", "tenants": [T1]}
    assert rows[0]["target_id"] == f"{T1}:7"


@pytest.mark.asyncio
async def test_submit_patches_exactly_the_frozen_set_with_rw(monkeypatch):
    m = _m()
    seen = {}

    async def submit(cfg, cid, csec, targets, payload):
        seen.update(cid=cid, targets=targets, payload=payload)
        return [{"tenant_id": t, "incident_id": i, "status": "ok"} for t, i in targets]
    monkeypatch.setattr(m._module, "submit_incidents", submit)
    rows = await call_addon(_addon(), _ctx(), params=PARAMS, dry_run=False,
                            input_text=f"tenant_id,incident_id\n{T1},7\n{T1},9\n")
    assert seen["cid"] == "rw" and seen["targets"] == [(T1, "7"), (T1, "9")]
    assert seen["payload"]["status"] == "resolved"
    assert [r["target_id"] for r in rows] == [f"{T1}:7", f"{T1}:9"]


@pytest.mark.asyncio
async def test_submit_without_frozen_set_refused():
    with pytest.raises(AddonInputError):
        await call_addon(_addon(), _ctx(), params=PARAMS, dry_run=False, input_text="tenant_id,incident_id\n")


@pytest.mark.asyncio
async def test_invalid_determination_for_classification_refused():
    with pytest.raises(AddonInputError, match="determination"):
        await call_addon(_addon(), _ctx(), params={**PARAMS, "determination": "malware"},
                         dry_run=True)


# ---------------------------------------------------------------------------
# Credentialed-branch tests (global rule): exercise the REAL wrapper ->
# stage_incidents/submit_incidents -> _graph_for_tenant -> GraphClient chain --
# never patching stage_incidents/submit_incidents themselves, which would mask
# an arity/signature bug between the wrapper and the restored script. Only the
# _graph_for_tenant seam is patched, with an autospec'd GraphClient so a
# renamed/removed real method surfaces as a hard AttributeError here instead of
# silently no-op-ing.
# ---------------------------------------------------------------------------

def _resp(status_code, json_body=None, text=""):
    r = MagicMock()
    r.status_code = status_code
    r.text = text
    r.json.return_value = json_body if json_body is not None else {}
    return r


def _autospec_graph_client(m):
    mock_graph = create_autospec(m._module.GraphClient, instance=True)
    mock_graph.__aenter__ = AsyncMock(return_value=mock_graph)
    mock_graph.__aexit__ = AsyncMock(return_value=None)
    mock_graph._token = AsyncMock(return_value="tok")
    return mock_graph


@pytest.mark.asyncio
async def test_stage_credentialed_branch_zero_patch_calls_autospec_graph_client(monkeypatch):
    m = _m()
    # STAGE resolves credentials via resolve_app_credentials() (as STAGE does),
    # which reads real os.environ -- see the comment in
    # test_stage_uses_ro_creds_and_emits_composite_target_ids above.
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "ro")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "ros")
    mock_graph = _autospec_graph_client(m)
    http_client = MagicMock()
    http_client.get = AsyncMock(return_value=_resp(200, {
        "value": [{"id": "7", "displayName": "Test incident", "severity": "high"}],
    }))
    mock_graph._http = MagicMock(return_value=http_client)
    # /organization (tenant-name resolution) -- degrades to the tenant GUID, fine.
    mock_graph.get = AsyncMock(return_value=_resp(200, {"value": []}))

    monkeypatch.setattr(m._module, "_graph_for_tenant", lambda *a, **k: mock_graph)

    filter_tree = '{"field": "severity", "operator": "eq", "value": "high"}'
    rows = await call_addon(
        _addon(), _ctx(),
        params={**PARAMS, "filter": filter_tree, "tenant_ids": T1},
        dry_run=True,
    )

    assert rows, "STAGE must return the matched incident as a non-empty row set"
    assert all(r["status"] == "dry-run" for r in rows)
    assert rows[0]["target_id"] == f"{T1}:7"
    http_client.patch.assert_not_called()
    mock_graph.patch.assert_not_called()


@pytest.mark.asyncio
async def test_submit_credentialed_branch_patches_exactly_the_frozen_set_autospec_graph_client(monkeypatch):
    m = _m()
    mock_graph = _autospec_graph_client(m)
    http_client = MagicMock()
    http_client.get = AsyncMock(return_value=_resp(200, {"value": []}))
    http_client.patch = AsyncMock(return_value=_resp(200))
    mock_graph._http = MagicMock(return_value=http_client)
    mock_graph.get = AsyncMock(return_value=_resp(200, {"value": []}))

    monkeypatch.setattr(m._module, "_graph_for_tenant", lambda *a, **k: mock_graph)

    rows = await call_addon(
        _addon(), _ctx(), params=PARAMS, dry_run=False,
        input_text=f"tenant_id,incident_id\n{T1},7\n{T1},9\n",
    )

    assert [r["target_id"] for r in rows] == [f"{T1}:7", f"{T1}:9"]
    assert all(r["status"] == "ok" for r in rows)
    patched_ids = {c.args[0].rsplit("/", 1)[-1] for c in http_client.patch.call_args_list}
    assert patched_ids == {"7", "9"}


@pytest.mark.asyncio
async def test_stage_missing_creds_raises_missing_credentials_not_systemexit(monkeypatch):
    # STAGE resolves credentials via the script's resolve_app_credentials(), which
    # sys.exit()s when no pair is present. The FORGE dispatch path must see the
    # catchable MissingCredentialsError (-> HTTP 503), never a bare SystemExit
    # (-> HTTP 422 via AddonExecutionError).
    from shared.errors import MissingCredentialsError

    for name in ("DEFENDER_RO_CLIENT_ID", "DEFENDER_RO_CLIENT_SECRET",
                 "DEFENDER_RW_CLIENT_ID", "DEFENDER_RW_CLIENT_SECRET"):
        monkeypatch.delenv(name, raising=False)

    filter_tree = '{"field": "severity", "operator": "eq", "value": "high"}'
    with pytest.raises(MissingCredentialsError):
        await _addon().run(_ctx(), dry_run=True, tenant_ids=T1, filter=filter_tree,
                           classification="falsePositive", determination="other")
