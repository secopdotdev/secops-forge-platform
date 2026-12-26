"""The seven hunt addons expose real, scoped hunts through AddonContext."""
import json

import httpx
import pandas as pd
import pytest

from shared.addons.context import AddonContext, MissingCredentialsError
from shared.addons.dispatch import call_addon
from shared.addons.inputs import AddonInputError
from shared.addons.params import ParamValidationError
from shared.addons.registry import discover_addon_tree
from shared.addons.serialize import to_action_payload
from shared.hunt.context import HuntContext


IDS = {
    "hunt-identity", "hunt-host", "hunt-url", "hunt-ip", "hunt-hash",
    "hunt-alerts-rollup", "hunt-lateral-movement",
}


def _addons():
    return {addon.id: addon for addon in discover_addon_tree(strict=True)
            if addon.category == "hunt"}


class _Graph:
    def __init__(self):
        self.calls = []

    async def run_hunting_query(self, query, *, timespan):
        self.calls.append((query, timespan))
        return [{"DeviceName": "ws-1", "ActionType": "LogonSuccess"}]


def test_seven_hunts_are_discovered_with_scoped_pivots():
    addons = _addons()
    assert set(addons) == IDS
    assert all(a.tier == "ro" for a in addons.values())
    assert {p.name for p in addons["hunt-host"].params if p.required} == {"hostname"}
    assert not any(p.required for p in addons["hunt-alerts-rollup"].params)
    assert not any(p.required for p in addons["hunt-lateral-movement"].params)


@pytest.mark.asyncio
async def test_host_returns_graph_rows_with_explicit_window_and_restores_caller_context():
    graph = _Graph()
    original = HuntContext.from_globals(upn="analyst@example.org")
    ctx = AddonContext(graph=graph, hunt_ctx=original)
    rows = await call_addon(
        _addons()["hunt-host"], ctx,
        params={"hostname": "ws-1", "window_start": "2026-09-01", "window_end": "2026-09-02"},
    )
    assert isinstance(rows, pd.DataFrame)
    assert len(rows) == 5
    assert set(rows["Platform"]) == {"Defender"}
    assert set(rows["DeviceName"]) == {"ws-1"}
    assert len(graph.calls) == 5
    assert all(timespan == "2026-09-01T00:00:00Z/2026-09-02T00:00:00Z"
               for _, timespan in graph.calls)
    assert ctx.hunt_ctx is original

    payload = to_action_payload(rows)
    assert payload["status"] == "ok"
    assert payload["row_count"] == 5
    assert payload["rows"][0]["HuntSource"] == "DeviceInfo"
    assert payload["rows"][0]["DeviceName"] == "ws-1"
    json.dumps(payload, allow_nan=False)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403, 500])
async def test_graph_failure_fails_hunt_addon_instead_of_returning_empty_rows(capsys, status):
    class ForbiddenGraph:
        async def run_hunting_query(self, query, *, timespan):
            request = httpx.Request("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery")
            response = httpx.Response(status, request=request, json={"error": {"message": "Query failed"}})
            raise httpx.HTTPStatusError("Query failed", request=request, response=response)

    original = HuntContext.from_globals(upn="analyst@example.org")
    ctx = AddonContext(graph=ForbiddenGraph(), hunt_ctx=original)
    with pytest.raises(httpx.HTTPStatusError) as exc:
        await call_addon(_addons()["hunt-host"], ctx, params={"hostname": "ws-1"})
    assert exc.value.response.status_code == status
    assert "[ERROR] Host" in capsys.readouterr().out
    assert ctx.hunt_ctx is original


@pytest.mark.asyncio
async def test_defender_client_alone_does_not_satisfy_graph_hunting_requirement():
    ctx = AddonContext(defender=object(), missing={"graph": "Graph token not loaded"})
    with pytest.raises(MissingCredentialsError, match="GRAPH|FALCON|SENTINEL"):
        await call_addon(_addons()["hunt-host"], ctx, params={"hostname": "ws-1"})


@pytest.mark.asyncio
async def test_primary_pivot_is_required_before_query():
    with pytest.raises(ParamValidationError, match="hostname"):
        await call_addon(_addons()["hunt-host"], AddonContext(graph=_Graph()), params={})


@pytest.mark.asyncio
@pytest.mark.parametrize("addon_id", ["hunt-alerts-rollup", "hunt-lateral-movement"])
async def test_broad_hunts_require_at_least_one_pivot(addon_id):
    with pytest.raises(AddonInputError, match="at least one pivot"):
        await call_addon(_addons()[addon_id], AddonContext(graph=_Graph()), params={})


@pytest.mark.asyncio
@pytest.mark.parametrize("pivot", [{"url": "example.org"}, {"file_hash": "abc123"}])
async def test_lateral_rejects_unsupported_only_pivots_before_any_query(pivot):
    class FalconTrap:
        async def call(self, *args, **kwargs):
            raise AssertionError("broad Falcon query was attempted")

    with pytest.raises(AddonInputError, match="upn|hostname|ip_address"):
        await call_addon(
            _addons()["hunt-lateral-movement"],
            AddonContext(graph=_Graph(), falcon=FalconTrap()), params=pivot,
        )


@pytest.mark.asyncio
async def test_rollup_returns_real_graph_row_for_optional_pivot():
    rows = await call_addon(
        _addons()["hunt-alerts-rollup"], AddonContext(graph=_Graph()),
        params={"hostname": "ws-1"},
    )
    assert isinstance(rows, pd.DataFrame)
    assert rows["Platform"].tolist() == ["Defender"]
    assert rows["HuntSource"].tolist() == ["AlertInfo+AlertEvidence"]


@pytest.mark.asyncio
async def test_lateral_movement_ip_only_sends_no_tenant_wide_falcon_query():
    sent = []

    class _Falcon:
        async def call(self, service, method, **kwargs):
            sent.append((method, kwargs.get("filter")))
            return []

    ctx = AddonContext(graph=_Graph(), falcon=_Falcon())
    await call_addon(_addons()["hunt-lateral-movement"], ctx,
                     params={"ip_address": "10.0.0.5"})
    assert sent == []
