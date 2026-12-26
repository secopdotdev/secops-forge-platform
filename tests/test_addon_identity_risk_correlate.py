"""Tests for investigations/identity_risk_correlate_addon.py AddonSpec wrapper.

Covers:
- addon is discovered by discover_addons("investigations")
- addon id, category, and params are correct
- run() with offline context (ctx.defender=None, ctx.falcon=None) returns a non-None value without raising
"""
import asyncio
from unittest.mock import MagicMock, create_autospec

from shared.addons.context import AddonContext
from shared.config import load as load_config
from shared.platform.graph import GraphClient


def test_identity_risk_correlate_addon_registered():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("investigations")}
    assert "identity-risk-correlate" in addons
    spec = addons["identity-risk-correlate"]
    assert spec.category == "investigation"
    param_names = {p.name for p in spec.params}
    assert {"hours", "min_severity", "platforms"} <= param_names


def test_identity_risk_correlate_addon_run_no_creds_returns_empty():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("investigations")}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    result = asyncio.run(addons["identity-risk-correlate"].run(ctx))
    assert result is not None


def test_live_run_calls_real_falcon_identity_detections_collect_with_matching_signature():
    """Regression guard: exercises the REAL falcon-identity-detections.collect(), not a
    mock. A prior merge left the wrapper obtaining a FalconPy IdentityProtection service
    object via ctx.falcon.service(...) run through an executor, then dispatching the real
    collect() (async, taking a FalconClient wrapper directly) through ANOTHER executor —
    which never awaits the coroutine collect() returns, so cs_rows became an unawaited
    coroutine object and _correlate()'s `for r in cs_rows` crashed with
    "TypeError: 'coroutine' object is not iterable". This test only fakes
    FalconClient.call_raw (the network edge collect() calls internally), never collect()
    or _load_module() itself, so it exercises the real call shape between the wrapper and
    the dynamically-loaded cs_mod.collect."""
    from shared.addons.registry import discover_addons

    calls = []

    from shared.platform.falcon import FalconClient

    class _FakeFalconClient(FalconClient):
        async def call_raw(self, service_class, method_name, **kwargs):
            calls.append((method_name, kwargs.get("variables")))
            return {
                "data": {
                    "entities": {
                        "nodes": [
                            {
                                "entityId": "e1",
                                "emailAddresses": ["alice@example.com"],
                                "riskScore": 90,
                                "riskScoreSeverity": "high",
                                "riskFactors": [{"type": "anomalous-logon", "score": 1, "severity": "high"}],
                            }
                        ],
                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                    }
                }
            }

    class _Ctx:
        falcon = _FakeFalconClient(None)
        defender = None
        graph = None

    addons = {a.id: a for a in discover_addons("investigations")}
    result = asyncio.run(addons["identity-risk-correlate"].run(
        _Ctx(), platforms="cs", min_severity="medium",
    ))

    assert calls and calls[0][0] == "graphql"
    assert result and result[0]["upn"] == "alice@example.com"
    assert result[0]["cs_risk_level"] == "high"
    assert result[0]["composite_risk"] == "high"


def test_live_run_uses_graph_client_for_mdi_and_entra():
    """Credentialed-branch regression guard: mdi_mod.collect() and _odata_values() both
    take a GraphClient (`collect(graph_client: GraphClient, ...)`,
    `_odata_values(graph_client: GraphClient, path)`) — a wrapper that hands them
    ctx.defender (a DefenderClient, no .paginate contract match on this mock) would
    either raise or (against a real DefenderClient, whose base URL differs) silently
    hit the wrong host. This builds ctx.graph as a create_autospec(GraphClient) and
    asserts the wrapper feeds it into both restored-script calls and gets real rows back
    — it never patches _module.collect/_odata_values themselves."""
    from shared.addons.registry import discover_addons

    async def _fake_paginate(path, *, params=None, extra_headers=None):
        if path == "/security/alerts_v2":
            yield {
                "id": "mdi1",
                "title": "Suspicious MDI activity",
                "severity": "high",
                "createdDateTime": "2024-01-01T00:00:00Z",
                "lastUpdateDateTime": "2024-01-01T00:05:00Z",
                "evidence": [{"userAccount": {"userPrincipalName": "Alice@Example.com"}}],
            }
        elif path == "/identityProtection/riskyUsers":
            yield {"userPrincipalName": "alice@example.com", "riskLevel": "high", "riskState": "atRisk"}
        elif path == "/identityProtection/riskDetections":
            yield {"userPrincipalName": "alice@example.com", "riskEventType": "anomalousLogin"}

    mock_graph = create_autospec(GraphClient, instance=True)
    mock_graph.paginate = _fake_paginate

    class _Ctx:
        falcon = None
        graph = mock_graph
        defender = None

    addons = {a.id: a for a in discover_addons("investigations")}
    result = asyncio.run(addons["identity-risk-correlate"].run(
        _Ctx(), platforms="mdi,entra", min_severity="low",
    ))

    assert result, "expected at least one correlated identity row"
    row = result[0]
    assert row["upn"] == "alice@example.com"
    assert row["mdi_alert_count"] == 1
    assert row["entra_risk_level"] == "high"
    assert row["planes_flagging"] >= 2


def test_identity_risk_correlate_addon_logs_plane_failure_with_exc_info():
    """Item 9: a CrowdStrike-plane fetch failure must be logged via
    ctx.log.warning(..., exc_info=True), not silently swallowed."""
    from shared.addons.registry import discover_addons

    from shared.platform.falcon import FalconClient

    class _FakeFalconClient(FalconClient):
        async def call_raw(self, service_class, method_name, **kwargs):
            raise ValueError("Falcon plane boom")

    class _Ctx:
        falcon = _FakeFalconClient(None)
        defender = None
        graph = None
        log = MagicMock()

    addons = {a.id: a for a in discover_addons("investigations")}
    ctx = _Ctx()
    result = asyncio.run(addons["identity-risk-correlate"].run(
        ctx, platforms="cs", min_severity="medium",
    ))

    assert result == []
    ctx.log.warning.assert_called_once()
    _, kwargs = ctx.log.warning.call_args
    assert kwargs.get("exc_info") is True
