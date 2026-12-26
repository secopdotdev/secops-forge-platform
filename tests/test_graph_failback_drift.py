"""Drift gate: the health relation (which apps MAY stand in for a Graph permission) must equal the runtime
Graph read failback chain (which apps ARE tried, in order). Reads only."""
from __future__ import annotations

from shared.platform import registry
from shared.platform.scope_manifest import AUDIENCE_SATISFIERS


def test_aud_satisfiers_equal_registry_failback_chain():
    assert AUDIENCE_SATISFIERS["https://graph.microsoft.com"] == registry.get("graph").failback_chain
    assert [a for a in AUDIENCE_SATISFIERS if a != "https://graph.microsoft.com"] == []  # no other audience fails back


def test_runtime_user_lookup_failbacks_equal_the_health_relation(monkeypatch):
    """shared.resolve's user lookup follows the same relation health reports (GRAPH_RO is its primary)."""
    from shared.config import AppConfig
    from shared.resolve import build_user_providers

    for p in ("DEFENDER_RO", "DEFENDER_RW", "GRAPH_RO", "GRAPH_RW"):
        monkeypatch.setenv(f"{p}_CLIENT_ID", f"id-{p}")
        monkeypatch.setenv(f"{p}_CLIENT_SECRET", f"sec-{p}")
    monkeypatch.setenv("AZURE_TENANT_ID", "t-1")
    for k in ("AZURE_TENANT_IDS", "GRAPH_TENANT_ID", "DEFENDER_TENANT_ID"):
        monkeypatch.delenv(k, raising=False)
    got = {}
    monkeypatch.setattr("shared.resolve.make_graph_user_provider", lambda **kw: got.update(kw) or object())
    build_user_providers(cfg=AppConfig())
    want = [p for p in AUDIENCE_SATISFIERS["https://graph.microsoft.com"] if p != got["label"]]
    assert [k for k, _ in got["failbacks"]] == want
