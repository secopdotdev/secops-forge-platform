"""Graph read failback: the runtime chain is
DEFENDER_RO, DEFENDER_RW, GRAPH_RO, GRAPH_RW, READS ONLY. Write clients stay strict.
Fake credentials only; nothing here touches a network or a real secret."""
from __future__ import annotations

import logging

import pytest

from shared.config import AppConfig
from shared.platform import credentials as cred
from shared.platform import registry as reg

_CHAIN = ("DEFENDER_RO", "DEFENDER_RW", "GRAPH_RO", "GRAPH_RW")
_VARS = [f"{s}_{t}_CLIENT_{k}" for s in ("DEFENDER", "GRAPH") for t in ("RO", "RW") for k in ("ID", "SECRET")] + [
    "DEFENDER_TENANT_ID", "AZURE_TENANT_ID"]
_NO_PAIR = ("[config] No complete credential pair found. Set one of: DEFENDER_RO_CLIENT_ID + "
            "DEFENDER_RO_CLIENT_SECRET or DEFENDER_RW_CLIENT_ID + DEFENDER_RW_CLIENT_SECRET\nThen run: .\\run.ps1")
_DEGRADED = ("least-privilege degraded: using {} (write-scoped) credentials "
             "for a read-only operation - no read-only counterpart available.")


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for k in _VARS:
        monkeypatch.delenv(k, raising=False)


def _p(prefix, cid=None, sec=None):
    return {f"{prefix}_CLIENT_ID": cid or f"id-{prefix}", f"{prefix}_CLIENT_SECRET": sec or f"sec-{prefix}"}


class Rec:
    def __init__(self):
        self.conf = []

    def conf_f(self, tenant, cid, sec, cfg=None):
        self.conf.append((tenant, cid, sec))
        return ("conf", tenant, cid, sec)


def _client(monkeypatch, env, rec=None, **kw):
    for k, v in {"DEFENDER_TENANT_ID": "t-1", **env}.items():
        monkeypatch.setenv(k, v)
    rec = rec or Rec()
    return cred.resolve_client(reg.get("graph"), cfg=AppConfig(), app_factory=rec.conf_f, **kw), rec


def _ctx(env, tier="ro"):
    rec, memo, out = Rec(), {}, {}
    for spec in reg.PLATFORMS:
        if spec.prebuilt and spec.name in ("graph", "defender", "arm"):
            out[spec.name] = cred.resolve_ctx(spec, tier=tier, env=env, cfg=AppConfig(), memo=memo,
                                              app_factory=rec.conf_f, public_app_factory=None)
    return out, rec, memo


def test_graph_failback_chain_order_is_defender_ro_rw_then_graph_ro_rw():
    assert reg.get("graph").failback_chain == _CHAIN
    assert reg.get("graph").client_chain == ("DEFENDER_RO", "DEFENDER_RW")  # pinned: spn_discovery iterates it
    assert all(s.failback_chain == () for s in reg.PLATFORMS if s.name != "graph")


def test_failback_pairs_exclude_primary_and_duplicate_client_ids():
    env = {**_p("DEFENDER_RO", "SAME"), **_p("GRAPH_RO", "same"), **_p("GRAPH_RW", "other")}
    primary = cred.pair_from_env(env, "DEFENDER_RO")
    got = cred.failback_pairs(reg.get("graph"), env, primary)
    assert [p.prefix for p in got] == ["GRAPH_RW"]  # GRAPH_RO shares the primary id (case-insensitive)
    both_same = {**_p("GRAPH_RO", "dup"), **_p("GRAPH_RW", "DUP")}
    assert [p.prefix for p in cred.failback_pairs(reg.get("graph"), both_same, None)] == ["GRAPH_RO"]
    assert [p.prefix for p in cred.failback_pairs(reg.get("graph"), env, None)] == ["DEFENDER_RO", "GRAPH_RW"]


def test_incomplete_pair_is_skipped_never_mixed():
    env = {"GRAPH_RO_CLIENT_ID": "ro-id-only", "GRAPH_RW_CLIENT_SECRET": "rw-secret-only",
           **_p("GRAPH_RW", "rw-id", "rw-sec")}
    got = cred.failback_pairs(reg.get("graph"), env, None)
    assert [(p.prefix, p.client_id, p.client_secret) for p in got] == [("GRAPH_RW", "rw-id", "rw-sec")]
    assert cred.failback_pairs(reg.get("graph"), {"GRAPH_RO_CLIENT_ID": "a", "GRAPH_RW_CLIENT_SECRET": "b"}, None) == []
    # whitespace-only is not a value; padded values are carried stripped
    assert cred.failback_pairs(reg.get("graph"), {"GRAPH_RO_CLIENT_ID": "a", "GRAPH_RO_CLIENT_SECRET": "  "}, None) == []
    padded = cred.failback_pairs(reg.get("graph"), _p("GRAPH_RO", " pid ", " psec\n"), None)
    assert (padded[0].client_id, padded[0].client_secret) == ("pid", "psec")


def test_from_env_with_no_defender_pair_uses_graph_ro(monkeypatch, caplog):
    caplog.set_level(logging.WARNING)
    res, rec = _client(monkeypatch, _p("GRAPH_RO", "g-id", "g-sec"))
    assert res.app == ("conf", "t-1", "g-id", "g-sec") and res.pair.prefix == "GRAPH_RO"
    assert rec.conf == [("t-1", "g-id", "g-sec")] and caplog.records == []


def test_from_env_with_defender_pair_is_unchanged(monkeypatch):
    res, _ = _client(monkeypatch, {**_p("DEFENDER_RW", "d-id", "d-sec"), **_p("GRAPH_RO")})
    assert res.pair.prefix == "DEFENDER_RW" and res.app == ("conf", "t-1", "d-id", "d-sec")


@pytest.mark.parametrize("env", [{}, {"GRAPH_RO_CLIENT_ID": "id-only"}, {"GRAPH_RW_CLIENT_SECRET": "x"}],
                         ids=["empty", "template_id_only", "secret_only"])
def test_graph_with_no_pairs_at_all_exits_with_the_unchanged_text(monkeypatch, env):
    with pytest.raises(SystemExit) as ei:
        _client(monkeypatch, env)
    assert ei.value.code == _NO_PAIR


def test_failback_never_applies_to_explicit_tiers_or_tenant_missing(monkeypatch):
    with pytest.raises(SystemExit) as ei:  # caller-chosen tiers are exactly what the caller asked for
        _client(monkeypatch, _p("GRAPH_RO"), tiers=["DEFENDER_RO"])
    assert "DEFENDER_RO_CLIENT_ID" in ei.value.code and "GRAPH" not in ei.value.code
    monkeypatch.delenv("DEFENDER_TENANT_ID")  # _client() set it above
    monkeypatch.setenv("GRAPH_RO_CLIENT_ID", "g")
    monkeypatch.setenv("GRAPH_RO_CLIENT_SECRET", "s")
    with pytest.raises(SystemExit) as ei2:  # tenant keys missing: still the tenant error, no app
        cred.resolve_client(reg.get("graph"), cfg=AppConfig(), app_factory=Rec().conf_f)
    assert "DEFENDER_TENANT_ID" in ei2.value.code


def test_ctx_graph_resolves_from_graph_ro_when_defender_group_is_empty_and_defender_arm_stay_missing():
    env = {**_p("GRAPH_RO", "g-id", "g-sec"), "DEFENDER_TENANT_ID": "t-1"}
    out, rec, memo = _ctx(env)
    assert out["graph"].missing == "" and out["graph"].pair.prefix == "GRAPH_RO"
    assert out["graph"].app == ("conf", "t-1", "g-id", "g-sec")
    for name in ("defender", "arm"):
        assert out[name].app is None and out[name].missing == "DEFENDER_RO/RW CLIENT_ID+CLIENT_SECRET pair not set", name
    assert rec.conf == [("t-1", "g-id", "g-sec")]
    assert not any(v is not None and getattr(v, "prefix", "") == "GRAPH_RO" for v in memo.values())  # never in the group memo
    assert not any(isinstance(v, tuple) and v[:1] == ("conf",) for v in memo.values())
    # no tenant: still missing, nothing built; rw tier never fails back
    assert _ctx({**_p("GRAPH_RO")})[0]["graph"].app is None
    assert _ctx(env, tier="rw")[0]["graph"].app is None and _ctx(env, tier="auto_rw")[0]["graph"].app is None


def test_locked_rw_pairs_are_absent_so_no_failback_app_and_no_unlock_prompt():
    # a locked RW pair is simply absent from env: only the RO pair of each app can appear
    spec = reg.get("graph")
    rec = Rec()
    env = {**_p("GRAPH_RO", "g-id", "g-sec")}
    apps = cred.failback_factories(spec, env=env, cfg=AppConfig(), tenant_id="t-1", primary=None, app_factory=rec.conf_f)
    assert [p for p, _ in apps] == ["GRAPH_RO"] and rec.conf == []  # lazy: no app until the factory is called
    assert apps[0][1]() == ("conf", "t-1", "g-id", "g-sec") and len(rec.conf) == 1
    assert cred.failback_factories(spec, env={}, cfg=AppConfig(), tenant_id="t-1", primary=None, app_factory=rec.conf_f) == []
    assert cred.failback_factories(spec, env=env, cfg=AppConfig(), tenant_id="", primary=None, app_factory=rec.conf_f) == []
    assert cred.failback_factories(spec, env=env, cfg=AppConfig(), tenant_id="t-1", primary=None, app_factory=rec.conf_f,
                              skip=lambda p: p.prefix == "GRAPH_RO") == []
    assert len(rec.conf) == 1  # a skipped pair never builds an app
    primary = cred.pair_from_env({**_p("GRAPH_RO", "g-id")}, "GRAPH_RO")
    assert cred.failback_factories(spec, env=env, cfg=AppConfig(), tenant_id="t-1", primary=primary, app_factory=rec.conf_f) == []


def test_graph_rw_alone_is_never_the_primary_of_a_read_client(monkeypatch, caplog):
    """RW is a fail-back AFTER the RO attempt, never the primary because RO is absent."""
    caplog.set_level(logging.WARNING)
    with pytest.raises(SystemExit) as ei:
        _client(monkeypatch, _p("GRAPH_RW", "w-id", "w-sec"))
    assert ei.value.code == _NO_PAIR            # the original "no complete pair" text, nothing built
    assert "w-sec" not in caplog.text and "w-id" not in caplog.text and not caplog.records


def test_graph_ro_is_the_primary_and_graph_rw_stays_a_failback_only(monkeypatch):
    res, rec = _client(monkeypatch, {**_p("GRAPH_RW", "w-id", "w-sec"), **_p("GRAPH_RO", "r-id", "r-sec")})
    assert res.pair.prefix == "GRAPH_RO" and rec.conf == [("t-1", "r-id", "r-sec")]
    spec = reg.get("graph")
    items = cred.failback_factories(spec, env={**_p("GRAPH_RW", "w-id", "w-sec"), **_p("GRAPH_RO", "r-id", "r-sec")},
                                    cfg=AppConfig(), tenant_id="t-1", primary=res.pair, app_factory=Rec().conf_f)
    assert [k for k, _ in items] == ["GRAPH_RW"]   # tried only after GRAPH_RO answered 403


def test_the_defender_rw_substitute_for_a_missing_defender_ro_is_unchanged_and_warns(monkeypatch, caplog):
    """Pre-existing precedent (client_chain DEFENDER_RO then DEFENDER_RW, characterized): pinned, not part of d4."""
    caplog.set_level(logging.WARNING)
    res, _ = _client(monkeypatch, _p("DEFENDER_RW", "d-id", "d-sec"))
    assert res.pair.prefix == "DEFENDER_RW"
    assert [r.getMessage() for r in caplog.records] == [_DEGRADED.format("DEFENDER_RW")]


def test_write_clients_stay_strict():
    graph = reg.get("graph")
    r = cred.resolve_write(graph, env={**_p("GRAPH_RO"), "DEFENDER_TENANT_ID": "t"}, cfg=AppConfig())
    assert r.pair is None and "GRAPH_RW" in r.missing


def test_scope_rw_never_fails_back_and_exits_with_the_original_text(monkeypatch):
    with pytest.raises(SystemExit) as ei:  # failback is for the READ scope only
        _client(monkeypatch, _p("GRAPH_RO"), scope="rw")
    assert ei.value.code == _NO_PAIR
    res, _ = _client(monkeypatch, {}, scope="ro")  # same env, read scope: GRAPH_RO is used
    assert res.pair.prefix == "GRAPH_RO"


@pytest.mark.parametrize("prefix", ["GRAPH_RO", "DEFENDER_RO"])
def test_ctx_graph_resolves_from_the_ro_pairs_with_no_warning(caplog, prefix):
    caplog.set_level(logging.WARNING)
    out, _, _ = _ctx({**_p(prefix, "c-id-9", "c-sec-9"), "DEFENDER_TENANT_ID": "t-1"})
    assert out["graph"].app is not None and out["graph"].pair.prefix == prefix
    assert [(r.name, r.getMessage()) for r in caplog.records] == []
    assert "c-id-9" not in caplog.text and "c-sec-9" not in caplog.text


def test_ctx_graph_rw_alone_is_missing_not_the_primary_of_the_ro_tier(caplog):
    caplog.set_level(logging.WARNING)
    out, rec, _ = _ctx({**_p("GRAPH_RW", "c-id-9", "c-sec-9"), "DEFENDER_TENANT_ID": "t-1"})
    assert out["graph"].app is None and out["graph"].pair is None and out["graph"].missing
    assert rec.conf == [] and not caplog.records and "c-sec-9" not in caplog.text
