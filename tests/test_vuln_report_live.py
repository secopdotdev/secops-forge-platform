"""AF-26: vuln-report.py::run(ctx) drives the real exporter
seams (no network) on a recording AddonContext; _query_live only builds/closes that context."""
from __future__ import annotations

import importlib.util
import os
import types
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent


def _import_vuln():
    spec = importlib.util.spec_from_file_location("vuln_report_live", _ROOT / "investigations" / "vuln-report.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Row:
    def __init__(self, d):
        self._d = d

    def to_dict(self):
        return dict(self._d)


class _Client:
    """A recording client fake: closable, and carrying `.app` like the real clients."""

    def __init__(self, app=None):
        self.app = app
        self.closed = False

    async def aclose(self):
        self.closed = True


def _actx(falcon, defender, cfg):
    from shared.addons.context import AddonContext

    return AddonContext(falcon=falcon, defender=defender, cfg=cfg)


@pytest.mark.asyncio
async def test_query_live_uses_platform_clients(monkeypatch):
    from types import SimpleNamespace

    from shared.platform.defender import DefenderClient

    vr = _import_vuln()
    fake_falcon, fake_defender = _Client(), _Client()
    ctx_defender = _Client(app="msal-app")
    cfg, severity = SimpleNamespace(), "high-crit"
    calls: dict = {}
    seen_scope: list = []
    seen_app: list = []
    fql_args: list = []
    loaded: dict = {}

    # setenv-then-delenv records the original state so teardown restores it even on failure
    monkeypatch.setenv("DEFENDER_VULN_SCOPE", "")
    monkeypatch.delenv("DEFENDER_VULN_SCOPE")
    real_load = vr._load_exporter
    # Expected scope computed BEFORE the call, from the same cfg and a cleared env.
    expected_scope = real_load(
        "kpi-reporting/defender-mdvm-export.py", "defender_mdvm_export_pre"
    ).resolve_vuln_scope(cfg)
    assert expected_scope

    def load(rel, name):
        m = real_load(rel, name)
        loaded[name] = m
        if name == "falcon_spotlight_export":
            real_fql = m.build_fql

            def build_fql(*a):
                fql_args.append(a)
                return real_fql(*a)

            async def collect_rows(*a):
                calls["spot"] = a
                return [_Row({"cve_id": "CVE-1"})]

            m.build_fql = build_fql
            m.collect_rows = collect_rows
        else:
            async def collect(*a):
                calls["mdvm"] = a
                return [_Row({"cve_id": "CVE-2"})]
            m.collect = collect
        return m

    def fake_from_app(cls, c, app, *, scope=None, base=None):
        seen_scope.append(scope)
        seen_app.append(app)
        return fake_defender

    monkeypatch.setattr(vr, "_load_exporter", load)
    monkeypatch.setattr(DefenderClient, "from_app", classmethod(fake_from_app))

    spot, mdvm = await vr.run(_actx(fake_falcon, ctx_defender, cfg), severity)

    assert seen_app == ["msal-app"]  # the scoped client shares the ctx defender's MSAL app
    assert fql_args == [(severity, None, None)]
    fql = loaded["falcon_spotlight_export"].build_fql(severity, None, None)
    assert calls["spot"] == (fake_falcon, fql, 400, False)
    assert calls["mdvm"] == (fake_defender, severity, False)
    assert seen_scope == [expected_scope]
    assert spot == [{"cve_id": "CVE-1"}]
    assert mdvm == [{"cve_id": "CVE-2"}]


def _setup_env_fakes(monkeypatch, prev, *, boom_in=None):
    """Install fakes for the env-restore tests; returns (vr, cfg, seen, got)."""
    from types import SimpleNamespace

    from shared.platform.defender import DefenderClient

    vr = _import_vuln()
    real_load = vr._load_exporter
    seen: list = []
    got: dict = {}
    fake_defender = _Client()

    def load(rel, name):
        m = real_load(rel, name)
        if name == "falcon_spotlight_export":
            async def collect_rows(*a):
                return []
            m.collect_rows = collect_rows
        else:
            async def collect(client, *a):
                got["client"] = client
                if boom_in == "collect":
                    raise RuntimeError("boom")
                return []
            m.collect = collect
        return m

    def fake_from_app(cls, c, app, *, scope=None, base=None):
        seen.append(scope)
        if boom_in == "from_app":
            raise RuntimeError("boom")
        return fake_defender

    monkeypatch.setattr(vr, "_load_exporter", load)
    monkeypatch.setattr(DefenderClient, "from_app", classmethod(fake_from_app))
    # setenv-then-delenv records the original state so teardown restores it even on failure
    monkeypatch.setenv("DEFENDER_VULN_SCOPE", "")
    monkeypatch.delenv("DEFENDER_VULN_SCOPE")
    if prev is not None:
        monkeypatch.setenv("DEFENDER_VULN_SCOPE", prev)
    got["defender"] = fake_defender
    return vr, SimpleNamespace(), seen, got


def _env_actx(cfg):
    return _actx(_Client(), _Client(app="msal-app"), cfg)


@pytest.mark.asyncio
@pytest.mark.parametrize("prev", [None, "sentinel-scope"])
async def test_query_live_restores_scope_env_on_success(monkeypatch, prev):
    vr, cfg, seen, got = _setup_env_fakes(monkeypatch, prev)
    await vr.run(_env_actx(cfg), "high-crit")
    # scope seen in from_app: a pre-set env override wins (resolve_vuln_scope), else the MDVM default
    assert seen == [prev or "https://api.securitycenter.microsoft.com/.default"]
    assert os.environ.get("DEFENDER_VULN_SCOPE") == prev
    assert got["client"] is got["defender"]


@pytest.mark.asyncio
@pytest.mark.parametrize("prev", [None, "sentinel-scope"])
@pytest.mark.parametrize("boom_in", ["from_app", "collect"])
async def test_query_live_restores_scope_env_on_exception(monkeypatch, prev, boom_in):
    vr, cfg, seen, got = _setup_env_fakes(monkeypatch, prev, boom_in=boom_in)
    with pytest.raises(RuntimeError, match="boom"):
        await vr.run(_env_actx(cfg), "high-crit")
    assert os.environ.get("DEFENDER_VULN_SCOPE") == prev


# ---------------------------------------------------------------------------
# run(ctx) contract and the _query_live context wrapper
# ---------------------------------------------------------------------------

def _stub_exporters(monkeypatch, vr, *, spot=None, mdvm=None):
    real_load = vr._load_exporter

    def load(rel, name):
        m = real_load(rel, name)
        if name == "falcon_spotlight_export":
            async def collect_rows(*a):
                return await spot(*a) if spot else []
            m.collect_rows = collect_rows
        else:
            async def collect(*a):
                return await mdvm(*a) if mdvm else []
            m.collect = collect
        return m

    monkeypatch.setattr(vr, "_load_exporter", load)


@pytest.mark.asyncio
async def test_run_without_defender_raises_after_spotlight_was_queried(monkeypatch):
    """Missing Defender client -> MissingCredentialsError(platform="defender"); the Spotlight query
    came first (the old order), and nothing is returned silently."""
    from shared.errors import MissingCredentialsError

    vr = _import_vuln()
    calls = []

    async def spot(*a):
        calls.append("spot")
        return []

    _stub_exporters(monkeypatch, vr, spot=spot)
    ctx = _actx(_Client(), None, object())
    ctx.missing["defender"] = "no defender creds"
    with pytest.raises(MissingCredentialsError) as e:
        await vr.run(ctx, "all")
    assert e.value.platform == "defender" and calls == ["spot"]


@pytest.mark.asyncio
async def test_run_without_falcon_raises_before_any_query(monkeypatch):
    from shared.errors import MissingCredentialsError

    vr = _import_vuln()
    calls = []

    async def mdvm(*a):
        calls.append("mdvm")
        return []

    _stub_exporters(monkeypatch, vr, mdvm=mdvm)
    ctx = _actx(None, _Client(app="a"), object())
    ctx.missing["falcon"] = "no falcon creds"
    with pytest.raises(MissingCredentialsError) as e:
        await vr.run(ctx, "all")
    assert e.value.platform == "falcon" and calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("base_env", [None, "https://regional.example.test", ""])
async def test_run_scoped_client_gets_base_from_env_and_default_otherwise(monkeypatch, base_env):
    """Note 7: DEFENDER_BASE_URL (honoured by DefenderClient.from_env) reaches from_app as base=;
    unset -> base=None (the from_app default)."""
    from types import SimpleNamespace

    from shared.platform.defender import DefenderClient

    vr = _import_vuln()
    monkeypatch.delenv("DEFENDER_BASE_URL", raising=False)
    if base_env is not None:      # "" is passed through, as DefenderClient.from_env's os.environ.get did
        monkeypatch.setenv("DEFENDER_BASE_URL", base_env)
    seen = {}

    def fake_from_app(cls, c, app, *, scope=None, base=None):
        seen.update(cfg=c, app=app, scope=scope, base=base)
        return _Client()

    monkeypatch.setattr(DefenderClient, "from_app", classmethod(fake_from_app))
    _stub_exporters(monkeypatch, vr)
    cfg = SimpleNamespace()
    await vr.run(_actx(_Client(), _Client(app="the-app"), cfg), "all")
    assert seen["cfg"] is cfg and seen["app"] == "the-app" and seen["base"] == base_env
    assert seen["scope"] == "https://api.securitycenter.microsoft.com/.default"


@pytest.mark.asyncio
@pytest.mark.parametrize("boom", [False, True])
async def test_run_closes_the_scoped_mdvm_client(monkeypatch, boom):
    from types import SimpleNamespace

    from shared.platform.defender import DefenderClient

    vr = _import_vuln()
    scoped = _Client()
    monkeypatch.setattr(DefenderClient, "from_app", classmethod(lambda cls, c, app, **kw: scoped))

    async def mdvm(*a):
        if boom:
            raise RuntimeError("mdvm boom")
        return []

    _stub_exporters(monkeypatch, vr, mdvm=mdvm)
    ctx = _actx(_Client(), _Client(app="a"), SimpleNamespace())
    if boom:
        with pytest.raises(RuntimeError, match="mdvm boom"):
            await vr.run(ctx, "all")
    else:
        await vr.run(ctx, "all")
    assert scoped.closed is True


@pytest.mark.asyncio
@pytest.mark.parametrize("boom", [False, True])
async def test_query_live_declares_platforms_closes_ctx_and_loads_no_secrets(monkeypatch, boom, caplog):
    """The context is built for exactly the declared platforms (defender, falcon), with no fallback
    warning, never loads secrets, and is closed on success AND failure."""
    import logging

    from shared.config import load
    from shared.platform.falcon import FalconClient

    vr = _import_vuln()
    seen, closed = [], []

    class _Spy:
        @staticmethod
        async def from_env(cfg, **kw):
            from shared.addons.context import AddonContext

            seen.append(kw)
            ctx = await AddonContext.from_env(cfg, **kw)
            real_aclose = ctx.aclose

            async def aclose():
                closed.append(True)
                await real_aclose()

            ctx.aclose = aclose
            return ctx

    for k, v in (("FALCON_RO_CLIENT_ID", "id"), ("FALCON_RO_CLIENT_SECRET", "secret"),
                 ("FALCON_CLOUD", "us-1"), ("DEFENDER_TENANT_ID", "t"),
                 ("DEFENDER_RO_CLIENT_ID", "c"), ("DEFENDER_RO_CLIENT_SECRET", "s")):
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("DEFENDER_RW_CLIENT_ID", raising=False)
    monkeypatch.delenv("FALCON_RW_CLIENT_ID", raising=False)
    monkeypatch.setattr("msal.ConfidentialClientApplication", lambda *a, **k: types.SimpleNamespace())
    monkeypatch.setattr(FalconClient, "create", classmethod(lambda cls, tier: _Client()))
    monkeypatch.setattr(vr, "AddonContext", _Spy)

    async def spot(*a):
        if boom:
            raise RuntimeError("spot boom")
        return []

    _stub_exporters(monkeypatch, vr, spot=spot)
    with caplog.at_level(logging.WARNING):
        if boom:
            with pytest.raises(RuntimeError, match="spot boom"):
                await vr._query_live(load(), "all")
        else:
            await vr._query_live(load(), "all")
    assert len(seen) == 1 and seen[0]["tier"] == "ro" and set(seen[0]["platforms"]) == {"defender", "falcon"}
    assert closed == [True]
    assert [r for r in caplog.records if "falling back" in r.getMessage()] == []


@pytest.mark.asyncio
async def test_query_live_runs_on_the_ctx_falcon_client_and_never_calls_create(monkeypatch):
    """The Falcon client is the ctx-built one (FalconClient.create is never called)."""
    from shared.config import load
    from shared.platform.falcon import FalconClient

    vr = _import_vuln()
    got, made = [], _Client()
    for k, v in (("FALCON_RO_CLIENT_ID", "id"), ("FALCON_RO_CLIENT_SECRET", "secret"),
                 ("FALCON_CLOUD", "us-1"), ("DEFENDER_TENANT_ID", "t"),
                 ("DEFENDER_RO_CLIENT_ID", "c"), ("DEFENDER_RO_CLIENT_SECRET", "s")):
        monkeypatch.setenv(k, v)
    monkeypatch.setattr("msal.ConfidentialClientApplication", lambda *a, **k: types.SimpleNamespace())

    def forbidden(cls, tier):
        raise AssertionError("FalconClient.create must not be called by the CLI")

    async def spot(falcon, *a):
        got.append(falcon)
        return []

    monkeypatch.setattr(FalconClient, "create", classmethod(forbidden))
    monkeypatch.setattr(FalconClient, "from_credentials", classmethod(lambda cls, **kw: made))
    _stub_exporters(monkeypatch, vr, spot=spot)
    await vr._query_live(load(), "all")
    assert got == [made]
