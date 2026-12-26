"""Tests for shared.addons.context.AddonContext.

Covers:
- from_env with empty env dict → all clients None (offline, zero network)
- hunt_ctx passthrough
"""
import asyncio

from shared.addons.context import AddonContext
from shared.config import load as load_config


def test_from_env_offline_all_none():
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    assert ctx.graph is None
    assert ctx.defender is None
    assert ctx.sentinel is None
    assert ctx.arm is None
    assert ctx.falcon is None
    assert ctx.hunt_ctx is None


def test_from_env_passes_through_hunt_ctx():
    from shared.hunt.context import HuntContext

    cfg = load_config()
    hctx = HuntContext.from_globals(upn="analyst@example.com", lookback_days=7)
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}, hunt_ctx=hctx))
    assert ctx.hunt_ctx is hctx


def test_ro_tier_prefers_ro_falcon_creds_falls_back_to_rw():
    cfg = load_config()
    env = {"FALCON_RO_CLIENT_ID": "ro-id", "FALCON_RO_CLIENT_SECRET": "ro-secret"}
    ctx = asyncio.run(AddonContext.from_env(cfg, env=env, tier="ro"))
    assert ctx.falcon is not None
    assert ctx.falcon.auth.creds["client_id"] == "ro-id"


def test_rw_tier_prefers_rw_falcon_creds_over_ro():
    cfg = load_config()
    env = {
        "FALCON_RO_CLIENT_ID": "ro-id",
        "FALCON_RO_CLIENT_SECRET": "ro-secret",
        "FALCON_RW_CLIENT_ID": "rw-id",
        "FALCON_RW_CLIENT_SECRET": "rw-secret",
    }
    ctx = asyncio.run(AddonContext.from_env(cfg, env=env, tier="rw"))
    assert ctx.falcon is not None
    assert ctx.falcon.auth.creds["client_id"] == "rw-id"


def test_rw_tier_falls_back_to_ro_falcon_creds_if_rw_absent():
    cfg = load_config()
    env = {"FALCON_RO_CLIENT_ID": "ro-id", "FALCON_RO_CLIENT_SECRET": "ro-secret"}
    ctx = asyncio.run(AddonContext.from_env(cfg, env=env, tier="rw"))
    assert ctx.falcon is not None
    assert ctx.falcon.auth.creds["client_id"] == "ro-id"


def test_default_tier_is_ro_and_offline_context_still_all_none():
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    assert ctx.falcon is None and ctx.graph is None


# ---------------------------------------------------------------------------
# AF-09: pair-wise credential selection, loud fallback, creds()/tenant_id()/aclose()
# ---------------------------------------------------------------------------
import logging
from unittest.mock import MagicMock, patch

import pytest

from shared.addons.context import AddonContext, MissingCredentialsError
from shared.config import AppConfig

T = "00000000-0000-0000-0000-000000000001"
_MOCK_APP = "shared.addons.context.get_confidential_app"


@pytest.mark.asyncio
async def test_client_pair_never_mixes_ro_id_with_rw_secret():
    env = {"DEFENDER_RO_CLIENT_ID": "ro-id", "DEFENDER_RW_CLIENT_ID": "rw-id",
           "DEFENDER_RW_CLIENT_SECRET": "rw-sec", "DEFENDER_TENANT_ID": T}
    with patch(_MOCK_APP, MagicMock()):
        ctx = await AddonContext.from_env(AppConfig(), env=env, tier="ro")
    assert ctx.defender is not None
    assert ctx.creds("DEFENDER", write=False) == ("rw-id", "rw-sec")  # whole RW pair, not ro-id+rw-sec


@pytest.mark.asyncio
async def test_ro_fallback_to_rw_logs_least_privilege_warning(caplog):
    env = {"DEFENDER_RW_CLIENT_ID": "i", "DEFENDER_RW_CLIENT_SECRET": "s", "DEFENDER_TENANT_ID": T}
    caplog.set_level(logging.WARNING)
    with patch(_MOCK_APP, MagicMock()):
        await AddonContext.from_env(AppConfig(), env=env, tier="ro")
    assert "least-privilege" in caplog.text


@pytest.mark.asyncio
async def test_missing_is_reported_not_silent():
    ctx = await AddonContext.from_env(AppConfig(), env={})
    assert {"defender", "graph", "falcon", "sentinel"} <= set(ctx.missing)
    assert "DEFENDER" in ctx.missing["defender"]


@pytest.mark.asyncio
async def test_creds_write_requires_rw_pair():
    env = {"DEFENDER_RO_CLIENT_ID": "i", "DEFENDER_RO_CLIENT_SECRET": "s"}
    ctx = await AddonContext.from_env(AppConfig(), env=env, tier="rw")
    with pytest.raises(MissingCredentialsError, match="DEFENDER_RW_CLIENT_ID"):
        ctx.creds("DEFENDER", write=True)
    assert ctx.creds("DEFENDER", write=False) == ("i", "s")


@pytest.mark.asyncio
async def test_tenant_id_and_default_progress_noop():
    ctx = await AddonContext.from_env(AppConfig(), env={"AZURE_TENANT_ID": T})
    assert ctx.tenant_id() == T
    ctx.progress("t", "ok")  # no-op, no error
    with pytest.raises(MissingCredentialsError):
        (await AddonContext.from_env(AppConfig(), env={})).tenant_id()


@pytest.mark.asyncio
async def test_aclose_closes_opened_clients():
    closed = []

    class C:
        async def aclose(self):
            closed.append(1)

    ctx = AddonContext(graph=C(), defender=C())
    await ctx.aclose()
    assert closed == [1, 1]


@pytest.mark.asyncio
async def test_sentinel_arm_uses_sentinel_ro_independently_and_closes():
    from unittest.mock import AsyncMock

    calls = []
    arm_clients = [MagicMock(), MagicMock()]
    arm_clients[0].aclose = AsyncMock()
    arm_clients[1].aclose = AsyncMock()
    env = {
        "DEFENDER_TENANT_ID": "tenant",
        "SENTINEL_RO_CLIENT_ID": "sid",
        "SENTINEL_RO_CLIENT_SECRET": "ssecret",
        "DEFENDER_RO_CLIENT_ID": "did",
        "DEFENDER_RO_CLIENT_SECRET": "dsecret",
    }

    with patch(_MOCK_APP, side_effect=lambda tenant, cid, secret, cfg: calls.append(cid) or object()), \
         patch("shared.addons.context.ArmClient.from_app", side_effect=arm_clients):
        ctx = await AddonContext.from_env(AppConfig(), env=env)
        assert ctx.sentinel_arm is arm_clients[1]
        assert ctx.arm is arm_clients[0]
        assert calls == ["did", "sid"]
        await ctx.aclose()

    arm_clients[1].aclose.assert_awaited_once()

    offline = await AddonContext.from_env(AppConfig(), env={})
    assert offline.sentinel_arm is None
    assert "sentinel_arm" in offline.missing


@pytest.mark.parametrize(
    ("prefix", "client_id", "secret"),
    [("DEFENDER_RO", "did", "dsecret"), ("DEFENDER_RW", "rid", "rsecret")],
)
@pytest.mark.asyncio
async def test_sentinel_arm_defender_credential_fallback_logs_warning(
    prefix, client_id, secret, caplog
):
    env = {
        "DEFENDER_TENANT_ID": "tenant",
        f"{prefix}_CLIENT_ID": client_id,
        f"{prefix}_CLIENT_SECRET": secret,
    }
    with patch(_MOCK_APP, MagicMock()):
        ctx = await AddonContext.from_env(AppConfig(), env=env)

    assert ctx.sentinel_arm is not None
    assert f"falling back to {prefix}" in caplog.text


@pytest.mark.asyncio
async def test_interactive_mode_shares_public_app_without_secret(monkeypatch):
    built = []
    app = object()

    def public_app(tenant_id, client_id, cfg):
        built.append((tenant_id, client_id, cfg))
        return app

    monkeypatch.setattr("shared.addons.context.get_public_app", public_app, raising=False)
    cfg = AppConfig()
    env = {"AZURE_TENANT_ID": T, "AZURE_CLIENT_ID": "pub", "SENTINEL_WORKSPACE_ID": "ws"}
    ctx = await AddonContext.from_env(cfg, env=env, auth_mode="interactive")

    assert ctx.auth_mode == "interactive"
    assert built == [(T, "pub", cfg)]
    assert ctx.graph is not None and ctx.graph.app is app
    assert ctx.defender is not None and ctx.defender.app is app
    assert ctx.arm is not None and ctx.arm.app is app
    assert ctx.sentinel is not None and ctx.sentinel.app is app
    assert ctx.sentinel._workspace_id == "ws"


@pytest.mark.asyncio
async def test_interactive_mode_missing_public_id_is_reported():
    ctx = await AddonContext.from_env(AppConfig(), env={"AZURE_TENANT_ID": T}, auth_mode="interactive")
    assert ctx.graph is None and ctx.defender is None and ctx.arm is None and ctx.sentinel is None
    assert "AZURE_CLIENT_ID" in ctx.missing["defender"]
    assert "AZURE_CLIENT_ID" in ctx.missing["graph"]


@pytest.mark.asyncio
async def test_interactive_mode_missing_workspace_preserves_other_clients(monkeypatch):
    monkeypatch.setattr("shared.addons.context.get_public_app", lambda *args: object(), raising=False)
    ctx = await AddonContext.from_env(
        AppConfig(), env={"AZURE_TENANT_ID": T, "DEFENDER_PUBLIC_CLIENT_ID": "pub"},
        auth_mode="interactive",
    )
    assert ctx.graph is not None and ctx.defender is not None and ctx.arm is not None
    assert ctx.sentinel is None
    assert "SENTINEL_WORKSPACE_ID" in ctx.missing["sentinel"]


@pytest.mark.asyncio
async def test_app_mode_is_default_and_uses_confidential_app():
    env = {"DEFENDER_RO_CLIENT_ID": "i", "DEFENDER_RO_CLIENT_SECRET": "s", "DEFENDER_TENANT_ID": T}
    with patch(_MOCK_APP, return_value=object()) as confidential:
        ctx = await AddonContext.from_env(AppConfig(), env=env)
    assert ctx.auth_mode == "app"
    assert ctx.graph is not None and ctx.defender is not None
    assert ctx.graph.app is ctx.defender.app
    confidential.assert_called()
    assert confidential.call_args_list[0].args[:3] == (T, "i", "s")


@pytest.mark.asyncio
async def test_invalid_auth_mode_raises_before_building_clients():
    env = {"DEFENDER_RO_CLIENT_ID": "i", "DEFENDER_RO_CLIENT_SECRET": "s", "DEFENDER_TENANT_ID": T}
    with patch(_MOCK_APP) as confidential:
        with pytest.raises(ValueError, match="auth_mode"):
            await AddonContext.from_env(AppConfig(), env=env, auth_mode="interative")
    confidential.assert_not_called()


@pytest.mark.asyncio
async def test_falcon_no_verify_ssl_and_proxy_passed_to_oauth2(monkeypatch):
    seen = {}

    class RecordingOAuth2:
        def __init__(self, **kwargs):
            seen.update(kwargs)

    monkeypatch.setattr("shared.platform.falcon.OAuth2", RecordingOAuth2)
    await AddonContext.from_env(
        AppConfig(), env={
            "FALCON_RO_CLIENT_ID": "i", "FALCON_RO_CLIENT_SECRET": "s",
            "HUNT_NO_VERIFY_SSL": "yes", "HUNT_PROXY": "http://p:8080",
        },
    )
    assert seen["ssl_verify"] is False
    assert seen["proxy"] == {"http": "http://p:8080", "https": "http://p:8080"}


@pytest.mark.asyncio
async def test_falcon_config_proxy_takes_precedence_over_hunt_proxy(monkeypatch):
    seen = {}

    class RecordingOAuth2:
        def __init__(self, **kwargs):
            seen.update(kwargs)

    monkeypatch.setattr("shared.platform.falcon.OAuth2", RecordingOAuth2)
    cfg = AppConfig()
    cfg.proxy.https_proxy = "http://configured:8080"
    await AddonContext.from_env(
        cfg, env={
            "FALCON_RO_CLIENT_ID": "i", "FALCON_RO_CLIENT_SECRET": "s",
            "HUNT_PROXY": "http://fallback:8080",
        },
    )
    assert seen["proxy"] == {
        "http": "http://configured:8080", "https": "http://configured:8080",
    }
    assert "ssl_verify" not in seen


@pytest.mark.asyncio
async def test_from_env_builds_graph_defender_arm_sentinel_via_from_app(monkeypatch):
    """The reach-in `client._app = app` pattern must be retired: AddonContext.from_env
    builds Graph/Defender/ARM/Sentinel clients via the public *.from_app() classmethods,
    never by constructing bare and setting ._app directly."""
    import shared.addons.context as ctx_mod

    fake_app = object()
    monkeypatch.setattr(ctx_mod, "get_confidential_app", lambda *a, **k: fake_app)

    from_app_calls: dict[str, list] = {"graph": [], "defender": [], "arm": [], "sentinel": []}

    def fake_graph_from_app(cfg, app):
        from_app_calls["graph"].append(app)
        return ctx_mod.GraphClient(cfg)

    def fake_defender_from_app(cfg, app):
        from_app_calls["defender"].append(app)
        return ctx_mod.DefenderClient(cfg)

    def fake_arm_from_app(cfg, app):
        from_app_calls["arm"].append(app)
        return ctx_mod.ArmClient(cfg)

    def fake_sentinel_from_app(cfg, app):
        from_app_calls["sentinel"].append(app)
        return ctx_mod.SentinelClient(cfg)

    monkeypatch.setattr(ctx_mod.GraphClient, "from_app", fake_graph_from_app)
    monkeypatch.setattr(ctx_mod.DefenderClient, "from_app", fake_defender_from_app)
    monkeypatch.setattr(ctx_mod.ArmClient, "from_app", fake_arm_from_app)
    monkeypatch.setattr(ctx_mod.SentinelClient, "from_app", fake_sentinel_from_app)

    env = {
        "DEFENDER_RO_CLIENT_ID": "i", "DEFENDER_RO_CLIENT_SECRET": "s",
        "DEFENDER_TENANT_ID": T, "SENTINEL_WORKSPACE_ID": "ws-1",
    }
    ctx = await AddonContext.from_env(AppConfig(), env=env, tier="ro")

    assert ctx.graph is not None
    assert ctx.defender is not None
    assert ctx.arm is not None
    assert ctx.sentinel is not None
    assert from_app_calls["graph"] == [fake_app]
    assert from_app_calls["defender"] == [fake_app]
    assert from_app_calls["arm"] == [fake_app, fake_app]  # arm + sentinel_arm
    assert from_app_calls["sentinel"] == [fake_app]


# ---------------------------------------------------------------------------
# Tier matrix: which DEFENDER_* pair reaches graph/defender/arm/sentinel
# ---------------------------------------------------------------------------
import logging

import pytest

_TIER_CREDS = {
    "ro": {"DEFENDER_RO_CLIENT_ID": "ro-id", "DEFENDER_RO_CLIENT_SECRET": "ro-secret"},
    "rw": {"DEFENDER_RW_CLIENT_ID": "rw-id", "DEFENDER_RW_CLIENT_SECRET": "rw-secret"},
}


@pytest.mark.parametrize(
    "creds,tier,expected,warns",
    [
        ("both", "ro", "ro-id", False),
        ("both", "rw", "rw-id", False),
        ("both", "auto_rw", "rw-id", False),
        ("ro_only", "ro", "ro-id", False),
        ("ro_only", "rw", "ro-id", True),
        ("ro_only", "auto_rw", "ro-id", True),
        ("rw_only", "ro", "rw-id", True),
        ("rw_only", "rw", "rw-id", False),
        ("rw_only", "auto_rw", "rw-id", False),
    ],
)
def test_from_env_defender_family_tier_matrix(monkeypatch, caplog, creds, tier, expected, warns):
    import shared.addons.context as ctxmod

    built = []

    def fake_get_confidential_app(tenant, client_id, secret, cfg):
        built.append(client_id)
        return {"app_for": client_id}

    monkeypatch.setattr(ctxmod, "get_confidential_app", fake_get_confidential_app)
    env = {"DEFENDER_TENANT_ID": "tid", "SENTINEL_WORKSPACE_ID": "ws"}
    if creds in ("both", "ro_only"):
        env.update(_TIER_CREDS["ro"])
    if creds in ("both", "rw_only"):
        env.update(_TIER_CREDS["rw"])

    with caplog.at_level(logging.WARNING, logger=ctxmod.LOG.name):
        ctx = asyncio.run(AddonContext.from_env(load_config(), env=env, tier=tier))

    for name in ("graph", "defender", "arm", "sentinel"):
        client = getattr(ctx, name)
        assert client is not None, name
        assert client._app == {"app_for": expected}, name
    expected_built = {expected, "ro-id"} if (creds == "both" and tier != "ro") else {expected}
    assert set(built) == expected_built
    fallback = [r for r in caplog.records if "least-privilege" in r.getMessage()]
    # one warning for the Defender/Graph/ARM pick, one for the Sentinel pick
    assert len(fallback) == (3 if warns else 1)  # Defender/Graph/ARM + Sentinel (fallback only) + Sentinel ARM (always)


@pytest.mark.parametrize("workspace", [None, "w"])
@pytest.mark.asyncio
async def test_interactive_sentinel_arm_uses_shared_public_app(monkeypatch, workspace):
    public_app = object()
    monkeypatch.setattr("shared.addons.context.get_public_app", lambda *a, **k: public_app)
    env = {"AZURE_TENANT_ID": T, "AZURE_CLIENT_ID": "pub"}
    if workspace:
        env["SENTINEL_WORKSPACE_ID"] = workspace
    ctx = await AddonContext.from_env(AppConfig(), env=env, auth_mode="interactive")

    assert ctx.sentinel_arm is not None
    assert ctx.sentinel_arm.app is public_app
    assert ctx.sentinel_arm is not ctx.arm
    assert "sentinel_arm" not in ctx.missing


@pytest.mark.asyncio
async def test_app_mode_sentinel_arm_pair_selection():
    built: dict[str, object] = {}

    def fake_app(tenant, client_id, secret, cfg):
        built[client_id] = object()
        return built[client_id]

    both = {
        "DEFENDER_TENANT_ID": T,
        "SENTINEL_RO_CLIENT_ID": "sid", "SENTINEL_RO_CLIENT_SECRET": "ss",
        "DEFENDER_RO_CLIENT_ID": "did", "DEFENDER_RO_CLIENT_SECRET": "ds",
    }
    with patch(_MOCK_APP, side_effect=fake_app):
        ctx = await AddonContext.from_env(AppConfig(), env=both)
    assert ctx.sentinel_arm is not None and ctx.arm is not None
    assert ctx.sentinel_arm.app is built["sid"]
    assert ctx.arm.app is built["did"]

    built.clear()
    fallback = {k: v for k, v in both.items() if not k.startswith("SENTINEL_RO")}
    with patch(_MOCK_APP, side_effect=fake_app):
        ctx = await AddonContext.from_env(AppConfig(), env=fallback)
    assert ctx.sentinel_arm is not None
    assert ctx.sentinel_arm.app is built["did"]

    ctx = await AddonContext.from_env(AppConfig(), env={"DEFENDER_TENANT_ID": T})
    assert ctx.sentinel_arm is None
    assert ctx.missing["sentinel_arm"] == "SENTINEL_RO/DEFENDER pair or tenant id not set"


@pytest.mark.asyncio
async def test_interactive_missing_ids_reports_sentinel_arm():
    ctx = await AddonContext.from_env(
        AppConfig(), env={"SENTINEL_WORKSPACE_ID": "w"}, auth_mode="interactive"
    )
    assert ctx.sentinel_arm is None
    assert ctx.missing["sentinel_arm"] == (
        "AZURE_TENANT_ID and AZURE_CLIENT_ID/DEFENDER_PUBLIC_CLIENT_ID "
        "required for interactive auth"
    )


# ---------------------------------------------------------------------------
# AddonContext built on the PLATFORMS registry
# (spec 2026-10-08 sections 3.3-3.6): ctx.client, ensure_rw, aclose, platforms=
# ---------------------------------------------------------------------------
import dataclasses

from shared.platform import registry as _registry
from shared.platform.arm import ArmClient as _Arm
from shared.platform.defender import DefenderClient as _Defender
from shared.platform.falcon import FalconClient as _Falcon
from shared.platform.graph import GraphClient as _Graph
from shared.platform.sentinel import SentinelClient as _Sentinel

_RW_ENV = {
    "DEFENDER_RW_CLIENT_ID": "rw-id", "DEFENDER_RW_CLIENT_SECRET": "rw-secret",
    "DEFENDER_TENANT_ID": T,
}
_RO_ENV = {
    "DEFENDER_RO_CLIENT_ID": "ro-id", "DEFENDER_RO_CLIENT_SECRET": "ro-secret",
    "DEFENDER_TENANT_ID": T,
}
_FULL_ENV = {
    **_RO_ENV,
    "SENTINEL_RO_CLIENT_ID": "sid", "SENTINEL_RO_CLIENT_SECRET": "ssecret",
    "SENTINEL_WORKSPACE_ID": "ws",
    "FALCON_RO_CLIENT_ID": "fid", "FALCON_RO_CLIENT_SECRET": "fsecret",
}


class _App:
    """A stand-in MSAL app that records who it was built for."""

    def __init__(self, tenant, cid, secret):
        self.tenant, self.cid, self.secret = tenant, cid, secret


@pytest.fixture
def conf_calls(monkeypatch):
    """Record every confidential-app build `shared.addons.context` performs."""
    calls: list[tuple] = []

    def fake(tenant, cid, secret, cfg=None):
        calls.append((tenant, cid, secret))
        return _App(tenant, cid, secret)

    monkeypatch.setattr("shared.addons.context.get_confidential_app", fake)
    return calls


@pytest.fixture
def oauth_calls(monkeypatch):
    """Record every OAuth2 construction FalconClient.from_credentials performs."""
    calls: list[dict] = []

    class RecordingOAuth2:
        def __init__(self, **kwargs):
            calls.append(kwargs)
            self.creds = kwargs

    monkeypatch.setattr("shared.platform.falcon.OAuth2", RecordingOAuth2)
    return calls


def _warnings(caplog):
    return [r for r in caplog.records if r.levelno >= logging.WARNING]


# --- construction order (fixed) ----------

def test_registry_order_is_todays_construction_order():
    assert _registry.names() == (
        "graph", "defender", "arm", "sentinel_arm", "sentinel",
        "falcon", "sentinel_dest_arm", "mail",
    )


@pytest.mark.asyncio
async def test_from_env_builds_and_warns_in_todays_order(monkeypatch, caplog, conf_calls, oauth_calls):
    order: list[str] = []
    for cls in (_Graph, _Defender, _Arm, _Sentinel):
        orig = cls.from_app.__func__

        def spy(c, cfg, app, _o=orig, _n=cls.__name__):
            order.append(_n)
            return _o(c, cfg, app)

        monkeypatch.setattr(cls, "from_app", classmethod(spy))
    # DEFENDER_RW only (tier ro): the group, sentinel_arm and sentinel all fall back and warn
    env = {**_RW_ENV, "SENTINEL_WORKSPACE_ID": "ws"}
    caplog.set_level(logging.WARNING)
    await AddonContext.from_env(AppConfig(), env=env, tier="ro")
    assert order == ["GraphClient", "DefenderClient", "ArmClient", "ArmClient", "SentinelClient"]
    assert [r.getMessage().split(":")[0] for r in _warnings(caplog)] == [
        "Defender/Graph/ARM client", "Sentinel ARM client", "Sentinel client",
    ]


# --- ctx.client(name) --------------------------------------------------------

@pytest.mark.asyncio
async def test_client_returns_the_prebuilt_client(conf_calls, oauth_calls):
    ctx = await AddonContext.from_env(AppConfig(), env=_FULL_ENV)
    assert ctx.client("defender") is ctx.defender and ctx.defender is not None
    assert ctx.client("graph") is ctx.graph
    assert ctx.client("sentinel") is ctx.sentinel
    assert ctx.client("falcon") is ctx.falcon


@pytest.mark.asyncio
async def test_client_unknown_name_is_value_error():
    ctx = await AddonContext.from_env(AppConfig(), env={})
    with pytest.raises(ValueError, match="unknown platform 'nope'"):
        ctx.client("nope")
    with pytest.raises(ValueError, match="unknown platform 'nope'"):
        ctx.client("nope", write=True)


@pytest.mark.asyncio
async def test_client_missing_raises_with_the_stored_missing_text():
    ctx = await AddonContext.from_env(AppConfig(), env={})
    for name in ("graph", "defender", "arm", "sentinel", "sentinel_arm", "falcon"):
        with pytest.raises(MissingCredentialsError) as ei:
            ctx.client(name)
        assert str(ei.value) == ctx.missing[name]
        assert ei.value.platform == name


@pytest.mark.parametrize("name", ["sentinel_dest_arm", "mail"])
@pytest.mark.asyncio
async def test_client_write_only_platform_read_is_refused(name):
    ctx = await AddonContext.from_env(AppConfig(), env={})
    with pytest.raises(MissingCredentialsError, match="write-only"):
        ctx.client(name)
    with pytest.raises(MissingCredentialsError, match=f"ctx.client\\('{name}', write=True\\)"):
        ctx.client(name, write=False)


# --- ctx.client(name, write=True) --------------------------------------------

@pytest.mark.asyncio
async def test_client_write_is_strict_ro_only_env_never_builds(monkeypatch, conf_calls):
    ctx = await AddonContext.from_env(AppConfig(), env=_RO_ENV, tier="ro")
    built = []
    orig = _Defender.from_app.__func__
    monkeypatch.setattr(
        _Defender, "from_app", classmethod(lambda c, cfg, app: built.append(app) or orig(c, cfg, app))
    )
    n_before = len(conf_calls)
    with pytest.raises(MissingCredentialsError) as ei:
        ctx.client("defender", write=True)
    assert str(ei.value) == (
        "DEFENDER_RW_CLIENT_ID/DEFENDER_RW_CLIENT_SECRET not loaded — unlock RW credentials"
    )
    assert ei.value.platform == "defender" and ei.value.write is True
    assert len(conf_calls) == n_before  # no write-app was built
    assert built == []  # and no DefenderClient was constructed


@pytest.mark.parametrize("tier", ["ro", "rw", "auto_rw"])
@pytest.mark.asyncio
async def test_client_write_builds_from_the_rw_pair_regardless_of_tier(tier, conf_calls):
    env = {**_RO_ENV, "DEFENDER_RW_CLIENT_ID": "rw-id", "DEFENDER_RW_CLIENT_SECRET": "rw-secret"}
    ctx = await AddonContext.from_env(AppConfig(), env=env, tier=tier)
    n_before = len(conf_calls)
    client = ctx.client("defender", write=True)
    assert isinstance(client, _Defender)
    assert conf_calls[n_before:] == [(T, "rw-id", "rw-secret")]
    assert client is not ctx.defender


@pytest.mark.asyncio
async def test_client_write_is_cached_per_name_and_tenant(conf_calls):
    ctx = await AddonContext.from_env(AppConfig(), env=_RW_ENV, tier="rw")
    a = ctx.client("defender", write=True)
    assert ctx.client("defender", write=True) is a
    b = ctx.client("defender", write=True, tenant_id="T2")
    assert b is not a and ctx.client("defender", write=True, tenant_id="T2") is b
    assert ("T2", "rw-id", "rw-secret") in conf_calls


@pytest.mark.asyncio
async def test_client_write_routes_through_ctx_app_for():
    ctx = await AddonContext.from_env(AppConfig(), env={})
    recorded: list[tuple] = []
    sentinel_app = object()

    def rec(service, *, write, tenant_id=None):
        recorded.append((service, write, tenant_id))
        return sentinel_app

    ctx.app_for = rec
    d = ctx.client("defender", write=True)
    g = ctx.client("graph", write=True, tenant_id="T")
    assert recorded == [("DEFENDER", True, None), ("GRAPH", True, "T")]
    assert isinstance(d, _Defender) and d._app is sentinel_app
    assert isinstance(g, _Graph) and g._app is sentinel_app
    n = len(recorded)
    with pytest.raises(MissingCredentialsError) as ei:
        ctx.client("sentinel", write=True)
    assert str(ei.value) == "sentinel has no write credentials"
    assert ei.value.platform == "sentinel" and ei.value.write is True
    assert len(recorded) == n  # never reached app_for


@pytest.mark.asyncio
async def test_client_write_app_for_failure_keeps_message_and_gains_platform(conf_calls):
    ctx = await AddonContext.from_env(AppConfig(), env=_RO_ENV, tier="ro")
    with pytest.raises(MissingCredentialsError) as ei:
        ctx.client("defender", write=True)
    assert ei.value.platform == "defender" and ei.value.write is True
    with pytest.raises(MissingCredentialsError) as e2:
        ctx.client("graph", write=True)  # GRAPH_RW absent
    assert str(e2.value).startswith("GRAPH_RW_CLIENT_ID/GRAPH_RW_CLIENT_SECRET not loaded")
    assert e2.value.platform == "graph" and e2.value.write is True


@pytest.mark.asyncio
async def test_client_write_without_tenant_reports_the_tenant_text(conf_calls):
    env = {"DEFENDER_RW_CLIENT_ID": "rw-id", "DEFENDER_RW_CLIENT_SECRET": "rw-secret"}
    ctx = await AddonContext.from_env(AppConfig(), env=env, tier="rw")
    with pytest.raises(MissingCredentialsError, match="DEFENDER_TENANT_ID / AZURE_TENANT_ID not set") as ei:
        ctx.client("defender", write=True)
    assert ei.value.platform == "defender" and ei.value.write is True
    assert isinstance(ctx.client("defender", write=True, tenant_id="T9"), _Defender)


@pytest.mark.asyncio
async def test_client_write_falcon_requires_falcon_cloud(monkeypatch, oauth_calls):
    env = {"FALCON_RW_CLIENT_ID": "frw", "FALCON_RW_CLIENT_SECRET": "frs"}
    ctx = await AddonContext.from_env(AppConfig(), env=env, tier="rw")
    with pytest.raises(MissingCredentialsError) as ei:
        ctx.client("falcon", write=True)
    assert str(ei.value) == "FALCON_CLOUD not set"
    assert ei.value.platform == "falcon" and ei.value.write is True

    calls = []
    orig = _Falcon.from_credentials.__func__

    def spy(cls, **kw):
        calls.append(kw)
        return orig(cls, **kw)

    monkeypatch.setattr(_Falcon, "from_credentials", classmethod(spy))
    ctx2 = await AddonContext.from_env(AppConfig(), env={**env, "FALCON_CLOUD": "us-2"}, tier="ro")
    client = ctx2.client("falcon", write=True)
    assert isinstance(client, _Falcon)
    assert calls[-1]["base_url"] == "https://api.us-2.crowdstrike.com"
    assert calls[-1]["client_id"] == "frw"
    assert oauth_calls[-1]["base_url"] == "https://api.us-2.crowdstrike.com"


@pytest.mark.asyncio
async def test_client_write_falcon_ro_only_env_never_builds(oauth_calls):
    env = {"FALCON_RO_CLIENT_ID": "fro", "FALCON_RO_CLIENT_SECRET": "frs", "FALCON_CLOUD": "us-1"}
    ctx = await AddonContext.from_env(AppConfig(), env=env, tier="ro")
    n = len(oauth_calls)
    with pytest.raises(MissingCredentialsError, match="FALCON_RW_CLIENT_ID.*unlock RW credentials"):
        ctx.client("falcon", write=True)
    assert len(oauth_calls) == n


@pytest.mark.asyncio
async def test_client_write_mail_uses_mail_pair_and_azure_tenant_first(conf_calls):
    env = {
        "MAIL_CLIENT_ID": "mid", "MAIL_CLIENT_SECRET": "msec",
        "AZURE_TENANT_ID": "az-t", "DEFENDER_TENANT_ID": "def-t",
    }
    ctx = await AddonContext.from_env(AppConfig(), env=env, platforms=())
    client = ctx.client("mail", write=True)
    assert isinstance(client, _Graph)
    assert conf_calls == [("az-t", "mid", "msec")]
    assert client._app.cid == "mid"


@pytest.mark.asyncio
async def test_client_write_sentinel_dest_arm_uses_dest_tenant_and_rw_pair(conf_calls):
    env = {
        "SENTINEL_DEST_TENANT_ID": "dest-t",
        "SENTINEL_DEST_RW_CLIENT_ID": "did", "SENTINEL_DEST_RW_CLIENT_SECRET": "dsec",
        "DEFENDER_TENANT_ID": "def-t",
    }
    ctx = await AddonContext.from_env(AppConfig(), env=env, platforms=())
    client = ctx.client("sentinel_dest_arm", write=True)
    assert isinstance(client, _Arm)
    assert conf_calls == [("dest-t", "did", "dsec")]
    with pytest.raises(MissingCredentialsError, match="write-only"):
        ctx.client("sentinel_dest_arm")


@pytest.mark.asyncio
async def test_client_write_arm_uses_defender_rw_pair(conf_calls):
    ctx = await AddonContext.from_env(AppConfig(), env=_RW_ENV, tier="rw")
    n = len(conf_calls)
    arm = ctx.client("arm", write=True)
    assert isinstance(arm, _Arm)
    assert conf_calls[n:] == [(T, "rw-id", "rw-secret")]


# --- aclose ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_aclose_closes_falcon_and_every_on_demand_client(caplog, conf_calls, oauth_calls):
    env = {**_FULL_ENV, **_RW_ENV, "MAIL_CLIENT_ID": "m", "MAIL_CLIENT_SECRET": "s"}
    ctx = await AddonContext.from_env(AppConfig(), env=env, tier="rw", platforms=None)
    assert ctx.falcon is not None
    closed: list[str] = []
    on_demand = {
        "defender": ctx.client("defender", write=True),
        "mail": ctx.client("mail", write=True),
        "defender@T2": ctx.client("defender", write=True, tenant_id="T2"),
    }
    for label, c in on_demand.items():
        async def _close(_l=label):
            closed.append(_l)
        c.aclose = _close
    caplog.set_level(logging.WARNING)
    await ctx.aclose()
    assert ctx.falcon._closed is True
    assert sorted(closed) == sorted(on_demand)
    assert not [r for r in caplog.records if "client close failed" in r.getMessage()]


@pytest.mark.asyncio
async def test_aclose_failure_is_logged_and_does_not_mask_or_stop_the_rest(caplog):
    closed: list[int] = []

    class Boom:
        async def aclose(self):
            raise RuntimeError("boom")

    class Ok:
        async def aclose(self):
            closed.append(1)

    ctx = AddonContext(graph=Boom(), defender=Ok(), falcon=Ok())
    caplog.set_level(logging.WARNING)
    await ctx.aclose()
    assert closed == [1, 1]
    assert [r.getMessage() for r in _warnings(caplog)] == ["addon context: client close failed"]


# --- ensure_rw ---------------------------------------------------------------

@pytest.mark.asyncio
async def test_ensure_rw_without_unlock_is_a_noop():
    ctx = await AddonContext.from_env(AppConfig(), env={"X": "1"})
    assert ctx.unlock is None
    assert await ctx.ensure_rw() is None
    assert ctx.env == {"X": "1"}


@pytest.mark.asyncio
async def test_ensure_rw_calls_unlock_exactly_once_and_refreshes_a_live_env(
    monkeypatch, conf_calls, oauth_calls
):
    monkeypatch.delenv("DEFENDER_RW_CLIENT_ID", raising=False)
    ctx = await AddonContext.from_env(AppConfig(), env=None)
    assert "DEFENDER_RW_CLIENT_ID" not in ctx.env
    calls: list[int] = []

    async def unlock():
        calls.append(1)
        monkeypatch.setenv("DEFENDER_RW_CLIENT_ID", "rw-live")

    ctx.unlock = unlock
    await ctx.ensure_rw()
    await ctx.ensure_rw()
    assert calls == [1]
    assert ctx.env["DEFENDER_RW_CLIENT_ID"] == "rw-live"


@pytest.mark.asyncio
async def test_ensure_rw_leaves_an_explicit_env_alone(monkeypatch):
    explicit = {"A": "1"}
    ctx = await AddonContext.from_env(AppConfig(), env=explicit)
    calls: list[int] = []

    async def unlock():
        calls.append(1)
        monkeypatch.setenv("DEFENDER_RW_CLIENT_ID", "rw-live")

    ctx.unlock = unlock
    await ctx.ensure_rw()
    await ctx.ensure_rw()
    assert calls == [1]
    assert ctx.env == {"A": "1"}


# --- platforms= (PRESERVE) ---------------------------------------------------

@pytest.mark.asyncio
async def test_platforms_sentinel_builds_only_sentinel(caplog, conf_calls, oauth_calls):
    # DEFENDER_RW alone + FALCON_RW alone would each warn if they were resolved
    env = {
        "DEFENDER_RW_CLIENT_ID": "rw-id", "DEFENDER_RW_CLIENT_SECRET": "rw-secret",
        "SENTINEL_RO_CLIENT_ID": "sid", "SENTINEL_RO_CLIENT_SECRET": "ssecret",
        "DEFENDER_TENANT_ID": T, "SENTINEL_WORKSPACE_ID": "ws",
        "FALCON_RW_CLIENT_ID": "f", "FALCON_RW_CLIENT_SECRET": "s",
    }
    caplog.set_level(logging.WARNING)
    ctx = await AddonContext.from_env(AppConfig(), env=env, tier="ro", platforms=("sentinel",))
    assert ctx.sentinel is not None and ctx.sentinel._workspace_id == "ws"
    for name in ("graph", "defender", "arm", "sentinel_arm", "falcon"):
        assert getattr(ctx, name) is None, name
    assert ctx.missing == {}
    assert conf_calls == [(T, "sid", "ssecret")]
    assert oauth_calls == []
    assert _warnings(caplog) == []


@pytest.mark.asyncio
async def test_platforms_graph_resolves_the_group_once_but_builds_only_graph(caplog, conf_calls):
    caplog.set_level(logging.WARNING)
    ctx = await AddonContext.from_env(AppConfig(), env=_RW_ENV, tier="ro", platforms=("graph",))
    assert ctx.graph is not None
    assert ctx.defender is None and ctx.arm is None and ctx.sentinel is None
    assert ctx.missing == {}
    assert conf_calls == [(T, "rw-id", "rw-secret")]
    msgs = [r.getMessage() for r in _warnings(caplog)]
    assert len(msgs) == 1 and msgs[0].startswith("Defender/Graph/ARM client: no DEFENDER_RO pair")


@pytest.mark.asyncio
async def test_platforms_unknown_name_is_value_error_before_any_build(conf_calls):
    with pytest.raises(ValueError, match="unknown platform 'nope'"):
        await AddonContext.from_env(AppConfig(), env=_FULL_ENV, platforms=("graph", "nope"))
    assert conf_calls == []


@pytest.mark.asyncio
async def test_client_on_an_undeclared_name_raises_with_platform(conf_calls):
    ctx = await AddonContext.from_env(AppConfig(), env=_FULL_ENV, platforms=("sentinel",))
    with pytest.raises(MissingCredentialsError, match="defender not declared by this caller") as ei:
        ctx.client("defender")
    assert ei.value.platform == "defender"
    assert ctx.client("sentinel") is ctx.sentinel


@pytest.mark.parametrize("declared", [("sentinel",), ()])
@pytest.mark.asyncio
async def test_platforms_never_restricts_ctx_client_write(declared, conf_calls):
    ctx = await AddonContext.from_env(AppConfig(), env=_RW_ENV, tier="rw", platforms=declared)
    assert isinstance(ctx.client("defender", write=True), _Defender)


@pytest.mark.asyncio
async def test_platforms_empty_builds_nothing_and_is_not_none(caplog, conf_calls, oauth_calls):
    caplog.set_level(logging.WARNING)
    env = {**_FULL_ENV, "DEFENDER_RW_CLIENT_ID": "x", "DEFENDER_RW_CLIENT_SECRET": "y"}
    empty = await AddonContext.from_env(AppConfig(), env=env, platforms=())
    for name in _registry.names():
        assert getattr(empty, name) is None, name
    assert empty.missing == {}
    assert conf_calls == [] and oauth_calls == [] and _warnings(caplog) == []
    everything = await AddonContext.from_env(AppConfig(), env=env, platforms=None)
    assert everything.graph is not None and everything.sentinel is not None


# --- D14-scope ---------------------------------------------------------------

@pytest.mark.parametrize("tier", ["ro", "rw", "auto_rw"])
@pytest.mark.asyncio
async def test_prebuilt_falcon_defaults_to_us_1_at_every_tier(tier, oauth_calls):
    env = {
        "FALCON_RO_CLIENT_ID": "a", "FALCON_RO_CLIENT_SECRET": "b",
        "FALCON_RW_CLIENT_ID": "c", "FALCON_RW_CLIENT_SECRET": "d",
    }
    ctx = await AddonContext.from_env(AppConfig(), env=env, tier=tier)
    assert ctx.falcon is not None
    assert oauth_calls[-1]["base_url"] == "https://api.crowdstrike.com"


# --- shape -------------------------------------------------------------------

def test_oauth2_and_the_falcon_url_table_left_the_context_module():
    import shared.addons.context as m

    assert not hasattr(m, "OAuth2")
    assert not hasattr(m, "_FALCON_CLOUD_URLS")
    unlock = {f.name: f for f in dataclasses.fields(AddonContext)}["unlock"]
    assert unlock.default is None


# --- N-tenant API (slice 1a): ctx.client(name) is unchanged; the read cache is closed ----

@pytest.mark.asyncio
async def test_client_without_tenant_is_unchanged_by_the_n_tenant_api(conf_calls, oauth_calls):
    env = {**_FULL_ENV, "AZURE_TENANT_IDS": "T1,T2", "SENTINEL_WORKSPACES": "T2=" + "0" * 8 + "-0000-4000-8000-" + "0" * 12}
    ctx = await AddonContext.from_env(AppConfig(), env=env)
    built = list(conf_calls)
    assert ctx.client("sentinel") is ctx.sentinel and ctx.sentinel._workspace_id == "ws"
    assert ctx.client("graph") is ctx.graph
    assert [t.id for t in ctx.tenants()] == ["T1", "T2", T]
    ctx.client_for("sentinel", "T2")  # per-tenant read client is separate from the prebuilt one
    assert ctx.client("sentinel") is ctx.sentinel
    assert conf_calls[len(built):] == [("T2", "sid", "ssecret")]


@pytest.mark.asyncio
async def test_aclose_also_closes_per_tenant_read_clients(conf_calls):
    ctx = await AddonContext.from_env(AppConfig(), env=_FULL_ENV, platforms=())
    closed: list[str] = []
    for tid in ("T1", "T2"):
        c = ctx.client_for("sentinel", tid)

        async def _close(_t=tid):
            closed.append(_t)

        c.aclose = _close
    await ctx.aclose()
    assert sorted(closed) == ["T1", "T2"]
