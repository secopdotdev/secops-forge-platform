"""Characterization of TODAY's credential resolution.

Pins the observable behaviour of ``AddonContext.from_env`` (app + interactive
mode), ``ctx.creds`` / ``ctx.app_for`` / ``ctx.tenant_id``, the ``<Client>.from_env``
/ ``FalconClient.create`` client style, and the strict-RO builders in
``shared/resolve.py``. Oracle: spec 2026-10-08-shared-platform-unification-design
section 3.6 (sections 3.3-3.4 for the tables); a cell where the spec is silent is
asserted from the code and tagged ``code-derived`` in a comment.

The file must pass unmodified before and after the registry rewrite, so it only
touches the module-level names the rewrite keeps calling. Every recorder is
installed on ALL of these bindings (``raising=False``): the context module's
``get_confidential_app`` / ``get_public_app`` / ``OAuth2``, the falcon module's
``OAuth2`` and the graph/defender/sentinel/arm modules' ``get_confidential_app``.
No network, no keyring, no real environment.
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Optional

import pytest

from shared.addons.context import AddonContext, MissingCredentialsError
from shared.config import AppConfig
from shared.platform import (
    ArmClient,
    DefenderClient,
    FalconClient,
    GraphClient,
    SentinelClient,
)

# ── Fakes and seams ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class FakeApp:
    """Carries exactly what the builder was handed."""

    kind: str  # "conf" | "pub"
    tenant: str
    client_id: str
    secret: Optional[str]


class FakeOAuth:
    """Stands in for falconpy.OAuth2; keeps the kwargs it was built with."""

    def __init__(self, **kw):
        self.kw = kw


_CRED_VARS = [
    f"{svc}_{tier}_CLIENT_{kind}"
    for svc in ("DEFENDER", "GRAPH", "FALCON", "SENTINEL", "MAIL")
    for tier in ("RO", "RW")
    for kind in ("ID", "SECRET")
] + [
    "DEFENDER_TENANT_ID", "AZURE_TENANT_ID", "AZURE_TENANT_IDS", "GRAPH_TENANT_ID",
    "AZURE_CLIENT_ID", "DEFENDER_PUBLIC_CLIENT_ID", "SENTINEL_WORKSPACE_ID",
    "FALCON_CLOUD",
    "HUNT_NO_VERIFY_SSL", "HUNT_PROXY", "DEFENDER_BASE_URL", "DEFENDER_VULN_SCOPE",
]

_APP_BINDINGS = [
    "shared.addons.context.get_confidential_app",
    "shared.platform.graph.get_confidential_app",
    "shared.platform.defender.get_confidential_app",
    "shared.platform.sentinel.get_confidential_app",
    "shared.platform.arm.get_confidential_app",
]
_OAUTH_BINDINGS = ["shared.addons.context.OAuth2", "shared.platform.falcon.OAuth2"]


class Seams:
    def __init__(self) -> None:
        self.conf_calls: list[tuple] = []
        self.pub_calls: list[tuple] = []
        self.oauth_made: list[FakeOAuth] = []
        self.conf_cfgs: list = []
        self.pub_cfgs: list = []

    def conf(self, tenant, client_id, secret, cfg=None):
        self.conf_calls.append((tenant, client_id, secret))
        self.conf_cfgs.append(cfg)
        return FakeApp("conf", tenant, client_id, secret)

    def pub(self, tenant, client_id, cfg=None):
        self.pub_calls.append((tenant, client_id))
        self.pub_cfgs.append(cfg)
        return FakeApp("pub", tenant, client_id, None)

    def oauth(self, **kw):
        o = FakeOAuth(**kw)
        self.oauth_made.append(o)
        return o


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for k in _CRED_VARS:
        monkeypatch.delenv(k, raising=False)


@pytest.fixture
def seams(monkeypatch):
    s = Seams()
    for target in _APP_BINDINGS:
        monkeypatch.setattr(target, s.conf, raising=False)
    monkeypatch.setattr("shared.addons.context.get_public_app", s.pub, raising=False)
    for target in _OAUTH_BINDINGS:
        monkeypatch.setattr(target, s.oauth, raising=False)
    return s


@pytest.fixture
def warns(caplog):
    caplog.set_level(logging.WARNING)

    def get(prefix: str = "") -> list[str]:
        return [
            r.getMessage() for r in caplog.records
            if r.levelno == logging.WARNING
            and r.name in ("addons", "shared.config")
            and r.getMessage().startswith(prefix)
        ]

    return get


def pair(prefix: str) -> dict:
    return {f"{prefix}_CLIENT_ID": f"{prefix}-id", f"{prefix}_CLIENT_SECRET": f"{prefix}-sec"}


def ident(prefix: str) -> tuple[str, str]:
    return (f"{prefix}-id", f"{prefix}-sec")


def id_only(prefix: str) -> dict:
    return {f"{prefix}_CLIENT_ID": f"{prefix}-id"}


def secret_only(prefix: str) -> dict:
    return {f"{prefix}_CLIENT_SECRET": f"{prefix}-sec"}


def build(env: dict, tier: str = "ro", mode: str = "app", cfg: Optional[AppConfig] = None):
    cfg = cfg if cfg is not None else AppConfig()
    return asyncio.run(AddonContext.from_env(cfg, env=env, tier=tier, auth_mode=mode))


_SLOT_CLASS = {
    "graph": GraphClient, "defender": DefenderClient, "arm": ArmClient,
    "sentinel": SentinelClient, "sentinel_arm": ArmClient,
    "falcon": FalconClient,
}


def assert_classes(ctx, *slots: str) -> None:
    """Spec 3.3 `client` column: each BUILT slot holds exactly its registry class."""
    for slot in slots:
        assert type(getattr(ctx, slot)) is _SLOT_CLASS[slot], slot


def fell_back(what: str, preferred: str, chosen: str) -> str:
    return (
        f"{what}: no {preferred} pair loaded — falling back to {chosen} "
        "(least-privilege deviation)"
    )


TIERS = ["ro", "rw", "auto_rw"]

# ── A. app mode: the msal_defender group (graph / defender / arm) ────────────

_DEF_GROUP_MISSING = "DEFENDER_RO/RW CLIENT_ID+CLIENT_SECRET pair not set"
_DEF_COMBOS = {
    "ro_only": pair("DEFENDER_RO"),
    "rw_only": pair("DEFENDER_RW"),
    "both": {**pair("DEFENDER_RO"), **pair("DEFENDER_RW")},
    "neither": {},
    "ro_id_no_secret_plus_rw": {**id_only("DEFENDER_RO"), **pair("DEFENDER_RW")},
    "ro_secret_no_id_plus_rw": {**secret_only("DEFENDER_RO"), **pair("DEFENDER_RW")},
    "rw_partial_plus_ro": {**id_only("DEFENDER_RW"), **pair("DEFENDER_RO")},
    "both_partial": {**id_only("DEFENDER_RO"), **secret_only("DEFENDER_RW")},
}
# combo -> tier-family -> (chosen prefix | None, warned). "rw" covers rw and auto_rw.
_DEF_EXPECT = {
    "ro_only": {"ro": ("DEFENDER_RO", False), "rw": ("DEFENDER_RO", True)},
    "rw_only": {"ro": ("DEFENDER_RW", True), "rw": ("DEFENDER_RW", False)},
    "both": {"ro": ("DEFENDER_RO", False), "rw": ("DEFENDER_RW", False)},
    "neither": {"ro": (None, False), "rw": (None, False)},
    "ro_id_no_secret_plus_rw": {"ro": ("DEFENDER_RW", True), "rw": ("DEFENDER_RW", False)},
    "ro_secret_no_id_plus_rw": {"ro": ("DEFENDER_RW", True), "rw": ("DEFENDER_RW", False)},
    "rw_partial_plus_ro": {"ro": ("DEFENDER_RO", False), "rw": ("DEFENDER_RO", True)},
    "both_partial": {"ro": (None, False), "rw": (None, False)},
}


@pytest.mark.parametrize("combo", list(_DEF_COMBOS))
@pytest.mark.parametrize("tier", TIERS)
def test_app_group_prefix_and_fallback_warning(seams, warns, tier, combo):
    env = {**_DEF_COMBOS[combo], "DEFENDER_TENANT_ID": "t-def"}
    chosen, warned = _DEF_EXPECT[combo]["ro" if tier == "ro" else "rw"]
    ctx = build(env, tier)
    what = "Defender/Graph/ARM client"
    if chosen is None:
        for name in ("graph", "defender", "arm"):
            assert getattr(ctx, name) is None
            assert ctx.missing[name] == _DEF_GROUP_MISSING
        assert warns(what) == []
        return
    cid, sec = ident(chosen)
    expected_app = FakeApp("conf", "t-def", cid, sec)
    assert ctx.graph._app == expected_app
    assert ctx.defender._app == expected_app
    assert ctx.arm._app == expected_app
    # one shared app object for the whole group
    assert ctx.graph._app is ctx.defender._app is ctx.arm._app
    assert_classes(ctx, "graph", "defender", "arm")
    for name in ("graph", "defender", "arm"):
        assert name not in ctx.missing
    preferred = "DEFENDER_RW" if tier != "ro" else "DEFENDER_RO"
    expected_warn = [fell_back(what, preferred, chosen)] if warned else []
    # exactly ONE group warning (never one per graph/defender/arm)
    assert warns(what) == expected_warn


@pytest.mark.parametrize(
    "tier,loaded",
    [("ro", "DEFENDER_RW"), ("rw", "DEFENDER_RO"), ("auto_rw", "DEFENDER_RO")],
)
def test_app_group_fallback_warns_exactly_once_for_graph_defender_arm(seams, warns, tier, loaded):
    # Only the non-preferred pair is loaded -> graph, defender and arm ALL fall back.
    ctx = build({**pair(loaded), "DEFENDER_TENANT_ID": "t"}, tier)
    assert ctx.graph and ctx.defender and ctx.arm
    group = [m for m in warns() if m.startswith("Defender/Graph/ARM client")]
    assert len(group) == 1


@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize(
    "tenant_env,expected_tenant",
    [
        ({"DEFENDER_TENANT_ID": "t-def"}, "t-def"),
        ({"AZURE_TENANT_ID": "t-az"}, "t-az"),
        ({"DEFENDER_TENANT_ID": "t-def", "AZURE_TENANT_ID": "t-az"}, "t-def"),
        ({}, None),
    ],
    ids=["defender_only", "azure_only", "both_defender_wins", "neither"],
)
def test_app_mode_tenant_precedence(seams, tier, tenant_env, expected_tenant):
    env = {**pair("DEFENDER_RO"), "SENTINEL_WORKSPACE_ID": "ws-1", **tenant_env}
    ctx = build(env, tier)
    if expected_tenant is None:
        for name in ("graph", "defender", "arm"):
            assert ctx.missing[name] == "DEFENDER_TENANT_ID/AZURE_TENANT_ID not set"
        assert ctx.missing["sentinel_arm"] == "SENTINEL_RO/DEFENDER pair or tenant id not set"
        assert ctx.missing["sentinel"] == (
            "SENTINEL_RO/DEFENDER pair, tenant id or SENTINEL_WORKSPACE_ID/SENTINEL_WORKSPACES not set"
        )
        assert ctx.graph is ctx.defender is ctx.arm is ctx.sentinel is ctx.sentinel_arm is None
        return
    expect = FakeApp("conf", expected_tenant, *ident("DEFENDER_RO"))
    for name in ("graph", "defender", "arm", "sentinel", "sentinel_arm"):
        assert getattr(ctx, name)._app == expect
    assert_classes(ctx, "graph", "defender", "arm", "sentinel", "sentinel_arm")


@pytest.mark.parametrize("tier", TIERS)
def test_app_mode_pair_but_no_tenant_text_names_tenant_keys(seams, tier):
    ctx = build(pair("DEFENDER_RO"), tier)
    for name in ("graph", "defender", "arm"):
        assert ctx.missing[name] == "DEFENDER_TENANT_ID/AZURE_TENANT_ID not set"


@pytest.mark.parametrize("tier", TIERS)
def test_app_mode_no_pair_text_wins_over_missing_tenant(seams, tier):
    ctx = build({}, tier)
    for name in ("graph", "defender", "arm"):
        assert ctx.missing[name] == "DEFENDER_RO/RW CLIENT_ID+CLIENT_SECRET pair not set"


# ── B. app mode: sentinel_arm (tier-independent) ─────────────────────────────

_SARM_COMBOS = {
    "sro_only": (pair("SENTINEL_RO"), "SENTINEL_RO", False),
    "dro_only": (pair("DEFENDER_RO"), "DEFENDER_RO", True),
    "drw_only": (pair("DEFENDER_RW"), "DEFENDER_RW", True),
    "sro_and_dro": ({**pair("SENTINEL_RO"), **pair("DEFENDER_RO")}, "SENTINEL_RO", False),
    "sro_partial_dro": ({**id_only("SENTINEL_RO"), **pair("DEFENDER_RO")}, "DEFENDER_RO", True),
    "dro_and_drw": ({**pair("DEFENDER_RO"), **pair("DEFENDER_RW")}, "DEFENDER_RO", True),
    "dro_partial_drw": ({**id_only("DEFENDER_RO"), **pair("DEFENDER_RW")}, "DEFENDER_RW", True),
    "none": ({}, None, False),
}


@pytest.mark.parametrize("combo", list(_SARM_COMBOS))
@pytest.mark.parametrize("tier", TIERS)
def test_sentinel_arm_is_tier_independent(seams, warns, tier, combo):
    cenv, chosen, warned = _SARM_COMBOS[combo]
    ctx = build({**cenv, "DEFENDER_TENANT_ID": "t-x"}, tier)
    what = "Sentinel ARM client"
    if chosen is None:
        assert ctx.sentinel_arm is None
        assert ctx.missing["sentinel_arm"] == "SENTINEL_RO/DEFENDER pair or tenant id not set"
        assert warns(what) == []
        return
    assert ctx.sentinel_arm._app == FakeApp("conf", "t-x", *ident(chosen))
    assert_classes(ctx, "sentinel_arm")
    assert "sentinel_arm" not in ctx.missing
    assert warns(what) == ([fell_back(what, "SENTINEL_RO", chosen)] if warned else [])


@pytest.mark.parametrize("tier", TIERS)
def test_sentinel_arm_missing_tenant(seams, tier):
    ctx = build(pair("SENTINEL_RO"), tier)
    assert ctx.sentinel_arm is None
    assert ctx.missing["sentinel_arm"] == "SENTINEL_RO/DEFENDER pair or tenant id not set"


@pytest.mark.parametrize("tier", TIERS)
def test_sentinel_arm_uses_tenant_resolved_by_defender_first(seams, tier):
    ctx = build({**pair("SENTINEL_RO"), "DEFENDER_TENANT_ID": "t-d", "AZURE_TENANT_ID": "t-a"}, tier)
    assert ctx.sentinel_arm._app.tenant == "t-d"


# ── C. app mode: sentinel ────────────────────────────────────────────────────

_SEN_COMBOS = {
    "sro_only": {**pair("SENTINEL_RO")},
    "dro_only": {**pair("DEFENDER_RO")},
    "drw_only": {**pair("DEFENDER_RW")},
    "sro_drw": {**pair("SENTINEL_RO"), **pair("DEFENDER_RW")},
    "sro_dro": {**pair("SENTINEL_RO"), **pair("DEFENDER_RO")},
    "dro_drw": {**pair("DEFENDER_RO"), **pair("DEFENDER_RW")},
    "all_three": {**pair("SENTINEL_RO"), **pair("DEFENDER_RO"), **pair("DEFENDER_RW")},
    "none": {},
    "sro_partial": {**id_only("SENTINEL_RO")},
    "sro_partial_drw": {**secret_only("SENTINEL_RO"), **pair("DEFENDER_RW")},
}
# combo -> (ro-tier (chosen, warned), rw/auto_rw (chosen, warned))
_SEN_EXPECT = {
    "sro_only": (("SENTINEL_RO", False), ("SENTINEL_RO", True)),
    "dro_only": (("DEFENDER_RO", False), ("DEFENDER_RO", True)),
    "drw_only": (("DEFENDER_RW", True), ("DEFENDER_RW", False)),
    "sro_drw": (("SENTINEL_RO", False), ("DEFENDER_RW", False)),
    "sro_dro": (("SENTINEL_RO", False), ("SENTINEL_RO", True)),
    "dro_drw": (("DEFENDER_RO", False), ("DEFENDER_RW", False)),
    "all_three": (("SENTINEL_RO", False), ("DEFENDER_RW", False)),
    "none": ((None, False), (None, False)),
    "sro_partial": ((None, False), (None, False)),
    "sro_partial_drw": (("DEFENDER_RW", True), ("DEFENDER_RW", False)),
}


@pytest.mark.parametrize("combo", list(_SEN_COMBOS))
@pytest.mark.parametrize("tier", TIERS)
def test_sentinel_pair_order_by_tier(seams, warns, tier, combo):
    env = {**_SEN_COMBOS[combo], "DEFENDER_TENANT_ID": "t-s", "SENTINEL_WORKSPACE_ID": "ws-9"}
    chosen, warned = _SEN_EXPECT[combo][0 if tier == "ro" else 1]
    ctx = build(env, tier)
    what = "Sentinel client"
    if chosen is None:
        assert ctx.sentinel is None
        assert ctx.missing["sentinel"] == (
            "SENTINEL_RO/DEFENDER pair, tenant id or SENTINEL_WORKSPACE_ID/SENTINEL_WORKSPACES not set"
        )
        assert warns(what) == []
        return
    assert ctx.sentinel._app == FakeApp("conf", "t-s", *ident(chosen))
    assert ctx.sentinel._workspace_id == "ws-9"
    assert_classes(ctx, "sentinel", "sentinel_arm")
    assert "sentinel" not in ctx.missing
    preferred = "SENTINEL_RO/DEFENDER_RO" if tier == "ro" else "DEFENDER_RW"
    assert warns(what) == ([fell_back(what, preferred, chosen)] if warned else [])


@pytest.mark.parametrize("tier", TIERS)
def test_sentinel_missing_workspace(seams, tier):
    ctx = build({**pair("SENTINEL_RO"), "DEFENDER_TENANT_ID": "t"}, tier)
    assert ctx.sentinel is None
    assert ctx.missing["sentinel"] == (
        "SENTINEL_RO/DEFENDER pair, tenant id or SENTINEL_WORKSPACE_ID/SENTINEL_WORKSPACES not set"
    )
    # sentinel_arm does not need the workspace
    assert ctx.sentinel_arm._app == FakeApp("conf", "t", *ident("SENTINEL_RO"))


@pytest.mark.parametrize("tier", TIERS)
def test_sentinel_only_env_builds_sentinel_and_arm_but_not_defender_group(seams, tier):
    # SENTINEL_RO only: graph/defender/arm need DEFENDER_*, sentinel/sentinel_arm do not.
    env = {**pair("SENTINEL_RO"), "AZURE_TENANT_ID": "t-az", "SENTINEL_WORKSPACE_ID": "ws"}
    ctx = build(env, tier)
    for name in ("graph", "defender", "arm"):
        assert getattr(ctx, name) is None
        assert ctx.missing[name] == "DEFENDER_RO/RW CLIENT_ID+CLIENT_SECRET pair not set"
    expect = FakeApp("conf", "t-az", *ident("SENTINEL_RO"))
    assert ctx.sentinel._app == expect  # rw tiers prefer DEFENDER_RW, fall back to SENTINEL_RO
    assert ctx.sentinel_arm._app == expect
    assert_classes(ctx, "sentinel", "sentinel_arm")


@pytest.mark.parametrize("tier", TIERS)
def test_sentinel_workspace_id_value_taken_from_env(seams, tier):
    env = {**pair("DEFENDER_RO"), "DEFENDER_TENANT_ID": "t", "SENTINEL_WORKSPACE_ID": "ws-exact"}
    assert build(env, tier).sentinel._workspace_id == "ws-exact"


# ── E. app mode: Falcon ──────────────────────────────────────────────────────

_FAL_COMBOS = {
    "ro_only": pair("FALCON_RO"),
    "rw_only": pair("FALCON_RW"),
    "both": {**pair("FALCON_RO"), **pair("FALCON_RW")},
    "neither": {},
    "ro_partial_plus_rw": {**id_only("FALCON_RO"), **pair("FALCON_RW")},
    "both_partial": {**id_only("FALCON_RO"), **secret_only("FALCON_RW")},
}
_FAL_EXPECT = {
    "ro_only": (("FALCON_RO", False), ("FALCON_RO", True)),
    "rw_only": (("FALCON_RW", True), ("FALCON_RW", False)),
    "both": (("FALCON_RO", False), ("FALCON_RW", False)),
    "neither": ((None, False), (None, False)),
    "ro_partial_plus_rw": (("FALCON_RW", True), ("FALCON_RW", False)),
    "both_partial": ((None, False), (None, False)),
}
_URLS = {
    "us-1": "https://api.crowdstrike.com",
    "us-2": "https://api.us-2.crowdstrike.com",
    "eu-1": "https://api.eu-1.crowdstrike.com",
    "us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
}


@pytest.mark.parametrize("combo", list(_FAL_COMBOS))
@pytest.mark.parametrize("tier", TIERS)
def test_falcon_prefix_by_tier(seams, warns, tier, combo):
    chosen, warned = _FAL_EXPECT[combo][0 if tier == "ro" else 1]
    ctx = build(_FAL_COMBOS[combo], tier)
    what = "Falcon client"
    if chosen is None:
        assert ctx.falcon is None
        assert ctx.missing["falcon"] == "FALCON_RO/RW CLIENT_ID+CLIENT_SECRET pair not set"
        assert warns(what) == []
        return
    cid, sec = ident(chosen)
    assert_classes(ctx, "falcon")
    assert ctx.falcon.auth.kw == {
        "client_id": cid, "client_secret": sec, "base_url": _URLS["us-1"],
    }
    assert "falcon" not in ctx.missing
    preferred = "FALCON_RO" if tier == "ro" else "FALCON_RW"
    assert warns(what) == ([fell_back(what, preferred, chosen)] if warned else [])


@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize(
    "cloud,url",
    [
        (None, _URLS["us-1"]),  # default (spec: "us-1" default at every tier)
        ("us-1", _URLS["us-1"]),
        ("us-2", _URLS["us-2"]),
        ("eu-1", _URLS["eu-1"]),
        ("us-gov-1", _URLS["us-gov-1"]),
        ("mars-9", _URLS["us-1"]),  # unknown -> us-1
        ("", _URLS["us-1"]),  # code-derived: empty string is unknown -> us-1
        ("https://api.example.test", _URLS["us-1"]),  # code-derived: raw URL not passed through
    ],
    ids=["default", "us-1", "us-2", "eu-1", "us-gov-1", "unknown", "empty", "raw_url"],
)
def test_falcon_cloud_mapping(seams, tier, cloud, url):
    env = dict(pair("FALCON_RO"))
    if cloud is not None:
        env["FALCON_CLOUD"] = cloud
    ctx = build(env, tier)
    assert ctx.falcon.auth.kw["base_url"] == url


@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize(
    "flag,disabled",
    [
        ("1", True), ("true", True), ("yes", True), ("TRUE", True), ("Yes", True),
        ("no", False), ("0", False), ("false", False), ("", False), (" 1", False), ("2", False),
        (None, False),
    ],
)
def test_falcon_hunt_no_verify_ssl_parsing(seams, tier, flag, disabled):
    env = dict(pair("FALCON_RO"))
    if flag is not None:
        env["HUNT_NO_VERIFY_SSL"] = flag
    kw = build(env, tier).falcon.auth.kw
    if disabled:
        assert kw["ssl_verify"] is False
    else:
        assert "ssl_verify" not in kw


@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize(
    "cfg_proxy,env_proxy,expected",
    [
        ("", "", None),
        ("", "http://env-proxy:3128", "http://env-proxy:3128"),
        ("http://cfg-proxy:8080", "", "http://cfg-proxy:8080"),
        ("http://cfg-proxy:8080", "http://env-proxy:3128", "http://cfg-proxy:8080"),
    ],
    ids=["none", "env_only", "cfg_only", "cfg_wins"],
)
def test_falcon_proxy_cfg_then_env(seams, tier, cfg_proxy, env_proxy, expected):
    cfg = AppConfig()
    cfg.proxy.https_proxy = cfg_proxy
    env = dict(pair("FALCON_RO"))
    if env_proxy:
        env["HUNT_PROXY"] = env_proxy
    kw = build(env, tier, cfg=cfg).falcon.auth.kw
    if expected is None:
        assert "proxy" not in kw
    else:
        assert kw["proxy"] == {"http": expected, "https": expected}


@pytest.mark.parametrize("tier", TIERS)
def test_falcon_kwargs_exact_with_all_options(seams, tier):
    cfg = AppConfig()
    cfg.proxy.https_proxy = "http://p:1"
    env = {**pair("FALCON_RO"), "FALCON_CLOUD": "eu-1", "HUNT_NO_VERIFY_SSL": "yes"}
    assert build(env, tier, cfg=cfg).falcon.auth.kw == {
        "client_id": "FALCON_RO-id", "client_secret": "FALCON_RO-sec",
        "base_url": _URLS["eu-1"], "ssl_verify": False,
        "proxy": {"http": "http://p:1", "https": "http://p:1"},
    }


# ── F. fully offline and whole-context shape ─────────────────────────────────

_OFFLINE_APP = {
    "graph": "DEFENDER_RO/RW CLIENT_ID+CLIENT_SECRET pair not set",
    "defender": "DEFENDER_RO/RW CLIENT_ID+CLIENT_SECRET pair not set",
    "arm": "DEFENDER_RO/RW CLIENT_ID+CLIENT_SECRET pair not set",
    "sentinel_arm": "SENTINEL_RO/DEFENDER pair or tenant id not set",
    "sentinel": "SENTINEL_RO/DEFENDER pair, tenant id or SENTINEL_WORKSPACE_ID/SENTINEL_WORKSPACES not set",
    "falcon": "FALCON_RO/RW CLIENT_ID+CLIENT_SECRET pair not set",
}
_INTERACTIVE_TEXT = (
    "AZURE_TENANT_ID and AZURE_CLIENT_ID/DEFENDER_PUBLIC_CLIENT_ID "
    "required for interactive auth"
)
_OFFLINE_INTERACTIVE = {
    "graph": _INTERACTIVE_TEXT, "defender": _INTERACTIVE_TEXT, "arm": _INTERACTIVE_TEXT,
    "sentinel": _INTERACTIVE_TEXT, "sentinel_arm": _INTERACTIVE_TEXT,
    "falcon": "FALCON_RO/RW CLIENT_ID+CLIENT_SECRET pair not set",
}
_ALL = ("graph", "defender", "sentinel", "arm", "sentinel_arm", "falcon")


@pytest.mark.parametrize("mode,expected", [("app", _OFFLINE_APP), ("interactive", _OFFLINE_INTERACTIVE)])
@pytest.mark.parametrize("tier", TIERS)
def test_empty_env_is_fully_offline_with_exact_missing(seams, warns, tier, mode, expected):
    ctx = build({}, tier, mode)
    assert ctx.missing == expected
    assert all(getattr(ctx, n) is None for n in _ALL)
    assert seams.conf_calls == [] and seams.pub_calls == [] and seams.oauth_made == []
    assert warns() == []
    assert ctx.tier == tier and ctx.auth_mode == mode and ctx.env == {}


@pytest.mark.parametrize("tier", TIERS)
def test_full_app_env_builds_all_six(seams, warns, tier):
    env = {
        **pair("DEFENDER_RO"), **pair("DEFENDER_RW"), **pair("SENTINEL_RO"), **pair("FALCON_RO"),
        **pair("FALCON_RW"), "DEFENDER_TENANT_ID": "t", "SENTINEL_WORKSPACE_ID": "ws",
    }
    ctx = build(env, tier)
    assert ctx.missing == {}
    assert all(getattr(ctx, n) is not None for n in _ALL)
    assert warns() == []  # complete pairs for every preferred prefix -> no fallback anywhere


def test_invalid_auth_mode_raises_exact_message(seams):
    with pytest.raises(ValueError) as ei:
        asyncio.run(AddonContext.from_env(AppConfig(), env={}, auth_mode="bogus"))  # type: ignore[arg-type]
    assert str(ei.value) == "auth_mode must be 'app' or 'interactive'"


@pytest.mark.parametrize("tier", TIERS)
def test_from_env_env_none_reads_os_environ(seams, monkeypatch, tier):
    for name, value in pair("FALCON_RW").items():
        monkeypatch.setenv(name, value)
    ctx = asyncio.run(AddonContext.from_env(AppConfig(), env=None, tier=tier))
    assert ctx.falcon.auth.kw["client_id"] == "FALCON_RW-id"
    assert ctx.env["FALCON_RW_CLIENT_ID"] == "FALCON_RW-id"


# ── G. interactive mode ──────────────────────────────────────────────────────

_MS = ("graph", "defender", "arm", "sentinel_arm")


@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize("with_ws", [False, True], ids=["no_workspace", "workspace"])
def test_interactive_both_ids_share_one_public_app(seams, tier, with_ws):
    env = {"AZURE_TENANT_ID": "t-az", "DEFENDER_PUBLIC_CLIENT_ID": "pub-id"}
    if with_ws:
        env["SENTINEL_WORKSPACE_ID"] = "ws-7"
    ctx = build(env, tier, "interactive")
    expect = FakeApp("pub", "t-az", "pub-id", None)
    assert seams.pub_calls == [("t-az", "pub-id")]
    assert seams.conf_calls == []
    shared_app = ctx.graph._app
    assert shared_app == expect
    for name in _MS:
        assert getattr(ctx, name)._app is shared_app  # D-02: sentinel_arm shares the public app
    assert_classes(ctx, *_MS)
    if with_ws:
        assert ctx.sentinel._app is shared_app
        assert ctx.sentinel._workspace_id == "ws-7"
        assert_classes(ctx, "sentinel")
        assert "sentinel" not in ctx.missing
    else:
        assert ctx.sentinel is None
        assert ctx.missing["sentinel"] == "SENTINEL_WORKSPACE_ID or SENTINEL_WORKSPACES not set"
    for name in _MS:
        assert name not in ctx.missing


@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize(
    "env",
    [
        {"DEFENDER_PUBLIC_CLIENT_ID": "pub-id"},
        {"AZURE_TENANT_ID": "t-az"},
        {"DEFENDER_TENANT_ID": "t-def", "DEFENDER_PUBLIC_CLIENT_ID": "pub-id"},
        {"SENTINEL_WORKSPACE_ID": "ws"},
        {"AZURE_CLIENT_ID": "az-cid"},
    ],
    ids=["missing_tenant", "missing_client_id", "defender_tenant_only_key_is_used",
         "workspace_only", "azure_client_only"],
)
def test_interactive_incomplete_ids(seams, tier, env):
    ctx = build(env, tier, "interactive")
    if env.get("DEFENDER_TENANT_ID") and env.get("DEFENDER_PUBLIC_CLIENT_ID"):
        # DEFENDER_TENANT_ID is the second-choice tenant key and still satisfies the pair
        assert ctx.graph._app == FakeApp("pub", "t-def", "pub-id", None)
        return
    for name in ("graph", "defender", "arm", "sentinel", "sentinel_arm"):
        assert getattr(ctx, name) is None
        assert ctx.missing[name] == _INTERACTIVE_TEXT
    assert seams.pub_calls == []


def test_interactive_missing_text_is_verbatim_for_sentinel_arm(seams):
    # The ledger records this string VERBATIM (spec 3.6 copies it).
    ctx = build({}, "ro", "interactive")
    assert ctx.missing["sentinel_arm"] == (
        "AZURE_TENANT_ID and AZURE_CLIENT_ID/DEFENDER_PUBLIC_CLIENT_ID required for interactive auth"
    )


@pytest.mark.parametrize("tier", TIERS)
def test_interactive_tenant_key_order_azure_over_defender(seams, tier):
    env = {"AZURE_TENANT_ID": "t-az", "DEFENDER_TENANT_ID": "t-def", "DEFENDER_PUBLIC_CLIENT_ID": "p"}
    build(env, tier, "interactive")
    assert seams.pub_calls == [("t-az", "p")]


@pytest.mark.parametrize("tier", TIERS)
def test_interactive_client_id_order_public_over_azure(seams, tier):
    env = {"AZURE_TENANT_ID": "t", "DEFENDER_PUBLIC_CLIENT_ID": "pub", "AZURE_CLIENT_ID": "az"}
    build(env, tier, "interactive")
    assert seams.pub_calls == [("t", "pub")]


@pytest.mark.parametrize("tier", TIERS)
def test_interactive_client_id_falls_to_azure_client_id(seams, tier):
    build({"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "az"}, tier, "interactive")
    assert seams.pub_calls == [("t", "az")]


@pytest.mark.parametrize("tier", TIERS)
def test_interactive_ignores_confidential_app_creds(seams, tier):
    env = {**pair("DEFENDER_RO"), **pair("DEFENDER_RW"), "DEFENDER_TENANT_ID": "t"}
    ctx = build(env, tier, "interactive")
    assert ctx.graph is None and seams.conf_calls == [] and seams.pub_calls == []
    assert ctx.missing["graph"] == _INTERACTIVE_TEXT


@pytest.mark.parametrize("tier", TIERS)
def test_interactive_falcon_resolved_like_app_mode(seams, warns, tier):
    env = {**pair("FALCON_RW"), "FALCON_CLOUD": "us-2"}
    ctx = build(env, tier, "interactive")
    expect_prefix_warn = tier == "ro"
    assert ctx.falcon.auth.kw["client_id"] == "FALCON_RW-id"
    assert ctx.falcon.auth.kw["base_url"] == _URLS["us-2"]
    assert warns("Falcon client") == (
        [fell_back("Falcon client", "FALCON_RO", "FALCON_RW")] if expect_prefix_warn else []
    )


# ── H. ctx.creds / ctx.app_for / ctx.tenant_id ───────────────────────────────

# service -> (ro prefix, rw prefix) as in _CRED_SERVICES (SENTINEL's "rw" is DEFENDER_RO: quirk).
_SERVICES = {
    "DEFENDER": ("DEFENDER_RO", "DEFENDER_RW"),
    "GRAPH": ("GRAPH_RO", "GRAPH_RW"),
    "FALCON": ("FALCON_RO", "FALCON_RW"),
    "SENTINEL": ("SENTINEL_RO", "DEFENDER_RO"),
}
_CRED_ENVS = ["ro_only", "rw_only", "both", "neither", "ro_partial_plus_rw", "rw_partial_plus_ro"]


def _cred_env(service: str, combo: str) -> dict:
    ro, rw = _SERVICES[service]
    return {
        "ro_only": pair(ro),
        "rw_only": pair(rw),
        "both": {**pair(ro), **pair(rw)},
        "neither": {},
        "ro_partial_plus_rw": {**id_only(ro), **pair(rw)},
        "rw_partial_plus_ro": {**id_only(rw), **pair(ro)},
    }[combo]


def _ctx(env: dict) -> AddonContext:
    return AddonContext(cfg=AppConfig(), env=env)


@pytest.mark.parametrize("combo", _CRED_ENVS)
@pytest.mark.parametrize("write", [False, True])
@pytest.mark.parametrize("service", list(_SERVICES))
def test_creds_values_texts_and_warning(warns, service, write, combo):
    ro, rw = _SERVICES[service]
    env = _cred_env(service, combo)
    has_ro = f"{ro}_CLIENT_ID" in env and f"{ro}_CLIENT_SECRET" in env
    has_rw = f"{rw}_CLIENT_ID" in env and f"{rw}_CLIENT_SECRET" in env
    ctx = _ctx(env)
    if write:
        if has_rw:
            assert ctx.creds(service, write=True) == ident(rw)
        else:
            with pytest.raises(MissingCredentialsError) as ei:
                ctx.creds(service, write=True)
            assert str(ei.value) == (
                f"{rw}_CLIENT_ID/{rw}_CLIENT_SECRET not loaded — unlock RW credentials"
            )
        assert warns() == []  # write path is strict: no fallback, no warning
        return
    if has_ro:
        assert ctx.creds(service, write=False) == ident(ro)
        assert warns() == []
    elif has_rw:
        assert ctx.creds(service, write=False) == ident(rw)
        assert warns() == [fell_back(f"{service} read", ro, rw)]
    else:
        with pytest.raises(MissingCredentialsError) as ei:
            ctx.creds(service, write=False)
        assert str(ei.value) == f"neither {ro} nor {rw} CLIENT_ID/CLIENT_SECRET loaded"
        assert warns() == []


@pytest.mark.parametrize("service,write,text", [
    ("DEFENDER", True, "DEFENDER_RW_CLIENT_ID/DEFENDER_RW_CLIENT_SECRET not loaded — unlock RW credentials"),
    ("GRAPH", True, "GRAPH_RW_CLIENT_ID/GRAPH_RW_CLIENT_SECRET not loaded — unlock RW credentials"),
    ("FALCON", True, "FALCON_RW_CLIENT_ID/FALCON_RW_CLIENT_SECRET not loaded — unlock RW credentials"),
    # the SENTINEL write-prefix quirk: its "write" prefix is DEFENDER_RO
    ("SENTINEL", True, "DEFENDER_RO_CLIENT_ID/DEFENDER_RO_CLIENT_SECRET not loaded — unlock RW credentials"),
    ("DEFENDER", False, "neither DEFENDER_RO nor DEFENDER_RW CLIENT_ID/CLIENT_SECRET loaded"),
    ("GRAPH", False, "neither GRAPH_RO nor GRAPH_RW CLIENT_ID/CLIENT_SECRET loaded"),
    ("FALCON", False, "neither FALCON_RO nor FALCON_RW CLIENT_ID/CLIENT_SECRET loaded"),
    ("SENTINEL", False, "neither SENTINEL_RO nor DEFENDER_RO CLIENT_ID/CLIENT_SECRET loaded"),
])
def test_creds_missing_texts_literal(service, write, text):
    with pytest.raises(MissingCredentialsError) as ei:
        _ctx({}).creds(service, write=write)
    assert str(ei.value) == text


def test_creds_sentinel_write_quirk_returns_defender_ro_pair():
    assert _ctx(pair("DEFENDER_RO")).creds("SENTINEL", write=True) == ident("DEFENDER_RO")


def test_creds_sentinel_read_falls_back_to_defender_ro_with_warning(warns):
    assert _ctx(pair("DEFENDER_RO")).creds("SENTINEL", write=False) == ident("DEFENDER_RO")
    assert warns() == [fell_back("SENTINEL read", "SENTINEL_RO", "DEFENDER_RO")]


def test_creds_unknown_service_does_not_succeed():
    # an unknown service must not silently succeed (the exception type is not mandated)
    with pytest.raises(Exception):
        _ctx({}).creds("MAIL", write=False)


@pytest.mark.parametrize(
    "env,expected",
    [
        ({"DEFENDER_TENANT_ID": "d"}, "d"),
        ({"AZURE_TENANT_ID": "a"}, "a"),
        ({"DEFENDER_TENANT_ID": "d", "AZURE_TENANT_ID": "a"}, "d"),
        ({"DEFENDER_TENANT_ID": "", "AZURE_TENANT_ID": "a"}, "a"),
    ],
    ids=["defender", "azure", "both_defender_wins", "empty_defender_falls_to_azure"],
)
def test_ctx_tenant_id_values(env, expected):
    assert _ctx(env).tenant_id() == expected


@pytest.mark.parametrize("env", [{}, {"DEFENDER_TENANT_ID": "", "AZURE_TENANT_ID": ""}], ids=["absent", "empty"])
def test_ctx_tenant_id_missing_text(env):
    with pytest.raises(MissingCredentialsError) as ei:
        _ctx(env).tenant_id()
    assert str(ei.value) == "DEFENDER_TENANT_ID / AZURE_TENANT_ID not set"


@pytest.mark.parametrize("combo", ["ro_only", "rw_only", "both", "neither"])
@pytest.mark.parametrize("write", [False, True])
@pytest.mark.parametrize("service", list(_SERVICES))
def test_app_for_builds_confidential_app_with_creds_and_tenant(seams, warns, service, write, combo):
    ro, rw = _SERVICES[service]
    env = {**_cred_env(service, combo), "DEFENDER_TENANT_ID": "t-d", "AZURE_TENANT_ID": "t-a"}
    ctx = _ctx(env)
    has_ro = combo in ("ro_only", "both")
    has_rw = combo in ("rw_only", "both")
    if (write and not has_rw) or (not write and not has_ro and not has_rw):
        with pytest.raises(MissingCredentialsError):
            ctx.app_for(service, write=write)
        assert seams.conf_calls == []
        return
    chosen = rw if write else (ro if has_ro else rw)
    app = ctx.app_for(service, write=write)
    assert app == FakeApp("conf", "t-d", *ident(chosen))
    assert seams.conf_calls == [("t-d", *ident(chosen))]


@pytest.mark.parametrize("service", list(_SERVICES))
@pytest.mark.parametrize("write", [False, True])
def test_app_for_explicit_tenant_overrides_env(seams, service, write):
    ro, rw = _SERVICES[service]
    env = {**pair(rw), **pair(ro), "DEFENDER_TENANT_ID": "t-d"}
    app = _ctx(env).app_for(service, write=write, tenant_id="t-explicit")
    assert app.tenant == "t-explicit"


@pytest.mark.parametrize("write", [False, True])
def test_app_for_missing_tenant_text(seams, write):
    env = {**pair("DEFENDER_RO"), **pair("DEFENDER_RW")}
    with pytest.raises(MissingCredentialsError) as ei:
        _ctx(env).app_for("DEFENDER", write=write)
    assert str(ei.value) == "DEFENDER_TENANT_ID / AZURE_TENANT_ID not set"
    assert seams.conf_calls == []


def test_app_for_credential_error_precedes_tenant_error(seams):
    with pytest.raises(MissingCredentialsError) as ei:
        _ctx({}).app_for("GRAPH", write=True)
    assert str(ei.value) == (
        "GRAPH_RW_CLIENT_ID/GRAPH_RW_CLIENT_SECRET not loaded — unlock RW credentials"
    )


# ── I. client style: <Client>.from_env / FalconClient.create ─────────────────

_CRED_NONE_MSG = (
    "[config] No complete credential pair found. Set one of: {wanted}\nThen run: .\\run.ps1"
)


def _no_pair_msg(*prefixes: str) -> str:
    wanted = " or ".join(f"{p}_CLIENT_ID + {p}_CLIENT_SECRET" for p in prefixes)
    return _CRED_NONE_MSG.format(wanted=wanted)


def _required_msg(*names: str) -> str:
    n = " or ".join(repr(x) for x in names)
    return f"[config] Required environment variable {n} is not set.\nSet it in your .env file and run: .\\run.ps1"


def _degraded(prefix: str) -> str:
    return (
        f"least-privilege degraded: using {prefix} (write-scoped) credentials "
        "for a read-only operation - no read-only counterpart available."
    )


def _setenv(monkeypatch, env: dict) -> None:
    for k, v in env.items():
        monkeypatch.setenv(k, v)


_DEFENDER_CHAIN_COMBOS = {
    "ro_only": (pair("DEFENDER_RO"), "DEFENDER_RO"),
    "rw_only": (pair("DEFENDER_RW"), "DEFENDER_RW"),
    "both": ({**pair("DEFENDER_RO"), **pair("DEFENDER_RW")}, "DEFENDER_RO"),
    "ro_partial_plus_rw": ({**id_only("DEFENDER_RO"), **pair("DEFENDER_RW")}, "DEFENDER_RW"),
    "rw_partial_plus_ro": ({**id_only("DEFENDER_RW"), **pair("DEFENDER_RO")}, "DEFENDER_RO"),
    "neither": ({}, None),
    "both_partial": ({**id_only("DEFENDER_RO"), **secret_only("DEFENDER_RW")}, None),
}
_MS_CLIENTS = {"graph": GraphClient, "defender": DefenderClient, "arm": ArmClient}


@pytest.mark.parametrize("combo", list(_DEFENDER_CHAIN_COMBOS))
@pytest.mark.parametrize("client", list(_MS_CLIENTS))
def test_ms_client_from_env_prefix_warning_and_exit(seams, monkeypatch, warns, client, combo):
    cenv, chosen = _DEFENDER_CHAIN_COMBOS[combo]
    _setenv(monkeypatch, {**cenv, "DEFENDER_TENANT_ID": "t-c"})
    cls = _MS_CLIENTS[client]
    if chosen is None:
        with pytest.raises(SystemExit) as ei:
            cls.from_env(AppConfig())
        assert ei.value.code == _no_pair_msg("DEFENDER_RO", "DEFENDER_RW")
        assert seams.conf_calls == []
        return
    cfg = AppConfig()
    c = cls.from_env(cfg)
    assert type(c) is cls
    assert c._app == FakeApp("conf", "t-c", *ident(chosen))
    assert seams.conf_cfgs == [cfg] and seams.conf_cfgs[0] is cfg
    assert warns("least-privilege degraded") == (
        [_degraded(chosen)] if chosen.endswith("_RW") else []
    )
    assert warns("least-privilege deviation") == []  # the ctx-style text never appears here


@pytest.mark.parametrize("client", list(_MS_CLIENTS))
@pytest.mark.parametrize(
    "tenant_env,expected",
    [
        ({"DEFENDER_TENANT_ID": "d"}, "d"),
        ({"AZURE_TENANT_ID": "a"}, "a"),
        ({"DEFENDER_TENANT_ID": "d", "AZURE_TENANT_ID": "a"}, "d"),
    ],
    ids=["defender", "azure", "both_defender_wins"],
)
def test_ms_client_from_env_tenant_precedence(seams, monkeypatch, client, tenant_env, expected):
    _setenv(monkeypatch, {**pair("DEFENDER_RO"), **tenant_env})
    assert _MS_CLIENTS[client].from_env(AppConfig())._app.tenant == expected


@pytest.mark.parametrize("client", list(_MS_CLIENTS))
def test_ms_client_from_env_missing_tenant_exit_text(seams, monkeypatch, client):
    _setenv(monkeypatch, pair("DEFENDER_RO"))
    with pytest.raises(SystemExit) as ei:
        _MS_CLIENTS[client].from_env(AppConfig())
    assert ei.value.code == _required_msg("DEFENDER_TENANT_ID", "AZURE_TENANT_ID")


@pytest.mark.parametrize("client", list(_MS_CLIENTS))
def test_ms_client_from_env_credential_failure_precedes_tenant_failure(seams, client):
    with pytest.raises(SystemExit) as ei:
        _MS_CLIENTS[client].from_env(AppConfig())
    assert ei.value.code == _no_pair_msg("DEFENDER_RO", "DEFENDER_RW")


@pytest.mark.parametrize("combo", list(_DEFENDER_CHAIN_COMBOS))
def test_defender_from_env_tiers_rw_only_chain(seams, monkeypatch, warns, combo):
    cenv, _ = _DEFENDER_CHAIN_COMBOS[combo]
    _setenv(monkeypatch, {**cenv, "DEFENDER_TENANT_ID": "t"})
    has_rw = "DEFENDER_RW_CLIENT_ID" in cenv and "DEFENDER_RW_CLIENT_SECRET" in cenv
    if not has_rw:
        with pytest.raises(SystemExit) as ei:
            DefenderClient.from_env(AppConfig(), tiers=["DEFENDER_RW"])
        assert ei.value.code == _no_pair_msg("DEFENDER_RW")
        return
    cfg = AppConfig()
    c = DefenderClient.from_env(cfg, tiers=["DEFENDER_RW"])
    assert type(c) is DefenderClient and seams.conf_cfgs[0] is cfg
    assert c._app == FakeApp("conf", "t", *ident("DEFENDER_RW"))
    # the warning fires for ANY _RW result, even when the caller asked for it explicitly
    assert warns("least-privilege degraded") == [_degraded("DEFENDER_RW")]


def test_defender_from_env_explicit_default_tiers_equivalent(seams, monkeypatch, warns):
    _setenv(monkeypatch, {**pair("DEFENDER_RW"), "DEFENDER_TENANT_ID": "t"})
    c = DefenderClient.from_env(AppConfig(), tiers=["DEFENDER_RO", "DEFENDER_RW"])
    assert c._app.client_id == "DEFENDER_RW-id"
    assert warns("least-privilege degraded") == [_degraded("DEFENDER_RW")]


def test_defender_from_env_applies_base_url_and_vuln_scope(seams, monkeypatch):
    _setenv(monkeypatch, {
        **pair("DEFENDER_RO"), "DEFENDER_TENANT_ID": "t",
        "DEFENDER_BASE_URL": "https://base.example.test",
        "DEFENDER_VULN_SCOPE": "https://vuln.example.test/.default",
    })
    c = DefenderClient.from_env(AppConfig())
    assert c._base == "https://base.example.test"
    assert c._scope == "https://vuln.example.test/.default"


@pytest.mark.parametrize("which", ["base", "scope"])
def test_defender_from_env_overrides_independent(seams, monkeypatch, which):
    env = {**pair("DEFENDER_RO"), "DEFENDER_TENANT_ID": "t"}
    key, attr = (
        ("DEFENDER_BASE_URL", "_base") if which == "base" else ("DEFENDER_VULN_SCOPE", "_scope")
    )
    env[key] = "https://override.test"
    _setenv(monkeypatch, env)
    c = DefenderClient.from_env(AppConfig())
    assert getattr(c, attr) == "https://override.test"
    other = "_scope" if which == "base" else "_base"
    assert getattr(c, other) == getattr(DefenderClient, other)


def test_defender_from_env_defaults_without_overrides(seams, monkeypatch):
    _setenv(monkeypatch, {**pair("DEFENDER_RO"), "DEFENDER_TENANT_ID": "t"})
    c = DefenderClient.from_env(AppConfig())
    assert c._base == "https://api.security.microsoft.com"
    assert c._scope == "https://api.security.microsoft.com/.default"


def test_defender_from_app_ignores_env_overrides(seams, monkeypatch):
    _setenv(monkeypatch, {
        "DEFENDER_BASE_URL": "https://base.example.test",
        "DEFENDER_VULN_SCOPE": "https://vuln.example.test/.default",
    })
    app = FakeApp("conf", "t", "i", "s")
    c = DefenderClient.from_app(AppConfig(), app)
    assert c._app is app
    assert c._base == "https://api.security.microsoft.com"
    assert c._scope == "https://api.security.microsoft.com/.default"


def test_defender_from_app_explicit_scope_and_base_win(seams, monkeypatch):
    _setenv(monkeypatch, {"DEFENDER_BASE_URL": "https://env.test"})
    c = DefenderClient.from_app(AppConfig(), FakeApp("conf", "t", "i", "s"), scope="S", base="B")
    assert (c._scope, c._base) == ("S", "B")


@pytest.mark.parametrize("cls", [GraphClient, ArmClient, SentinelClient])
def test_other_from_app_does_not_build_an_app(seams, cls):
    app = FakeApp("conf", "t", "i", "s")
    c = cls.from_app(AppConfig(), app)
    assert c._app is app and seams.conf_calls == []


_SEN_CLIENT_COMBOS = {
    "sro_only": (pair("SENTINEL_RO"), "SENTINEL_RO"),
    "dro_only": (pair("DEFENDER_RO"), "DEFENDER_RO"),
    "drw_only": (pair("DEFENDER_RW"), "DEFENDER_RW"),
    "sro_and_drw": ({**pair("SENTINEL_RO"), **pair("DEFENDER_RW")}, "SENTINEL_RO"),
    "dro_and_drw": ({**pair("DEFENDER_RO"), **pair("DEFENDER_RW")}, "DEFENDER_RO"),
    "sro_partial_dro": ({**id_only("SENTINEL_RO"), **pair("DEFENDER_RO")}, "DEFENDER_RO"),
    "none": ({}, None),
}


@pytest.mark.parametrize("combo", list(_SEN_CLIENT_COMBOS))
def test_sentinel_client_from_env_chain(seams, monkeypatch, warns, combo):
    cenv, chosen = _SEN_CLIENT_COMBOS[combo]
    _setenv(monkeypatch, {**cenv, "DEFENDER_TENANT_ID": "t", "SENTINEL_WORKSPACE_ID": "ws"})
    if chosen is None:
        with pytest.raises(SystemExit) as ei:
            SentinelClient.from_env(AppConfig())
        assert ei.value.code == _no_pair_msg("SENTINEL_RO", "DEFENDER_RO", "DEFENDER_RW")
        return
    cfg = AppConfig()
    c = SentinelClient.from_env(cfg)
    assert type(c) is SentinelClient
    assert seams.conf_cfgs[0] is cfg
    assert c._app == FakeApp("conf", "t", *ident(chosen))
    assert c._workspace_id == "ws"
    assert warns("least-privilege degraded") == (
        [_degraded(chosen)] if chosen.endswith("_RW") else []
    )


def test_sentinel_client_from_env_missing_workspace_exit_text(seams, monkeypatch):
    _setenv(monkeypatch, {**pair("SENTINEL_RO"), "DEFENDER_TENANT_ID": "t"})
    with pytest.raises(SystemExit) as ei:
        SentinelClient.from_env(AppConfig())
    assert ei.value.code == _required_msg("SENTINEL_WORKSPACE_ID", "SENTINEL_WORKSPACES")


def test_sentinel_client_from_env_missing_tenant_precedes_workspace(seams, monkeypatch):
    _setenv(monkeypatch, pair("SENTINEL_RO"))
    with pytest.raises(SystemExit) as ei:
        SentinelClient.from_env(AppConfig())
    assert ei.value.code == _required_msg("DEFENDER_TENANT_ID", "AZURE_TENANT_ID")


_FAL_CLIENT_COMBOS = {
    "ro_only": pair("FALCON_RO"),
    "rw_only": pair("FALCON_RW"),
    "both": {**pair("FALCON_RO"), **pair("FALCON_RW")},
    "ro_partial_plus_rw": {**id_only("FALCON_RO"), **pair("FALCON_RW")},
    "neither": {},
}
# combo -> (create("ro") chosen, create("rw") chosen)
_FAL_CLIENT_EXPECT = {
    "ro_only": ("FALCON_RO", None),
    "rw_only": ("FALCON_RW", "FALCON_RW"),
    "both": ("FALCON_RO", "FALCON_RW"),
    "ro_partial_plus_rw": ("FALCON_RW", "FALCON_RW"),
    "neither": (None, None),
}


@pytest.mark.parametrize("combo", list(_FAL_CLIENT_COMBOS))
@pytest.mark.parametrize("scope", ["ro", "rw"])
def test_falcon_create_chain_exit_and_warning(seams, monkeypatch, warns, scope, combo):
    _setenv(monkeypatch, {**_FAL_CLIENT_COMBOS[combo], "FALCON_CLOUD": "us-2"})
    chosen = _FAL_CLIENT_EXPECT[combo][0 if scope == "ro" else 1]
    if chosen is None:
        with pytest.raises(SystemExit) as ei:
            FalconClient.create(scope)  # type: ignore[arg-type]
        prefixes = ("FALCON_RO", "FALCON_RW") if scope == "ro" else ("FALCON_RW",)
        assert ei.value.code == _no_pair_msg(*prefixes)
        return
    c = FalconClient.create(scope)  # type: ignore[arg-type]
    assert type(c) is FalconClient
    assert c.auth.kw == {
        "client_id": f"{chosen}-id", "client_secret": f"{chosen}-sec", "base_url": _URLS["us-2"],
    }
    # create("rw") ALWAYS logs the degraded warning (existing quirk); create("ro") only on a _RW result
    assert warns("least-privilege degraded") == (
        [_degraded(chosen)] if chosen.endswith("_RW") else []
    )


@pytest.mark.parametrize("scope", ["ro", "rw"])
def test_falcon_create_requires_falcon_cloud(seams, monkeypatch, scope):
    _setenv(monkeypatch, {**pair("FALCON_RW"), **pair("FALCON_RO")})
    with pytest.raises(SystemExit) as ei:
        FalconClient.create(scope)  # type: ignore[arg-type]
    assert ei.value.code == _required_msg("FALCON_CLOUD")


@pytest.mark.parametrize("scope", ["ro", "rw"])
def test_falcon_create_credential_failure_precedes_cloud_failure(seams, scope):
    with pytest.raises(SystemExit) as ei:
        FalconClient.create(scope)  # type: ignore[arg-type]
    prefixes = ("FALCON_RO", "FALCON_RW") if scope == "ro" else ("FALCON_RW",)
    assert ei.value.code == _no_pair_msg(*prefixes)


@pytest.mark.parametrize("scope", ["ro", "rw"])
@pytest.mark.parametrize(
    "cloud,url",
    [("us-1", _URLS["us-1"]), ("us-2", _URLS["us-2"]), ("eu-1", _URLS["eu-1"]),
     ("us-gov-1", _URLS["us-gov-1"]), ("mars-9", _URLS["us-1"])],
)
def test_falcon_create_cloud_mapping_and_no_ssl_or_proxy_options(seams, monkeypatch, scope, cloud, url):
    # create() never reads HUNT_NO_VERIFY_SSL / HUNT_PROXY (ctx-only options)
    _setenv(monkeypatch, {
        **pair("FALCON_RW"), "FALCON_CLOUD": cloud, "HUNT_NO_VERIFY_SSL": "1",
        "HUNT_PROXY": "http://p:1",
    })
    kw = FalconClient.create(scope).auth.kw  # type: ignore[arg-type]
    assert kw["base_url"] == url
    assert set(kw) == {"client_id", "client_secret", "base_url"}


def test_ctx_falcon_defaults_cloud_where_client_create_requires_it(seams, monkeypatch):
    # D14-scope: prebuilt ctx.falcon defaults to us-1; create() exits when FALCON_CLOUD is unset
    env = pair("FALCON_RW")
    assert build(env, "rw").falcon.auth.kw["base_url"] == _URLS["us-1"]
    _setenv(monkeypatch, env)
    with pytest.raises(SystemExit):
        FalconClient.create("rw")


# ── J. shared/resolve.py strict-RO builders ──────────────────────────────────


class _Prov:
    def __init__(self, kind, kw):
        self.kind, self.kw = kind, kw


@pytest.fixture
def prov(monkeypatch):
    def mk(kind):
        return lambda **kw: _Prov(kind, kw)

    monkeypatch.setattr("shared.resolve.make_defender_device_provider", mk("defender"))
    monkeypatch.setattr("shared.resolve.make_falcon_device_provider", mk("falcon"))
    monkeypatch.setattr("shared.resolve.make_graph_user_provider", mk("graph"))


_CFG = AppConfig()


def _build_dev():
    from shared.resolve import build_device_providers
    return build_device_providers(cfg=_CFG)


def _build_usr():
    from shared.resolve import build_user_providers
    return build_user_providers(cfg=_CFG)


@pytest.mark.parametrize(
    "env",
    [
        pair("DEFENDER_RW"),
        pair("FALCON_RW"),
        {**pair("DEFENDER_RW"), **pair("FALCON_RW"), "DEFENDER_TENANT_ID": "t"},
        {**id_only("DEFENDER_RO"), **pair("DEFENDER_RW"), "AZURE_TENANT_ID": "t"},
        {**secret_only("DEFENDER_RO"), "DEFENDER_TENANT_ID": "t"},
        {**id_only("FALCON_RO"), **pair("FALCON_RW")},
        # one half from RW, the other half from RO must never be paired up
        {"DEFENDER_RW_CLIENT_ID": "rw-id", **secret_only("DEFENDER_RO"), "DEFENDER_TENANT_ID": "t"},
        {**id_only("DEFENDER_RO"), "DEFENDER_RW_CLIENT_SECRET": "rw-sec", "DEFENDER_TENANT_ID": "t"},
        {"FALCON_RW_CLIENT_ID": "rw-id", **secret_only("FALCON_RO")},
        {**id_only("FALCON_RO"), "FALCON_RW_CLIENT_SECRET": "rw-sec"},
    ],
    ids=["def_rw", "fal_rw", "both_rw", "ro_partial_plus_rw", "ro_secret_only", "falcon_ro_partial_plus_rw",
         "def_rw_id_ro_secret", "def_ro_id_rw_secret", "fal_rw_id_ro_secret", "fal_ro_id_rw_secret"],
)
def test_build_device_providers_never_reads_rw_pair(prov, monkeypatch, env):
    _setenv(monkeypatch, env)
    assert _build_dev() == []


@pytest.mark.parametrize(
    "env",
    [pair("GRAPH_RW"), {**pair("GRAPH_RW"), **id_only("GRAPH_RO")}, {**pair("DEFENDER_RW"), **pair("DEFENDER_RO")},
     {"GRAPH_RW_CLIENT_ID": "rw-id", **secret_only("GRAPH_RO")},
     {**id_only("GRAPH_RO"), "GRAPH_RW_CLIENT_SECRET": "rw-sec"}],
    ids=["graph_rw", "graph_ro_partial_plus_rw", "defender_pairs_only", "graph_rw_id_ro_secret",
         "graph_ro_id_rw_secret"],
)
def test_build_user_providers_never_reads_rw_pair(prov, monkeypatch, env):
    _setenv(monkeypatch, {**env, "AZURE_TENANT_ID": "t"})
    assert _build_usr() == []


def test_build_device_providers_defender_values_are_stripped(prov, monkeypatch):
    _setenv(monkeypatch, {
        "DEFENDER_RO_CLIENT_ID": "  d-id\t", "DEFENDER_RO_CLIENT_SECRET": " d-sec \n",
        "AZURE_TENANT_ID": "t-1",
    })
    (p,) = _build_dev()
    assert p.kind == "defender"
    assert p.kw["tenant_id"] == "t-1"
    assert p.kw["get_token"].args[:3] == ("t-1", "d-id", "d-sec")


def test_build_device_providers_falcon_values_are_stripped(prov, monkeypatch):
    _setenv(monkeypatch, {
        "FALCON_RO_CLIENT_ID": " f-id ", "FALCON_RO_CLIENT_SECRET": "\tf-sec ",
    })
    (p,) = _build_dev()
    assert p.kind == "falcon"
    assert p.kw["hosts_factory"].args == ("f-id", "f-sec", "us-1")


def test_build_user_providers_values_are_stripped(prov, monkeypatch):
    _setenv(monkeypatch, {
        "GRAPH_RO_CLIENT_ID": " g-id ", "GRAPH_RO_CLIENT_SECRET": " g-sec\n", "AZURE_TENANT_ID": "t-1",
    })
    (p,) = _build_usr()
    assert p.kind == "graph"
    assert p.kw["get_token"].args[:3] == ("t-1", "g-id", "g-sec")


@pytest.mark.parametrize(
    "env",
    [{"DEFENDER_RO_CLIENT_ID": "   ", "DEFENDER_RO_CLIENT_SECRET": "s", "AZURE_TENANT_ID": "t"},
     {"DEFENDER_RO_CLIENT_ID": "i", "DEFENDER_RO_CLIENT_SECRET": " ", "AZURE_TENANT_ID": "t"},
     {"FALCON_RO_CLIENT_ID": " ", "FALCON_RO_CLIENT_SECRET": "s"}],
    ids=["def_blank_id", "def_blank_secret", "falcon_blank_id"],
)
def test_build_device_providers_whitespace_only_value_counts_as_absent(prov, monkeypatch, env):
    _setenv(monkeypatch, env)
    assert _build_dev() == []


def test_build_user_providers_whitespace_only_value_counts_as_absent(prov, monkeypatch):
    _setenv(monkeypatch, {"GRAPH_RO_CLIENT_ID": " ", "GRAPH_RO_CLIENT_SECRET": "s", "AZURE_TENANT_ID": "t"})
    assert _build_usr() == []


def test_build_device_providers_ro_wins_when_rw_also_present(prov, monkeypatch):
    _setenv(monkeypatch, {
        **pair("DEFENDER_RO"), **pair("DEFENDER_RW"), **pair("FALCON_RO"), **pair("FALCON_RW"),
        "AZURE_TENANT_ID": "t",
    })
    d, f = _build_dev()
    assert d.kw["get_token"].args[1:3] == ident("DEFENDER_RO")
    assert f.kw["hosts_factory"].args[:2] == ident("FALCON_RO")


def test_build_user_providers_ro_wins_when_rw_also_present(prov, monkeypatch):
    _setenv(monkeypatch, {**pair("GRAPH_RO"), **pair("GRAPH_RW"), "AZURE_TENANT_ID": "t"})
    (p,) = _build_usr()
    assert p.kw["get_token"].args[1:3] == ident("GRAPH_RO")


# code-derived: spec 3.6 is silent on tenant resolution and cloud for these builders.
@pytest.mark.parametrize(
    "tenant_env,expected",
    [
        ({"AZURE_TENANT_IDS": "t-a, t-b"}, ["t-a", "t-b"]),
        ({"AZURE_TENANT_IDS": "t-a", "AZURE_TENANT_ID": "t-z"}, ["t-a"]),
        ({"AZURE_TENANT_ID": "t-az"}, ["t-az"]),
        ({"DEFENDER_TENANT_ID": "t-def"}, ["t-def"]),
        ({"AZURE_TENANT_ID": "t-az", "DEFENDER_TENANT_ID": "t-def"}, ["t-az"]),
        ({}, []),
    ],
    ids=["multi", "multi_wins", "azure", "defender_fallback", "azure_over_defender", "none"],
)
def test_build_device_providers_defender_tenant_fanout(prov, monkeypatch, tenant_env, expected):
    _setenv(monkeypatch, {**pair("DEFENDER_RO"), **tenant_env})
    assert [p.kw["tenant_id"] for p in _build_dev()] == expected


@pytest.mark.parametrize(
    "tenant_env,expected",
    [
        ({"AZURE_TENANT_IDS": "t-a,t-b"}, ["t-a", "t-b"]),
        ({"AZURE_TENANT_ID": "t-az"}, ["t-az"]),
        ({"GRAPH_TENANT_ID": "t-g"}, ["t-g"]),
        ({"GRAPH_TENANT_ID": "t-g", "DEFENDER_TENANT_ID": "t-d"}, ["t-g"]),
        ({"DEFENDER_TENANT_ID": "t-d"}, ["t-d"]),
        ({}, []),
    ],
    ids=["multi", "azure", "graph", "graph_over_defender", "defender", "none"],
)
def test_build_user_providers_tenant_fanout(prov, monkeypatch, tenant_env, expected):
    _setenv(monkeypatch, {**pair("GRAPH_RO"), **tenant_env})
    assert [p.kw["tenant_id"] for p in _build_usr()] == expected


def test_build_device_providers_tenant_ids_scope(prov, monkeypatch):
    from shared.resolve import build_device_providers
    _setenv(monkeypatch, {**pair("DEFENDER_RO"), **pair("FALCON_RO"), "AZURE_TENANT_IDS": "t-a,t-b,t-c"})
    ps = build_device_providers(cfg=_CFG, tenant_ids=["T-B"])
    assert [p.kw["tenant_id"] for p in ps if p.kind == "defender"] == ["t-b"]
    assert [p.kind for p in ps] == ["defender", "falcon"]  # falcon is never tenant-scoped


@pytest.mark.parametrize("cloud,expected", [(None, "us-1"), ("us-2", "us-2"), ("eu-1", "eu-1")])
def test_build_device_providers_falcon_cloud_from_env(prov, monkeypatch, cloud, expected):
    env = dict(pair("FALCON_RO"))
    if cloud:
        env["FALCON_CLOUD"] = cloud
    _setenv(monkeypatch, env)
    (p,) = _build_dev()
    assert p.kw["hosts_factory"].args[2] == expected


def test_build_providers_without_any_creds_return_empty(prov):
    assert _build_dev() == [] and _build_usr() == []


# ── K. cfg forwarded to the app factories (spec 3.4) ─────────────────────────


@pytest.mark.parametrize("tier", TIERS)
def test_ctx_app_mode_forwards_the_same_cfg_to_every_confidential_app(seams, tier):
    cfg = AppConfig()
    env = {**pair("DEFENDER_RO"), **pair("SENTINEL_RO"), "DEFENDER_TENANT_ID": "t",
           "SENTINEL_WORKSPACE_ID": "ws"}
    ctx = build(env, tier, cfg=cfg)
    assert len(seams.conf_cfgs) == 3  # msal_defender group, sentinel_arm, sentinel
    assert all(c is cfg for c in seams.conf_cfgs)


@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize("with_ws", [False, True])
def test_ctx_interactive_forwards_the_same_cfg_to_the_public_app(seams, tier, with_ws):
    cfg = AppConfig()
    env = {"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c"}
    if with_ws:
        env["SENTINEL_WORKSPACE_ID"] = "ws"
    build(env, tier, "interactive", cfg=cfg)
    assert len(seams.pub_cfgs) == 1 and seams.pub_cfgs[0] is cfg


@pytest.mark.parametrize("service", list(_SERVICES))
@pytest.mark.parametrize("write", [False, True])
def test_app_for_forwards_ctx_cfg(seams, service, write):
    cfg = AppConfig()
    ro, rw = _SERVICES[service]
    ctx = AddonContext(cfg=cfg, env={**pair(ro), **pair(rw), "DEFENDER_TENANT_ID": "t"})
    ctx.app_for(service, write=write)
    assert len(seams.conf_cfgs) == 1 and seams.conf_cfgs[0] is cfg


@pytest.mark.parametrize("cls", [GraphClient, ArmClient, DefenderClient, SentinelClient])
def test_client_from_env_forwards_cfg(seams, monkeypatch, cls):
    _setenv(monkeypatch, {**pair("DEFENDER_RO"), "DEFENDER_TENANT_ID": "t", "SENTINEL_WORKSPACE_ID": "ws"})
    cfg = AppConfig()
    c = cls.from_env(cfg)
    assert type(c) is cls
    assert len(seams.conf_cfgs) == 1 and seams.conf_cfgs[0] is cfg
