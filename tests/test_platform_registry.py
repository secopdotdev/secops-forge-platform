"""Registry and single credential resolver.

* every spec 3.3 cell round-trips through ``registry.get(name)`` (the expected table
  below is an INDEPENDENT transcription of the two spec tables);
* ``resolve_ctx`` / ``resolve_client`` / ``resolve_write`` reproduce a sample of the
  The characterization cells (the full equivalence is
  ``tests/test_credential_resolution_characterization.py`` passing unmodified);
* structure: the registry imports no client module, ``credentials`` imports
  ``shared.config`` / ``shared.auth`` lazily and never ``registry``, no import cycle.

The registry / credentials modules are imported inside helpers (not at module top) so
every test fails on its own while they do not exist.
"""
from __future__ import annotations

import ast
import dataclasses
import logging
import subprocess
import sys
from pathlib import Path

import pytest

from shared.config import AppConfig

ROOT = Path(__file__).resolve().parent.parent
_PLATFORM_DIR = ROOT / "shared" / "platform"


_CRED_VARS = [
    f"{svc}_{tier}_CLIENT_{kind}"
    for svc in ("DEFENDER", "GRAPH", "FALCON", "SENTINEL", "MAIL", "SENTINEL_DEST")
    for tier in ("RO", "RW")
    for kind in ("ID", "SECRET")
] + [
    "MAIL_CLIENT_ID", "MAIL_CLIENT_SECRET", "DEFENDER_TENANT_ID", "AZURE_TENANT_ID",
    "SENTINEL_DEST_TENANT_ID", "AZURE_CLIENT_ID", "DEFENDER_PUBLIC_CLIENT_ID",
    "SENTINEL_WORKSPACE_ID",
    "FALCON_CLOUD", "HUNT_NO_VERIFY_SSL", "HUNT_PROXY", "DEFENDER_BASE_URL", "DEFENDER_VULN_SCOPE",
]


@pytest.fixture(autouse=True)
def _clean_cred_env(monkeypatch):
    """Hermetic: neither the operator shell nor an earlier test's os.environ residue may
    leak a credential/tenant variable into the client-style (os.environ) tests."""
    for k in _CRED_VARS:
        monkeypatch.delenv(k, raising=False)


def reg():
    from shared.platform import registry
    return registry


def cred():
    from shared.platform import credentials
    return credentials


# ── the spec 3.3 tables, transcribed independently ───────────────────────────

_T_APP = ("DEFENDER_TENANT_ID", "AZURE_TENANT_ID")
_T_INT = ("AZURE_TENANT_ID", "DEFENDER_TENANT_ID")
_C_INT = ("DEFENDER_PUBLIC_CLIENT_ID", "AZURE_CLIENT_ID")
_DEF_RO = (("DEFENDER_RO",), ("DEFENDER_RW",))
_DEF_RW = (("DEFENDER_RW",), ("DEFENDER_RO",))
_CHAIN = ("DEFENDER_RO", "DEFENDER_RW")
_SEN_CHAIN = ("SENTINEL_RO", "DEFENDER_RO", "DEFENDER_RW")
_NONE2 = ((), ())

EXPECTED: dict[str, dict] = {
    "graph": dict(
        client="shared.platform.graph:GraphClient", kind="msal", group="msal_defender",
        prebuilt=True, ctx_ro=_DEF_RO, ctx_rw=_DEF_RW, ctx_what="Defender/Graph/ARM client",
        client_chain=_CHAIN, client_chain_rw=(), write_chain=("GRAPH_RW",),
        failback_chain=("DEFENDER_RO", "DEFENDER_RW", "GRAPH_RO", "GRAPH_RW"),
        creds_service="GRAPH", creds_pair=("GRAPH_RO", "GRAPH_RW"), tenant_keys=_T_APP,
        interactive_tenant_keys=_T_INT, interactive_client_id_keys=_C_INT, required_keys=(),
        hunt_dialect="graph_hunting", analyst_label="Defender", route_name="defender",
        test_file="tests/test_platform_graph.py",
        template_keys=(
            "DEFENDER_RO_CLIENT_ID", "DEFENDER_RO_CLIENT_SECRET", "DEFENDER_RW_CLIENT_ID",
            "DEFENDER_RW_CLIENT_SECRET", "GRAPH_RO_CLIENT_ID", "GRAPH_RW_CLIENT_ID",
            "GRAPH_RW_CLIENT_SECRET",
        ),
    ),
    "defender": dict(
        client="shared.platform.defender:DefenderClient", kind="msal", group="msal_defender",
        prebuilt=True, ctx_ro=_DEF_RO, ctx_rw=_DEF_RW, ctx_what="Defender/Graph/ARM client",
        client_chain=_CHAIN, client_chain_rw=(), write_chain=("DEFENDER_RW",),
        creds_service="DEFENDER", creds_pair=("DEFENDER_RO", "DEFENDER_RW"),
        tenant_keys=_T_APP, interactive_tenant_keys=_T_INT, interactive_client_id_keys=_C_INT,
        required_keys=(), hunt_dialect=None, analyst_label="", route_name="",
        test_file="tests/test_platform_defender.py",
        template_keys=("DEFENDER_RO_CLIENT_ID", "DEFENDER_RW_CLIENT_ID", "DEFENDER_BASE_URL"),
    ),
    "arm": dict(
        client="shared.platform.arm:ArmClient", kind="msal", group="msal_defender",
        prebuilt=True, ctx_ro=_DEF_RO, ctx_rw=_DEF_RW, ctx_what="Defender/Graph/ARM client",
        client_chain=_CHAIN, client_chain_rw=(), write_chain=("DEFENDER_RW",),
        creds_service=None, creds_pair=None, tenant_keys=_T_APP,
        interactive_tenant_keys=_T_INT, interactive_client_id_keys=_C_INT, required_keys=(),
        hunt_dialect=None, analyst_label="", route_name="",
        test_file="tests/test_platform_arm.py", template_keys=("DEFENDER_RO_CLIENT_ID",),
    ),
    "sentinel_arm": dict(
        client="shared.platform.arm:ArmClient", kind="msal", group=None, prebuilt=True,
        ctx_ro=(("SENTINEL_RO",), ("DEFENDER_RO", "DEFENDER_RW")),
        ctx_rw=(("SENTINEL_RO",), ("DEFENDER_RO", "DEFENDER_RW")),
        ctx_what="Sentinel ARM client", client_chain=_SEN_CHAIN, client_chain_rw=(),
        write_chain=(), creds_service=None, creds_pair=None, tenant_keys=_T_APP,
        interactive_tenant_keys=_T_INT, interactive_client_id_keys=_C_INT, required_keys=(),
        hunt_dialect=None, analyst_label="", route_name="",
        test_file="tests/test_platform_arm.py", template_keys=("SENTINEL_RO_CLIENT_ID",),
    ),
    "sentinel": dict(
        client="shared.platform.sentinel:SentinelClient", kind="msal", group=None,
        prebuilt=True,
        ctx_ro=(("SENTINEL_RO", "DEFENDER_RO"), ("DEFENDER_RW",)),
        ctx_rw=(("DEFENDER_RW",), ("SENTINEL_RO", "DEFENDER_RO")),
        ctx_what="Sentinel client", client_chain=_SEN_CHAIN, client_chain_rw=(),
        write_chain=(), creds_service="SENTINEL", creds_pair=("SENTINEL_RO", "DEFENDER_RO"),
        tenant_keys=_T_APP, interactive_tenant_keys=_T_INT, interactive_client_id_keys=_C_INT,
        required_keys=("SENTINEL_WORKSPACE_ID|SENTINEL_WORKSPACES",), hunt_dialect="log_analytics",
        analyst_label="Sentinel", route_name="sentinel",
        test_file="tests/test_platform_sentinel.py",
        template_keys=("SENTINEL_RO_CLIENT_ID", "SENTINEL_RO_CLIENT_SECRET", "SENTINEL_WORKSPACE_ID"),
    ),
    "falcon": dict(
        client="shared.platform.falcon:FalconClient", kind="falcon", group=None,
        prebuilt=True, ctx_ro=(("FALCON_RO",), ("FALCON_RW",)),
        ctx_rw=(("FALCON_RW",), ("FALCON_RO",)), ctx_what="Falcon client",
        client_chain=("FALCON_RO", "FALCON_RW"), client_chain_rw=("FALCON_RW",),
        write_chain=("FALCON_RW",), creds_service="FALCON",
        creds_pair=("FALCON_RO", "FALCON_RW"), tenant_keys=(),
        interactive_tenant_keys=(), interactive_client_id_keys=(), required_keys=(),
        hunt_dialect="falcon", analyst_label="CrowdStrike", route_name="",
        test_file="tests/test_platform_falcon.py",
        template_keys=(
            "FALCON_RO_CLIENT_ID", "FALCON_RO_CLIENT_SECRET", "FALCON_RW_CLIENT_ID",
            "FALCON_RW_CLIENT_SECRET", "FALCON_CLOUD",
        ),
    ),
    "sentinel_dest_arm": dict(
        client="shared.platform.arm:ArmClient", kind="msal", group=None, prebuilt=False,
        ctx_ro=_NONE2, ctx_rw=_NONE2, ctx_what="", client_chain=(), client_chain_rw=(),
        write_chain=("SENTINEL_DEST_RW",), creds_service=None, creds_pair=None,
        tenant_keys=("SENTINEL_DEST_TENANT_ID",), interactive_tenant_keys=(),
        interactive_client_id_keys=(), required_keys=(), hunt_dialect=None,
        analyst_label="", route_name="", test_file="tests/test_platform_registry.py",
        template_keys=(
            "SENTINEL_DEST_TENANT_ID", "SENTINEL_DEST_RW_CLIENT_ID",
            "SENTINEL_DEST_RW_CLIENT_SECRET",
        ),
    ),
    "mail": dict(
        client="shared.platform.graph:GraphClient", kind="msal", group=None, prebuilt=False,
        ctx_ro=_NONE2, ctx_rw=_NONE2, ctx_what="", client_chain=(), client_chain_rw=(),
        write_chain=("MAIL",), creds_service=None, creds_pair=None,
        tenant_keys=("AZURE_TENANT_ID", "DEFENDER_TENANT_ID"), interactive_tenant_keys=(),
        interactive_client_id_keys=(), required_keys=(), hunt_dialect=None,
        analyst_label="", route_name="", test_file="tests/test_platform_registry.py",
        template_keys=("MAIL_CLIENT_ID", "MAIL_CLIENT_SECRET", "MAIL_RO_ALLOWED_DOMAINS"),
    ),
}

# Construction order is fixed
# (the msal group graph/defender/arm, then sentinel_arm, then sentinel), not the spec 3.3 order.
for _row in EXPECTED.values():  # only graph fails back; the rest default to ()
    _row.setdefault("failback_chain", ())

_ORDER = [
    "graph", "defender", "arm", "sentinel_arm", "sentinel", "falcon",
    "sentinel_dest_arm", "mail",
]
_FIELDS = [
    "name", "client", "kind", "group", "prebuilt", "ctx_ro", "ctx_rw", "ctx_what",
    "client_chain", "client_chain_rw", "write_chain", "creds_service", "creds_pair",
    "tenant_keys", "interactive_tenant_keys", "interactive_client_id_keys",
    "required_keys", "hunt_dialect", "analyst_label", "route_name", "test_file",
    "template_keys", "failback_chain",
]
_CELLS = [(n, f) for n in _ORDER for f in _FIELDS if f != "name"]


# ── registry: the eight entries ──────────────────────────────────────────────


def test_expected_table_is_complete():
    assert list(EXPECTED) == _ORDER
    for n, row in EXPECTED.items():
        assert sorted(row) == sorted(f for f in _FIELDS if f != "name"), n


def test_names_in_construction_order():
    assert tuple(reg().names()) == tuple(_ORDER)


def test_platforms_is_eight_specs_in_order():
    r = reg()
    assert [s.name for s in r.PLATFORMS] == _ORDER
    assert all(isinstance(s, r.PlatformSpec) for s in r.PLATFORMS)


def test_platformspec_fields_exactly_the_spec_3_2_set_in_order():
    assert [f.name for f in dataclasses.fields(reg().PlatformSpec)] == _FIELDS


def test_platformspec_is_frozen():
    spec = reg().get("graph")
    with pytest.raises(dataclasses.FrozenInstanceError):
        spec.name = "x"  # type: ignore[misc]


@pytest.mark.parametrize("name", _ORDER)
def test_get_returns_the_entry_with_that_name(name):
    spec = reg().get(name)
    assert spec.name == name
    assert spec is next(s for s in reg().PLATFORMS if s.name == name)


@pytest.mark.parametrize("name,field", _CELLS, ids=[f"{n}-{f}" for n, f in _CELLS])
def test_spec_cell_round_trips(name, field):
    got = getattr(reg().get(name), field)
    assert got == EXPECTED[name][field]
    assert type(got) is type(EXPECTED[name][field])


def test_get_unknown_name_raises_valueerror_with_spec_text():
    with pytest.raises(ValueError) as ei:
        reg().get("nope")
    assert str(ei.value) == "unknown platform 'nope'"


def test_get_and_names_read_the_module_global_at_call_time(monkeypatch):
    r = reg()
    fake = dataclasses.replace(r.get("graph"), name="fake")
    monkeypatch.setattr(r, "PLATFORMS", (fake,))
    assert r.names() == ("fake",)
    assert r.get("fake") is fake
    with pytest.raises(ValueError):
        r.get("graph")


@pytest.mark.parametrize(
    "name,cls_path",
    [
        ("graph", "shared.platform.graph.GraphClient"),
        ("defender", "shared.platform.defender.DefenderClient"),
        ("sentinel", "shared.platform.sentinel.SentinelClient"),
        ("arm", "shared.platform.arm.ArmClient"),
        ("sentinel_arm", "shared.platform.arm.ArmClient"),
        ("falcon", "shared.platform.falcon.FalconClient"),
        ("sentinel_dest_arm", "shared.platform.arm.ArmClient"),
        ("mail", "shared.platform.graph.GraphClient"),
    ],
)
def test_load_client_returns_the_class(name, cls_path):
    import importlib
    mod, _, cls = cls_path.rpartition(".")
    assert reg().get(name).load_client() is getattr(importlib.import_module(mod), cls)


def test_load_client_is_lazy_importlib(monkeypatch):
    r = reg()
    seen = []

    class Boom:
        pass

    def fake_import(name):
        seen.append(name)
        return type("M", (), {"GraphClient": Boom})

    monkeypatch.setattr("importlib.import_module", fake_import)
    assert r.get("graph").load_client() is Boom
    assert seen == ["shared.platform.graph"]


def test_group_membership_is_exactly_graph_defender_arm():
    members = [s.name for s in reg().PLATFORMS if s.group == "msal_defender"]
    assert members == ["graph", "defender", "arm"]


# ── structure: imports ───────────────────────────────────────────────────────

_CLIENT_MODS = {"graph", "defender", "sentinel", "arm", "falcon", "base"}


def _imports(path: Path, *, top_only: bool) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    nodes = tree.body if top_only else list(ast.walk(tree))
    out: list[str] = []
    for node in nodes:
        if isinstance(node, ast.Import):
            out += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            out.append(mod)
            out += [f"{mod}.{a.name}" for a in node.names]
    return out


def test_registry_imports_no_client_module():
    seen = _imports(_PLATFORM_DIR / "registry.py", top_only=False)
    assert seen, "registry.py must exist and import something (dataclasses)"
    for imp in seen:
        parts = imp.split(".")
        assert not (parts[:2] == ["shared", "platform"] and len(parts) > 2
                    and parts[2] in _CLIENT_MODS), imp
        assert imp not in {"shared.platform"}, imp
        assert not imp.startswith("shared.auth") and not imp.startswith("shared.config"), imp


def test_registry_has_no_non_stdlib_import():
    allowed = {"__future__", "dataclasses", "importlib", "typing"}
    for imp in _imports(_PLATFORM_DIR / "registry.py", top_only=False):
        assert imp.split(".")[0] in allowed, imp


def test_credentials_never_imports_registry_and_is_lazy_about_config_and_auth():
    path = _PLATFORM_DIR / "credentials.py"
    for imp in _imports(path, top_only=False):
        assert "registry" not in imp.split("."), imp
    for imp in _imports(path, top_only=True):
        head = imp.split(".")
        assert head[:2] != ["shared", "config"] and head[:2] != ["shared", "auth"], imp
        assert head[:2] != ["shared", "platform"], imp


@pytest.mark.parametrize("mod", ["graph", "defender", "sentinel", "arm", "falcon"])
def test_client_modules_do_not_import_registry_or_credentials_at_module_level(mod):
    for imp in _imports(_PLATFORM_DIR / f"{mod}.py", top_only=True):
        assert "registry" not in imp.split("."), imp
        assert "credentials" not in imp.split("."), imp


@pytest.mark.parametrize("mod", ["graph", "defender", "sentinel", "arm", "falcon"])
def test_client_modules_import_registry_lazily_inside_the_method(mod):
    text = (_PLATFORM_DIR / f"{mod}.py").read_text(encoding="utf-8")
    assert "registry" in text and "resolve_client" in text


_IMPORT_SNIPPETS = [
    "import shared.platform.registry, shared.platform.credentials",
    "import shared.platform.credentials, shared.platform.registry",
    "import shared.platform.registry",
    "import shared.platform.credentials",
    "import shared.platform.registry, shared.platform.graph, shared.platform.falcon",
]


@pytest.mark.parametrize("snippet", _IMPORT_SNIPPETS)
@pytest.mark.parametrize("isolated", [False, True], ids=["plain", "dash_I"])
def test_fresh_interpreter_imports_without_cycle(snippet, isolated):
    # The venv's editable install maps `shared` to another checkout, so the worktree
    # root is put first on sys.path explicitly (PYTHONPATH is ignored under -I).
    code = f"import sys; sys.path.insert(0, {str(ROOT)!r}); {snippet}"
    cmd = [sys.executable] + (["-I"] if isolated else []) + ["-c", code]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=120, cwd=str(ROOT))
    assert done.returncode == 0, done.stderr


def test_package_exposes_registry_and_credentials_as_attributes():
    code = (
        f"import sys; sys.path.insert(0, {str(ROOT)!r}); import shared.platform as p; "
        "print(p.registry.names()[0], p.credentials.Pair.__name__, "
        "'registry' in p.__all__, 'credentials' in p.__all__)"
    )
    done = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True,
                          timeout=120, cwd=str(ROOT))
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == ["graph", "Pair", "True", "True"]


# ── credentials: pair helpers ────────────────────────────────────────────────


def _p(prefix, cid="i", sec="s"):
    return {f"{prefix}_CLIENT_ID": cid, f"{prefix}_CLIENT_SECRET": sec}


def test_pair_from_env_complete_pair():
    c = cred()
    got = c.pair_from_env({"X_CLIENT_ID": "i", "X_CLIENT_SECRET": "s"}, "X")
    assert got == c.Pair("i", "s", "X")
    assert (got.client_id, got.client_secret, got.prefix) == ("i", "s", "X")


@pytest.mark.parametrize(
    "env",
    [{}, {"X_CLIENT_ID": "i"}, {"X_CLIENT_SECRET": "s"}, {"X_CLIENT_ID": "i", "X_CLIENT_SECRET": ""},
     {"X_CLIENT_ID": "", "X_CLIENT_SECRET": "s"}],
)
@pytest.mark.parametrize("strip", [False, True])
def test_pair_from_env_incomplete_is_none(env, strip):
    assert cred().pair_from_env(env, "X", strip=strip) is None


def test_pair_from_env_never_mixes_prefixes():
    env = {"A_CLIENT_ID": "ai", "B_CLIENT_SECRET": "bs"}
    c = cred()
    assert c.pair_from_env(env, "A") is None and c.pair_from_env(env, "B") is None


def test_pair_from_env_default_keeps_whitespace_values_as_present():
    got = cred().pair_from_env({"X_CLIENT_ID": " i ", "X_CLIENT_SECRET": " "}, "X")
    assert got is not None and got.client_id == " i " and got.client_secret == " "


@pytest.mark.parametrize(
    "env",
    [{"X_CLIENT_ID": "  ", "X_CLIENT_SECRET": "s"}, {"X_CLIENT_ID": "i", "X_CLIENT_SECRET": "\t \n"},
     {"X_CLIENT_ID": " ", "X_CLIENT_SECRET": " "}],
)
def test_pair_from_env_strip_treats_whitespace_as_absent(env):
    assert cred().pair_from_env(env, "X", strip=True) is None


def test_pair_from_env_strip_returns_stripped_values():
    got = cred().pair_from_env({"X_CLIENT_ID": " i\n", "X_CLIENT_SECRET": "\ts "}, "X", strip=True)
    assert got == cred().Pair("i", "s", "X")


def test_pick_pair_preferred_wins_silently(caplog):
    caplog.set_level(logging.WARNING)
    env = {**_p("A", "a-i", "a-s"), **_p("B", "b-i", "b-s")}
    got = cred().pick_pair(env, ("A",), ("B",), "what")
    assert got == cred().Pair("a-i", "a-s", "A")
    assert caplog.records == []


def test_pick_pair_first_complete_preferred_prefix_wins():
    env = {**_p("B", "b-i", "b-s"), **_p("A", "a-i", "a-s")}
    assert cred().pick_pair(env, ("C", "B", "A"), (), "w").prefix == "B"


def test_pick_pair_fallback_logs_exact_text_on_addons_logger(caplog):
    caplog.set_level(logging.WARNING)
    got = cred().pick_pair(_p("B", "b-i", "b-s"), ("A1", "A2"), ("C", "B"), "Some client")
    assert got == cred().Pair("b-i", "b-s", "B")
    assert [(r.name, r.levelno, r.getMessage()) for r in caplog.records] == [(
        "addons", logging.WARNING,
        "Some client: no A1/A2 pair loaded — falling back to B (least-privilege deviation)",
    )]


def test_pick_pair_skips_partial_pair_and_never_mixes(caplog):
    caplog.set_level(logging.WARNING)
    env = {"A_CLIENT_ID": "a-i", **_p("B", "b-i", "b-s")}
    got = cred().pick_pair(env, ("A",), ("B",), "w")
    assert got == cred().Pair("b-i", "b-s", "B") and len(caplog.records) == 1


def test_pick_pair_none_when_nothing_complete(caplog):
    caplog.set_level(logging.WARNING)
    assert cred().pick_pair({"A_CLIENT_ID": "x"}, ("A",), ("B",), "w") is None
    assert caplog.records == []


def test_require_pair_reads_environ_with_getenv_required_messages(monkeypatch):
    monkeypatch.setenv("QQ_CLIENT_ID", "i")
    monkeypatch.setenv("QQ_CLIENT_SECRET", "s")
    assert cred().require_pair("QQ") == ("i", "s")
    monkeypatch.delenv("QQ_CLIENT_SECRET")
    with pytest.raises(SystemExit) as ei:
        cred().require_pair("QQ")
    assert ei.value.code == (
        "[config] Required environment variable 'QQ_CLIENT_SECRET' is not set.\n"
        "Set it in your .env file and run: .\\run.ps1"
    )
    monkeypatch.delenv("QQ_CLIENT_ID")
    with pytest.raises(SystemExit) as ei:
        cred().require_pair("QQ")
    assert "'QQ_CLIENT_ID'" in ei.value.code


def test_require_pair_checks_the_id_before_the_secret(monkeypatch):
    monkeypatch.delenv("QQ_CLIENT_ID", raising=False)
    monkeypatch.delenv("QQ_CLIENT_SECRET", raising=False)
    with pytest.raises(SystemExit) as ei:
        cred().require_pair("QQ")
    assert "'QQ_CLIENT_ID'" in ei.value.code


def test_require_pair_never_warns_even_for_rw(monkeypatch, caplog):
    caplog.set_level(logging.WARNING)
    monkeypatch.setenv("ZZ_RW_CLIENT_ID", "i")
    monkeypatch.setenv("ZZ_RW_CLIENT_SECRET", "s")
    assert cred().require_pair("ZZ_RW") == ("i", "s")
    assert caplog.records == []


def test_read_api_key():
    c = cred()
    assert c.read_api_key({"K": "  v \n"}, "K") == "v"
    assert c.read_api_key({"K": "   "}, "K") == ""
    assert c.read_api_key({}, "K") == ""


# ── resolve_ctx ──────────────────────────────────────────────────────────────


class Rec:
    def __init__(self):
        self.conf: list[tuple] = []
        self.pub: list[tuple] = []

    def conf_f(self, tenant, cid, sec, cfg=None):
        self.conf.append((tenant, cid, sec, cfg))
        return ("conf", tenant, cid, sec)

    def pub_f(self, tenant, cid, cfg=None):
        self.pub.append((tenant, cid, cfg))
        return ("pub", tenant, cid)


def ctx_one(name, env, *, tier="ro", mode="app", memo=None, rec=None, cfg=None):
    rec = rec or Rec()
    return cred().resolve_ctx(
        reg().get(name), tier=tier, env=env, cfg=cfg if cfg is not None else AppConfig(),
        auth_mode=mode, memo={} if memo is None else memo,
        app_factory=rec.conf_f, public_app_factory=rec.pub_f,
    )


def ctx_all(env, *, tier="ro", mode="app", rec=None, cfg=None):
    """Mimic AddonContext.from_env's loop: one memo, registry order, prebuilt only."""
    rec = rec or Rec()
    memo: dict = {}
    cfg = cfg if cfg is not None else AppConfig()
    out = {}
    for spec in reg().PLATFORMS:
        if spec.prebuilt:
            out[spec.name] = cred().resolve_ctx(
                spec, tier=tier, env=env, cfg=cfg, auth_mode=mode, memo=memo,
                app_factory=rec.conf_f, public_app_factory=rec.pub_f,
            )
    return out, rec


def _fb(what, preferred, chosen):
    return f"{what}: no {preferred} pair loaded — falling back to {chosen} (least-privilege deviation)"


def _ctx_warns(caplog):
    return [r.getMessage() for r in caplog.records if r.name == "addons"]


TIERS = ["ro", "rw", "auto_rw"]
_DEF_WHAT = "Defender/Graph/ARM client"


@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize(
    "combo,env,ro_pick,rw_pick",
    [
        ("ro_only", _p("DEFENDER_RO"), ("DEFENDER_RO", False), ("DEFENDER_RO", True)),
        ("rw_only", _p("DEFENDER_RW"), ("DEFENDER_RW", True), ("DEFENDER_RW", False)),
        ("both", {**_p("DEFENDER_RO"), **_p("DEFENDER_RW")}, ("DEFENDER_RO", False), ("DEFENDER_RW", False)),
        ("ro_id_only_plus_rw", {"DEFENDER_RO_CLIENT_ID": "x", **_p("DEFENDER_RW")}, ("DEFENDER_RW", True), ("DEFENDER_RW", False)),
        ("neither", {}, (None, False), (None, False)),
    ],
)
def test_ctx_group_prefix_and_single_warning(caplog, tier, combo, env, ro_pick, rw_pick):
    caplog.set_level(logging.WARNING)
    chosen, warned = ro_pick if tier == "ro" else rw_pick
    res, rec = ctx_all({**env, "DEFENDER_TENANT_ID": "t"}, tier=tier)
    members = [res[n] for n in ("graph", "defender", "arm")]
    if chosen is None:
        assert all(m.app is None and m.pair is None for m in members)
        assert {m.missing for m in members} == {"DEFENDER_RO/RW CLIENT_ID+CLIENT_SECRET pair not set"}
        assert rec.conf == []
        assert _ctx_warns(caplog) == []
        return
    preferred = "DEFENDER_RO" if tier == "ro" else "DEFENDER_RW"
    # ONE confidential app (for the group), shared by all three members; the only other
    # confidential app is sentinel_arm's own (it resolves from the same DEFENDER pair here)
    assert {m.app for m in members} == {("conf", "t", "i", "s")}
    assert len(rec.conf) == 2
    assert [m.missing for m in members] == ["", "", ""]
    assert all(m.pair == cred().Pair(env[f"{chosen}_CLIENT_ID"], env[f"{chosen}_CLIENT_SECRET"], chosen) for m in members)
    assert all(m.tenant_id == "t" for m in members)
    warns = [w for w in _ctx_warns(caplog) if w.startswith(_DEF_WHAT)]
    assert warns == ([_fb(_DEF_WHAT, preferred, chosen)] if warned else [])


def test_ctx_group_builds_exactly_one_confidential_app_for_graph_defender_arm():
    rec = Rec()
    memo: dict = {}
    for n in ("graph", "defender", "arm"):
        ctx_one(n, {**_p("DEFENDER_RO", "gi", "gs"), "DEFENDER_TENANT_ID": "t"}, memo=memo, rec=rec)
    assert rec.conf == [("t", "gi", "gs", rec.conf[0][3])] and len(rec.conf) == 1


def test_ctx_group_fallback_warns_once_across_three_members(caplog):
    caplog.set_level(logging.WARNING)
    memo: dict = {}
    for n in ("graph", "defender", "arm"):
        ctx_one(n, {**_p("DEFENDER_RW"), "DEFENDER_TENANT_ID": "t"}, memo=memo)
    assert _ctx_warns(caplog) == [_fb(_DEF_WHAT, "DEFENDER_RO", "DEFENDER_RW")]


def test_ctx_without_a_shared_memo_would_resolve_each_member_alone(caplog):
    # the memo is what makes the group resolve once: separate memos -> three warnings
    caplog.set_level(logging.WARNING)
    for n in ("graph", "defender", "arm"):
        ctx_one(n, {**_p("DEFENDER_RW"), "DEFENDER_TENANT_ID": "t"})
    assert len(_ctx_warns(caplog)) == 3


@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize(
    "tenant_env,expected",
    [({"DEFENDER_TENANT_ID": "d"}, "d"), ({"AZURE_TENANT_ID": "a"}, "a"),
     ({"DEFENDER_TENANT_ID": "d", "AZURE_TENANT_ID": "a"}, "d")],
)
def test_ctx_app_mode_tenant_precedence(tier, tenant_env, expected):
    res = ctx_one("graph", {**_p("DEFENDER_RO"), **tenant_env}, tier=tier)
    assert res.tenant_id == expected and res.app[1] == expected


def test_ctx_group_missing_texts():
    assert ctx_one("graph", _p("DEFENDER_RO")).missing == "DEFENDER_TENANT_ID/AZURE_TENANT_ID not set"
    assert ctx_one("defender", {"DEFENDER_TENANT_ID": "t"}).missing == (
        "DEFENDER_RO/RW CLIENT_ID+CLIENT_SECRET pair not set")
    assert ctx_one("arm", {}).missing == "DEFENDER_RO/RW CLIENT_ID+CLIENT_SECRET pair not set"


def test_ctx_failed_group_resolution_has_no_app_and_empty_pair_or_tenant():
    r = ctx_one("graph", _p("DEFENDER_RO"))
    assert r.app is None and r.name == "graph"


@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize(
    "combo,env,chosen,warned",
    [
        ("sro_only", _p("SENTINEL_RO"), "SENTINEL_RO", False),
        ("dro_only", _p("DEFENDER_RO"), "DEFENDER_RO", True),
        ("drw_only", _p("DEFENDER_RW"), "DEFENDER_RW", True),
        ("sro_partial_dro", {"SENTINEL_RO_CLIENT_ID": "x", **_p("DEFENDER_RO")}, "DEFENDER_RO", True),
        ("dro_partial_drw", {"DEFENDER_RO_CLIENT_ID": "x", **_p("DEFENDER_RW")}, "DEFENDER_RW", True),
        ("none", {}, None, False),
    ],
)
def test_ctx_sentinel_arm_is_tier_independent(caplog, tier, combo, env, chosen, warned):
    caplog.set_level(logging.WARNING)
    what = "Sentinel ARM client"
    res = ctx_one("sentinel_arm", {**env, "DEFENDER_TENANT_ID": "t"}, tier=tier)
    if chosen is None:
        assert res.app is None and res.missing == "SENTINEL_RO/DEFENDER pair or tenant id not set"
        assert _ctx_warns(caplog) == []
        return
    assert res.app == ("conf", "t", "i", "s")
    assert res.pair.prefix == chosen and res.missing == ""
    assert _ctx_warns(caplog) == ([_fb(what, "SENTINEL_RO", chosen)] if warned else [])


def test_ctx_sentinel_arm_missing_tenant_and_own_app_not_the_groups():
    assert ctx_one("sentinel_arm", _p("SENTINEL_RO")).missing == (
        "SENTINEL_RO/DEFENDER pair or tenant id not set")
    res, rec = ctx_all({**_p("DEFENDER_RO"), "DEFENDER_TENANT_ID": "t", "SENTINEL_WORKSPACE_ID": "w"})
    # one app for the msal_defender group + one each for sentinel and sentinel_arm
    assert len(rec.conf) == 3
    assert res["sentinel_arm"].app is not None and res["graph"].app is not None


_SEN_ENV = {"DEFENDER_TENANT_ID": "t", "SENTINEL_WORKSPACE_ID": "ws-9"}


@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize(
    "env,ro_pick,rw_pick",
    [
        (_p("SENTINEL_RO"), ("SENTINEL_RO", False), ("SENTINEL_RO", True)),
        (_p("DEFENDER_RO"), ("DEFENDER_RO", False), ("DEFENDER_RO", True)),
        (_p("DEFENDER_RW"), ("DEFENDER_RW", True), ("DEFENDER_RW", False)),
        ({**_p("SENTINEL_RO"), **_p("DEFENDER_RW")}, ("SENTINEL_RO", False), ("DEFENDER_RW", False)),
        ({**_p("DEFENDER_RO"), **_p("DEFENDER_RW")}, ("DEFENDER_RO", False), ("DEFENDER_RW", False)),
        ({}, (None, False), (None, False)),
    ],
    ids=["sro", "dro", "drw", "sro+drw", "dro+drw", "none"],
)
def test_ctx_sentinel_pair_order_by_tier(caplog, tier, env, ro_pick, rw_pick):
    caplog.set_level(logging.WARNING)
    what = "Sentinel client"
    chosen, warned = ro_pick if tier == "ro" else rw_pick
    res = ctx_one("sentinel", {**env, **_SEN_ENV}, tier=tier)
    if chosen is None:
        assert res.app is None
        assert res.missing == "SENTINEL_RO/DEFENDER pair, tenant id or SENTINEL_WORKSPACE_ID/SENTINEL_WORKSPACES not set"
        assert _ctx_warns(caplog) == []
        return
    assert res.pair.prefix == chosen and res.missing == ""
    assert res.options == {"workspace_id": "ws-9"} and res.tenant_id == "t"
    preferred = "SENTINEL_RO/DEFENDER_RO" if tier == "ro" else "DEFENDER_RW"
    assert _ctx_warns(caplog) == ([_fb(what, preferred, chosen)] if warned else [])


@pytest.mark.parametrize("drop", ["DEFENDER_TENANT_ID", "SENTINEL_WORKSPACE_ID"])
def test_ctx_sentinel_needs_tenant_and_workspace(drop):
    env = {**_p("SENTINEL_RO"), **{k: v for k, v in _SEN_ENV.items() if k != drop}}
    res = ctx_one("sentinel", env)
    assert res.app is None
    assert res.missing == "SENTINEL_RO/DEFENDER pair, tenant id or SENTINEL_WORKSPACE_ID/SENTINEL_WORKSPACES not set"


def test_ctx_sentinel_warns_even_when_workspace_missing(caplog):
    caplog.set_level(logging.WARNING)
    ctx_one("sentinel", {**_p("DEFENDER_RW"), "DEFENDER_TENANT_ID": "t"})
    assert _ctx_warns(caplog) == [_fb("Sentinel client", "SENTINEL_RO/DEFENDER_RO", "DEFENDER_RW")]


_URLS = {
    "us-1": "https://api.crowdstrike.com",
    "us-2": "https://api.us-2.crowdstrike.com",
    "eu-1": "https://api.eu-1.crowdstrike.com",
    "us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
}


@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize(
    "env,ro_pick,rw_pick",
    [
        (_p("FALCON_RO"), ("FALCON_RO", False), ("FALCON_RO", True)),
        (_p("FALCON_RW"), ("FALCON_RW", True), ("FALCON_RW", False)),
        ({**_p("FALCON_RO"), **_p("FALCON_RW")}, ("FALCON_RO", False), ("FALCON_RW", False)),
        ({}, (None, False), (None, False)),
    ],
)
def test_ctx_falcon_prefix_by_tier(caplog, tier, env, ro_pick, rw_pick):
    caplog.set_level(logging.WARNING)
    chosen, warned = ro_pick if tier == "ro" else rw_pick
    r = ctx_one("falcon", env, tier=tier)
    if chosen is None:
        assert r.missing == "FALCON_RO/RW CLIENT_ID+CLIENT_SECRET pair not set" and r.options == {}
        return
    assert r.options == {"client_id": "i", "client_secret": "s", "base_url": _URLS["us-1"]}
    preferred = "FALCON_RO" if tier == "ro" else "FALCON_RW"
    assert _ctx_warns(caplog) == ([_fb("Falcon client", preferred, chosen)] if warned else [])


@pytest.mark.parametrize("cloud", ["us-1", "us-2", "eu-1", "us-gov-1", "mars-9"])
def test_ctx_falcon_cloud_mapping(cloud):
    r = ctx_one("falcon", {**_p("FALCON_RO"), "FALCON_CLOUD": cloud})
    assert r.options["base_url"] == _URLS.get(cloud, _URLS["us-1"])


@pytest.mark.parametrize(
    "flag,disabled",
    [("1", True), ("true", True), ("TRUE", True), ("yes", True), ("0", False), ("no", False), ("", False)],
)
def test_ctx_falcon_ssl_verify_flag(flag, disabled):
    r = ctx_one("falcon", {**_p("FALCON_RO"), "HUNT_NO_VERIFY_SSL": flag})
    assert ("ssl_verify" in r.options) is disabled
    if disabled:
        assert r.options["ssl_verify"] is False


def test_ctx_falcon_proxy_cfg_then_env_and_exact_kwargs():
    cfg = AppConfig()
    cfg.proxy.https_proxy = "http://cfg:1"
    r = ctx_one("falcon", {**_p("FALCON_RO"), "HUNT_PROXY": "http://env:2", "HUNT_NO_VERIFY_SSL": "yes",
                           "FALCON_CLOUD": "eu-1"}, cfg=cfg)
    assert r.options == {
        "client_id": "i", "client_secret": "s", "base_url": _URLS["eu-1"], "ssl_verify": False,
        "proxy": {"http": "http://cfg:1", "https": "http://cfg:1"},
    }
    r = ctx_one("falcon", {**_p("FALCON_RO"), "HUNT_PROXY": "http://env:2"})
    assert r.options["proxy"] == {"http": "http://env:2", "https": "http://env:2"}
    assert "proxy" not in ctx_one("falcon", _p("FALCON_RO")).options


def test_ctx_falcon_has_no_tenant_and_no_app():
    r = ctx_one("falcon", {**_p("FALCON_RO"), "DEFENDER_TENANT_ID": "t"})
    assert r.tenant_id == "" and r.app is None


def test_ctx_cfg_is_forwarded_to_the_app_factories():
    cfg = AppConfig()
    res, rec = ctx_all({**_p("DEFENDER_RO"), "DEFENDER_TENANT_ID": "t", "SENTINEL_WORKSPACE_ID": "w"}, cfg=cfg)
    assert rec.conf and all(c[3] is cfg for c in rec.conf)
    res, rec = ctx_all({"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c"}, mode="interactive", cfg=cfg)
    assert rec.pub and all(c[2] is cfg for c in rec.pub)


# interactive mode ------------------------------------------------------------

_INTERACTIVE_MISSING = (
    "AZURE_TENANT_ID and AZURE_CLIENT_ID/DEFENDER_PUBLIC_CLIENT_ID required for interactive auth"
)


@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize("with_ws", [True, False])
def test_ctx_interactive_one_public_app_shared_by_all_msal_platforms(tier, with_ws):
    env = {"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c"}
    if with_ws:
        env["SENTINEL_WORKSPACE_ID"] = "ws"
    res, rec = ctx_all(env, tier=tier, mode="interactive")
    assert rec.pub == [("t", "c", rec.pub[0][2])] and len(rec.pub) == 1
    assert rec.conf == []
    pub = ("pub", "t", "c")
    for n in ("graph", "defender", "arm", "sentinel_arm"):
        assert res[n].app == pub and res[n].missing == "", n
    if with_ws:
        assert res["sentinel"].app == pub and res["sentinel"].options == {"workspace_id": "ws"}
        assert res["sentinel"].missing == ""
    else:
        assert res["sentinel"].missing == "SENTINEL_WORKSPACE_ID or SENTINEL_WORKSPACES not set"
        assert res["sentinel"].app is None


@pytest.mark.parametrize("env", [{}, {"AZURE_TENANT_ID": "t"}, {"AZURE_CLIENT_ID": "c"},
                                 {"DEFENDER_PUBLIC_CLIENT_ID": "p"}])
def test_ctx_interactive_incomplete_ids_fill_missing_for_five(env):
    res, rec = ctx_all(env, mode="interactive")
    for n in ("graph", "defender", "arm", "sentinel", "sentinel_arm"):
        assert res[n].missing == _INTERACTIVE_MISSING and res[n].app is None, n
    assert rec.pub == [] and rec.conf == []


def test_ctx_interactive_key_orders_and_confidential_creds_ignored():
    env = {"AZURE_TENANT_ID": "az", "DEFENDER_TENANT_ID": "df",
           "DEFENDER_PUBLIC_CLIENT_ID": "pub", "AZURE_CLIENT_ID": "azc", **_p("DEFENDER_RO")}
    res, rec = ctx_all(env, mode="interactive")
    assert rec.pub[0][:2] == ("az", "pub") and rec.conf == []
    env = {"DEFENDER_TENANT_ID": "df", "AZURE_CLIENT_ID": "azc"}
    res, rec = ctx_all(env, mode="interactive")
    assert rec.pub[0][:2] == ("df", "azc")


def test_ctx_interactive_falcon_resolves_like_app_mode():
    env = {"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", **_p("FALCON_RO")}
    res, _ = ctx_all(env, mode="interactive")
    assert res["falcon"].options["client_id"] == "i"


def test_ctx_interactive_does_not_warn(caplog):
    caplog.set_level(logging.WARNING)
    ctx_all({"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c"}, mode="interactive")
    assert _ctx_warns(caplog) == []


# whole-registry behaviour ----------------------------------------------------


@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize("mode", ["app", "interactive"])
def test_ctx_empty_env_never_raises_never_builds_anything(tier, mode):
    res, rec = ctx_all({}, tier=tier, mode=mode)
    assert list(res) == ["graph", "defender", "arm", "sentinel_arm", "sentinel", "falcon"]
    assert rec.conf == [] and rec.pub == []
    for n, r in res.items():
        assert r.missing != "" and r.app is None, n


@pytest.mark.parametrize("name", ["sentinel_dest_arm", "mail"])
def test_ctx_resolution_of_an_on_demand_platform_is_a_missing_resolution(name):
    r = ctx_one(name, {**_p("MAIL"), "AZURE_TENANT_ID": "t"})
    assert r.app is None and r.missing == f"{name} is write-only; use ctx.client({name!r}, write=True)"


def test_resolution_dataclass_shape():
    assert [f.name for f in dataclasses.fields(cred().Resolution)] == [
        "name", "app", "pair", "tenant_id", "options", "missing"]
    assert [f.name for f in dataclasses.fields(cred().Pair)] == ["client_id", "client_secret", "prefix"]


# ── resolve_client (client style) ────────────────────────────────────────────

_NO_PAIR = "[config] No complete credential pair found. Set one of: {wanted}\nThen run: .\\run.ps1"


def _no_pair(*prefixes):
    return _NO_PAIR.format(wanted=" or ".join(f"{p}_CLIENT_ID + {p}_CLIENT_SECRET" for p in prefixes))


def _required(*names):
    n = " or ".join(repr(x) for x in names)
    return f"[config] Required environment variable {n} is not set.\nSet it in your .env file and run: .\\run.ps1"


def _degraded(prefix):
    return (f"least-privilege degraded: using {prefix} (write-scoped) credentials "
            "for a read-only operation - no read-only counterpart available.")


def _set(monkeypatch, env):
    for k, v in env.items():
        monkeypatch.setenv(k, v)


def client_one(name, *, scope="ro", tiers=None, rec=None, cfg=None):
    rec = rec if rec is not None else Rec()
    return cred().resolve_client(
        reg().get(name), scope=scope, cfg=cfg if cfg is not None else AppConfig(),
        tiers=tiers, app_factory=rec.conf_f,
    ), rec


def _client_warns(caplog):
    return [r.getMessage() for r in caplog.records if r.name == "shared.config"]


@pytest.mark.parametrize("name", ["graph", "defender", "arm"])
@pytest.mark.parametrize(
    "env,chosen",
    [
        (_p("DEFENDER_RO"), "DEFENDER_RO"),
        (_p("DEFENDER_RW"), "DEFENDER_RW"),
        ({**_p("DEFENDER_RO"), **_p("DEFENDER_RW")}, "DEFENDER_RO"),
        ({"DEFENDER_RO_CLIENT_ID": "x", **_p("DEFENDER_RW")}, "DEFENDER_RW"),
        ({}, None),
    ],
    ids=["ro", "rw", "both", "ro_partial_plus_rw", "none"],
)
def test_client_ms_chain_warning_and_exit(monkeypatch, caplog, name, env, chosen):
    caplog.set_level(logging.WARNING)
    _set(monkeypatch, {**env, "DEFENDER_TENANT_ID": "t-c"})
    if chosen is None:
        with pytest.raises(SystemExit) as ei:
            client_one(name)
        assert ei.value.code == _no_pair("DEFENDER_RO", "DEFENDER_RW")
        return
    cfg = AppConfig()
    res, rec = client_one(name, cfg=cfg)
    assert res.app == ("conf", "t-c", env[f"{chosen}_CLIENT_ID"], env[f"{chosen}_CLIENT_SECRET"])
    assert rec.conf[0][3] is cfg and len(rec.conf) == 1
    assert res.pair is not None and res.pair.prefix == chosen and res.tenant_id == "t-c"
    assert _client_warns(caplog) == ([_degraded(chosen)] if chosen.endswith("_RW") else [])
    assert _ctx_warns(caplog) == []  # the ctx-style text never appears on this path


@pytest.mark.parametrize(
    "tenant_env,expected",
    [({"DEFENDER_TENANT_ID": "d"}, "d"), ({"AZURE_TENANT_ID": "a"}, "a"),
     ({"DEFENDER_TENANT_ID": "d", "AZURE_TENANT_ID": "a"}, "d")],
)
def test_client_tenant_precedence_and_missing_text(monkeypatch, tenant_env, expected):
    _set(monkeypatch, {**_p("DEFENDER_RO"), **tenant_env})
    assert client_one("graph")[0].app[1] == expected
    monkeypatch.delenv("DEFENDER_TENANT_ID", raising=False)
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)
    with pytest.raises(SystemExit) as ei:
        client_one("graph")
    assert ei.value.code == _required("DEFENDER_TENANT_ID", "AZURE_TENANT_ID")


def test_client_credential_failure_precedes_tenant_failure():
    with pytest.raises(SystemExit) as ei:
        client_one("arm")
    assert ei.value.code == _no_pair("DEFENDER_RO", "DEFENDER_RW")


def test_client_tiers_argument_replaces_the_chain(monkeypatch, caplog):
    caplog.set_level(logging.WARNING)
    _set(monkeypatch, {**_p("DEFENDER_RO"), **_p("DEFENDER_RW"), "DEFENDER_TENANT_ID": "t"})
    res, _ = client_one("defender", tiers=["DEFENDER_RW"])
    assert res.pair.prefix == "DEFENDER_RW" and _client_warns(caplog) == [_degraded("DEFENDER_RW")]
    monkeypatch.delenv("DEFENDER_RW_CLIENT_ID")
    with pytest.raises(SystemExit) as ei:
        client_one("defender", tiers=["DEFENDER_RW"])
    assert ei.value.code == _no_pair("DEFENDER_RW")
    with pytest.raises(SystemExit) as ei:
        client_one("defender", tiers=[])
    assert ei.value.code == _no_pair()


@pytest.mark.parametrize(
    "env,chosen",
    [
        (_p("SENTINEL_RO"), "SENTINEL_RO"),
        (_p("DEFENDER_RO"), "DEFENDER_RO"),
        (_p("DEFENDER_RW"), "DEFENDER_RW"),
        ({**_p("SENTINEL_RO"), **_p("DEFENDER_RW")}, "SENTINEL_RO"),
        ({"SENTINEL_RO_CLIENT_ID": "x", **_p("DEFENDER_RO")}, "DEFENDER_RO"),
        ({}, None),
    ],
)
def test_client_sentinel_chain_and_workspace(monkeypatch, caplog, env, chosen):
    caplog.set_level(logging.WARNING)
    _set(monkeypatch, {**env, "DEFENDER_TENANT_ID": "t", "SENTINEL_WORKSPACE_ID": "ws"})
    if chosen is None:
        with pytest.raises(SystemExit) as ei:
            client_one("sentinel")
        assert ei.value.code == _no_pair("SENTINEL_RO", "DEFENDER_RO", "DEFENDER_RW")
        return
    res, _ = client_one("sentinel")
    assert res.pair.prefix == chosen and res.options == {"workspace_id": "ws"}
    assert _client_warns(caplog) == ([_degraded(chosen)] if chosen.endswith("_RW") else [])


def test_client_sentinel_workspace_checked_after_tenant_and_after_the_app_is_built(monkeypatch):
    _set(monkeypatch, _p("SENTINEL_RO"))
    with pytest.raises(SystemExit) as ei:
        client_one("sentinel")
    assert ei.value.code == _required("DEFENDER_TENANT_ID", "AZURE_TENANT_ID")
    monkeypatch.setenv("DEFENDER_TENANT_ID", "t")
    rec = Rec()
    with pytest.raises(SystemExit) as ei:
        client_one("sentinel", rec=rec)
    assert ei.value.code == _required("SENTINEL_WORKSPACE_ID", "SENTINEL_WORKSPACES")
    # today's order: the confidential app is built BEFORE the workspace check
    assert len(rec.conf) == 1


@pytest.mark.parametrize("scope", ["ro", "rw"])
@pytest.mark.parametrize(
    "env,ro_chosen,rw_chosen",
    [
        (_p("FALCON_RO"), "FALCON_RO", None),
        (_p("FALCON_RW"), "FALCON_RW", "FALCON_RW"),
        ({**_p("FALCON_RO"), **_p("FALCON_RW")}, "FALCON_RO", "FALCON_RW"),
        ({"FALCON_RO_CLIENT_ID": "x", **_p("FALCON_RW")}, "FALCON_RW", "FALCON_RW"),
        ({}, None, None),
    ],
)
def test_client_falcon_create_chain(monkeypatch, caplog, scope, env, ro_chosen, rw_chosen):
    caplog.set_level(logging.WARNING)
    _set(monkeypatch, {**env, "FALCON_CLOUD": "us-2"})
    chosen = ro_chosen if scope == "ro" else rw_chosen
    if chosen is None:
        with pytest.raises(SystemExit) as ei:
            client_one("falcon", scope=scope)
        prefixes = ("FALCON_RO", "FALCON_RW") if scope == "ro" else ("FALCON_RW",)
        assert ei.value.code == _no_pair(*prefixes)
        return
    res, rec = client_one("falcon", scope=scope)
    assert res.options == {"client_id": "i", "client_secret": "s", "base_url": _URLS["us-2"]}
    assert res.pair.prefix == chosen and res.app is None and rec.conf == []
    assert _client_warns(caplog) == ([_degraded(chosen)] if chosen.endswith("_RW") else [])


@pytest.mark.parametrize("scope", ["ro", "rw"])
def test_client_falcon_cloud_required_after_credentials(monkeypatch, scope):
    with pytest.raises(SystemExit) as ei:
        client_one("falcon", scope=scope)
    assert ei.value.code == _no_pair(*(("FALCON_RO", "FALCON_RW") if scope == "ro" else ("FALCON_RW",)))
    _set(monkeypatch, {**_p("FALCON_RW"), **_p("FALCON_RO")})
    with pytest.raises(SystemExit) as ei:
        client_one("falcon", scope=scope)
    assert ei.value.code == _required("FALCON_CLOUD")


@pytest.mark.parametrize("cloud", ["us-1", "us-2", "eu-1", "us-gov-1", "mars-9"])
def test_client_falcon_no_ssl_or_proxy_options(monkeypatch, cloud):
    _set(monkeypatch, {**_p("FALCON_RW"), "FALCON_CLOUD": cloud, "HUNT_NO_VERIFY_SSL": "1",
                       "HUNT_PROXY": "http://p:1"})
    res, _ = client_one("falcon", scope="rw")
    assert res.options == {"client_id": "i", "client_secret": "s", "base_url": _URLS.get(cloud, _URLS["us-1"])}


def test_client_without_app_factory_resolves_but_builds_nothing(monkeypatch):
    _set(monkeypatch, {**_p("DEFENDER_RO"), "DEFENDER_TENANT_ID": "t"})
    res = cred().resolve_client(reg().get("graph"), cfg=AppConfig())
    assert res.app is None and res.pair.prefix == "DEFENDER_RO" and res.tenant_id == "t"


@pytest.mark.parametrize("name", ["mail", "sentinel_dest_arm"])
def test_client_style_on_a_write_only_platform_returns_a_missing_resolution(name):
    res = cred().resolve_client(reg().get(name), cfg=AppConfig())
    assert res.app is None and res.missing != ""


# the clients delegate to resolve_client with their OWN get_confidential_app ----


def _spy(monkeypatch, result):
    calls = []

    def fake(spec, **kw):
        calls.append((spec, kw))
        return result

    monkeypatch.setattr("shared.platform.credentials.resolve_client", fake)
    return calls


def _res(**kw):
    return cred().Resolution(**{"name": "x", "app": "APP", "pair": None, "tenant_id": "t",
                                "options": {}, "missing": "", **kw})


@pytest.mark.parametrize("mod,cls,name", [
    ("graph", "GraphClient", "graph"), ("defender", "DefenderClient", "defender"),
    ("arm", "ArmClient", "arm"), ("sentinel", "SentinelClient", "sentinel"),
])
def test_msal_client_from_env_passes_its_own_module_level_app_factory(monkeypatch, mod, cls, name):
    import importlib
    module = importlib.import_module(f"shared.platform.{mod}")
    sentinel_factory = object()
    monkeypatch.setattr(module, "get_confidential_app", sentinel_factory)
    calls = _spy(monkeypatch, _res(options={"workspace_id": "w"}))
    cfg = AppConfig()
    client = getattr(module, cls).from_env(cfg)
    spec, kw = calls[0]
    assert spec is reg().get(name)
    assert kw["app_factory"] is sentinel_factory and kw["cfg"] is cfg
    assert client._app == "APP"


def test_defender_from_env_forwards_tiers(monkeypatch):
    calls = _spy(monkeypatch, _res())
    from shared.platform.defender import DefenderClient
    DefenderClient.from_env(AppConfig(), tiers=["DEFENDER_RW"])
    assert calls[0][1]["tiers"] == ["DEFENDER_RW"]
    DefenderClient.from_env(AppConfig())
    assert calls[1][1]["tiers"] is None


def test_sentinel_from_env_takes_the_workspace_from_the_resolution(monkeypatch):
    _spy(monkeypatch, _res(options={"workspace_id": "ws-from-res"}))
    from shared.platform.sentinel import SentinelClient
    assert SentinelClient.from_env(AppConfig()).workspace_id == "ws-from-res"


@pytest.mark.parametrize("scope", ["ro", "rw"])
def test_falcon_create_builds_through_from_credentials_with_the_module_oauth2(monkeypatch, scope):
    made = []

    class FakeOAuth:
        def __init__(self, **kw):
            made.append(kw)

    monkeypatch.setattr("shared.platform.falcon.OAuth2", FakeOAuth)
    opts = {"client_id": "I", "client_secret": "S", "base_url": "B"}
    calls = _spy(monkeypatch, _res(app=None, options=opts))
    from shared.platform.falcon import FalconClient
    # Spy on FalconClient.from_credentials (delegating to the real one) so that a create()
    # which builds OAuth2 itself, bypassing from_credentials, fails here.
    real = FalconClient.__dict__["from_credentials"].__func__
    via: list[dict] = []

    def spy_from_credentials(cls, **kw):
        via.append(kw)
        return real(cls, **kw)

    monkeypatch.setattr(FalconClient, "from_credentials", classmethod(spy_from_credentials))
    c = FalconClient.create(scope)  # type: ignore[arg-type]
    assert calls[0][0] is reg().get("falcon") and calls[0][1]["scope"] == scope
    assert via == [opts]
    assert made == [{"client_id": "I", "client_secret": "S", "base_url": "B"}]
    assert isinstance(c.auth, FakeOAuth)


# ── resolve_write ────────────────────────────────────────────────────────────

_UNLOCK = "{p}_CLIENT_ID/{p}_CLIENT_SECRET not loaded — unlock RW credentials"


def write_one(name, env, *, tenant_id=None):
    return cred().resolve_write(reg().get(name), env=env, cfg=AppConfig(), tenant_id=tenant_id)


@pytest.mark.parametrize("name,prefix", [
    ("graph", "GRAPH_RW"), ("defender", "DEFENDER_RW"), ("arm", "DEFENDER_RW"),
    ("falcon", "FALCON_RW"), ("mail", "MAIL"), ("sentinel_dest_arm", "SENTINEL_DEST_RW"),
])
def test_write_with_ro_only_env_never_falls_back_and_says_unlock_rw(name, prefix):
    ro_env = {
        **_p("DEFENDER_RO"), **_p("GRAPH_RO"), **_p("FALCON_RO"), **_p("SENTINEL_RO"),
        "DEFENDER_TENANT_ID": "t", "AZURE_TENANT_ID": "t", "SENTINEL_DEST_TENANT_ID": "t",
        "FALCON_CLOUD": "us-2",
    }
    res = write_one(name, ro_env)
    assert res.missing == _UNLOCK.format(p=prefix) and res.pair is None and res.app is None


def test_write_never_reads_the_ro_pair_even_when_rw_is_partial():
    env = {**_p("DEFENDER_RO"), "DEFENDER_RW_CLIENT_ID": "only-id", "DEFENDER_TENANT_ID": "t"}
    res = write_one("defender", env)
    assert res.missing == "DEFENDER_RW_CLIENT_ID/DEFENDER_RW_CLIENT_SECRET not loaded — unlock RW credentials"


def test_write_uses_the_rw_pair_and_first_tenant_key():
    env = {**_p("DEFENDER_RW", "ri", "rs"), "AZURE_TENANT_ID": "a", "DEFENDER_TENANT_ID": "d"}
    res = write_one("defender", env)
    assert res.missing == "" and res.pair == cred().Pair("ri", "rs", "DEFENDER_RW")
    assert res.tenant_id == "d" and res.app is None


def test_write_explicit_tenant_wins_and_skips_the_tenant_requirement():
    res = write_one("defender", _p("DEFENDER_RW"), tenant_id="override")
    assert res.missing == "" and res.tenant_id == "override"
    both = {**_p("DEFENDER_RW"), "DEFENDER_TENANT_ID": "from-env"}
    assert write_one("defender", both, tenant_id="override").tenant_id == "override"
    assert write_one("defender", both, tenant_id="").tenant_id == "from-env"
    assert write_one("defender", both, tenant_id=None).tenant_id == "from-env"


def test_write_pair_is_not_stripped_whitespace_counts_as_present():
    # ctx.creds(write=True) today uses the unstripped `_pair`; only shared/resolve.py strips
    ws = {"DEFENDER_RW_CLIENT_ID": " ", "DEFENDER_RW_CLIENT_SECRET": " ", "DEFENDER_TENANT_ID": "t"}
    res = write_one("defender", ws)
    assert res.missing == "" and res.pair == cred().Pair(" ", " ", "DEFENDER_RW")


def test_pick_pair_does_not_strip_either():
    got = cred().pick_pair({"A_CLIENT_ID": " ", "A_CLIENT_SECRET": " "}, ("A",), (), "w")
    assert got == cred().Pair(" ", " ", "A")


def test_write_chain_walk_first_complete_wins_and_missing_names_the_last_prefix(monkeypatch):
    r = reg()
    fake = dataclasses.replace(r.get("defender"), write_chain=("X_RW", "Y_RW"))
    c = cred()
    env = {**_p("Y_RW", "y-i", "y-s"), "DEFENDER_TENANT_ID": "t"}
    assert c.resolve_write(fake, env=env, cfg=AppConfig()).pair == c.Pair("y-i", "y-s", "Y_RW")
    env = {**env, **_p("X_RW", "x-i", "x-s")}
    assert c.resolve_write(fake, env=env, cfg=AppConfig()).pair == c.Pair("x-i", "x-s", "X_RW")
    res = c.resolve_write(fake, env={"X_RW_CLIENT_ID": "only"}, cfg=AppConfig())
    assert res.missing == "Y_RW_CLIENT_ID/Y_RW_CLIENT_SECRET not loaded — unlock RW credentials"


def test_write_missing_tenant_text_lists_the_spec_keys_in_order():
    res = write_one("defender", _p("DEFENDER_RW"))
    assert res.missing == "DEFENDER_TENANT_ID / AZURE_TENANT_ID not set"
    assert write_one("mail", _p("MAIL")).missing == "AZURE_TENANT_ID / DEFENDER_TENANT_ID not set"
    assert write_one("sentinel_dest_arm", _p("SENTINEL_DEST_RW")).missing == "SENTINEL_DEST_TENANT_ID not set"


def test_write_credential_error_precedes_tenant_error():
    assert write_one("defender", {}).missing == _UNLOCK.format(p="DEFENDER_RW")


def test_write_mail_tenant_order_is_emailers_azure_first():
    env = {**_p("MAIL"), "AZURE_TENANT_ID": "az", "DEFENDER_TENANT_ID": "df"}
    assert write_one("mail", env).tenant_id == "az"
    assert write_one("mail", {**_p("MAIL"), "DEFENDER_TENANT_ID": "df"}).tenant_id == "df"


def test_write_sentinel_dest_uses_its_own_tenant_and_pair():
    env = {**_p("SENTINEL_DEST_RW", "di", "ds"), "SENTINEL_DEST_TENANT_ID": "dt",
           "DEFENDER_TENANT_ID": "other", "AZURE_TENANT_ID": "other"}
    res = write_one("sentinel_dest_arm", env)
    assert (res.pair.client_id, res.tenant_id, res.missing) == ("di", "dt", "")


@pytest.mark.parametrize("name", ["sentinel", "sentinel_arm"])
def test_write_with_an_empty_write_chain_is_not_writable(name):
    res = write_one(name, {**_p("DEFENDER_RW"), **_p("SENTINEL_RO"), "DEFENDER_TENANT_ID": "t"})
    assert res.missing == f"{name} has no write credentials" and res.pair is None


def test_write_falcon_requires_the_cloud_and_maps_it():
    env = _p("FALCON_RW")
    assert write_one("falcon", env).missing == "FALCON_CLOUD not set"
    res = write_one("falcon", {**env, "FALCON_CLOUD": "us-2"})
    assert res.missing == "" and res.options == {
        "client_id": "i", "client_secret": "s", "base_url": _URLS["us-2"]}
    assert write_one("falcon", {**env, "FALCON_CLOUD": "mars-9"}).options["base_url"] == _URLS["us-1"]


def test_write_falcon_credential_error_precedes_cloud_error():
    assert write_one("falcon", {}).missing == _UNLOCK.format(p="FALCON_RW")


def test_write_does_not_warn(caplog):
    caplog.set_level(logging.WARNING)
    write_one("defender", {**_p("DEFENDER_RW"), "DEFENDER_TENANT_ID": "t"})
    write_one("defender", {**_p("DEFENDER_RO"), "DEFENDER_TENANT_ID": "t"})
    assert caplog.records == []


# ── secrecy: no client secret / API key in repr, str, messages or logs (round 1, M-1) ──

_SECRET = "S3CRET-do-not-print"
_KEY = "API-KEY-do-not-print"


def test_pair_repr_and_str_mask_the_secret_but_show_prefix_and_id():
    p = cred().Pair("the-client-id", _SECRET, "SOME_RW")
    for text in (repr(p), str(p), f"{p!r}", f"{p}", "%r" % (p,), "%s" % (p,)):
        assert _SECRET not in text
        assert "SOME_RW" in text and "the-client-id" in text
    assert p.client_secret == _SECRET
    assert p == cred().Pair("the-client-id", _SECRET, "SOME_RW")
    assert p != cred().Pair("the-client-id", "other", "SOME_RW")


def test_resolution_repr_and_str_hide_secret_and_options_but_keep_the_rest():
    c = cred()
    res = c.Resolution(
        "falcon", app=("conf", "t", "cid", _SECRET), pair=c.Pair("cid", _SECRET, "FALCON_RW"),
        tenant_id="tenant-x", options={"client_secret": _SECRET, "api_key": _KEY},
        missing="",
    )
    for text in (repr(res), str(res), f"{res!r}"):
        assert _SECRET not in text and _KEY not in text
        assert "falcon" in text and "FALCON_RW" in text and "cid" in text and "tenant-x" in text
    assert res.options["client_secret"] == _SECRET and res.options["api_key"] == _KEY
    assert res.pair.client_secret == _SECRET and res.app == ("conf", "t", "cid", _SECRET)


def test_real_resolutions_never_repr_their_secrets():
    c = cred()
    env = {
        **_p("DEFENDER_RW", "d-id", _SECRET), **_p("FALCON_RO", "f-id", _SECRET),
        **_p("SENTINEL_RO", "s-id", _SECRET),
        "DEFENDER_TENANT_ID": "t", "SENTINEL_WORKSPACE_ID": "ws", "FALCON_CLOUD": "us-2",
        "AZURE_CLIENT_ID": "pub", "AZURE_TENANT_ID": "t",
    }
    seen = []
    for tier in TIERS:
        for mode in ("app", "interactive"):
            res, _rec = ctx_all(env, tier=tier, mode=mode)
            seen += list(res.values())
    for name in ("defender", "falcon", "mail", "sentinel_dest_arm"):
        seen.append(write_one(name, {**env, **_p("FALCON_RW", "f-id", _SECRET), **_p("MAIL", "m", _SECRET),
                                     **_p("SENTINEL_DEST_RW", "x", _SECRET), "SENTINEL_DEST_TENANT_ID": "dt"}))
    assert any(r.pair for r in seen) and any(r.options for r in seen)
    for r in seen:
        assert _SECRET not in repr(r) and _KEY not in repr(r) and _SECRET not in str(r)


def test_no_missing_text_exit_message_or_log_embeds_a_secret(monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    c = cred()
    texts: list[str] = []
    prefixes = ["DEFENDER_RO", "DEFENDER_RW", "GRAPH_RW", "FALCON_RO", "FALCON_RW", "SENTINEL_RO",
                "MAIL", "SENTINEL_DEST_RW"]
    # every combination of {full pair, secret only, id only, nothing} for one prefix at a time,
    # always with the recognizable secret present, and no tenant / workspace / cloud / key
    for target in prefixes:
        for shape in ("full", "secret_only"):
            env = {f"{target}_CLIENT_SECRET": _SECRET}
            if shape == "full":
                env[f"{target}_CLIENT_ID"] = "the-id"
            for tier in TIERS:
                for mode in ("app", "interactive"):
                    res, _ = ctx_all(env, tier=tier, mode=mode)
                    texts += [r.missing for r in res.values()] + [repr(r) for r in res.values()]
            for name in _ORDER:
                r = write_one(name, env)
                texts += [r.missing, repr(r)]
            # client style: the SystemExit message must not echo values either
            for k, v in env.items():
                monkeypatch.setenv(k, v)
            for name in _ORDER:
                for scope in ("ro", "rw"):
                    try:
                        r = c.resolve_client(reg().get(name), scope=scope, cfg=AppConfig())
                        texts += [r.missing, repr(r)]
                    except SystemExit as e:
                        texts.append(str(e.code))
            for k in env:
                monkeypatch.delenv(k)
    assert len(texts) > 500 and any("not set" in t for t in texts)
    assert any(t.startswith("[config]") for t in texts)
    for t in texts:
        assert _SECRET not in t
    assert _SECRET not in caplog.text


# ── verbatim tenant / id selection (round 1, M-2): `_first` never strips ────────────


@pytest.mark.parametrize("tenant", ["  tid  ", " ", "\ttid"])
@pytest.mark.parametrize("tier", TIERS)
def test_ctx_app_mode_tenant_is_taken_verbatim_whitespace_counts_as_present(tenant, tier):
    res = ctx_one("graph", {**_p("DEFENDER_RO"), "DEFENDER_TENANT_ID": tenant}, tier=tier)
    assert res.missing == "" and res.tenant_id == tenant and res.app == ("conf", tenant, "i", "s")
    # a whitespace DEFENDER_TENANT_ID still wins over a good AZURE_TENANT_ID (truthy, not stripped)
    res = ctx_one("defender", {**_p("DEFENDER_RO"), "DEFENDER_TENANT_ID": tenant,
                               "AZURE_TENANT_ID": "good"}, tier=tier)
    assert res.tenant_id == tenant
    # sentinel_arm uses the same helper
    assert ctx_one("sentinel_arm", {**_p("SENTINEL_RO"), "AZURE_TENANT_ID": tenant}, tier=tier).tenant_id == tenant


@pytest.mark.parametrize("tenant", ["  tid  ", " "])
def test_ctx_interactive_ids_are_taken_verbatim(tenant):
    env = {"AZURE_TENANT_ID": tenant, "DEFENDER_PUBLIC_CLIENT_ID": "  pub  "}
    res, rec = ctx_all(env, mode="interactive")
    assert rec.pub[0][:2] == (tenant, "  pub  ")
    assert res["graph"].app == ("pub", tenant, "  pub  ") and res["graph"].tenant_id == tenant


@pytest.mark.parametrize("tenant", ["  tid  ", " "])
def test_write_tenant_is_taken_verbatim_whitespace_counts_as_present(tenant):
    res = write_one("defender", {**_p("DEFENDER_RW"), "DEFENDER_TENANT_ID": tenant})
    assert res.missing == "" and res.tenant_id == tenant
    res = write_one("mail", {**_p("MAIL"), "AZURE_TENANT_ID": tenant, "DEFENDER_TENANT_ID": "x"})
    assert res.tenant_id == tenant
    # an explicit tenant_id is returned untouched as well
    assert write_one("defender", _p("DEFENDER_RW"), tenant_id=tenant).tenant_id == tenant


def test_ctx_sentinel_workspace_is_taken_verbatim():
    env = {**_p("SENTINEL_RO"), "DEFENDER_TENANT_ID": "t", "SENTINEL_WORKSPACE_ID": " ws "}
    assert ctx_one("sentinel", env).options == {"workspace_id": " ws "}
    assert ctx_one("sentinel", {**env, "SENTINEL_WORKSPACE_ID": " "}).options == {"workspace_id": " "}


# ── any-of required_keys (slice 1b): "A|B" is satisfied by EITHER key ─────────────────────

_WS_GUID = "66660000-5555-4555-8555-555555555555"
_WS_LIST = f"T1={_WS_GUID}"
_SEN_BOTH = "SENTINEL_WORKSPACE_ID or SENTINEL_WORKSPACES"
_SEN_PAIR_MISSING = (
    "SENTINEL_RO/DEFENDER pair, tenant id or SENTINEL_WORKSPACE_ID/SENTINEL_WORKSPACES not set"
)


def test_sentinel_required_key_is_an_any_of_group():
    assert reg().get("sentinel").required_keys == ("SENTINEL_WORKSPACE_ID|SENTINEL_WORKSPACES",)


@pytest.mark.parametrize("ws_env,expected_id", [
    ({"SENTINEL_WORKSPACE_ID": "ws-9"}, "ws-9"),
    ({"SENTINEL_WORKSPACES": _WS_LIST}, _WS_GUID),
    ({"SENTINEL_WORKSPACE_ID": "ws-9", "SENTINEL_WORKSPACES": _WS_LIST}, "ws-9"),
], ids=["legacy-only", "list-only", "both"])
def test_ctx_sentinel_any_of_workspace_key_satisfies_the_requirement(ws_env, expected_id):
    res = ctx_one("sentinel", {**_p("SENTINEL_RO"), "DEFENDER_TENANT_ID": "t", **ws_env})
    assert res.missing == "" and res.app is not None
    assert res.options == {"workspace_id": expected_id}


def test_ctx_sentinel_any_of_fails_on_empty_and_names_both_keys():
    res = ctx_one("sentinel", {**_p("SENTINEL_RO"), "DEFENDER_TENANT_ID": "t"})
    assert res.app is None and res.missing == _SEN_PAIR_MISSING
    res = ctx_one("sentinel", {**_p("SENTINEL_RO"), "DEFENDER_TENANT_ID": "t",
                               "SENTINEL_WORKSPACES": "  "})
    assert res.app is None and res.missing == _SEN_PAIR_MISSING


def test_ctx_sentinel_any_of_malformed_list_is_present_but_unbound():
    """A malformed SENTINEL_WORKSPACES is still 'configured' for the presence check; the
    resolver's own error surfaces from ctx.workspaces(), not as a misleading 'not set'."""
    res = ctx_one("sentinel", {**_p("SENTINEL_RO"), "DEFENDER_TENANT_ID": "t",
                               "SENTINEL_WORKSPACES": "garbage"})
    assert res.missing == "" and res.options == {"workspace_id": ""}


def test_ctx_sentinel_interactive_any_of_names_both_keys():
    env = {"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c"}
    res = ctx_one("sentinel", env, mode="interactive")
    assert res.app is None and res.missing == f"{_SEN_BOTH} not set"
    res = ctx_one("sentinel", {**env, "SENTINEL_WORKSPACES": _WS_LIST}, mode="interactive")
    assert res.missing == "" and res.options == {"workspace_id": _WS_GUID}


def test_resolve_client_any_of_accepts_either_key_and_names_both_when_missing(monkeypatch):
    for k in ("SENTINEL_WORKSPACE_ID", "SENTINEL_WORKSPACES", "DEFENDER_TENANT_ID", "AZURE_TENANT_ID"):
        monkeypatch.delenv(k, raising=False)
    for k, v in {**_p("SENTINEL_RO"), "DEFENDER_TENANT_ID": "t"}.items():
        monkeypatch.setenv(k, v)
    spec = reg().get("sentinel")
    with pytest.raises(SystemExit) as exc:
        cred().resolve_client(spec, cfg=AppConfig())
    assert "SENTINEL_WORKSPACE_ID" in str(exc.value) and "SENTINEL_WORKSPACES" in str(exc.value)
    monkeypatch.setenv("SENTINEL_WORKSPACES", _WS_LIST)
    assert cred().resolve_client(spec, cfg=AppConfig()).options == {"workspace_id": _WS_GUID}
