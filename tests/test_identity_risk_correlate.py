"""Tests for investigations/identity-risk-correlate.py.

Hermetic — `_correlate`/`_render_markdown` are pure; live mode is exercised only via the
dry-run guard. Coverage per spec §test_identity_risk_correlate.py: case-insensitive UPN join,
planes_flagging, composite_risk rule, --platforms skip (no hard-fail), CSV+MD emission, dry-run.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from shared.result import IdentityResultRow


def _import_module():
    script = (
        Path(__file__).resolve().parent.parent
        / "investigations"
        / "identity-risk-correlate.py"
    )
    spec = importlib.util.spec_from_file_location("identity_risk_correlate", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_module()


def _cs(upn, level, score=None, last_seen=""):
    return IdentityResultRow.ok(upn=upn, source_platform="crowdstrike-idp",
                                risk_level=level, risk_score=score, last_seen=last_seen)


def _mdi(upn, level, title="", last_seen=""):
    return IdentityResultRow.ok(upn=upn, source_platform="defender-identity",
                                risk_level=level, detection_type=title, last_seen=last_seen)


# ---------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------

def test_upn_join_case_insensitive(mod):
    cs = [_cs("alice@corp.com", "high", 87, "2026-06-05T09:00:00Z")]
    mdi = [_mdi("ALICE@corp.com", "high", "DCSync", "2026-06-05T10:00:00Z")]
    rows = mod._correlate(cs, mdi, [], [], "low")
    assert len(rows) == 1                       # one identity, not two
    r = rows[0]
    assert r.upn == "alice@corp.com"
    assert r.mdi_alert_count == 1
    assert r.mdi_top_alert == "DCSync"
    assert r.last_seen == "2026-06-05T10:00:00Z"   # max across planes


def test_composite_high_when_any_plane_high(mod):
    rows = mod._correlate([_cs("bob@corp.com", "high")], [], [], [], "low")
    assert rows[0].composite_risk == "high"
    assert rows[0].planes_flagging == 1


def test_composite_high_when_two_planes_flag(mod):
    # two planes, both only medium/low -> corroboration escalates to high
    cs = [_cs("carol@corp.com", "medium")]
    entra = [{"upn": "carol@corp.com", "risk_level": "low", "risk_state": "atRisk"}]
    rows = mod._correlate(cs, [], entra, [], "low")
    assert rows[0].planes_flagging == 2
    assert rows[0].composite_risk == "high"


def test_planes_flagging_counts_entra_detections(mod):
    # entra plane flags via a riskDetection even with no riskyUser level
    detections = [{"upn": "dave@corp.com", "risk_event_type": "unfamiliarFeatures"}]
    cs = [_cs("dave@corp.com", "medium")]
    rows = mod._correlate(cs, [], [], detections, "low")
    assert rows[0].entra_detection_types == "unfamiliarFeatures"
    assert rows[0].planes_flagging == 2          # cs + entra(detection)
    assert rows[0].composite_risk == "high"      # >=2 planes


def test_min_severity_filters_low(mod):
    # single low-risk plane -> composite low -> dropped at default min-severity medium
    rows = mod._correlate([_cs("e@corp.com", "low")], [], [], [], "medium")
    assert rows == []


def test_mdi_top_alert_is_highest_severity(mod):
    mdi = [_mdi("f@corp.com", "low", "Recon"), _mdi("f@corp.com", "high", "DCSync")]
    rows = mod._correlate([], mdi, [], [], "low")
    assert rows[0].mdi_alert_count == 2
    assert rows[0].mdi_top_alert == "DCSync"     # the high-severity one


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------

def test_render_markdown_sections(mod):
    rows = mod._correlate(
        [_cs("alice@corp.com", "high", 87)],
        [_mdi("alice@corp.com", "high", "DCSync")],
        [], [], "low",
    )
    md = mod._render_markdown(rows, skipped=["entra: skipped (excluded via --platforms)"])
    assert "# Identity Risk Correlation" in md
    assert "Cross-plane high-risk identities (1)" in md
    assert "alice@corp.com" in md
    assert "## Summary" in md
    assert "Corroborated (>=2 planes): 1" in md
    assert "## Skipped planes" in md


# ---------------------------------------------------------------------------
# CLI: platforms parsing, dry-run, end-to-end offline-ish
# ---------------------------------------------------------------------------

def test_selected_planes_filters_invalid(mod):
    assert mod._selected_planes("cs,bogus,entra") == {"cs", "entra"}


async def test_dry_run_makes_no_query(mod, monkeypatch):
    from unittest.mock import AsyncMock
    monkeypatch.setattr("sys.argv", ["identity-risk-correlate.py", "--dry-run"])
    query = AsyncMock()
    monkeypatch.setattr(mod, "_query_live", query)
    rc = await mod.main(None)
    assert rc == 0
    query.assert_not_awaited()


async def test_platforms_subset_skips_and_emits(mod, monkeypatch, tmp_path):
    from unittest.mock import AsyncMock
    # only cs selected; _query_live returns cs rows + entra/mdi skipped via the --platforms loop
    monkeypatch.setattr("sys.argv", [
        "identity-risk-correlate.py", "--platforms", "cs",
        "--min-severity", "low",
        "--output-csv", str(tmp_path / "c.csv"), "--output-md", str(tmp_path / "c.md"),
    ])
    monkeypatch.setattr(
        mod, "_query_live",
        AsyncMock(return_value=([_cs("g@corp.com", "high")], [], [], [], [])),
    )
    rc = await mod.main(None)
    assert rc == 0
    assert (tmp_path / "c.csv").exists()
    md = (tmp_path / "c.md").read_text(encoding="utf-8")
    # mdi and entra were not selected -> noted as skipped, run did not hard-fail
    assert "mdi: skipped (excluded via --platforms)" in md
    assert "entra: skipped (excluded via --platforms)" in md


async def test_query_live_cs_builds_falconclient_and_awaits_collect(mod, monkeypatch):
    # ADR R-17: drives run(ctx) on a recording AddonContext (was: _query_live + FalconClient.create)
    from shared.addons.context import AddonContext
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    fake = object()
    ctx = AddonContext(falcon=fake, cfg=None)
    rows = [_cs("g@corp.com", "high")]
    collect = AsyncMock(return_value=rows)
    monkeypatch.setattr(mod, "_load_module", lambda *a, **k: SimpleNamespace(collect=collect))
    out = await mod.run(ctx, {"cs"}, 24, "medium")
    assert collect.await_args.args[0] is ctx.falcon
    collect.assert_awaited_once_with(fake, "medium", 500)
    assert out[0] == rows
    assert out[4] == []


# ---------------------------------------------------------------------------
# GraphClient import requirement
# ---------------------------------------------------------------------------

def test_imports_graph_client(mod):
    """Verify that the script imports GraphClient from shared.platform."""
    source = (Path(__file__).resolve().parent.parent / "investigations" / "identity-risk-correlate.py").read_text()
    assert "from shared.platform.graph import GraphClient" in source or "from shared.platform import GraphClient" in source


# ---------------------------------------------------------------------------
# Characterization: CLI flags, CSV/MD bytes, exit codes, live-path client
# construction and credential gating. Passes on the pre-reshape code AND the reshaped code.
# ---------------------------------------------------------------------------

import re as _re

_LIVE_KEYS = (
    "FALCON_RO_CLIENT_ID", "FALCON_RO_CLIENT_SECRET", "FALCON_RW_CLIENT_ID",
    "FALCON_RW_CLIENT_SECRET", "FALCON_CLOUD", "DEFENDER_RO_CLIENT_ID",
    "DEFENDER_RO_CLIENT_SECRET", "DEFENDER_RW_CLIENT_ID", "DEFENDER_RW_CLIENT_SECRET",
    "DEFENDER_TENANT_ID", "AZURE_TENANT_ID", "HUNT_NO_VERIFY_SSL", "HUNT_PROXY",
)
_SKIP_CS = "cs: skipped (FALCON_RO creds absent)"
_SKIP_GRAPH = "mdi/entra: skipped (DEFENDER_RO creds absent)"


class _Closable:
    def __init__(self):
        self.closed = False

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        self.closed = True
        return False

    async def aclose(self):
        self.closed = True


def _clean_env(monkeypatch):
    for k in _LIVE_KEYS:
        monkeypatch.delenv(k, raising=False)


def _cs_env(monkeypatch):
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "secret")
    monkeypatch.setenv("FALCON_CLOUD", "us-1")


def _graph_env(monkeypatch):
    monkeypatch.setenv("DEFENDER_TENANT_ID", "t")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "s")


def _offline_msal(monkeypatch):
    from unittest.mock import MagicMock
    # msal does OIDC discovery in its constructor; keep the test offline
    monkeypatch.setattr("msal.ConfidentialClientApplication", lambda *a, **k: MagicMock(name="msal-app"))


def test_char_help_flags(mod, capsys):
    with pytest.raises(SystemExit) as e:
        mod._parse_args(["--help"])
    assert e.value.code == 0
    out = " ".join(capsys.readouterr().out.split())
    for frag in (
        "Correlate CS IDP + MDI + Entra identity risk by UPN.",
        "--hours HOURS", "Window for MDI + Entra (default 24)",
        "--min-severity {low,medium,high}", "--platforms PLATFORMS",
        "Comma subset of cs,mdi,entra (default all three)", "--output-csv PATH",
        "--output-md PATH", "--dry-run", "Validate selected planes' creds, make no API call",
    ):
        assert frag in out


@pytest.mark.parametrize("present", [False, True])
async def test_char_dry_run_notes_follow_the_id_variables(mod, monkeypatch, capsys, present):
    _clean_env(monkeypatch)
    if present:
        monkeypatch.setenv("FALCON_RO_CLIENT_ID", "f")
        monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "d")
    monkeypatch.setattr("sys.argv", ["identity-risk-correlate.py", "--dry-run"])
    assert await mod.main(None) == 0
    word = "present" if present else "ABSENT"
    assert capsys.readouterr().out == (
        f"[dry-run] planes=['cs', 'entra', 'mdi'] - cs: creds {word}; mdi/entra: creds {word}; no query made.\n"
    )


async def test_char_no_valid_planes_exit2(mod, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["identity-risk-correlate.py", "--platforms", "bogus"])
    assert await mod.main(None) == 2
    cap = capsys.readouterr()
    assert cap.out == "" and cap.err == "--platforms produced no valid planes. Valid: cs,mdi,entra\n"


async def test_char_main_passes_cli_values_and_writes_csv_md_bytes(mod, monkeypatch, tmp_path, capsys):
    from unittest.mock import AsyncMock
    q = AsyncMock(return_value=(
        [_cs("alice@corp.com", "high", 87, "2026-06-05T09:00:00Z")],
        [_mdi("alice@corp.com", "high", "DCSync", "2026-06-05T10:00:00Z")],
        [], [], ["cs: custom skip"],
    ))
    monkeypatch.setattr(mod, "_query_live", q)
    out_csv, out_md = tmp_path / "c.csv", tmp_path / "c.md"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", [
        "identity-risk-correlate.py", "--hours", "6", "--min-severity", "low", "--platforms", "cs,mdi",
        "--output-csv", str(out_csv), "--output-md", str(out_md),
    ])
    cfg = object()
    assert await mod.main(cfg) == 0
    q.assert_awaited_once_with(cfg, {"cs", "mdi"}, 6, "low")
    got = _re.sub(r"(?m)^\d{4}-\d{2}-\d{2}T[^,]*", "<TS>", out_csv.read_text(encoding="utf-8"))
    assert got.replace("\r\n", "\n") == (
        "timestamp_utc,status,detail,upn,cs_risk_level,cs_risk_score,mdi_alert_count,mdi_top_alert,"
        "entra_risk_level,entra_state,entra_detection_types,planes_flagging,composite_risk,last_seen\n"
        "<TS>,ok,,alice@corp.com,high,87.0,1,DCSync,,,,2,high,2026-06-05T10:00:00Z\n"
    )
    md = out_md.read_text(encoding="utf-8")
    assert "- cs: custom skip" in md and "- entra: skipped (excluded via --platforms)" in md
    assert capsys.readouterr().out == f"Correlated 1 identity(ies) -> {out_csv}  +  {out_md}\n"


async def test_char_live_no_credentials_skips_every_plane(mod, monkeypatch):
    from shared.config import load
    _clean_env(monkeypatch)
    out = await mod._query_live(load(), {"cs", "mdi", "entra"}, 24, "medium")
    assert out == ([], [], [], [], [_SKIP_CS, _SKIP_GRAPH])


async def test_char_live_rw_only_credentials_are_still_skipped(mod, monkeypatch):
    """The gate is the RO *_CLIENT_ID variable: RW-only credentials do not enable a plane."""
    from shared.config import load
    _clean_env(monkeypatch)
    for k, v in (("FALCON_RW_CLIENT_ID", "i"), ("FALCON_RW_CLIENT_SECRET", "s"), ("FALCON_CLOUD", "us-1"),
                 ("DEFENDER_RW_CLIENT_ID", "i"), ("DEFENDER_RW_CLIENT_SECRET", "s"), ("DEFENDER_TENANT_ID", "t")):
        monkeypatch.setenv(k, v)
    _offline_msal(monkeypatch)
    out = await mod._query_live(load(), {"cs", "mdi", "entra"}, 24, "medium")
    assert out == ([], [], [], [], [_SKIP_CS, _SKIP_GRAPH])


async def test_char_live_only_selected_planes_are_gated(mod, monkeypatch):
    from shared.config import load
    _clean_env(monkeypatch)
    assert await mod._query_live(load(), {"cs"}, 24, "medium") == ([], [], [], [], [_SKIP_CS])
    assert await mod._query_live(load(), {"entra"}, 24, "medium") == ([], [], [], [], [_SKIP_GRAPH])


async def test_char_live_cs_id_without_secret_exit_text_is_falcon_create_text(mod, monkeypatch):
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _clean_env(monkeypatch)
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
    with pytest.raises(SystemExit) as want:
        FalconClient.create("ro")
    with pytest.raises(SystemExit) as got:
        await mod._query_live(load(), {"cs"}, 24, "medium")
    assert got.value.code == want.value.code and "No complete credential pair" in str(got.value.code)


async def test_char_live_cs_missing_falcon_cloud_exit_text_is_falcon_create_text(mod, monkeypatch):
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _clean_env(monkeypatch)
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "secret")
    with pytest.raises(SystemExit) as want:
        FalconClient.create("ro")
    with pytest.raises(SystemExit) as got:
        await mod._query_live(load(), {"cs"}, 24, "medium")
    assert got.value.code == want.value.code and "FALCON_CLOUD" in str(got.value.code)


async def test_char_live_graph_id_without_secret_exit_text_is_from_env_text(mod, monkeypatch):
    from shared.config import load
    from shared.platform.graph import GraphClient
    _clean_env(monkeypatch)
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
    monkeypatch.setenv("DEFENDER_TENANT_ID", "t")
    cfg = load()
    with pytest.raises(SystemExit) as want:
        GraphClient.from_env(cfg)
    with pytest.raises(SystemExit) as got:
        await mod._query_live(cfg, {"mdi"}, 24, "medium")
    assert got.value.code == want.value.code and "No complete credential pair" in str(got.value.code)


async def test_char_live_graph_missing_tenant_exit_text_is_from_env_text(mod, monkeypatch):
    from shared.config import load
    from shared.platform.graph import GraphClient
    _clean_env(monkeypatch)
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "s")
    cfg = load()
    with pytest.raises(SystemExit) as want:
        GraphClient.from_env(cfg)
    with pytest.raises(SystemExit) as got:
        await mod._query_live(cfg, {"entra"}, 24, "medium")
    assert got.value.code == want.value.code


async def test_char_live_cs_failure_propagates(mod, monkeypatch):
    from shared.config import load
    from shared.platform.falcon import FalconClient
    from types import SimpleNamespace
    _clean_env(monkeypatch)
    _cs_env(monkeypatch)
    monkeypatch.setattr(FalconClient, "create", classmethod(lambda cls, tier: _Closable()))

    async def collect(*a):
        raise RuntimeError("cs boom")

    monkeypatch.setattr(mod, "_load_module", lambda *a, **k: SimpleNamespace(collect=collect))
    with pytest.raises(RuntimeError, match="cs boom"):
        await mod._query_live(load(), {"cs"}, 24, "medium")


async def test_char_live_graph_planes_use_the_graph_client(mod, monkeypatch):
    from unittest.mock import AsyncMock
    from types import SimpleNamespace
    from shared.config import load
    from shared.platform.graph import GraphClient
    _clean_env(monkeypatch)
    _graph_env(monkeypatch)
    _offline_msal(monkeypatch)
    mdi_rows = [_mdi("a@corp.com", "high", "DCSync")]
    collect = AsyncMock(return_value=mdi_rows)
    built = []

    def build_filter(hours, a, b):
        built.append((hours, a, b))
        return "FLT"

    monkeypatch.setattr(mod, "_load_module",
                        lambda *a, **k: SimpleNamespace(collect=collect, build_filter=build_filter))
    paths = []

    async def odata(graph_client, path):
        paths.append((type(graph_client), path))
        if path.endswith("riskyUsers"):
            return [{"userPrincipalName": "a@corp.com", "riskLevel": "high", "riskState": "atRisk"}]
        return [{"userPrincipalName": "a@corp.com", "riskEventType": "anomalousLogin"}]

    monkeypatch.setattr(mod, "_odata_values", odata)
    out = await mod._query_live(load(), {"mdi", "entra"}, 6, "high")
    assert built == [(6, None, None)]
    (graph_arg, flt), _ = collect.call_args
    assert isinstance(graph_arg, GraphClient) and flt == "FLT"
    assert paths == [(GraphClient, "/identityProtection/riskyUsers"),
                     (GraphClient, "/identityProtection/riskDetections")]
    assert out == ([], mdi_rows,
                   [{"upn": "a@corp.com", "risk_level": "high", "risk_state": "atRisk"}],
                   [{"upn": "a@corp.com", "risk_event_type": "anomalousLogin"}], [])


async def test_cli_falcon_client_is_the_ctx_client_with_ssl_verify_and_proxy(mod, monkeypatch):
    """One Falcon path: the CLI uses the same ctx-built Falcon client as the addon,
    so HUNT_NO_VERIFY_SSL and the proxy (cfg.proxy over HUNT_PROXY) reach the client that makes the calls."""
    from shared.config import load
    from shared.platform.falcon import FalconClient
    from types import SimpleNamespace
    _clean_env(monkeypatch)
    _cs_env(monkeypatch)
    monkeypatch.setenv("HUNT_NO_VERIFY_SSL", "1")
    monkeypatch.setenv("HUNT_PROXY", "http://p:3128")
    built = []
    used = []

    class _OA:
        def __init__(self, **kw):
            self.kw = kw
            built.append(dict(kw))

    async def _call_raw(self, service, method, *a, **kw):
        used.append(dict(self.auth.kw))
        return {}

    async def collect(falcon, *a):
        await falcon.call_raw("S", "m")
        return []

    monkeypatch.setattr("shared.platform.falcon.OAuth2", _OA)
    monkeypatch.setattr(FalconClient, "call_raw", _call_raw)
    monkeypatch.setattr(mod, "_load_module", lambda *a, **k: SimpleNamespace(collect=collect))
    cfg = load()
    cfg.proxy.https_proxy = "http://cfgp:8080"
    await mod._query_live(cfg, {"cs"}, 24, "medium")
    expected = {"client_id": "id", "client_secret": "secret", "base_url": "https://api.crowdstrike.com",
                "ssl_verify": False, "proxy": {"http": "http://cfgp:8080", "https": "http://cfgp:8080"}}
    assert len(built) == 1 and built[0] == expected      # one client: the ctx one, no throwaway
    assert used and all(u == expected for u in used)     # and it is the one that makes the calls


# ---------------------------------------------------------------------------
# run(ctx) contract and the _query_live context wrapper
# ---------------------------------------------------------------------------

class _NoClientCtx:
    """A ctx that fails the test if run() asks it for a client: run() tests the attributes."""

    def __init__(self, falcon=None, graph=None):
        self.falcon, self.graph = falcon, graph
        self.log = None

    def client(self, name, **kw):
        raise AssertionError(f"run() must not call ctx.client({name!r}); it skips a None plane")


async def test_run_skips_none_planes_without_asking_ctx_for_clients(mod):
    out = await mod.run(_NoClientCtx(), {"cs", "mdi", "entra"}, 24, "medium")
    assert out == ([], [], [], [], [_SKIP_CS, _SKIP_GRAPH])


async def test_run_skips_only_the_missing_plane(mod, monkeypatch):
    from unittest.mock import AsyncMock
    from types import SimpleNamespace
    collect = AsyncMock(return_value=[])
    monkeypatch.setattr(mod, "_load_module", lambda *a, **k: SimpleNamespace(collect=collect))
    falcon = object()
    out = await mod.run(_NoClientCtx(falcon=falcon), {"cs", "entra"}, 24, "high")
    collect.assert_awaited_once_with(falcon, "high", 500)
    assert out[4] == [_SKIP_GRAPH]
    graph = object()
    out = await mod.run(_NoClientCtx(graph=graph), {"cs", "entra"}, 24, "high")
    assert out[4] == [_SKIP_CS]


async def test_run_graph_planes_use_ctx_graph(mod, monkeypatch):
    from unittest.mock import AsyncMock
    from types import SimpleNamespace
    mdi_rows = [_mdi("a@corp.com", "high", "DCSync")]
    collect = AsyncMock(return_value=mdi_rows)
    monkeypatch.setattr(mod, "_load_module", lambda *a, **k: SimpleNamespace(
        collect=collect, build_filter=lambda h, a, b: ("FLT", h)))
    seen = []

    async def odata(graph_client, path):
        seen.append((graph_client, path))
        return [{"userPrincipalName": "a@corp.com", "riskLevel": "high", "riskState": "atRisk",
                 "riskEventType": "x"}]

    monkeypatch.setattr(mod, "_odata_values", odata)
    graph = object()
    out = await mod.run(_NoClientCtx(graph=graph), {"mdi", "entra"}, 7, "low")
    collect.assert_awaited_once_with(graph, ("FLT", 7))
    assert [p for _, p in seen] == ["/identityProtection/riskyUsers", "/identityProtection/riskDetections"]
    assert all(g is graph for g, _ in seen)
    assert out[1] == mdi_rows and out[2][0]["risk_state"] == "atRisk" and out[3][0]["risk_event_type"] == "x"


async def test_run_unselected_plane_is_not_queried(mod, monkeypatch):
    from unittest.mock import AsyncMock
    from types import SimpleNamespace
    collect = AsyncMock(return_value=[])
    monkeypatch.setattr(mod, "_load_module", lambda *a, **k: SimpleNamespace(collect=collect))
    out = await mod.run(_NoClientCtx(falcon=object(), graph=object()), {"cs"}, 24, "medium")
    assert collect.await_count == 1 and out[4] == []


async def test_run_cs_failure_propagates(mod, monkeypatch):
    from types import SimpleNamespace

    async def collect(*a):
        raise RuntimeError("cs boom")

    monkeypatch.setattr(mod, "_load_module", lambda *a, **k: SimpleNamespace(collect=collect))
    with pytest.raises(RuntimeError, match="cs boom"):
        await mod.run(_NoClientCtx(falcon=object()), {"cs"}, 24, "medium")


@pytest.mark.parametrize("boom", [False, True])
async def test_query_live_declares_platforms_closes_ctx_and_loads_no_secrets(mod, monkeypatch, caplog, boom):
    import logging
    from types import SimpleNamespace
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _clean_env(monkeypatch)
    _cs_env(monkeypatch)
    _graph_env(monkeypatch)
    _offline_msal(monkeypatch)
    monkeypatch.setattr(FalconClient, "from_credentials", classmethod(lambda cls, **kw: _Closable()))
    seen, closed = [], []

    class _Spy:
        @staticmethod
        async def from_env(cfg, **kw):
            from shared.addons.context import AddonContext
            seen.append(kw)
            ctx = await AddonContext.from_env(cfg, **kw)
            real = ctx.aclose

            async def aclose():
                closed.append(True)
                await real()

            ctx.aclose = aclose
            return ctx

    async def collect(*a):
        if boom:
            raise RuntimeError("cs boom")
        return []

    monkeypatch.setattr(mod, "AddonContext", _Spy)
    monkeypatch.setattr(mod, "_load_module", lambda *a, **k: SimpleNamespace(collect=collect))
    with caplog.at_level(logging.WARNING):
        if boom:
            with pytest.raises(RuntimeError, match="cs boom"):
                await mod._query_live(load(), {"cs"}, 24, "medium")
        else:
            await mod._query_live(load(), {"cs"}, 24, "medium")
    assert len(seen) == 1 and seen[0]["tier"] == "ro" and set(seen[0]["platforms"]) == {"falcon"}
    assert closed == [True]
    assert [r for r in caplog.records if "falling back" in r.getMessage()] == []


async def test_query_live_cs_collect_receives_the_ctx_falcon_client_never_create(mod, monkeypatch):
    from types import SimpleNamespace
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _clean_env(monkeypatch)
    _cs_env(monkeypatch)
    got = []
    made = _Closable()

    async def collect(falcon, *a):
        got.append(falcon)
        return []

    def forbidden(cls, tier):
        raise AssertionError("FalconClient.create must not be called by the CLI")

    monkeypatch.setattr(FalconClient, "create", classmethod(forbidden))
    monkeypatch.setattr(FalconClient, "from_credentials", classmethod(lambda cls, **kw: made))
    monkeypatch.setattr(mod, "_load_module", lambda *a, **k: SimpleNamespace(collect=collect))
    await mod._query_live(load(), {"cs"}, 24, "medium")
    assert got == [made]


@pytest.mark.parametrize("planes,want", [
    ({"cs", "mdi", "entra"}, ("graph", "falcon")),        # the default run == the contract-table cell
    ({"cs"}, ("falcon",)),
    ({"mdi"}, ("graph",)),
    ({"entra"}, ("graph",)),
    ({"mdi", "entra"}, ("graph",)),
    ({"cs", "entra"}, ("graph", "falcon")),
])
async def test_query_live_declares_platforms_derived_from_the_selected_planes(mod, monkeypatch, planes, want):
    """Spec 5.6.3: a run builds only the clients of the planes it queries.

    RO creds for both platforms are set regardless of which planes are under test — the code
    gates the ctx build by RO-id presence, so this contract now needs both
    ids present to isolate "platforms derived from planes" from "platforms derived from creds"
    (covered separately by test_query_live_ctx_build_gated_by_ro_id_presence below).
    """
    from types import SimpleNamespace
    from shared.config import load
    _clean_env(monkeypatch)
    _cs_env(monkeypatch)
    _graph_env(monkeypatch)
    _offline_msal(monkeypatch)
    seen = []

    class _Spy:
        @staticmethod
        async def from_env(cfg, **kw):
            from shared.addons.context import AddonContext
            seen.append(kw["platforms"])
            return await AddonContext.from_env(cfg, **kw)

    async def collect(*a):                 # the CrowdStrike plane's collector would POST to api.crowdstrike.com
        return []

    monkeypatch.setattr(mod, "AddonContext", _Spy)
    real_load = mod._load_module
    monkeypatch.setattr(mod, "_load_module", lambda rel, *a, **k: SimpleNamespace(collect=collect)
                        if "falcon-identity" in rel else real_load(rel, *a, **k))
    await mod._query_live(load(), planes, 24, "medium")
    assert tuple(seen[0]) == want


async def test_query_live_ctx_build_gated_by_ro_id_presence(mod, monkeypatch):
    """With FALCON_RO_CLIENT_ID absent but DEFENDER_RO present (RW-only
    Falcon creds), ``--platforms cs,mdi`` must never build a Falcon client at all — before the fix,
    AddonContext.from_env built it anyway (falling back to FALCON_RW), logging a misleading warning
    and leaking an unclosed client, and only _apply_cli_gates nulled it back out afterward."""
    from shared.config import load
    _clean_env(monkeypatch)
    # RW-only Falcon creds present (would trigger the old RW-fallback build), no RO Falcon id.
    monkeypatch.setenv("FALCON_RW_CLIENT_ID", "rw-id")
    monkeypatch.setenv("FALCON_RW_CLIENT_SECRET", "rw-secret")
    monkeypatch.setenv("FALCON_CLOUD", "us-1")
    _graph_env(monkeypatch)
    _offline_msal(monkeypatch)
    seen = []

    class _Spy:
        @staticmethod
        async def from_env(cfg, **kw):
            from shared.addons.context import AddonContext
            seen.append(kw["platforms"])
            return await AddonContext.from_env(cfg, **kw)

    monkeypatch.setattr(mod, "AddonContext", _Spy)
    await mod._query_live(load(), {"cs", "mdi"}, 24, "medium")
    assert "falcon" not in seen[0]
    assert "graph" in seen[0]


async def test_cs_only_run_survives_an_msal_authority_failure_like_base(mod, monkeypatch):
    """Reviewer's M1 proof: `--platforms cs` never builds the MSAL app, so an unreachable authority
    (constructor raising) cannot abort a CS-only run."""
    from types import SimpleNamespace
    from shared.config import load
    _clean_env(monkeypatch)
    _cs_env(monkeypatch)
    _graph_env(monkeypatch)

    def boom(*a, **k):
        raise ValueError("authority discovery failed")

    async def collect(*a):
        return []

    monkeypatch.setattr("msal.ConfidentialClientApplication", boom)
    monkeypatch.setattr(mod, "_load_module", lambda *a, **k: SimpleNamespace(collect=collect))
    out = await mod._query_live(load(), {"cs"}, 24, "medium")
    assert out[4] == []
    with pytest.raises(ValueError, match="authority discovery failed"):   # a graph plane does need it
        await mod._query_live(load(), {"mdi"}, 24, "medium")


async def test_cs_only_main_exits_0_when_msal_authority_fails(mod, monkeypatch, tmp_path):
    from types import SimpleNamespace
    from shared.config import load
    _clean_env(monkeypatch)
    _cs_env(monkeypatch)
    _graph_env(monkeypatch)

    async def collect(*a):
        return []

    monkeypatch.setattr("msal.ConfidentialClientApplication",
                        lambda *a, **k: (_ for _ in ()).throw(ValueError("authority discovery failed")))
    monkeypatch.setattr(mod, "_load_module", lambda *a, **k: SimpleNamespace(collect=collect))
    monkeypatch.setattr("sys.argv", ["identity-risk-correlate.py", "--platforms", "cs",
                                     "--output-csv", str(tmp_path / "c.csv"), "--output-md", str(tmp_path / "c.md")])
    assert await mod.main(load()) == 0
    assert (tmp_path / "c.csv").exists() and (tmp_path / "c.md").exists()
