"""Tests for investigations/vuln-report.py.

Hermetic — offline mode reads fixture CSVs from tmp_path; live mode is only exercised by
its dry-run guard (no network). Coverage per spec §test_vuln_report.py.
"""
from __future__ import annotations

import csv
import os
import importlib.util
from pathlib import Path

import pytest


def _import_module():
    script = (
        Path(__file__).resolve().parent.parent / "investigations" / "vuln-report.py"
    )
    spec = importlib.util.spec_from_file_location("vuln_report", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_module()


def _write_csv(path: Path, rows: list[dict]):
    cols = ["timestamp_utc", "status", "detail", "hostname", "platform", "cve_id",
            "severity", "cvss", "product", "device_id", "exposure_score"]
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "") for c in cols})


def _spot(host, cve, sev, cvss):
    # Mirrors what _load_findings produces (all canonical finding keys present).
    return {"hostname": host, "platform": "crowdstrike", "cve_id": cve, "severity": sev,
            "cvss": cvss, "product": "", "device_id": "", "exposure_score": ""}


def _mdvm(host, cve, sev, cvss, exposure="33.5"):
    return {"hostname": host, "platform": "defender", "cve_id": cve, "severity": sev,
            "cvss": cvss, "product": "", "device_id": "", "exposure_score": exposure}


# ---------------------------------------------------------------------------
# Offline reading + correlation
# ---------------------------------------------------------------------------

def test_offline_reads_both_csvs(mod, tmp_path):
    sp = tmp_path / "spot.csv"
    mv = tmp_path / "mdvm.csv"
    _write_csv(sp, [_spot("web01", "CVE-1", "high", "8.1")])
    _write_csv(mv, [_mdvm("web01", "CVE-2", "critical", "9.8")])
    spotlight = mod._load_findings(str(sp), "crowdstrike")
    mdvm = mod._load_findings(str(mv), "defender")
    assert len(spotlight) == 1 and len(mdvm) == 1
    assert spotlight[0]["platform"] == "crowdstrike"
    assert mdvm[0]["platform"] == "defender"


def test_correlation_by_normalized_host(mod):
    # Defender FQDN correlates with CrowdStrike short name -> cs+def.
    spotlight = [_spot("web01", "CVE-1", "high", "8.1")]
    mdvm = [dict(_mdvm("WEB01.corp.local", "CVE-2", "critical", "9.8"))]
    # _load_findings normalizes; simulate post-load normalization here:
    mdvm[0]["hostname"] = mod.norm_host(mdvm[0]["hostname"])
    findings = spotlight + mdvm
    hp = mod._host_platform_map(findings)
    assert mod._platforms_label(hp["web01"]) == "cs+def"


def test_single_platform_host_marked(mod):
    findings = [_spot("cs-only", "CVE-1", "high", "8.1")]
    hp = mod._host_platform_map(findings)
    rows = mod._build_union_rows(findings, hp)
    assert rows[0]["status"] == "skipped"
    assert rows[0]["detail"] == "single-platform: cs"
    assert rows[0]["platforms"] == "cs"


def test_both_platform_host_is_ok(mod):
    findings = [_spot("web01", "CVE-1", "high", "8.1"),
                _mdvm("web01", "CVE-2", "critical", "9.8")]
    hp = mod._host_platform_map(findings)
    rows = mod._build_union_rows(findings, hp)
    assert all(r["status"] == "ok" and r["platforms"] == "cs+def" for r in rows)


# ---------------------------------------------------------------------------
# Ranking + aggregation
# ---------------------------------------------------------------------------

def test_host_ranking_order(mod):
    findings = [
        _spot("low", "CVE-1", "high", "7.0"),
        _spot("high1", "CVE-2", "critical", "9.0"),
        _spot("high1", "CVE-3", "critical", "8.0"),
        _spot("mid", "CVE-4", "critical", "9.9"),
    ]
    hp = mod._host_platform_map(findings)
    ranked = mod._rank_hosts(findings, hp, top=10)
    # high1 has 2 critical -> first; mid has 1 critical -> second; low has 0 critical -> last
    assert [h["hostname"] for h in ranked] == ["high1", "mid", "low"]
    assert ranked[0]["critical"] == 2
    assert ranked[0]["top_cve"] == "CVE-2"   # max cvss (9.0) among high1's CVEs


def test_top_cve_aggregation(mod):
    findings = [
        _spot("h1", "CVE-WIDE", "high", "8.0"),
        _spot("h2", "CVE-WIDE", "high", "8.0"),
        _mdvm("h3", "CVE-WIDE", "high", "8.0"),
        _spot("h1", "CVE-NARROW", "critical", "9.5"),
    ]
    cves = mod._top_cves(findings, top=10)
    assert cves[0]["cve_id"] == "CVE-WIDE"
    assert cves[0]["hosts"] == 3
    assert cves[0]["platforms"] == "cs+def"


# ---------------------------------------------------------------------------
# Markdown rendering
# ---------------------------------------------------------------------------

def test_markdown_sections_present(mod):
    spotlight = [_spot("web01", "CVE-1", "high", "8.1"), _spot("cs-only", "CVE-9", "low", "3")]
    mdvm = [_mdvm("web01", "CVE-2", "critical", "9.8", exposure="42.0")]
    union, md = mod._report(spotlight, mdvm, "all", 25)
    assert "# Vulnerability Report" in md
    assert "Org exposure score (Defender):** 42.0" in md
    assert "## Top exposed hosts" in md
    assert "## Top CVEs across fleet" in md
    assert "## Single-platform hosts" in md
    assert "CrowdStrike-only: 1 hosts" in md   # cs-only host


def test_severity_filter_high_crit(mod):
    findings_low = [_spot("h1", "CVE-L", "low", "2.0")]
    findings_high = [_spot("h1", "CVE-H", "high", "8.0")]
    union, _ = mod._report(findings_low + findings_high, [], "high-crit", 25)
    cves = {r["cve_id"] for r in union}
    assert cves == {"CVE-H"}   # low filtered out


def test_empty_columnless_csv_tolerated(mod, tmp_path):
    # Empty exporter output: only canonical columns, no VulnResultRow cols -> zero findings.
    empty = tmp_path / "empty.csv"
    empty.write_text("timestamp_utc,status,detail\n2026-06-05T00:00:00+00:00,ok,\n",
                     encoding="utf-8")
    assert mod._load_findings(str(empty), "defender") == []


# ---------------------------------------------------------------------------
# Live mode dry-run guard
# ---------------------------------------------------------------------------

async def test_dry_run_live_mode_no_query(mod, monkeypatch):
    from unittest.mock import AsyncMock
    monkeypatch.setattr("sys.argv", ["vuln-report.py", "--query", "--dry-run"])
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "f")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "d")
    query = AsyncMock()
    monkeypatch.setattr(mod, "_query_live", query)
    rc = await mod.main(None)
    assert rc == 0
    query.assert_not_awaited()


async def test_offline_main_end_to_end(mod, tmp_path, monkeypatch):
    sp = tmp_path / "spot.csv"
    mv = tmp_path / "mdvm.csv"
    _write_csv(sp, [_spot("web01", "CVE-1", "high", "8.1")])
    _write_csv(mv, [_mdvm("web01", "CVE-2", "critical", "9.8")])
    out_csv = tmp_path / "report.csv"
    out_md = tmp_path / "report.md"
    monkeypatch.setattr("sys.argv", [
        "vuln-report.py", "--spotlight-csv", str(sp), "--mdvm-csv", str(mv),
        "--output-csv", str(out_csv), "--output-md", str(out_md),
    ])
    rc = await mod.main(None)
    assert rc == 0
    assert out_csv.exists() and out_md.exists()
    assert "# Vulnerability Report" in out_md.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Characterization: CLI flags, CSV/MD bytes, exit codes, live-path client
# construction. Written to pass on the pre-reshape code AND the reshaped code.
# ---------------------------------------------------------------------------

import re as _re

_LIVE_KEYS = (
    "FALCON_RO_CLIENT_ID", "FALCON_RO_CLIENT_SECRET", "FALCON_RW_CLIENT_ID",
    "FALCON_RW_CLIENT_SECRET", "FALCON_CLOUD", "DEFENDER_RO_CLIENT_ID",
    "DEFENDER_RO_CLIENT_SECRET", "DEFENDER_RW_CLIENT_ID", "DEFENDER_RW_CLIENT_SECRET",
    "DEFENDER_TENANT_ID", "AZURE_TENANT_ID", "DEFENDER_VULN_SCOPE", "DEFENDER_BASE_URL",
    "HUNT_NO_VERIFY_SSL", "HUNT_PROXY",
)


class _Closable:
    """A client fake usable as `async with X as y` (old shape) and as a bare client (new)."""

    def __init__(self):
        self.closed = False

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        self.closed = True
        return False

    async def aclose(self):
        self.closed = True


def _clean_live_env(monkeypatch):
    for k in _LIVE_KEYS:
        monkeypatch.delenv(k, raising=False)


def _live_env(monkeypatch, *, defender=True):
    from unittest.mock import MagicMock
    _clean_live_env(monkeypatch)
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "secret")
    monkeypatch.setenv("FALCON_CLOUD", "us-1")
    if defender:
        monkeypatch.setenv("DEFENDER_TENANT_ID", "t")
        monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
        monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "s")
    # msal does OIDC discovery in its constructor; keep the test offline
    monkeypatch.setattr("msal.ConfidentialClientApplication", lambda *a, **k: MagicMock(name="msal-app"))


def _fake_exporters(monkeypatch, vr, *, spot=None, mdvm=None):
    """Replace the two exporters' collect functions (build_fql/resolve_vuln_scope stay real)."""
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


def test_char_help_flags(mod, capsys):
    with pytest.raises(SystemExit) as e:
        mod._parse_args(["--help"])
    assert e.value.code == 0
    out = " ".join(capsys.readouterr().out.split())
    for frag in (
        "Correlate CrowdStrike Spotlight + Defender MDVM findings by hostname.",
        "--spotlight-csv PATH", "--mdvm-csv PATH", "--query", "--severity {all,high-crit}",
        "--top TOP", "Host/CVE table length (default 25)", "--output-md PATH",
        "--output-csv PATH", "--dry-run", "LIVE mode only: validate creds/scope, make no query",
    ):
        assert frag in out


async def test_char_offline_csv_bytes_summary_exit0(mod, tmp_path, monkeypatch, capsys):
    sp, mv = tmp_path / "spot.csv", tmp_path / "mdvm.csv"
    _write_csv(sp, [_spot("web01", "CVE-1", "high", "8.1"), _spot("solo", "CVE-3", "critical", "9.0")])
    _write_csv(mv, [_mdvm("web01", "CVE-2", "critical", "9.8")])
    out_csv, out_md = tmp_path / "r.csv", tmp_path / "r.md"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", [
        "vuln-report.py", "--spotlight-csv", str(sp), "--mdvm-csv", str(mv),
        "--severity", "high-crit", "--top", "5",
        "--output-csv", str(out_csv), "--output-md", str(out_md),
    ])
    assert await mod.main(None) == 0
    got = _re.sub(r"\d{4}-\d{2}-\d{2}T[^,]*", "<TS>", out_csv.read_text(encoding="utf-8"))
    assert got.replace("\r\n", "\n") == (
        "timestamp_utc,status,detail,hostname,platform,cve_id,severity,cvss,product,device_id,"
        "exposure_score,platforms\n"
        "<TS>,ok,,web01,crowdstrike,CVE-1,high,8.1,,,,cs+def\n"
        "<TS>,skipped,single-platform: cs,solo,crowdstrike,CVE-3,critical,9.0,,,,cs\n"
        "<TS>,ok,,web01,defender,CVE-2,critical,9.8,,,33.5,cs+def\n"
    )
    md = out_md.read_text(encoding="utf-8")
    assert "**Org exposure score (Defender):** 33.5" in md and "CrowdStrike-only: 1 hosts" in md
    assert capsys.readouterr().out == f"Correlated 3 finding(s) -> {out_csv}  +  {out_md}\n"


async def test_char_offline_requires_both_csvs_exit2(mod, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["vuln-report.py", "--spotlight-csv", "only.csv"])
    assert await mod.main(None) == 2
    cap = capsys.readouterr()
    assert cap.out == ""
    assert cap.err == "OFFLINE mode requires --spotlight-csv and --mdvm-csv (or use --query).\n"


async def test_char_live_args_reach_query_live_and_output(mod, tmp_path, monkeypatch, capsys):
    from unittest.mock import AsyncMock
    spotlight = [_spot("web01", "CVE-1", "high", "8.1")]
    mdvm = [_mdvm("web01", "CVE-2", "critical", "9.8")]
    q = AsyncMock(return_value=(spotlight, mdvm))
    monkeypatch.setattr(mod, "_query_live", q)
    out_csv, out_md = tmp_path / "l.csv", tmp_path / "l.md"
    monkeypatch.setattr("sys.argv", ["vuln-report.py", "--query", "--severity", "high-crit",
                                     "--output-csv", str(out_csv), "--output-md", str(out_md)])
    sentinel_cfg = object()
    assert await mod.main(sentinel_cfg) == 0
    q.assert_awaited_once_with(sentinel_cfg, "high-crit")
    assert out_csv.exists() and out_md.exists()
    assert capsys.readouterr().out == f"Correlated 2 finding(s) -> {out_csv}  +  {out_md}\n"


async def test_char_dry_run_missing_credentials_text(mod, monkeypatch, capsys):
    _clean_live_env(monkeypatch)
    monkeypatch.setattr("sys.argv", ["vuln-report.py", "--query", "--dry-run"])
    with pytest.raises(SystemExit) as e:
        await mod.main(None)
    assert "FALCON_RO_CLIENT_ID" in str(e.value.code)


async def test_char_live_missing_falcon_credentials_exit_text_is_falcon_create_text(mod, monkeypatch):
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _clean_live_env(monkeypatch)
    with pytest.raises(SystemExit) as want:
        FalconClient.create("ro")
    with pytest.raises(SystemExit) as got:
        await mod._query_live(load(), "all")
    assert got.value.code == want.value.code
    assert "No complete credential pair" in str(got.value.code)


async def test_char_live_missing_falcon_cloud_exit_text_is_falcon_create_text(mod, monkeypatch):
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _clean_live_env(monkeypatch)
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "secret")
    with pytest.raises(SystemExit) as want:
        FalconClient.create("ro")
    with pytest.raises(SystemExit) as got:
        await mod._query_live(load(), "all")
    assert got.value.code == want.value.code
    assert "FALCON_CLOUD" in str(got.value.code)


async def test_char_live_missing_defender_credentials_exit_text_is_from_env_text(mod, monkeypatch):
    from shared.config import load
    from shared.platform.defender import DefenderClient
    _live_env(monkeypatch, defender=False)
    cfg = load()
    with pytest.raises(SystemExit) as want:
        DefenderClient.from_env(cfg)
    spot_calls = []

    async def spot(falcon, *a):
        spot_calls.append(a)
        return []

    _fake_exporters(monkeypatch, mod, spot=spot)
    monkeypatch.setattr("shared.platform.falcon.FalconClient.create",
                        classmethod(lambda cls, tier: _Closable()))
    with pytest.raises(SystemExit) as got:
        await mod._query_live(cfg, "all")
    assert got.value.code == want.value.code
    assert "No complete credential pair" in str(got.value.code)
    assert len(spot_calls) == 1          # Spotlight is queried BEFORE the Defender credentials are checked


async def test_cli_falcon_client_is_the_ctx_client_with_ssl_verify_and_proxy(mod, monkeypatch):
    """One Falcon path: the CLI uses the same ctx-built Falcon client as the addon,
    so HUNT_NO_VERIFY_SSL and the proxy (cfg.proxy over HUNT_PROXY) reach the client that makes the calls."""
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _live_env(monkeypatch)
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

    async def spot(falcon, *a):
        await falcon.call_raw("S", "m")
        return []

    monkeypatch.setattr("shared.platform.falcon.OAuth2", _OA)
    monkeypatch.setattr(FalconClient, "call_raw", _call_raw)
    _fake_exporters(monkeypatch, mod, spot=spot)
    cfg = load()
    cfg.proxy.https_proxy = "http://cfgp:8080"
    await mod._query_live(cfg, "all")
    expected = {"client_id": "id", "client_secret": "secret", "base_url": "https://api.crowdstrike.com",
                "ssl_verify": False, "proxy": {"http": "http://cfgp:8080", "https": "http://cfgp:8080"}}
    assert len(built) == 1 and built[0] == expected      # one client: the ctx one, no throwaway
    assert used and all(u == expected for u in used)     # and it is the one that makes the calls


@pytest.mark.parametrize("scope_env,base_env", [(None, None), ("https://vs.test/.default", "https://base.test")])
async def test_char_live_mdvm_client_scope_and_base(mod, monkeypatch, scope_env, base_env):
    """The MDVM client carries the securitycenter audience (or DEFENDER_VULN_SCOPE) and honours
    DEFENDER_BASE_URL (the old DefenderClient.from_env did)."""
    from shared.config import load
    from shared.platform.defender import DefenderClient
    _live_env(monkeypatch)
    if scope_env:
        monkeypatch.setenv("DEFENDER_VULN_SCOPE", scope_env)
    if base_env:
        monkeypatch.setenv("DEFENDER_BASE_URL", base_env)
    monkeypatch.setattr("shared.platform.falcon.FalconClient.create",
                        classmethod(lambda cls, tier: _Closable()))
    seen = {}

    async def mdvm(client, *a):
        seen["client"] = client
        return []

    _fake_exporters(monkeypatch, mod, mdvm=mdvm)
    await mod._query_live(load(), "all")
    c = seen["client"]
    assert isinstance(c, DefenderClient)
    assert c._scope == (scope_env or "https://api.securitycenter.microsoft.com/.default")
    assert c._base == (base_env or DefenderClient._base)
    assert os.environ.get("DEFENDER_VULN_SCOPE") == scope_env  # no process-wide side effect left behind
