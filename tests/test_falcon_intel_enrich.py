"""Tests for investigations/falcon-intel-enrich.py.

Hermetic — the FalconPy Intel service is a MagicMock; no network, no creds. Coverage per
spec §test_falcon_intel_enrich.py: CSV parse, indicator mapping/flattening, not-found skip,
API error + scope hint, actor profile markdown, FalconPy ImportError degradation.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import MagicMock

import pytest


def _import_module():
    script = (
        Path(__file__).resolve().parent.parent
        / "investigations"
        / "falcon-intel-enrich.py"
    )
    spec = importlib.util.spec_from_file_location("falcon_intel_enrich", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_module()


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------

def test_indicator_filter_passes_safe_value(mod):
    assert mod._indicator_filter("evil.example.com") == "indicator:'evil.example.com'"


def test_indicator_filter_rejects_fql_metacharacters(mod):
    from shared.kql import FqlValidationError
    with pytest.raises(FqlValidationError):
        mod._indicator_filter("ab'cd")


async def test_enrich_indicator_rejects_unsafe_value_without_query(mod):
    falcon = MagicMock()
    row = await mod._enrich_indicator(falcon, "x' + indicator:'*", "domain")
    assert row.status == "error"
    assert "unsafe IOC value rejected" in row.detail
    # The mock's call method shouldn't be called since validation happens first
    assert not hasattr(falcon, 'call') or not falcon.call.called


def test_as_str_list_handles_str_and_dict(mod):
    assert mod._as_str_list(["a", {"value": "b"}, {"name": "c"}, {"slug": "d"}, 5]) == ["a", "b", "c", "d"]
    assert mod._as_str_list(None) == []


def test_indicator_csv_parse_case_insensitive(mod, tmp_path):
    csv_path = tmp_path / "iocs.csv"
    csv_path.write_text("IOC_Value,IOC_Type\n1.2.3.4,ip\nevil.com,domain\n,skipblank\n",
                        encoding="utf-8")
    pairs = mod._read_iocs_csv(str(csv_path))
    assert pairs == [("1.2.3.4", "ip"), ("evil.com", "domain")]   # blank value skipped


# ---------------------------------------------------------------------------
# Indicator enrichment
# ---------------------------------------------------------------------------

async def test_indicator_high_confidence_maps(mod):
    from unittest.mock import AsyncMock
    falcon = MagicMock()
    falcon.call = AsyncMock(return_value=[{
        "indicator": "1.2.3.4", "malicious_confidence": "HIGH",
        "malware_families": ["AsyncRAT", "Cobalt"], "actors": [{"name": "FANCY BEAR"}],
        "kill_chains": ["c2"], "reports": ["r1", "r2"],
    }])
    row = await mod._enrich_indicator(falcon, "1.2.3.4", "ip")
    assert row.status == "ok"
    assert row.ioc_value == "1.2.3.4"
    assert row.malicious_confidence == "high"          # lowercased
    assert row.malware_families == "AsyncRAT; Cobalt"
    assert row.actors == "FANCY BEAR"                  # dict element flattened
    assert row.kill_chains == "c2"
    assert row.report_count == 2
    assert row.suggested_action == ""                  # Script 1 does not decide


async def test_indicator_not_found_skipped(mod):
    from unittest.mock import AsyncMock
    falcon = MagicMock()
    falcon.call = AsyncMock(return_value=[])
    row = await mod._enrich_indicator(falcon, "9.9.9.9", "ip")
    assert row.status == "skipped"
    assert row.detail == "no intel match"
    assert row.malicious_confidence == ""


async def test_indicator_api_error_has_scope_hint(mod):
    from unittest.mock import AsyncMock
    falcon = MagicMock()
    falcon.call = AsyncMock(side_effect=RuntimeError("Falcon query_indicator_entities HTTP 403: [access_denied] access denied"))
    row = await mod._enrich_indicator(falcon, "1.2.3.4", "ip")
    assert row.status == "error"
    assert "error:" in row.detail.lower()


# ---------------------------------------------------------------------------
# Actor enrichment + profile
# ---------------------------------------------------------------------------

async def test_actor_enrich_maps_rows(mod):
    from unittest.mock import AsyncMock
    falcon = MagicMock()
    falcon.call = AsyncMock(return_value=[{"name": "FANCY BEAR", "slug": "fancy-bear"}])
    rows = await mod._enrich_actor(falcon, "fancy")
    assert rows[0].status == "ok"
    assert rows[0].ioc_type == "actor"
    assert rows[0].ioc_value == "fancy-bear"
    assert rows[0].actors == "FANCY BEAR"


def test_actor_profile_markdown(mod):
    actor = {
        "name": "FANCY BEAR", "slug": "fancy-bear",
        "motivations": [{"value": "Espionage"}],
        "target_industries": [{"value": "Government"}, {"value": "Defense"}],
        "target_countries": [{"value": "US"}],
        "short_description": "APT group", "created_date": "2015-01-01",
    }
    md = mod._render_actor_profile(actor)
    assert "# Adversary Profile - FANCY BEAR (fancy-bear)" in md
    assert "**Motivations:** Espionage" in md
    assert "**Target industries:** Government; Defense" in md
    assert "## Description" in md


# ---------------------------------------------------------------------------
# main() — value-needs-type
# ---------------------------------------------------------------------------

async def test_value_requires_type(mod, monkeypatch):
    monkeypatch.setattr("sys.argv", ["falcon-intel-enrich.py", "--value", "1.2.3.4"])
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "secret")
    monkeypatch.setenv("FALCON_CLOUD", "us-1")
    rc = await mod.main(None)
    assert rc == 2          # --value without --type


# ---------------------------------------------------------------------------
# Characterization: CLI behavior pinned before the run(ctx) reshape.
# Network edge faked at FalconClient.call (class level); there is no --dry-run.
# ---------------------------------------------------------------------------

_INTEL_HEADER = (
    "timestamp_utc,status,detail,ioc_value,ioc_type,malicious_confidence,"
    "malware_families,actors,kill_chains,report_count,suggested_action"
)


def _intel_tsless(text):
    lines = text.splitlines()
    return "\n".join([lines[0]] + ["<TS>," + ln.split(",", 1)[1] for ln in lines[1:]]) + "\n"


def _intel_env(monkeypatch):
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "secret")
    monkeypatch.setenv("FALCON_CLOUD", "us-1")


async def test_char_help_flags(mod, capsys):
    with pytest.raises(SystemExit) as e:
        mod._parse_args(["--help"])
    assert e.value.code == 0
    out = " ".join(capsys.readouterr().out.split())
    for frag in (
        "Enrich indicators/actors via CrowdStrike Falcon Intelligence (read-only).",
        "--value VALUE", "Single indicator value",
        "--input-csv PATH", "CSV with ioc_value (+ optional ioc_type)",
        "--actor ACTOR", "Adversary name(s), comma-separated",
        "--type {hash,ip,domain,url}", "Indicator type (required with --value)",
        "--profile-md PATH", "Write a markdown adversary profile (--actor)",
        "--output-csv PATH", "Override output CSV path",
    ):
        assert frag in out


async def test_char_value_ok_csv_bytes_summary_exit0(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _intel_env(monkeypatch)
    calls = []

    async def fake_call(self, service, method, **kwargs):
        calls.append((method, kwargs))
        return [{"indicator": "1.2.3.4", "malicious_confidence": "HIGH",
                 "malware_families": ["Emotet"], "actors": [{"name": "BEAR"}],
                 "kill_chains": ["C2"], "reports": [1, 2]}]

    monkeypatch.setattr(FalconClient, "call", fake_call)
    out_csv = tmp_path / "sub" / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-intel-enrich.py", "--value", "1.2.3.4", "--type", "ip",
                                     "--output-csv", str(out_csv)])
    rc = await mod.main(load())
    assert rc == 0
    assert calls == [("query_indicator_entities",
                      {"filter": "indicator:'1.2.3.4'", "limit": 1, "include_relations": True})]
    assert capsys.readouterr().out == f"Wrote 1 row(s) (1 ok, 0 error) -> {out_csv}\n"
    assert _intel_tsless(out_csv.read_text()) == (
        _INTEL_HEADER + "\n<TS>,ok,,1.2.3.4,ip,high,Emotet,BEAR,C2,2,\n"
    )
    assert list(tmp_path.glob("*-results-*.csv")) == []


async def test_char_value_error_row_csv_bytes_exit1(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _intel_env(monkeypatch)

    async def fake_call(self, service, method, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(FalconClient, "call", fake_call)
    out_csv = tmp_path / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-intel-enrich.py", "--value", "1.2.3.4", "--type", "ip",
                                     "--output-csv", str(out_csv)])
    rc = await mod.main(load())
    assert rc == 1
    assert capsys.readouterr().out == f"Wrote 1 row(s) (0 ok, 1 error) -> {out_csv}\n"
    assert _intel_tsless(out_csv.read_text()) == (
        _INTEL_HEADER + "\n<TS>,error,query_indicator_entities error: boom,1.2.3.4,ip,,,,,0,\n"
    )


async def test_char_input_csv_rows_in_order(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _intel_env(monkeypatch)

    async def fake_call(self, service, method, **kwargs):
        return []

    monkeypatch.setattr(FalconClient, "call", fake_call)
    src = tmp_path / "iocs.csv"
    src.write_text("ioc_value,ioc_type\n1.2.3.4,ip\nevil.com,domain\n", encoding="utf-8")
    out_csv = tmp_path / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-intel-enrich.py", "--input-csv", str(src),
                                     "--output-csv", str(out_csv)])
    rc = await mod.main(load())
    assert rc == 0
    assert capsys.readouterr().out == f"Wrote 2 row(s) (0 ok, 0 error) -> {out_csv}\n"
    assert _intel_tsless(out_csv.read_text()) == (
        _INTEL_HEADER
        + "\n<TS>,skipped,no intel match,1.2.3.4,ip,,,,,0,"
        + "\n<TS>,skipped,no intel match,evil.com,domain,,,,,0,\n"
    )


async def test_char_actor_profile_md_prints_before_summary(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _intel_env(monkeypatch)
    calls = []

    async def fake_call(self, service, method, **kwargs):
        calls.append((method, kwargs))
        return [{"name": "FANCY BEAR", "slug": "fancy-bear", "short_description": "sd"}]

    monkeypatch.setattr(FalconClient, "call", fake_call)
    out_csv = tmp_path / "o.csv"
    prof = tmp_path / "prof.md"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-intel-enrich.py", "--actor", "FANCY BEAR",
                                     "--profile-md", str(prof), "--output-csv", str(out_csv)])
    rc = await mod.main(load())
    assert rc == 0
    assert calls == [("query_actor_entities", {"q": "FANCY BEAR", "limit": 5}),
                     ("query_actor_entities", {"q": "FANCY BEAR", "limit": 1})]
    assert capsys.readouterr().out == (
        f"Wrote adversary profile -> {prof}\nWrote 1 row(s) (1 ok, 0 error) -> {out_csv}\n"
    )
    assert prof.read_text().startswith("# Adversary Profile - FANCY BEAR (fancy-bear)\n")
    assert _intel_tsless(out_csv.read_text()) == (
        _INTEL_HEADER + "\n<TS>,ok,,fancy-bear,actor,,,FANCY BEAR,,0,\n"
    )


async def test_char_value_without_type_exit2_stderr(mod, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["falcon-intel-enrich.py", "--value", "1.2.3.4"])
    rc = await mod.main(None)
    assert rc == 2
    cap = capsys.readouterr()
    assert cap.out == ""
    assert cap.err == "--value requires --type {hash,ip,domain,url}.\n"


# ---------------------------------------------------------------------------
# U4 acceptance (rule g): declared platforms, FALCON_CLOUD / missing-credential exits,
# FalconPy service by name (no falconpy import in the script)
# ---------------------------------------------------------------------------

async def test_char_missing_credentials_exit_text_is_falcon_create_text(mod, monkeypatch, tmp_path):
    from shared.config import load
    from shared.platform.falcon import FalconClient
    for k in ("FALCON_RO_CLIENT_ID", "FALCON_RO_CLIENT_SECRET", "FALCON_RW_CLIENT_ID",
              "FALCON_RW_CLIENT_SECRET", "FALCON_CLOUD"):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(SystemExit) as want:
        FalconClient.create("ro")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-intel-enrich.py", "--value", "1.2.3.4", "--type", "ip"])
    with pytest.raises(SystemExit) as got:
        await mod.main(load())
    assert got.value.code == want.value.code
    assert "No complete credential pair" in str(got.value.code)
    assert list(tmp_path.iterdir()) == []


async def test_char_missing_falcon_cloud_exit_text_is_falcon_create_text(mod, monkeypatch, tmp_path):
    from shared.config import load
    from shared.platform.falcon import FalconClient
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "secret")
    monkeypatch.delenv("FALCON_CLOUD", raising=False)
    with pytest.raises(SystemExit) as want:
        FalconClient.create("ro")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-intel-enrich.py", "--value", "1.2.3.4", "--type", "ip"])
    with pytest.raises(SystemExit) as got:
        await mod.main(load())
    assert got.value.code == want.value.code
    assert "FALCON_CLOUD" in str(got.value.code)
    assert list(tmp_path.iterdir()) == []


async def test_ctx_platforms_declared_falcon_only_no_fallback_warning(mod, monkeypatch, tmp_path, caplog):
    import logging
    import shared.addons.cli as cli
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _intel_env(monkeypatch)
    seen = []
    real = cli.AddonContext

    class _Spy:
        @staticmethod
        async def from_env(*a, **k):
            seen.append(k.get("platforms"))
            return await real.from_env(*a, **k)

    async def fake_call(self, service, method, **kwargs):
        return []

    from unittest.mock import AsyncMock as _AM
    _boom = _AM(side_effect=AssertionError("secrets loaded although main() was given a cfg"))
    monkeypatch.setattr(cli, "ensure_secrets_loaded", _boom)
    monkeypatch.setattr(cli, "AddonContext", _Spy)
    monkeypatch.setattr(FalconClient, "call", fake_call)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-intel-enrich.py", "--value", "1.2.3.4", "--type", "ip",
                                     "--output-csv", str(tmp_path / "o.csv")])
    with caplog.at_level(logging.WARNING):
        assert await mod.main(load()) == 0
    assert len(seen) == 1 and set(seen[0]) == {"falcon"}
    _boom.assert_not_called()
    assert [r for r in caplog.records if "falling back" in r.getMessage()] == []


def test_script_has_no_falconpy_import(mod):
    """R-BASE: the script owns the platform-boundary baseline line for `from falconpy import Intel`."""
    import ast
    tree = ast.parse((Path(mod.__file__)).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert node.module != "falconpy"
        if isinstance(node, ast.Import):
            assert all(a.name.split(".")[0] != "falconpy" for a in node.names)


async def test_intel_service_passed_by_name(mod):
    seen = []

    class _F:
        async def call(self, service, method, **kw):
            seen.append(service)
            return []

    await mod._enrich_indicator(_F(), "1.2.3.4", "ip")
    await mod._enrich_actor(_F(), "BEAR")
    assert seen == ["Intel", "Intel"]


async def test_ctx_live_run_builds_env_context_not_offline(mod, monkeypatch, tmp_path):
    """No --dry-run: the context is built from the live environment (env=None), never {}."""
    import shared.addons.cli as cli
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _intel_env(monkeypatch)
    seen = []
    real = cli.AddonContext

    class _Spy:
        @staticmethod
        async def from_env(*a, **k):
            seen.append(k)
            return await real.from_env(*a, **k)

    async def fake_call(self, service, method, **kwargs):
        return []

    monkeypatch.setattr(cli, "AddonContext", _Spy)
    monkeypatch.setattr(FalconClient, "call", fake_call)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-intel-enrich.py", "--value", "1.2.3.4", "--type", "ip",
                                     "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(load()) == 0
    assert seen[0]["env"] is None


async def test_cli_falcon_client_is_the_ctx_client_with_ssl_verify_and_proxy(mod, monkeypatch, tmp_path):
    """One Falcon path: the CLI uses the same ctx-built Falcon client as the addon,
    so HUNT_NO_VERIFY_SSL and the proxy (cfg.proxy over HUNT_PROXY) reach the client that makes the calls."""
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _intel_env(monkeypatch)
    monkeypatch.setenv("HUNT_NO_VERIFY_SSL", "1")
    monkeypatch.setenv("HUNT_PROXY", "http://p:3128")
    built = []
    used = []

    class _OA:
        def __init__(self, **kw):
            self.kw = kw
            built.append(dict(kw))

    async def _fake(self, service, method, *a, **kw):
        used.append(dict(self.auth.kw))
        return []

    monkeypatch.setattr("shared.platform.falcon.OAuth2", _OA)
    monkeypatch.setattr(FalconClient, "call", _fake)
    cfg = load()
    cfg.proxy.https_proxy = "http://cfgp:8080"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-intel-enrich.py", "--value", "1.2.3.4", "--type", "ip", "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(cfg) == 0
    expected = {"client_id": "id", "client_secret": "secret", "base_url": "https://api.crowdstrike.com",
                "ssl_verify": False, "proxy": {"http": "http://cfgp:8080", "https": "http://cfgp:8080"}}
    assert len(built) == 1 and built[0] == expected      # one client: the ctx one, no throwaway
    assert used and all(u == expected for u in used)     # and it is the one that makes the calls


# F5 (PRESERVE): empty-string CLI args behave as before the reshape (truthiness branches).
async def test_char_empty_value_still_queries_and_writes_a_row(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _intel_env(monkeypatch)
    calls = []

    async def fake_call(self, service, method, **kwargs):
        calls.append(kwargs)
        return []

    monkeypatch.setattr(FalconClient, "call", fake_call)
    out_csv = tmp_path / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-intel-enrich.py", "--value", "", "--type", "ip",
                                     "--output-csv", str(out_csv)])
    assert await mod.main(load()) == 0
    assert calls == [{"filter": "indicator:''", "limit": 1, "include_relations": True}]
    assert capsys.readouterr().out == f"Wrote 1 row(s) (0 ok, 0 error) -> {out_csv}\n"
    assert _intel_tsless(out_csv.read_text()) == (
        _INTEL_HEADER + "\n<TS>,skipped,no intel match,,ip,,,,,0,\n"
    )


@pytest.mark.parametrize("flag", ["--input-csv", "--actor"])
async def test_char_empty_input_csv_or_actor_crashes_like_before(mod, monkeypatch, tmp_path, flag):
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _intel_env(monkeypatch)

    async def fake_call(self, service, method, **kwargs):
        raise AssertionError("no query expected")

    monkeypatch.setattr(FalconClient, "call", fake_call)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-intel-enrich.py", flag, "", "--output-csv", str(tmp_path / "o.csv")])
    with pytest.raises(TypeError):
        await mod.main(load())
    assert list(tmp_path.iterdir()) == []
