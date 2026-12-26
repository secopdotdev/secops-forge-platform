"""Tests for kpi-reporting/falcon-spotlight-export.py.

Hermetic — the FalconPy SpotlightVulnerabilities service is a MagicMock; no network and
no credentials are touched. Coverage targets:
  - FQL construction (default / high-crit / since-days / raw override)
  - pagination follows the meta.pagination.after token until total is collected
  - hydrate IDs are chunked at <=400
  - entity -> VulnResultRow mapping (severity lowercased, host normalized, facets defensive)
  - dry-run makes no API call and emits one dry-run row
  - a non-200 query response records an error row (no raise)
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from shared.platform.falcon import FalconClient


def _import_module():
    """Import the hyphenated script under test via spec_from_file_location."""
    script = (
        Path(__file__).resolve().parent.parent
        / "kpi-reporting"
        / "falcon-spotlight-export.py"
    )
    spec = importlib.util.spec_from_file_location("falcon_spotlight_export", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_module()


# ---------------------------------------------------------------------------
# FQL construction
# ---------------------------------------------------------------------------

def test_build_fql_default(mod):
    assert mod.build_fql("all", None, None) == "status:!'closed'"


def test_build_fql_high_crit(mod):
    assert mod.build_fql("high-crit", None, None) == (
        "status:!'closed'+cve.severity:['HIGH','CRITICAL']"
    )


def test_build_fql_since_days(mod):
    fql = mod.build_fql("all", 7, None)
    assert fql.startswith("status:!'closed'+created_timestamp:>'")
    # timezone-aware UTC ISO with trailing Z
    assert fql.rstrip("'").endswith("Z")


def test_build_fql_raw_override_replaces(mod):
    raw = "status:'open'+cve.id:'CVE-2024-1234'"
    assert mod.build_fql("high-crit", 30, raw) == raw


# ---------------------------------------------------------------------------
# Entity -> row mapping
# ---------------------------------------------------------------------------

def test_map_entity_to_row(mod):
    entity = {
        "host_info": {"hostname": "WEB01.corp.local"},
        "cve": {"id": "CVE-2024-1234", "severity": "HIGH", "base_score": "8.1"},
        "apps": [{"product_name_version": "OpenSSL 1.1"}],
        "aid": "abc123",
    }
    row = mod._map_entity(entity)
    assert row.platform == "crowdstrike"
    assert row.hostname == "web01"          # FQDN -> short, lowercased
    assert row.cve_id == "CVE-2024-1234"
    assert row.severity == "high"           # lowercased
    assert row.cvss == "8.1"
    assert row.product == "OpenSSL 1.1"
    assert row.device_id == "abc123"
    assert row.exposure_score == ""
    assert row.status == "ok"


def test_map_entity_missing_facets_yields_blanks(mod):
    # ASSUMPTION A2 defensiveness: absent facets must not raise.
    row = mod._map_entity({})
    assert row.hostname == ""
    assert row.cve_id == ""
    assert row.severity == ""
    assert row.cvss == ""
    assert row.product == ""
    assert row.status == "ok"


def test_norm_host_short_and_lower(mod):
    assert mod.norm_host("HOST-A.domain.tld") == "host-a"
    assert mod.norm_host("  Web02  ") == "web02"


# ---------------------------------------------------------------------------
# Collection / pagination
# ---------------------------------------------------------------------------

def _query_page(ids, total, after):
    return {
        "status_code": 200,
        "body": {"resources": ids, "meta": {"pagination": {"total": total, "after": after}}},
    }


def _hydrate(entities):
    return {"status_code": 200, "body": {"resources": entities}}


async def test_pagination_follows_after_token(mod):
    from unittest.mock import AsyncMock, MagicMock

    client = FalconClient(MagicMock())
    client.call_raw = AsyncMock(side_effect=[
        _query_page(["id1", "id2"], total=3, after="TOK")["body"],
        _hydrate([{"cve": {"id": "CVE-1"}}, {"cve": {"id": "CVE-2"}}])["body"],
        _query_page(["id3"], total=3, after=None)["body"],
        _hydrate([{"cve": {"id": "CVE-3"}}])["body"],
    ])
    rows = await mod.collect_rows(client, "status:!'closed'", limit=400, dry_run=False)
    assert [r.cve_id for r in rows] == ["CVE-1", "CVE-2", "CVE-3"]
    assert client.call_raw.call_count == 4


async def test_get_vulnerabilities_chunks_at_400(mod):
    from unittest.mock import AsyncMock, MagicMock

    ids = [f"id{i}" for i in range(450)]
    client = FalconClient(MagicMock())
    client.call_raw = AsyncMock(side_effect=[
        _query_page(ids, total=450, after=None)["body"],
        _hydrate([])["body"],
        _hydrate([])["body"],
    ])
    await mod.collect_rows(client, "status:!'closed'", limit=400, dry_run=False)
    # 1 query call + 2 get_vulnerabilities calls (400 + 50)
    assert client.call_raw.call_count == 3


async def test_dry_run_makes_no_api_call(mod):
    from unittest.mock import MagicMock

    client = MagicMock()
    rows = await mod.collect_rows(client, "status:!'closed'", limit=400, dry_run=True)
    assert len(rows) == 1
    assert rows[0].status == "dry-run"
    assert rows[0].detail == "status:!'closed'"
    assert rows[0].platform == "crowdstrike"
    client.call_raw.assert_not_called()


async def test_api_error_records_error_row(mod):
    from unittest.mock import AsyncMock, MagicMock

    client = FalconClient(MagicMock())
    client.call_raw = AsyncMock(side_effect=RuntimeError("Falcon query_vulnerabilities HTTP 403: [403] access denied: spotlight-vulnerabilities:read"))
    rows = await mod.collect_rows(client, "status:!'closed'", limit=400, dry_run=False)
    assert len(rows) == 1
    assert rows[0].status == "error"
    assert "access denied" in rows[0].detail


async def test_empty_result_set_terminates(mod):
    from unittest.mock import AsyncMock, MagicMock

    client = FalconClient(MagicMock())
    client.call_raw = AsyncMock(return_value=_query_page([], total=0, after=None)["body"])
    rows = await mod.collect_rows(client, "status:!'closed'", limit=400, dry_run=False)
    assert rows == []
    assert client.call_raw.call_count == 1


# ---------------------------------------------------------------------------
# main() exit code (Requirement #7: error rows -> non-zero exit; success -> 0)
# ---------------------------------------------------------------------------

async def test_main_returns_nonzero_when_any_error_row(mod, monkeypatch, tmp_path):
    from unittest.mock import AsyncMock, MagicMock, patch
    from shared.result import VulnResultRow

    monkeypatch.setattr("sys.argv", ["falcon-spotlight-export.py"])
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "secret")
    monkeypatch.setenv("FALCON_CLOUD", "us-1")
    monkeypatch.setattr(
        mod, "collect_rows",
        AsyncMock(return_value=[VulnResultRow.error(detail="boom", platform="crowdstrike")]),
    )
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "out.csv")

    rc = await mod.main(None)
    assert rc == 1


async def test_main_returns_zero_on_success(mod, monkeypatch, tmp_path):
    from unittest.mock import AsyncMock
    from shared.result import VulnResultRow

    monkeypatch.setattr("sys.argv", ["falcon-spotlight-export.py"])
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "secret")
    monkeypatch.setenv("FALCON_CLOUD", "us-1")
    monkeypatch.setattr(
        mod, "collect_rows",
        AsyncMock(return_value=[VulnResultRow.ok(platform="crowdstrike", cve_id="CVE-1")]),
    )
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "out.csv")

    rc = await mod.main(None)
    assert rc == 0


async def test_main_dry_run_makes_no_falcon_client(mod, monkeypatch, tmp_path):
    # Requirement #6 at the main() level: --dry-run must not construct the client.
    from unittest.mock import MagicMock, patch

    monkeypatch.setattr("sys.argv", ["falcon-spotlight-export.py", "--dry-run"])
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "out.csv")

    with patch("shared.platform.falcon.FalconClient.create") as mock_create:
        rc = await mod.main(None)
        assert rc == 0          # dry-run row is status "dry-run", not "error"
        mock_create.assert_not_called()


# ---------------------------------------------------------------------------
# FalconClient migration
# ---------------------------------------------------------------------------

def test_falcon_client_can_import_spotlight_vulnerabilities():
    """Regression guard: FalconClient must export SpotlightVulnerabilities
    for falcon-spotlight-export.py migration."""
    from shared.platform.falcon import SpotlightVulnerabilities

    assert SpotlightVulnerabilities is not None


# ---------------------------------------------------------------------------
# Cursor-loop pins (closures over pages(): after kwarg and exit conditions)
# ---------------------------------------------------------------------------

def _scripted_client(side_effect):
    from unittest.mock import AsyncMock, MagicMock

    client = FalconClient(MagicMock())
    client.call_raw = AsyncMock(side_effect=side_effect)
    return client


def _hydrate_ids(ids):
    return _hydrate([{"cve": {"id": "C" + i}} for i in ids])["body"]


async def test_collect_rows_query_kwargs_follow_cursor(mod):
    """Query calls send after=None first, then the previous page's after token."""
    client = _scripted_client([
        _query_page(["1", "2"], 3, "TOK")["body"], _hydrate_ids(["1", "2"]),
        _query_page(["3"], 3, None)["body"], _hydrate_ids(["3"]),
    ])
    await mod.collect_rows(client, "fql", limit=50, dry_run=False)
    kwargs = [c.kwargs for c in client.call_raw.call_args_list]
    assert kwargs[0] == {"filter": "fql", "limit": 50, "after": None}
    assert kwargs[2] == {"filter": "fql", "limit": 50, "after": "TOK"}


async def test_collect_rows_stops_once_total_reached(mod):
    """collected >= total ends the loop even if a cursor is still returned."""
    client = _scripted_client([
        _query_page(["1", "2"], 2, "TOK")["body"], _hydrate_ids(["1", "2"]),
        _query_page(["9"], 2, None)["body"], _hydrate_ids(["9"]),
    ])
    rows = await mod.collect_rows(client, "fql", limit=50, dry_run=False)
    assert client.call_raw.call_count == 2
    assert len(rows) == 2


async def test_collect_rows_stops_on_empty_ids(mod):
    """A page with no ids ends pagination even with a cursor and total unreached."""
    client = _scripted_client([_query_page([], 5, "TOK")["body"], _query_page(["1"], 5, None)["body"]])
    await mod.collect_rows(client, "fql", limit=50, dry_run=False)
    assert client.call_raw.call_count == 1


async def test_collect_rows_stops_without_cursor(mod):
    """A missing after token ends pagination even when total is unreached."""
    client = _scripted_client([
        _query_page(["1"], 9, None)["body"], _hydrate_ids(["1"]),
        _query_page(["2"], 9, "x")["body"],
    ])
    await mod.collect_rows(client, "fql", limit=50, dry_run=False)
    assert client.call_raw.call_count == 2


async def test_collect_rows_error_on_second_page_keeps_earlier_rows(mod):
    """An API error on page 2 appends one error row after page-1 rows and stops."""
    client = _scripted_client([
        _query_page(["1"], 5, "A")["body"], _hydrate_ids(["1"]), RuntimeError("E2"),
    ])
    rows = await mod.collect_rows(client, "fql", limit=50, dry_run=False)
    assert [r.status for r in rows] == ["ok", "error"]
    assert rows[1].detail == "E2"


async def test_collect_rows_collected_counts_ids_not_pages(mod):
    """collected sums ids across pages, so total=3 is met after one 3-id page."""
    client = _scripted_client([
        _query_page(["1", "2", "3"], 3, "A")["body"], _hydrate_ids(["1", "2", "3"]),
        _query_page(["4"], 3, None)["body"], _hydrate_ids(["4"]),
    ])
    await mod.collect_rows(client, "fql", limit=50, dry_run=False)
    assert client.call_raw.call_count == 2


async def test_collect_rows_repeated_cursor_yields_error_row(mod):
    """A repeated after token surfaces as a trailing error row mentioning the repeat."""
    client = _scripted_client([
        _query_page(["1"], 9, "A")["body"], _hydrate_ids(["1"]),
        _query_page(["2"], 9, "A")["body"], _hydrate_ids(["2"]),
        _query_page(["3"], 9, "B")["body"],
    ])
    rows = await mod.collect_rows(client, "fql", limit=50, dry_run=False)
    assert rows[-1].status == "error"
    assert "repeats" in rows[-1].detail


# ---------------------------------------------------------------------------
# Characterization: CLI behavior pinned before the run(ctx) reshape.
# Network edge faked at FalconClient.call_raw (class level) so the same tests hold
# before and after main() moves behind shared.addons.cli.execute.
# ---------------------------------------------------------------------------

_SPOT_HEADER = (
    "timestamp_utc,status,detail,hostname,platform,cve_id,severity,cvss,"
    "product,device_id,exposure_score"
)


def _spot_tsless(text):
    """Replace the timestamp_utc value (first column) of every data row by <TS>."""
    lines = text.splitlines()
    return "\n".join([lines[0]] + ["<TS>," + ln.split(",", 1)[1] for ln in lines[1:]]) + "\n"


def _spot_env(monkeypatch):
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "secret")
    monkeypatch.setenv("FALCON_CLOUD", "us-1")


async def test_char_help_flags(mod, capsys):
    with pytest.raises(SystemExit) as e:
        mod._parse_args(["--help"])
    assert e.value.code == 0
    out = " ".join(capsys.readouterr().out.split())
    for frag in (
        "Export CrowdStrike Spotlight vulnerabilities to CSV (read-only).",
        "--severity {all,high-crit}", "all (default) or high-crit (HIGH/CRITICAL only)",
        "--since-days N", "Only findings created in the last N days",
        "--filter FQL", "Raw FQL override",
        "--limit LIMIT", "Page size (default 400, max 400)",
        "--output-csv PATH", "Override output CSV path",
        "--dry-run", "Build FQL + auth, print the planned query, make NO API call",
    ):
        assert frag in out


async def test_char_dry_run_header_output_csv_summary_exit0(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    out_csv = tmp_path / "sub" / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-spotlight-export.py", "--dry-run", "--output-csv", str(out_csv)])
    rc = await mod.main(load())
    assert rc == 0
    assert capsys.readouterr().out == f"Wrote 1 row(s) (0 ok, 0 error) -> {out_csv}\n"
    assert _spot_tsless(out_csv.read_text()) == (
        _SPOT_HEADER + "\n<TS>,dry-run,status:!'closed',,crowdstrike,,,,,,\n"
    )
    assert list(tmp_path.glob("*-results-*.csv")) == []  # moved, not copied


async def test_char_live_ok_csv_bytes_summary_exit0(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _spot_env(monkeypatch)

    async def fake_call_raw(self, service_class, method, **kwargs):
        if method == "query_vulnerabilities":
            return {"resources": ["v1"], "meta": {"pagination": {"total": 1, "after": None}}}
        return {"resources": [{
            "host_info": {"hostname": "WS-1.corp"},
            "cve": {"id": "CVE-2026-0001", "severity": "CRITICAL", "base_score": 9.8},
            "apps": [{"product_name_version": "OpenSSL 3.0"}],
            "aid": "device-a",
        }]}

    monkeypatch.setattr(FalconClient, "call_raw", fake_call_raw)
    out_csv = tmp_path / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-spotlight-export.py", "--output-csv", str(out_csv)])
    rc = await mod.main(load())
    assert rc == 0
    assert capsys.readouterr().out == f"Wrote 1 row(s) (1 ok, 0 error) -> {out_csv}\n"
    assert _spot_tsless(out_csv.read_text()) == (
        _SPOT_HEADER + "\n<TS>,ok,,ws-1,crowdstrike,CVE-2026-0001,critical,9.8,OpenSSL 3.0,device-a,\n"
    )


async def test_char_live_error_row_csv_bytes_exit1(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _spot_env(monkeypatch)

    async def fake_call_raw(self, service_class, method, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(FalconClient, "call_raw", fake_call_raw)
    out_csv = tmp_path / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-spotlight-export.py", "--output-csv", str(out_csv)])
    rc = await mod.main(load())
    assert rc == 1
    assert capsys.readouterr().out == f"Wrote 1 row(s) (0 ok, 1 error) -> {out_csv}\n"
    assert _spot_tsless(out_csv.read_text()) == (
        _SPOT_HEADER + "\n<TS>,error,boom,,crowdstrike,,,,,,\n"
    )


# ---------------------------------------------------------------------------
# U4 acceptance (rule g): declared platforms, FALCON_CLOUD / missing-credential exits
# ---------------------------------------------------------------------------

async def test_char_missing_credentials_exit_text_is_falcon_create_text(mod, monkeypatch, tmp_path):
    from shared.config import load
    for k in ("FALCON_RO_CLIENT_ID", "FALCON_RO_CLIENT_SECRET", "FALCON_RW_CLIENT_ID",
              "FALCON_RW_CLIENT_SECRET", "FALCON_CLOUD"):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(SystemExit) as want:
        FalconClient.create("ro")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-spotlight-export.py"])
    with pytest.raises(SystemExit) as got:
        await mod.main(load())
    assert got.value.code == want.value.code
    assert "No complete credential pair" in str(got.value.code)


async def test_char_missing_falcon_cloud_exit_text_is_falcon_create_text(mod, monkeypatch, tmp_path):
    from shared.config import load
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "secret")
    monkeypatch.delenv("FALCON_CLOUD", raising=False)
    with pytest.raises(SystemExit) as want:
        FalconClient.create("ro")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-spotlight-export.py"])
    with pytest.raises(SystemExit) as got:
        await mod.main(load())
    assert got.value.code == want.value.code
    assert "FALCON_CLOUD" in str(got.value.code)
    assert list(tmp_path.iterdir()) == []  # exits before any output is written


async def test_ctx_platforms_declared_falcon_only_no_fallback_warning(mod, monkeypatch, tmp_path, caplog):
    import logging
    import shared.addons.cli as cli
    from shared.config import load
    _spot_env(monkeypatch)
    seen = []
    real = cli.AddonContext

    class _Spy:
        @staticmethod
        async def from_env(*a, **k):
            seen.append(k.get("platforms"))
            return await real.from_env(*a, **k)

    async def fake_call_raw(self, service_class, method, **kwargs):
        return {"resources": [], "meta": {"pagination": {"total": 0, "after": None}}}

    from unittest.mock import AsyncMock as _AM
    _boom = _AM(side_effect=AssertionError("secrets loaded although main() was given a cfg"))
    monkeypatch.setattr(cli, "ensure_secrets_loaded", _boom)
    monkeypatch.setattr(cli, "AddonContext", _Spy)
    monkeypatch.setattr(FalconClient, "call_raw", fake_call_raw)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-spotlight-export.py", "--output-csv", str(tmp_path / "o.csv")])
    with caplog.at_level(logging.WARNING):
        assert await mod.main(load()) == 0
    assert len(seen) == 1 and set(seen[0]) == {"falcon"}
    _boom.assert_not_called()
    assert [r for r in caplog.records if "falling back" in r.getMessage()] == []


async def test_char_cli_params_reach_collect_rows(mod, monkeypatch, tmp_path):
    from unittest.mock import AsyncMock
    from shared.config import load
    _spot_env(monkeypatch)
    cr = AsyncMock(return_value=[])
    monkeypatch.setattr(mod, "collect_rows", cr)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-spotlight-export.py", "--severity", "high-crit",
                                     "--since-days", "7", "--limit", "50",
                                     "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(load()) == 0
    (client, fql, limit, dry), _ = cr.call_args
    assert isinstance(client, FalconClient)
    assert "cve.severity:['HIGH','CRITICAL']" in fql and "created_timestamp:>'" in fql
    assert (limit, dry) == (50, False)
    monkeypatch.setattr("sys.argv", ["falcon-spotlight-export.py", "--filter", "RAW",
                                     "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(load()) == 0
    assert cr.call_args[0][1] == "RAW" and cr.call_args[0][2] == 400


async def test_ctx_dry_run_builds_offline_context_without_loading_secrets(mod, monkeypatch, tmp_path):
    import shared.addons.cli as cli
    from unittest.mock import AsyncMock
    from shared.config import load
    seen = []
    real = cli.AddonContext

    class _Spy:
        @staticmethod
        async def from_env(*a, **k):
            seen.append(k)
            return await real.from_env(*a, **k)

    boom = AsyncMock(side_effect=AssertionError("secrets loaded on a dry run"))
    monkeypatch.setattr(cli, "AddonContext", _Spy)
    monkeypatch.setattr(cli, "ensure_secrets_loaded", boom)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-spotlight-export.py", "--dry-run", "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(load()) == 0
    assert seen[0]["env"] == {} and set(seen[0]["platforms"]) == {"falcon"}
    boom.assert_not_called()


async def test_cli_falcon_client_is_the_ctx_client_with_ssl_verify_and_proxy(mod, monkeypatch, tmp_path):
    """One Falcon path: the CLI uses the same ctx-built Falcon client as the addon,
    so HUNT_NO_VERIFY_SSL and the proxy (cfg.proxy over HUNT_PROXY) reach the client that makes the calls."""
    from shared.config import load
    _spot_env(monkeypatch)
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
        return {"resources": [], "meta": {"pagination": {"total": 0, "after": None}}}

    monkeypatch.setattr("shared.platform.falcon.OAuth2", _OA)
    monkeypatch.setattr(FalconClient, "call_raw", _fake)
    cfg = load()
    cfg.proxy.https_proxy = "http://cfgp:8080"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-spotlight-export.py", "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(cfg) == 0
    expected = {"client_id": "id", "client_secret": "secret", "base_url": "https://api.crowdstrike.com",
                "ssl_verify": False, "proxy": {"http": "http://cfgp:8080", "https": "http://cfgp:8080"}}
    assert len(built) == 1 and built[0] == expected      # one client: the ctx one, no throwaway
    assert used and all(u == expected for u in used)     # and it is the one that makes the calls
