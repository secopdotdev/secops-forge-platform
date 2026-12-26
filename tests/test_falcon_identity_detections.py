"""Tests for investigations/falcon-identity-detections.py.

Hermetic — the FalconPy IdentityProtection service is a MagicMock; no network, no creds.
Coverage: entity->row mapping (UPN derivation, severity normalization, risk_score),
the GraphQL errors[] schema-mismatch guard (error row + non-zero exit), pagination,
dry-run-no-call, and the min-severity client-side filter.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from shared.platform.falcon import FalconClient


def _import_module():
    script = (
        Path(__file__).resolve().parent.parent
        / "investigations"
        / "falcon-identity-detections.py"
    )
    spec = importlib.util.spec_from_file_location("falcon_identity_detections", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_module()


def _page(nodes, has_next=False, cursor=None):
    return {
        "status_code": 200,
        "body": {"data": {"entities": {
            "nodes": nodes,
            "pageInfo": {"hasNextPage": has_next, "endCursor": cursor},
        }}},
    }


# ---------------------------------------------------------------------------
# Mapping
# ---------------------------------------------------------------------------

def test_map_entity_email_upn_and_severity(mod):
    entity = {
        "entityId": "e1",
        "emailAddresses": ["Alice@corp.com"],
        "riskScore": 87.0,
        "riskScoreSeverity": "HIGH",
        "riskFactors": [{"type": "STALE_ACCOUNT"}, {"type": "PRIV_ESCALATION"}],
    }
    row = mod._map_entity(entity)
    assert row.upn == "alice@corp.com"          # lowercased email
    assert row.source_platform == "crowdstrike-idp"
    assert row.risk_level == "high"             # severity lowercased
    assert row.risk_score == 87.0
    assert row.detection_type == "STALE_ACCOUNT;PRIV_ESCALATION"
    assert row.entity_id == "e1"
    assert row.status == "ok"


def test_map_entity_sam_domain_upn_fallback(mod):
    entity = {
        "entityId": "e2",
        "accounts": [{"samAccountName": "Bob", "domain": "CORP"}],
        "riskScore": 55.0,
    }
    row = mod._map_entity(entity)
    assert row.upn == "bob@corp"                # sam@domain lowercased
    assert row.risk_level == "medium"           # bucketized from 55 (no severity field)
    assert row.detection_type == "identity-risk"  # no risk factors


def test_map_entity_missing_fields_degrade(mod):
    row = mod._map_entity({})
    assert row.upn == ""
    assert row.risk_score is None
    assert row.risk_level == ""
    assert row.status == "ok"


def test_bucketize(mod):
    assert mod._bucketize(90.0) == "high"
    assert mod._bucketize(50.0) == "medium"
    assert mod._bucketize(10.0) == "low"
    assert mod._bucketize(None) == ""


# ---------------------------------------------------------------------------
# Schema-mismatch guard
# ---------------------------------------------------------------------------

async def test_graphql_errors_records_error_row_and_stops(mod):
    from unittest.mock import AsyncMock
    falcon = FalconClient(MagicMock())
    falcon.call_raw = AsyncMock(side_effect=RuntimeError("IDP GraphQL error: [invalid] Cannot query field 'riskScore' on type 'Entity'"))
    rows = await mod.collect(falcon, "low", 500)
    assert len(rows) == 1
    assert rows[0].status == "error"
    assert "IDP GraphQL error" in rows[0].detail


async def test_non_200_records_error_row(mod):
    from unittest.mock import AsyncMock
    falcon = FalconClient(MagicMock())
    falcon.call_raw = AsyncMock(side_effect=RuntimeError("Falcon graphql HTTP 403: [permission_denied] Unauthorized"))
    rows = await mod.collect(falcon, "low", 500)
    assert rows[0].status == "error"
    assert "error:" in rows[0].detail.lower()


# ---------------------------------------------------------------------------
# Pagination + filtering
# ---------------------------------------------------------------------------

async def test_pagination_two_pages(mod):
    from unittest.mock import AsyncMock
    falcon = FalconClient(MagicMock())
    async def side_effect_fn(*args, **kwargs):
        if falcon.call_raw.call_count == 1:
            return {"data": {"entities": {
                "nodes": [{"entityId": "e1", "riskScore": 90}],
                "pageInfo": {"hasNextPage": True, "endCursor": "CUR"},
            }}}
        else:
            return {"data": {"entities": {
                "nodes": [{"entityId": "e2", "riskScore": 80}],
                "pageInfo": {"hasNextPage": False, "endCursor": None},
            }}}
    falcon.call_raw = AsyncMock(side_effect=side_effect_fn)
    rows = await mod.collect(falcon, "low", 500)
    assert [r.entity_id for r in rows] == ["e1", "e2"]
    assert falcon.call_raw.call_count == 2
    # second call used the cursor from page one
    assert falcon.call_raw.call_args_list[1].kwargs["variables"]["after"] == "CUR"


async def test_min_severity_filters_low(mod):
    from unittest.mock import AsyncMock
    falcon = FalconClient(MagicMock())
    falcon.call_raw = AsyncMock(return_value={"data": {"entities": {
        "nodes": [
            {"entityId": "hi", "riskScore": 90},   # high
            {"entityId": "lo", "riskScore": 10},   # low -> filtered when min=medium
        ],
        "pageInfo": {"hasNextPage": False, "endCursor": None},
    }}})
    rows = await mod.collect(falcon, "medium", 500)
    assert [r.entity_id for r in rows] == ["hi"]


# ---------------------------------------------------------------------------
# main() — dry-run + exit codes
# ---------------------------------------------------------------------------

async def test_dry_run_makes_no_api_call(mod, monkeypatch, tmp_path):
    monkeypatch.setattr("sys.argv", ["falcon-identity-detections.py", "--dry-run"])
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "x.csv")
    rc = await mod.main(None)
    assert rc == 0


async def test_main_returns_nonzero_on_error_row(mod, monkeypatch, tmp_path):
    monkeypatch.setattr("sys.argv", ["falcon-identity-detections.py"])
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "secret")
    monkeypatch.setenv("FALCON_CLOUD", "us-1")
    async def mock_collect(*args, **kwargs):
        return [mod.IdentityResultRow.error(detail="boom", source_platform="crowdstrike-idp")]
    monkeypatch.setattr(mod, "collect", mock_collect)
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "x.csv")
    rc = await mod.main(None)
    assert rc == 1


# ---------------------------------------------------------------------------
# Cursor-loop pins (closures over pages(): first/after variables and exits)
# ---------------------------------------------------------------------------

def _gql_body(n, has_next=False, cursor=None, start=0):
    return {"data": {"entities": {
        "nodes": [{"entityId": f"e{start + i}", "riskScore": 90} for i in range(n)],
        "pageInfo": {"hasNextPage": has_next, "endCursor": cursor},
    }}}


def _scripted_falcon(side_effect):
    from unittest.mock import AsyncMock
    falcon = FalconClient(MagicMock())
    falcon.call_raw = AsyncMock(side_effect=side_effect)
    return falcon


async def test_collect_first_shrinks_to_remaining_entities(mod):
    """`first` is min(100, max_entities) on call 1, then max_entities - collected."""
    falcon = _scripted_falcon([
        _gql_body(7, True, "c1"), _gql_body(7, True, "c2", 7), _gql_body(7, True, "c3", 14),
    ])
    rows = await mod.collect(falcon, "low", 10)
    variables = [c.kwargs["variables"] for c in falcon.call_raw.call_args_list]
    assert variables == [{"after": None, "first": 10}, {"after": "c1", "first": 3}]
    assert len(rows) == 14


async def test_collect_nonpositive_max_entities_makes_no_call(mod):
    """max_entities <= 0 returns no rows and never calls the API."""
    falcon = _scripted_falcon([])
    assert await mod.collect(falcon, "low", 0) == []
    assert await mod.collect(falcon, "low", -3) == []
    falcon.call_raw.assert_not_called()


async def test_collect_first_is_capped_at_page_size(mod):
    """A large max_entities still requests at most 100 nodes per page."""
    falcon = _scripted_falcon([_gql_body(2)])
    await mod.collect(falcon, "low", 1000)
    assert falcon.call_raw.call_args.kwargs["variables"] == {"after": None, "first": 100}


async def test_collect_stops_without_has_next_page_despite_cursor(mod):
    """hasNextPage false ends pagination even when an endCursor is present."""
    falcon = _scripted_falcon([_gql_body(2, False, "c1"), _gql_body(1)])
    await mod.collect(falcon, "low", 50)
    assert falcon.call_raw.call_count == 1


async def test_collect_stops_when_max_entities_reached(mod):
    """Reaching max_entities stops even though hasNextPage is true."""
    falcon = _scripted_falcon([_gql_body(5, True, "c1"), _gql_body(5, True, "c2")])
    rows = await mod.collect(falcon, "low", 5)
    assert falcon.call_raw.call_count == 1
    assert len(rows) == 5


async def test_collect_stops_on_empty_nodes(mod):
    """An empty nodes page stops pagination even with hasNextPage true."""
    falcon = _scripted_falcon([_gql_body(0, True, "c1"), _gql_body(1)])
    await mod.collect(falcon, "low", 5)
    assert falcon.call_raw.call_count == 1


async def test_collect_graphql_errors_on_second_page_keeps_earlier_rows(mod):
    """errors[] on page 2 appends one schema-mismatch row after page-1 rows and stops."""
    bad = _gql_body(0)
    bad["errors"] = [{"message": "bad"}]
    falcon = _scripted_falcon([_gql_body(2, True, "c1"), bad, _gql_body(1)])
    rows = await mod.collect(falcon, "low", 50)
    assert falcon.call_raw.call_count == 2
    assert len(rows) == 3
    assert rows[-1].status == "error"
    assert "schema field mismatch" in rows[-1].detail


async def test_collect_runtime_error_on_second_page_keeps_earlier_rows(mod):
    """A RuntimeError on page 2 appends one 'IDP GraphQL error' row after page-1 rows."""
    falcon = _scripted_falcon([_gql_body(2, True, "c1"), RuntimeError("boom")])
    rows = await mod.collect(falcon, "low", 50)
    assert len(rows) == 3
    assert rows[-1].detail.startswith("IDP GraphQL error: boom")


# ---------------------------------------------------------------------------
# Characterization: CLI behavior pinned before the run(ctx) reshape.
# Network edge faked at FalconClient.call_raw (class level).
# ---------------------------------------------------------------------------

_IDET_HEADER = (
    "timestamp_utc,status,detail,upn,source_platform,risk_level,risk_score,"
    "detection_type,last_seen,entity_id"
)


def _idet_tsless(text):
    import re
    return re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?\+00:00", "<TS>", text)


def _idet_env(monkeypatch):
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "secret")
    monkeypatch.setenv("FALCON_CLOUD", "us-1")


async def test_char_help_flags(mod, capsys):
    with pytest.raises(SystemExit) as e:
        mod._parse_args(["--help"])
    assert e.value.code == 0
    out = " ".join(capsys.readouterr().out.split())
    for frag in (
        "Export CrowdStrike Identity Protection risk (GraphQL) to CSV (read-only).",
        "--min-severity {low,medium,high}", "Client-side filter on normalized risk_level (default medium)",
        "--max-entities MAX_ENTITIES", "Pagination cap (default 500)",
        "--output-csv PATH", "Override output CSV path",
        "--dry-run", "Build query + auth, make NO API call",
    ):
        assert frag in out


async def test_char_dry_run_header_output_csv_summary_exit0(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    out_csv = tmp_path / "sub" / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-identity-detections.py", "--dry-run", "--output-csv", str(out_csv)])
    rc = await mod.main(load())
    assert rc == 0
    assert capsys.readouterr().out == f"Wrote 1 row(s) (0 ok, 0 error) -> {out_csv}\n"
    assert _idet_tsless(out_csv.read_text()) == (
        _IDET_HEADER + "\n<TS>,dry-run,min-severity=medium max-entities=500,,crowdstrike-idp,,,,,\n"
    )
    assert list(tmp_path.glob("*-results-*.csv")) == []


async def test_char_live_ok_csv_bytes_summary_exit0(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _idet_env(monkeypatch)

    async def fake_call_raw(self, service_class, method, **kwargs):
        return {"data": {"entities": {"nodes": [{
            "entityId": "e1", "riskScoreSeverity": "high", "riskScore": 80,
            "emailAddresses": ["Jane@Corp.Example"],
            "riskFactors": [{"type": "STALE_ACCOUNT"}, {"type": "PRIVILEGED"}],
        }], "pageInfo": {"hasNextPage": False, "endCursor": None}}}}

    monkeypatch.setattr(FalconClient, "call_raw", fake_call_raw)
    out_csv = tmp_path / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-identity-detections.py", "--output-csv", str(out_csv)])
    rc = await mod.main(load())
    assert rc == 0
    assert capsys.readouterr().out == f"Wrote 1 row(s) (1 ok, 0 error) -> {out_csv}\n"
    assert _idet_tsless(out_csv.read_text()) == (
        _IDET_HEADER + "\n<TS>,ok,,jane@corp.example,crowdstrike-idp,high,80.0,STALE_ACCOUNT;PRIVILEGED,<TS>,e1\n"
    )


async def test_char_live_error_row_csv_bytes_exit1(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _idet_env(monkeypatch)

    async def fake_call_raw(self, service_class, method, **kwargs):
        return {"errors": [{"message": "bad field"}]}

    monkeypatch.setattr(FalconClient, "call_raw", fake_call_raw)
    out_csv = tmp_path / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-identity-detections.py", "--output-csv", str(out_csv)])
    rc = await mod.main(load())
    assert rc == 1
    assert capsys.readouterr().out == f"Wrote 1 row(s) (0 ok, 1 error) -> {out_csv}\n"
    assert _idet_tsless(out_csv.read_text()) == (
        _IDET_HEADER
        + "\n<TS>,error,schema field mismatch — confirm IDP GraphQL schema: bad field,,crowdstrike-idp,,,,,\n"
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
    monkeypatch.setattr("sys.argv", ["falcon-identity-detections.py"])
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
    monkeypatch.setattr("sys.argv", ["falcon-identity-detections.py"])
    with pytest.raises(SystemExit) as got:
        await mod.main(load())
    assert got.value.code == want.value.code
    assert "FALCON_CLOUD" in str(got.value.code)
    assert list(tmp_path.iterdir()) == []


async def test_ctx_platforms_declared_falcon_only_no_fallback_warning(mod, monkeypatch, tmp_path, caplog):
    import logging
    import shared.addons.cli as cli
    from shared.config import load
    _idet_env(monkeypatch)
    seen = []
    real = cli.AddonContext

    class _Spy:
        @staticmethod
        async def from_env(*a, **k):
            seen.append(k.get("platforms"))
            return await real.from_env(*a, **k)

    async def fake_call_raw(self, service_class, method, **kwargs):
        return {"data": {"entities": {"nodes": [], "pageInfo": {"hasNextPage": False, "endCursor": None}}}}

    from unittest.mock import AsyncMock as _AM
    _boom = _AM(side_effect=AssertionError("secrets loaded although main() was given a cfg"))
    monkeypatch.setattr(cli, "ensure_secrets_loaded", _boom)
    monkeypatch.setattr(cli, "AddonContext", _Spy)
    monkeypatch.setattr(FalconClient, "call_raw", fake_call_raw)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-identity-detections.py", "--output-csv", str(tmp_path / "o.csv")])
    with caplog.at_level(logging.WARNING):
        assert await mod.main(load()) == 0
    assert len(seen) == 1 and set(seen[0]) == {"falcon"}
    _boom.assert_not_called()
    assert [r for r in caplog.records if "falling back" in r.getMessage()] == []


async def test_char_cli_params_reach_collect(mod, monkeypatch, tmp_path):
    from unittest.mock import AsyncMock
    from shared.config import load
    _idet_env(monkeypatch)
    col = AsyncMock(return_value=[])
    monkeypatch.setattr(mod, "collect", col)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-identity-detections.py", "--min-severity", "high",
                                     "--max-entities", "7", "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(load()) == 0
    (_falcon, min_sev, max_ent), _ = col.call_args
    assert (min_sev, max_ent) == ("high", 7)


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
    monkeypatch.setattr("sys.argv", ["falcon-identity-detections.py", "--dry-run", "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(load()) == 0
    assert seen[0]["env"] == {} and set(seen[0]["platforms"]) == {"falcon"}
    boom.assert_not_called()


async def test_cli_falcon_client_is_the_ctx_client_with_ssl_verify_and_proxy(mod, monkeypatch, tmp_path):
    """One Falcon path: the CLI uses the same ctx-built Falcon client as the addon,
    so HUNT_NO_VERIFY_SSL and the proxy (cfg.proxy over HUNT_PROXY) reach the client that makes the calls."""
    from shared.config import load
    _idet_env(monkeypatch)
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
        return {"data": {"entities": {"nodes": [], "pageInfo": {"hasNextPage": False, "endCursor": None}}}}

    monkeypatch.setattr("shared.platform.falcon.OAuth2", _OA)
    monkeypatch.setattr(FalconClient, "call_raw", _fake)
    cfg = load()
    cfg.proxy.https_proxy = "http://cfgp:8080"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["falcon-identity-detections.py", "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(cfg) == 0
    expected = {"client_id": "id", "client_secret": "secret", "base_url": "https://api.crowdstrike.com",
                "ssl_verify": False, "proxy": {"http": "http://cfgp:8080", "https": "http://cfgp:8080"}}
    assert len(built) == 1 and built[0] == expected      # one client: the ctx one, no throwaway
    assert used and all(u == expected for u in used)     # and it is the one that makes the calls
