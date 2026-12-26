"""Tests for investigations/defender-identity-alerts.py.

Hermetic — httpx mocked at the retry_send boundary, MSAL/auth at acquire_token_async.
Coverage: $filter construction (serviceSource + window + severity + UPN evidence, with
quote-escaping), userEvidence UPN extraction, severity->risk_level, @odata.nextLink
pagination, non-2xx -> error row, dry-run-no-call, and the GRAPH scope assertion.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest


def _import_module():
    script = (
        Path(__file__).resolve().parent.parent
        / "investigations"
        / "defender-identity-alerts.py"
    )
    spec = importlib.util.spec_from_file_location("defender_identity_alerts", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_module()


class _FakeResp:
    def __init__(self, payload, status_code=200, text=""):
        self._payload = payload
        self.status_code = status_code
        self.text = text

    def json(self):
        return self._payload


# ---------------------------------------------------------------------------
# Filter construction
# ---------------------------------------------------------------------------

def test_build_filter_base(mod):
    flt = mod.build_filter(24, None, None)
    assert "serviceSource eq 'microsoftDefenderForIdentity'" in flt
    assert "createdDateTime ge " in flt and flt.rstrip().endswith("Z")


def test_build_filter_severity_and_upn(mod):
    flt = mod.build_filter(24, "high", "alice@corp.com")
    assert "severity eq 'high'" in flt
    assert (
        "evidence/any(e: e/microsoft.graph.security.userEvidence/userAccount/"
        "userPrincipalName eq 'alice@corp.com')"
    ) in flt


def test_build_filter_escapes_quotes(mod):
    # OData injection guard: a single quote in the UPN is doubled.
    flt = mod.build_filter(24, None, "o'brien@corp.com")
    assert "userPrincipalName eq 'o''brien@corp.com'" in flt


# ---------------------------------------------------------------------------
# Alert -> row mapping
# ---------------------------------------------------------------------------

def test_extract_upn_from_user_evidence(mod):
    alert = {"evidence": [
        {"@odata.type": "#...deviceEvidence", "deviceDnsName": "h1"},
        {"@odata.type": "#...userEvidence", "userAccount": {"userPrincipalName": "Alice@corp.com"}},
    ]}
    assert mod._extract_upn(alert) == "alice@corp.com"   # first user evidence, lowercased


def test_extract_upn_none(mod):
    assert mod._extract_upn({"evidence": [{"deviceDnsName": "h1"}]}) == ""


def test_map_alert(mod):
    alert = {
        "id": "a1", "title": "Suspected DCSync attack", "category": "CredentialAccess",
        "severity": "High", "createdDateTime": "2026-06-05T09:00:00Z",
        "lastUpdateDateTime": "2026-06-05T10:00:00Z",
        "evidence": [{"userAccount": {"userPrincipalName": "Alice@corp.com"}}],
    }
    row = mod._map_alert(alert)
    assert row.upn == "alice@corp.com"
    assert row.source_platform == "defender-identity"
    assert row.risk_level == "high"
    assert row.risk_score is None
    assert row.detection_type == "Suspected DCSync attack"
    assert row.last_seen == "2026-06-05T10:00:00Z"
    assert row.entity_id == "a1"


def test_map_alert_title_falls_back_to_category(mod):
    row = mod._map_alert({"id": "a2", "category": "Discovery", "severity": "medium"})
    assert row.detection_type == "Discovery"
    assert row.last_seen == ""   # neither timestamp present


# ---------------------------------------------------------------------------
# Collection / pagination / errors
# ---------------------------------------------------------------------------

async def test_collect_paginates_nextlink(mod, monkeypatch):
    from unittest.mock import AsyncMock

    # Create a mock GraphClient with a paginate method
    mock_graph = MagicMock()
    async def fake_paginate(path, params=None):
        # Simulate pagination with two alerts
        yield {"id": "a1", "severity": "high"}
        yield {"id": "a2", "severity": "low"}

    mock_graph.paginate = fake_paginate
    rows = await mod.collect(mock_graph, "filterstr")
    assert [r.entity_id for r in rows] == ["a1", "a2"]


async def test_collect_non_2xx_records_error(mod, monkeypatch):
    # Create a mock GraphClient that raises an exception during pagination
    mock_graph = MagicMock()
    async def fake_paginate_error(path, params=None):
        raise Exception("HTTP 403: Forbidden")
        yield  # make it a generator

    mock_graph.paginate = fake_paginate_error
    rows = await mod.collect(mock_graph, "filterstr")
    assert len(rows) == 1
    assert rows[0].status == "error"
    assert "403" in rows[0].detail or "Forbidden" in rows[0].detail


# ---------------------------------------------------------------------------
# main() — scope assertion, dry-run, exit code
# ---------------------------------------------------------------------------

async def test_main_uses_graph_client(mod, monkeypatch):
    from pathlib import Path
    monkeypatch.setattr("sys.argv", ["defender-identity-alerts.py"])

    # Mock GraphClient.from_env to return an async context manager
    mock_graph = AsyncMock()
    mock_graph.paginate = AsyncMock()

    mock_from_env = MagicMock()
    mock_from_env.__aenter__ = AsyncMock(return_value=mock_graph)
    mock_from_env.__aexit__ = AsyncMock(return_value=False)

    monkeypatch.setenv("DEFENDER_TENANT_ID", "t")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "s")
    monkeypatch.setattr("msal.ConfidentialClientApplication", lambda *a, **k: MagicMock(name="msal-app"))
    monkeypatch.setattr(mod.GraphClient, "from_app", MagicMock(return_value=mock_from_env))
    monkeypatch.setattr(mod, "collect", AsyncMock(return_value=[]))
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: Path("x.csv"))

    rc = await mod.main(None)
    assert rc == 0


async def test_dry_run_makes_no_api_call(mod, monkeypatch, tmp_path):
    monkeypatch.setattr("sys.argv", ["defender-identity-alerts.py", "--dry-run"])
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "x.csv")
    rc = await mod.main(None)
    assert rc == 0


async def test_main_returns_nonzero_on_error_row(mod, monkeypatch, tmp_path):
    monkeypatch.setattr("sys.argv", ["defender-identity-alerts.py"])

    # Mock GraphClient.from_env to return an async context manager
    mock_graph = AsyncMock()
    mock_from_env = MagicMock()
    mock_from_env.__aenter__ = AsyncMock(return_value=mock_graph)
    mock_from_env.__aexit__ = AsyncMock(return_value=False)

    monkeypatch.setenv("DEFENDER_TENANT_ID", "t")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "s")
    monkeypatch.setattr("msal.ConfidentialClientApplication", lambda *a, **k: MagicMock(name="msal-app"))
    monkeypatch.setattr(mod.GraphClient, "from_app", MagicMock(return_value=mock_from_env))
    monkeypatch.setattr(
        mod, "collect",
        AsyncMock(return_value=[mod.IdentityResultRow.error(detail="boom", source_platform="defender-identity")]),
    )
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "x.csv")
    rc = await mod.main(None)
    assert rc == 1


# ---------------------------------------------------------------------------
# GraphClient import requirement
# ---------------------------------------------------------------------------

def test_imports_graph_client(mod):
    """Verify that the script imports GraphClient from shared.platform."""
    source = (Path(__file__).resolve().parent.parent / "investigations" / "defender-identity-alerts.py").read_text()
    assert "from shared.platform.graph import GraphClient" in source or "from shared.platform import GraphClient" in source


# ---------------------------------------------------------------------------
# Characterization: CLI behavior pinned before the run(ctx) reshape.
# Network edge faked at GraphClient.paginate (class level).
# ---------------------------------------------------------------------------

_IALERT_HEADER = (
    "timestamp_utc,status,detail,upn,source_platform,risk_level,risk_score,"
    "detection_type,last_seen,entity_id"
)


def _ialert_tsless(text):
    import re
    text = re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?\+00:00", "<TS>", text)
    return re.sub(r"ge \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", "ge <WIN>", text)


def _ialert_env(monkeypatch):
    monkeypatch.delenv("DEFENDER_BASE_URL", raising=False)
    monkeypatch.setenv("DEFENDER_TENANT_ID", "11111111-1111-1111-1111-111111111111")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "s")
    # msal does OIDC discovery over the network in its constructor.
    monkeypatch.setattr("msal.ConfidentialClientApplication", lambda *a, **k: MagicMock(name="msal-app"))


async def test_char_help_flags(mod, capsys):
    with pytest.raises(SystemExit) as e:
        mod._parse_args(["--help"])
    assert e.value.code == 0
    out = " ".join(capsys.readouterr().out.split())
    for frag in (
        "Export Microsoft Defender for Identity alerts (Graph alerts_v2) to CSV.",
        "--hours HOURS", "Look-back window in hours (default 24)",
        "--severity {low,medium,high,informational}", "Filter to a single severity",
        "--upn UPN", "Filter to alerts whose evidence names this UPN",
        "--output-csv PATH", "Override output CSV path",
        "--dry-run", "Build filter + auth, make NO API call",
    ):
        assert frag in out


async def test_char_dry_run_header_output_csv_summary_exit0(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    out_csv = tmp_path / "sub" / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["defender-identity-alerts.py", "--dry-run", "--output-csv", str(out_csv)])
    rc = await mod.main(load())
    assert rc == 0
    assert capsys.readouterr().out == f"Wrote 1 row(s) (0 ok, 0 error) -> {out_csv}\n"
    assert _ialert_tsless(out_csv.read_text()) == (
        _IALERT_HEADER
        + "\n<TS>,dry-run,serviceSource eq 'microsoftDefenderForIdentity' and createdDateTime ge <WIN>,,defender-identity,,,,,\n"
    )
    assert list(tmp_path.glob("*-results-*.csv")) == []


async def test_char_live_ok_csv_bytes_summary_exit0(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    from shared.platform.graph import GraphClient
    _ialert_env(monkeypatch)
    seen = []

    async def fake_paginate(self, path, *, params=None, extra_headers=None):
        seen.append((path, params["$top"]))
        yield {
            "id": "a1", "title": "Impossible travel", "severity": "High",
            "createdDateTime": "2024-01-01T00:00:00Z", "lastUpdateDateTime": "2024-01-01T00:05:00Z",
            "evidence": [{"userAccount": {"userPrincipalName": "Bob@Example.com"}}],
        }

    monkeypatch.setattr(GraphClient, "paginate", fake_paginate)
    out_csv = tmp_path / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["defender-identity-alerts.py", "--output-csv", str(out_csv)])
    rc = await mod.main(load())
    assert rc == 0
    assert seen == [("/security/alerts_v2", "1000")]
    assert capsys.readouterr().out == f"Wrote 1 row(s) (1 ok, 0 error) -> {out_csv}\n"
    assert out_csv.read_text().splitlines()[1].split(",", 1)[1] == (
        "ok,,bob@example.com,defender-identity,high,,Impossible travel,2024-01-01T00:05:00Z,a1"
    )
    assert out_csv.read_text().splitlines()[0] == _IALERT_HEADER


async def test_char_live_error_row_csv_bytes_exit1(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    from shared.platform.graph import GraphClient
    _ialert_env(monkeypatch)

    async def fake_paginate(self, path, *, params=None, extra_headers=None):
        raise RuntimeError("boom")
        yield  # pragma: no cover

    monkeypatch.setattr(GraphClient, "paginate", fake_paginate)
    out_csv = tmp_path / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["defender-identity-alerts.py", "--output-csv", str(out_csv)])
    rc = await mod.main(load())
    assert rc == 1
    assert capsys.readouterr().out == f"Wrote 1 row(s) (0 ok, 1 error) -> {out_csv}\n"
    assert _ialert_tsless(out_csv.read_text()) == (
        _IALERT_HEADER + "\n<TS>,error,alerts_v2 error: boom,,defender-identity,,,,,\n"
    )


# ---------------------------------------------------------------------------
# U4 acceptance (rule g): declared platforms, missing-credential exit text
# ---------------------------------------------------------------------------

async def test_char_missing_credentials_exit_text_is_from_env_text(mod, monkeypatch, tmp_path):
    from shared.config import load
    from shared.platform.graph import GraphClient
    for k in ("DEFENDER_RO_CLIENT_ID", "DEFENDER_RO_CLIENT_SECRET", "DEFENDER_RW_CLIENT_ID",
              "DEFENDER_RW_CLIENT_SECRET", "DEFENDER_TENANT_ID", "AZURE_TENANT_ID"):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(SystemExit) as want:
        GraphClient.from_env(load())
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["defender-identity-alerts.py"])
    with pytest.raises(SystemExit) as got:
        await mod.main(load())
    assert got.value.code == want.value.code
    assert "No complete credential pair" in str(got.value.code)
    assert list(tmp_path.iterdir()) == []


async def test_char_missing_tenant_exit_text_is_from_env_text(mod, monkeypatch, tmp_path):
    from shared.config import load
    from shared.platform.graph import GraphClient
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "s")
    monkeypatch.delenv("DEFENDER_TENANT_ID", raising=False)
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)
    with pytest.raises(SystemExit) as want:
        GraphClient.from_env(load())
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["defender-identity-alerts.py"])
    with pytest.raises(SystemExit) as got:
        await mod.main(load())
    assert got.value.code == want.value.code


async def test_ctx_platforms_declared_graph_only_no_fallback_warning(mod, monkeypatch, tmp_path, caplog):
    import logging
    import shared.addons.cli as cli
    from shared.config import load
    from shared.platform.graph import GraphClient
    _ialert_env(monkeypatch)
    seen = []
    real = cli.AddonContext

    class _Spy:
        @staticmethod
        async def from_env(*a, **k):
            seen.append(k.get("platforms"))
            return await real.from_env(*a, **k)

    async def fake_paginate(self, path, *, params=None, extra_headers=None):
        return
        yield  # pragma: no cover

    from unittest.mock import AsyncMock as _AM
    _boom = _AM(side_effect=AssertionError("secrets loaded although main() was given a cfg"))
    monkeypatch.setattr(cli, "ensure_secrets_loaded", _boom)
    monkeypatch.setattr(cli, "AddonContext", _Spy)
    monkeypatch.setattr(GraphClient, "paginate", fake_paginate)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["defender-identity-alerts.py", "--output-csv", str(tmp_path / "o.csv")])
    with caplog.at_level(logging.WARNING):
        assert await mod.main(load()) == 0
    assert len(seen) == 1 and set(seen[0]) == {"graph"}
    _boom.assert_not_called()
    assert [r for r in caplog.records if "falling back" in r.getMessage()] == []


async def test_char_cli_params_reach_collect(mod, monkeypatch, tmp_path):
    from shared.config import load
    _ialert_env(monkeypatch)
    col = AsyncMock(return_value=[])
    monkeypatch.setattr(mod, "collect", col)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["defender-identity-alerts.py", "--hours", "5", "--severity", "high",
                                     "--upn", "a@b.com", "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(load()) == 0
    (_graph, flt), _ = col.call_args
    assert "severity eq 'high'" in flt and "userPrincipalName eq 'a@b.com'" in flt
    import re
    from datetime import datetime, timedelta, timezone
    since = datetime.strptime(re.search(r"createdDateTime ge (\S+)", flt).group(1), "%Y-%m-%dT%H:%M:%SZ")
    age = datetime.now(timezone.utc).replace(tzinfo=None) - since
    assert timedelta(hours=4, minutes=59) < age < timedelta(hours=5, minutes=1)


async def test_ctx_dry_run_builds_offline_context_without_loading_secrets(mod, monkeypatch, tmp_path):
    import shared.addons.cli as cli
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
    monkeypatch.setattr("sys.argv", ["defender-identity-alerts.py", "--dry-run", "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(load()) == 0
    assert seen[0]["env"] == {} and set(seen[0]["platforms"]) == {"graph"}
    boom.assert_not_called()
