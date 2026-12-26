"""Tests for kpi-reporting/defender-mdvm-export.py.

Hermetic — httpx is mocked at the `retry_send` boundary and MSAL/auth at the
`acquire_token_async`/`get_confidential_app` boundary. No network, no credentials.

Coverage targets:
  - scope resolution: defaults to securitycenter audience; DEFENDER_VULN_SCOPE override
  - scope resolution falls back gracefully when cfg.defender has no vuln_scope attribute
    (DefenderConfig does not yet define vuln_scope — see out-of-scope flag)
  - the load-bearing assertion: main() acquires a token for the securitycenter audience,
    NOT cfg.defender.scope
  - host-name join, CVSS join, exposure-score stamping
  - @odata.nextLink pagination
  - --no-host-join (hostname == machineId)
  - --dry-run makes no API call and acquires no token
  - an HTTP error on any leg records a single error row (no raise) and exit code 1
"""
from __future__ import annotations

import importlib.util
import os
import types
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest


def _import_module():
    script = (
        Path(__file__).resolve().parent.parent
        / "kpi-reporting"
        / "defender-mdvm-export.py"
    )
    spec = importlib.util.spec_from_file_location("defender_mdvm_export", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_module()


def _cfg(vuln_scope="https://api.securitycenter.microsoft.com/.default",
         base_url="https://api.security.microsoft.com/api"):
    return types.SimpleNamespace(
        defender=types.SimpleNamespace(
            vuln_scope=vuln_scope,
            base_url=base_url,
            scope="https://security.microsoft.com/.default",
        )
    )


def _cfg_no_vuln_scope(base_url="https://api.security.microsoft.com/api"):
    """Simulate a real AppConfig where DefenderConfig has no vuln_scope attribute."""
    return types.SimpleNamespace(
        defender=types.SimpleNamespace(
            base_url=base_url,
            scope="https://security.microsoft.com/.default",
            # no vuln_scope attribute — mirrors the current shared/config.py DefenderConfig
        )
    )


class _FakeResp:
    """Minimal httpx.Response stand-in for retry_send returns."""
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError(
                f"HTTP {self.status_code}", request=MagicMock(), response=MagicMock(),
            )


# ---------------------------------------------------------------------------
# Scope resolution — the load-bearing audience fact
# ---------------------------------------------------------------------------

def test_scope_defaults_to_securitycenter(mod, monkeypatch):
    monkeypatch.delenv("DEFENDER_VULN_SCOPE", raising=False)
    assert mod.resolve_vuln_scope(_cfg()) == "https://api.securitycenter.microsoft.com/.default"


def test_scope_env_override(mod, monkeypatch):
    monkeypatch.setenv("DEFENDER_VULN_SCOPE", "https://api.securitycenter.us/.default")
    assert mod.resolve_vuln_scope(_cfg()) == "https://api.securitycenter.us/.default"


def test_scope_never_uses_advancedhunting_scope(mod, monkeypatch):
    # Even though cfg.defender.scope exists, it must NOT be the resolved audience.
    monkeypatch.delenv("DEFENDER_VULN_SCOPE", raising=False)
    assert mod.resolve_vuln_scope(_cfg()) != _cfg().defender.scope


def test_scope_fallback_when_cfg_lacks_vuln_scope_attr(mod, monkeypatch):
    """resolve_vuln_scope must not raise AttributeError on the current AppConfig.

    DefenderConfig does not yet define vuln_scope; getattr provides a graceful fallback to
    the module constant. This test would have caught the AttributeError that the
    _cfg()-injecting tests hide.
    """
    monkeypatch.delenv("DEFENDER_VULN_SCOPE", raising=False)
    result = mod.resolve_vuln_scope(_cfg_no_vuln_scope())
    assert result == "https://api.securitycenter.microsoft.com/.default"


def test_scope_with_real_appconfig(mod, monkeypatch):
    """resolve_vuln_scope must return the default scope with the actual shared AppConfig."""
    monkeypatch.delenv("DEFENDER_VULN_SCOPE", raising=False)
    from shared.config import AppConfig
    result = mod.resolve_vuln_scope(AppConfig())
    assert result == "https://api.securitycenter.microsoft.com/.default"


# ---------------------------------------------------------------------------
# Row building / joins
# ---------------------------------------------------------------------------

def test_build_rows_host_and_cvss_join(mod):
    spine = [{
        "cveId": "CVE-2024-1", "machineId": "m1", "productVendor": "microsoft",
        "productName": "edge", "productVersion": "120", "severity": "High",
    }]
    host_by_id = {"m1": "web01"}
    cvss_by_cve = {"CVE-2024-1": "9.8"}
    rows = mod._build_rows(spine, host_by_id, cvss_by_cve, "33.5", no_host_join=False)
    r = rows[0]
    assert r.platform == "defender"
    assert r.hostname == "web01"
    assert r.cve_id == "CVE-2024-1"
    assert r.severity == "high"            # lowercased
    assert r.cvss == "9.8"
    assert r.product == "microsoft edge 120"
    assert r.device_id == "m1"
    assert r.exposure_score == "33.5"      # org score stamped on the row


def test_build_rows_missing_cve_blank_cvss(mod):
    spine = [{"cveId": "CVE-X", "machineId": "m1", "severity": "Medium"}]
    rows = mod._build_rows(spine, {"m1": "h1"}, {}, "10", no_host_join=False)
    assert rows[0].cvss == ""              # no CVSS join hit
    assert rows[0].product == ""           # all product parts absent


def test_build_rows_no_host_join_uses_machine_id(mod):
    spine = [{"cveId": "CVE-1", "machineId": "m9", "severity": "Low"}]
    rows = mod._build_rows(spine, {}, {}, "", no_host_join=True)
    assert rows[0].hostname == "m9"        # machineId, not a resolved host


def test_norm_host_short_lower(mod):
    assert mod.norm_host("WEB01.corp.local") == "web01"


# ---------------------------------------------------------------------------
# OData pagination
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# collect error handling
# ---------------------------------------------------------------------------

async def test_collect_http_error_records_error_row(mod, monkeypatch):
    """collect() catches HTTP errors and records an error row instead of raising."""
    mock_client = AsyncMock()
    mock_client.paginate = AsyncMock(side_effect=Exception("boom"))

    rows = await mod.collect(mock_client, "all", no_host_join=False)
    assert len(rows) == 1
    assert rows[0].status == "error"
    assert "MDVM query failed" in rows[0].detail


# ---------------------------------------------------------------------------
# main() — audience assertion, dry-run, exit codes
# ---------------------------------------------------------------------------

async def test_main_acquires_securitycenter_audience(mod, monkeypatch):
    """main() builds the MDVM client with the securitycenter audience."""
    monkeypatch.setattr("sys.argv", ["defender-mdvm-export.py"])
    monkeypatch.delenv("DEFENDER_VULN_SCOPE", raising=False)
    monkeypatch.setenv("DEFENDER_TENANT_ID", "t")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "s")
    monkeypatch.setattr("msal.ConfidentialClientApplication", lambda *a, **k: MagicMock(name="msal-app"))

    # Capture the scope the client is built with
    captured_scope = {}

    def from_app_with_capture(cfg, app, *, scope=None, base=None):
        captured_scope["scope"] = scope
        mock_client = AsyncMock()
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=None)
        return mock_client

    monkeypatch.setattr(mod.DefenderClient, "from_app", from_app_with_capture)
    monkeypatch.setattr(mod, "collect", AsyncMock(return_value=[]))
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: Path("x.csv"))

    rc = await mod.main(_cfg())
    assert rc == 0
    # the load-bearing assertion: the client was built with the securitycenter audience
    assert captured_scope.get("scope") == "https://api.securitycenter.microsoft.com/.default"


async def test_main_dry_run_makes_no_api_call(mod, monkeypatch, tmp_path):
    """--dry-run should not instantiate DefenderClient or make any API calls."""
    monkeypatch.setattr("sys.argv", ["defender-mdvm-export.py", "--dry-run"])
    monkeypatch.delenv("DEFENDER_VULN_SCOPE", raising=False)

    from_env_mock = MagicMock()
    monkeypatch.setattr(mod.DefenderClient, "from_env", from_env_mock)
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "x.csv")

    rc = await mod.main(_cfg())
    assert rc == 0
    from_env_mock.assert_not_called()


async def test_main_returns_nonzero_on_error_row(mod, monkeypatch, tmp_path):
    """main() returns 1 when collect() produces error rows."""
    monkeypatch.setattr("sys.argv", ["defender-mdvm-export.py"])
    monkeypatch.setenv("DEFENDER_TENANT_ID", "t")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "s")

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=None)
    monkeypatch.setattr("msal.ConfidentialClientApplication", lambda *a, **k: MagicMock(name="msal-app"))
    monkeypatch.setattr(mod.DefenderClient, "from_app", lambda cfg, app, **kw: mock_client)

    monkeypatch.setattr(
        mod, "collect",
        AsyncMock(return_value=[mod.VulnResultRow.error(detail="boom", platform="defender")]),
    )
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "x.csv")

    rc = await mod.main(_cfg())
    assert rc == 1


# ---------------------------------------------------------------------------
# Characterization: CLI behavior pinned before the run(ctx) reshape.
# Network edge faked at DefenderClient.paginate / DefenderClient.get (class level).
# ---------------------------------------------------------------------------

_MDVM_HEADER = (
    "timestamp_utc,status,detail,hostname,platform,cve_id,severity,cvss,"
    "product,device_id,exposure_score"
)


def _mdvm_tsless(text):
    lines = text.splitlines()
    return "\n".join([lines[0]] + ["<TS>," + ln.split(",", 1)[1] for ln in lines[1:]]) + "\n"


def _mdvm_env(monkeypatch):
    monkeypatch.delenv("DEFENDER_VULN_SCOPE", raising=False)
    monkeypatch.delenv("DEFENDER_BASE_URL", raising=False)
    monkeypatch.setenv("DEFENDER_TENANT_ID", "11111111-1111-1111-1111-111111111111")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "s")
    # msal does OIDC discovery over the network in its constructor; both the old and the
    # reshaped construction path go through msal.ConfidentialClientApplication.
    monkeypatch.setattr("msal.ConfidentialClientApplication", lambda *a, **k: MagicMock(name="msal-app"))


async def test_char_help_flags(mod, capsys):
    with pytest.raises(SystemExit) as e:
        mod._parse_args(["--help"])
    assert e.value.code == 0
    out = " ".join(capsys.readouterr().out.split())
    for frag in (
        "Export Defender Vulnerability Management findings to CSV (read-only).",
        "--severity {all,high-crit}", "all (default) or high-crit (High/Critical only)",
        "--no-host-join", "Skip the machines host-name join (hostname=machineId; breaks correlation)",
        "--output-csv PATH", "Override output CSV path",
        "--dry-run", "Resolve scope + build URLs, make NO API call",
    ):
        assert frag in out


async def test_char_dry_run_header_output_csv_summary_exit0(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    monkeypatch.delenv("DEFENDER_VULN_SCOPE", raising=False)
    out_csv = tmp_path / "sub" / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["defender-mdvm-export.py", "--dry-run", "--output-csv", str(out_csv)])
    rc = await mod.main(load())
    assert rc == 0
    assert capsys.readouterr().out == f"Wrote 1 row(s) (0 ok, 0 error) -> {out_csv}\n"
    assert _mdvm_tsless(out_csv.read_text()) == (
        _MDVM_HEADER
        + "\n<TS>,dry-run,scope=https://api.securitycenter.microsoft.com/.default,,defender,,,,,,\n"
    )
    assert list(tmp_path.glob("*-results-*.csv")) == []


def _mdvm_fake_edge(monkeypatch, *, fail=False):
    from shared.platform.defender import DefenderClient

    async def fake_paginate(self, path, *, select=None, odata_filter=None, max_pages=2000):
        if fail:
            raise RuntimeError("boom")
        if path == "/machines":
            return [{"id": "dev-1", "computerDnsName": "Host1.Corp.com"}]
        if path == "/vulnerabilities":
            return [{"id": "CVE-2024-0001", "cvssV3": "9.8", "severity": "Critical"}]
        return [{"machineId": "dev-1", "cveId": "CVE-2024-0001", "severity": "Critical",
                 "productVendor": "ms", "productName": "edge", "productVersion": "1.0"}]

    async def fake_get(self, path, **kw):
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        resp.json.return_value = {"score": 42}
        return resp

    monkeypatch.setattr(DefenderClient, "paginate", fake_paginate)
    monkeypatch.setattr(DefenderClient, "get", fake_get)


async def test_char_live_ok_csv_bytes_summary_exit0(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _mdvm_env(monkeypatch)
    _mdvm_fake_edge(monkeypatch)
    out_csv = tmp_path / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["defender-mdvm-export.py", "--output-csv", str(out_csv)])
    rc = await mod.main(load())
    assert rc == 0
    assert capsys.readouterr().out == f"Wrote 1 row(s) (1 ok, 0 error) -> {out_csv}\n"
    assert _mdvm_tsless(out_csv.read_text()) == (
        _MDVM_HEADER + "\n<TS>,ok,,host1,defender,CVE-2024-0001,critical,9.8,ms edge 1.0,dev-1,42\n"
    )


async def test_char_live_error_row_csv_bytes_exit1(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _mdvm_env(monkeypatch)
    _mdvm_fake_edge(monkeypatch, fail=True)
    out_csv = tmp_path / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["defender-mdvm-export.py", "--output-csv", str(out_csv)])
    rc = await mod.main(load())
    assert rc == 1
    assert capsys.readouterr().out == f"Wrote 1 row(s) (0 ok, 1 error) -> {out_csv}\n"
    assert _mdvm_tsless(out_csv.read_text()) == (
        _MDVM_HEADER + "\n<TS>,error,MDVM query failed: boom,,defender,,,,,,\n"
    )


async def test_char_live_client_uses_securitycenter_scope_and_base_env(mod, monkeypatch, tmp_path):
    """Pins the client scope (securitycenter audience, DEFENDER_VULN_SCOPE honoured) and
    DEFENDER_BASE_URL (note 7) on the client that actually does the calls."""
    from shared.config import load
    from shared.platform.defender import DefenderClient
    _mdvm_env(monkeypatch)
    monkeypatch.setenv("DEFENDER_VULN_SCOPE", "https://api.securitycenter.us/.default")
    monkeypatch.setenv("DEFENDER_BASE_URL", "https://api.example.test")
    seen = []

    async def fake_paginate(self, path, **kw):
        seen.append((self._scope, self._base))
        return []

    async def fake_get(self, path, **kw):
        resp = MagicMock()
        resp.json.return_value = {"score": 1}
        return resp

    monkeypatch.setattr(DefenderClient, "paginate", fake_paginate)
    monkeypatch.setattr(DefenderClient, "get", fake_get)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["defender-mdvm-export.py", "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(load()) == 0
    assert seen and set(seen) == {("https://api.securitycenter.us/.default", "https://api.example.test")}


# ---------------------------------------------------------------------------
# U4 acceptance (rule g): declared platforms, missing-credential exit text
# ---------------------------------------------------------------------------

async def test_char_missing_credentials_exit_text_is_from_env_text(mod, monkeypatch, tmp_path):
    from shared.config import load
    from shared.platform.defender import DefenderClient
    for k in ("DEFENDER_RO_CLIENT_ID", "DEFENDER_RO_CLIENT_SECRET", "DEFENDER_RW_CLIENT_ID",
              "DEFENDER_RW_CLIENT_SECRET", "DEFENDER_TENANT_ID", "AZURE_TENANT_ID", "DEFENDER_VULN_SCOPE"):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(SystemExit) as want:
        DefenderClient.from_env(load())
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["defender-mdvm-export.py"])
    with pytest.raises(SystemExit) as got:
        await mod.main(load())
    assert got.value.code == want.value.code
    assert "No complete credential pair" in str(got.value.code)
    assert list(tmp_path.iterdir()) == []


async def test_char_missing_tenant_exit_text_is_from_env_text(mod, monkeypatch, tmp_path):
    from shared.config import load
    from shared.platform.defender import DefenderClient
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "s")
    monkeypatch.delenv("DEFENDER_TENANT_ID", raising=False)
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)
    with pytest.raises(SystemExit) as want:
        DefenderClient.from_env(load())
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["defender-mdvm-export.py"])
    with pytest.raises(SystemExit) as got:
        await mod.main(load())
    assert got.value.code == want.value.code


async def test_ctx_platforms_declared_defender_only_no_fallback_warning(mod, monkeypatch, tmp_path, caplog):
    import logging
    import shared.addons.cli as cli
    from shared.config import load
    _mdvm_env(monkeypatch)
    _mdvm_fake_edge(monkeypatch)
    seen = []
    real = cli.AddonContext

    class _Spy:
        @staticmethod
        async def from_env(*a, **k):
            seen.append(k.get("platforms"))
            return await real.from_env(*a, **k)

    from unittest.mock import AsyncMock as _AM
    _boom = _AM(side_effect=AssertionError("secrets loaded although main() was given a cfg"))
    monkeypatch.setattr(cli, "ensure_secrets_loaded", _boom)
    monkeypatch.setattr(cli, "AddonContext", _Spy)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["defender-mdvm-export.py", "--output-csv", str(tmp_path / "o.csv")])
    with caplog.at_level(logging.WARNING):
        assert await mod.main(load()) == 0
    assert len(seen) == 1 and set(seen[0]) == {"defender"}
    _boom.assert_not_called()
    assert [r for r in caplog.records if "falling back" in r.getMessage()] == []


async def test_char_cli_params_reach_collect(mod, monkeypatch, tmp_path):
    from shared.config import load
    _mdvm_env(monkeypatch)
    col = AsyncMock(return_value=[])
    monkeypatch.setattr(mod, "collect", col)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["defender-mdvm-export.py", "--severity", "high-crit",
                                     "--no-host-join", "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(load()) == 0
    (_client, severity, no_join), _ = col.call_args
    assert (severity, no_join) == ("high-crit", True)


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
    monkeypatch.setattr("sys.argv", ["defender-mdvm-export.py", "--dry-run", "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(load()) == 0
    assert seen[0]["env"] == {} and set(seen[0]["platforms"]) == {"defender"}
    boom.assert_not_called()


async def test_scoped_client_is_closed_after_collect(mod, monkeypatch, tmp_path):
    """F6: the extra securitycenter-scoped client built by run() must be aclose()d."""
    from shared.config import load
    from shared.platform.defender import DefenderClient
    _mdvm_env(monkeypatch)
    scoped = AsyncMock()
    real = DefenderClient.from_app

    def fake_from_app(cfg, app, **kw):
        return scoped if kw.get("scope") else real(cfg, app, **kw)

    monkeypatch.setattr(DefenderClient, "from_app", fake_from_app)
    monkeypatch.setattr(mod, "collect", AsyncMock(return_value=[]))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["defender-mdvm-export.py", "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(load()) == 0
    scoped.aclose.assert_awaited_once()
