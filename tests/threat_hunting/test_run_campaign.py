"""Tests for threat-hunting/run-campaign.py (HUNT-04 CLI entry point).

Hermetic — network and FalconPy are not touched. Mirrors test_run_hunt.py's
importlib-loading pattern (hyphenated script name; sys.path seeded manually).
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[2]
if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))

_HUNT_DIR = _REPO / "threat-hunting"
if str(_HUNT_DIR) not in sys.path:
    sys.path.insert(0, str(_HUNT_DIR))


def _import_run_campaign():
    script = _HUNT_DIR / "run-campaign.py"
    spec = importlib.util.spec_from_file_location("run_campaign", script)
    assert spec and spec.loader, f"could not build spec for {script}"
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_run_campaign()


def test_parse_args_defaults(mod):
    args = mod._parse_args(["--campaign", "phishing-to-persistence"])
    assert args.campaign == "phishing-to-persistence"
    assert args.hours == 24
    assert args.export_xlsx is None


def test_parse_args_unknown_campaign_rejected(mod):
    with pytest.raises(SystemExit):
        mod._parse_args(["--campaign", "not-a-real-campaign"])


def test_parse_args_export_xlsx(mod):
    args = mod._parse_args([
        "--campaign", "phishing-to-persistence", "--hours", "72",
        "--export-xlsx", "out.xlsx",
    ])
    assert args.hours == 72
    assert args.export_xlsx == "out.xlsx"


def test_campaigns_registry_has_phishing_to_persistence(mod):
    assert "phishing-to-persistence" in mod._CAMPAIGNS


async def test_main_writes_csvs_and_xlsx(mod, monkeypatch, tmp_path):
    async def _fake_campaign(params, platforms, executors):
        phishing_rows = [{"ts": "2026-01-01T10:00:00Z", "upn": "alice@corp.com"}]
        persistence_scoped = [{"ts": "2026-01-01T11:00:00Z", "hostname": "ws-7"}]
        summary = {
            "campaign": "phishing-to-persistence", "mitre": "T1566,T1547",
            "phishing_total": 1, "persistence_total": 3,
            "persistence_scoped_to_campaign": 1, "affected_accounts": ["alice"],
            "phishing_by_platform": {"defender": 1}, "persistence_by_platform": {"defender": 3},
        }
        return phishing_rows, [], persistence_scoped, summary

    monkeypatch.setitem(mod._CAMPAIGNS, "phishing-to-persistence", _fake_campaign)
    monkeypatch.setattr(mod, "_build_executors", lambda cfg: {})
    monkeypatch.setattr("sys.argv", [
        "run-campaign.py", "--campaign", "phishing-to-persistence",
        "--output-dir", str(tmp_path), "--export-xlsx", str(tmp_path / "timeline.xlsx"),
    ])
    rc = await mod.main(None)
    assert rc == 0
    assert (tmp_path / "campaign-phishing-to-persistence-phishing.csv").exists()
    assert (tmp_path / "campaign-phishing-to-persistence-persistence-scoped.csv").exists()
    assert (tmp_path / "timeline.xlsx").exists()
