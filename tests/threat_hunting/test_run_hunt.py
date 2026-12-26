"""Tests for threat-hunting/run-hunt.py — FALCON_CLOUD validation guard.

Hermetic — network and FalconPy are not touched.  This module lives in
tests/threat_hunting/ (no __init__.py) so pytest assigns it a bare module name;
sys.path must be seeded manually so shared.* imports resolve when run-hunt.py is
loaded via importlib.
"""
from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

# Seed repo root onto sys.path so `shared.*` imports inside run-hunt.py work.
_REPO = Path(__file__).resolve().parents[2]
if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))

# Also seed threat-hunting/ so `workflows.*` resolves (run-hunt.py does the same).
_HUNT_DIR = _REPO / "threat-hunting"
if str(_HUNT_DIR) not in sys.path:
    sys.path.insert(0, str(_HUNT_DIR))


def _import_run_hunt():
    script = _HUNT_DIR / "run-hunt.py"
    spec = importlib.util.spec_from_file_location("run_hunt", script)
    assert spec and spec.loader, f"could not build spec for {script}"
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_run_hunt()


# ---------------------------------------------------------------------------
# FALCON_CLOUD allowlist validation
# ---------------------------------------------------------------------------

def test_invalid_falcon_cloud_raises_value_error(mod):
    """An untrusted / non-allowlisted FALCON_CLOUD must raise ValueError."""
    with patch.dict(os.environ, {"FALCON_CLOUD": "evil.com"}, clear=False):
        with pytest.raises(ValueError, match="FALCON_CLOUD"):
            mod._validate_falcon_cloud()


def test_falcon_cloud_with_ip_raises_value_error(mod):
    """A raw IP in FALCON_CLOUD must be rejected (SSRF guard)."""
    with patch.dict(os.environ, {"FALCON_CLOUD": "10.0.0.1"}, clear=False):
        with pytest.raises(ValueError, match="FALCON_CLOUD"):
            mod._validate_falcon_cloud()


def test_valid_falcon_cloud_values_pass(mod):
    """All four known CrowdStrike regions must pass validation."""
    for cloud in ("us-1", "us-2", "eu-1", "us-gov-1"):
        with patch.dict(os.environ, {"FALCON_CLOUD": cloud}, clear=False):
            assert mod._validate_falcon_cloud() == cloud


def test_default_falcon_cloud_passes_when_env_absent(mod):
    """When FALCON_CLOUD is unset, the default 'us-1' must pass validation."""
    env = {k: v for k, v in os.environ.items() if k != "FALCON_CLOUD"}
    with patch.dict(os.environ, env, clear=True):
        assert mod._validate_falcon_cloud() == "us-1"


# ---------------------------------------------------------------------------
# _write_csv atomic write
# ---------------------------------------------------------------------------

def test_write_csv_no_tmp_file_left(mod, tmp_path):
    """A successful _write_csv must leave no .csv.tmp file in the output dir."""
    out = tmp_path / "results.csv"
    rows = [dict.fromkeys(mod._NORM_COLS, "")]
    mod._write_csv(rows, str(out))
    assert out.exists()
    assert list(tmp_path.glob("*.csv.tmp")) == []


def test_write_csv_content_correct(mod, tmp_path):
    """Written CSV must have the header row and one data row."""
    out = tmp_path / "results.csv"
    row = {k: f"v-{k}" for k in mod._NORM_COLS}
    mod._write_csv([row], str(out))
    lines = out.read_text(encoding="utf-8").splitlines()
    assert lines[0] == ",".join(mod._NORM_COLS)
    assert "v-ts" in lines[1]
