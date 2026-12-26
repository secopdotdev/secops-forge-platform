"""scripts/run-pim-scheduled.ps1 asks shared.config.pim_schedule_probe_values() for its values."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

import shared.config as cfg

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "run-pim-scheduled.ps1"


@pytest.fixture()
def root(tmp_path, monkeypatch):
    (tmp_path / "config.toml").write_text(
        '[pim]\nschedule_justification = "from-config-toml"\nschedule_planes = "both"\n', encoding="utf-8")
    monkeypatch.setattr(cfg, "_dotenv_root", lambda: tmp_path)
    monkeypatch.setenv("PIM_SCHEDULE_JUSTIFICATION", "")
    monkeypatch.setenv("PIM_SCHEDULE_PLANES", "")
    return tmp_path


def test_dotenv_value_reaches_the_probe(root):
    (root / ".env").write_text('PIM_SCHEDULE_JUSTIFICATION="from-dotenv"\n', encoding="utf-8")
    assert cfg.pim_schedule_probe_values(root)["justification"] == "from-dotenv"


def test_config_toml_is_the_fallback(root):
    assert cfg.pim_schedule_probe_values(root) == {"justification": "from-config-toml", "planes": "both"}


def test_pim_page_value_versus_dotenv(root):
    (root / ".env").write_text('PIM_SCHEDULE_JUSTIFICATION="from-dotenv"\n', encoding="utf-8")
    (root / "config.local.toml").write_text('[pim]\nschedule_justification = "from-pim-page"\n', encoding="utf-8")
    assert cfg.pim_schedule_probe_values(root)["justification"] == "from-pim-page"   # OD-13 = B


def test_malformed_local_toml_fails_the_same_way_load_does_today(root):
    """Pre-existing: shared.config.load() raises TOMLDecodeError on a malformed config.local.toml
    (executed 2026-10-17). The probe neither hides nor changes that; the PS wrapper reports exit != 0."""
    (root / "config.local.toml").write_text("[pim\nbroken", encoding="utf-8")
    with pytest.raises(cfg.tomllib.TOMLDecodeError):
        cfg.pim_schedule_probe_values(root)


def test_script_delegates_to_the_shared_function():
    text = SCRIPT.read_text(encoding="utf-8")
    m = re.search(r'-c @"\r?\n(.*?)\r?\n"@', text, re.S)
    assert m, "inline python probe not found. Fix: update this test's extraction regex."
    body = m.group(1)
    assert "pim_schedule_probe_values()" in body
    assert "os.environ.get('PIM_SCHEDULE_" not in body
