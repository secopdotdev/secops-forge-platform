from pathlib import Path

import pytest

from shared.addons.registry import (ADDON_ROOTS, REPO_ROOT, DuplicateAddonIdError,
                                    discover_addon_tree)

_ADDON_SRC = '''
from shared.addons.spec import AddonSpec
async def run(ctx):
    return []
ADDON = AddonSpec(id="{id}", title="T", category="utility", run=run, summary="s")
'''


def _write(root: Path, rel: str, addon_id: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(_ADDON_SRC.format(id=addon_id), encoding="utf-8")


def test_scan_finds_addons_in_hyphenated_non_package_dir(tmp_path):
    _write(tmp_path, "some-dir/alpha_addon.py", "alpha")
    (tmp_path / "some-dir" / "helper.py").write_text("raise RuntimeError('must not import')")
    found = discover_addon_tree(tmp_path, ("some-dir",), strict=True)
    assert [a.id for a in found] == ["alpha"]


def test_scan_raises_on_duplicate_id(tmp_path):
    _write(tmp_path, "a/x_addon.py", "dup")
    _write(tmp_path, "b/y_addon.py", "dup")
    with pytest.raises(DuplicateAddonIdError, match="dup"):
        discover_addon_tree(tmp_path, ("a", "b"))


def test_strict_scan_raises_on_import_error(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "bad_addon.py").write_text("raise ImportError('boom')")
    with pytest.raises(ImportError):
        discover_addon_tree(tmp_path, ("a",), strict=True)
    assert discover_addon_tree(tmp_path, ("a",), strict=False) == ()


def test_production_tree_scan_matches_glob_exactly():
    """CI gate: every *_addon.py under the addon roots is discovered — none silently dropped."""
    files = sorted(p for d in ADDON_ROOTS for p in (REPO_ROOT / d).glob("*_addon.py"))
    found = discover_addon_tree(strict=True)
    assert len(found) == len(files) > 0


def test_api_registry_is_the_convention_scan():
    import api.actions as act
    assert set(act._ADDONS_BY_ID) == {a.id for a in discover_addon_tree(strict=True)}


def test_shim_packages_are_gone():
    assert not (REPO_ROOT / "incident_response_addons").exists()
    assert not (REPO_ROOT / "kpi_reporting_addons").exists()


def test_alert_dedup_is_retired():
    assert "alert-dedup" not in {a.id for a in discover_addon_tree()}
    assert not (REPO_ROOT / "investigations" / "alert-dedup.py").exists()
