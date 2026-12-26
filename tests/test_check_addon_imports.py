from pathlib import Path

from scripts.check_addon_imports import find_violations


def test_flags_direct_requests_import():
    fixture = Path(__file__).parent / "fixtures" / "bad_addon_import.py"
    violations = find_violations([str(fixture)])
    assert len(violations) == 1
    assert "requests" in violations[0]


def test_clean_addon_module_passes():
    fixture = Path(__file__).parent / "fixtures" / "addon_pkg" / "good_addon.py"
    violations = find_violations([str(fixture)])
    assert violations == []


def test_ignores_modules_without_addon_constant():
    # shared/addons/spec.py itself has no ADDON constant and is not an addon module —
    # the checker must only inspect files that actually define ADDON at module scope.
    violations = find_violations(["shared/addons/spec.py"])
    assert violations == []
