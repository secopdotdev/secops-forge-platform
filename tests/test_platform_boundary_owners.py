"""Every G1 baseline path has a live (non-ABSENT) owner row (spec 8.1 "Owners")."""
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _rows(name):
    out = []
    for ln in (REPO / "scripts" / name).read_text().splitlines():
        if ln.strip():
            out.append(ln.split("\t"))
    return out


def _baseline_paths():
    return {ln.split(":")[0] for ln in (REPO / "scripts" / "platform_boundary_baseline.txt").read_text().splitlines() if ln.strip()}


def _assert_nonvacuous(base, root):
    """Non-empty baseline is required until the final marker exists."""
    if not (root / "scripts" / "platform_boundary_final").exists():
        assert base, "baseline must be non-empty until U7"


def test_owners_file_shape():
    rows = _rows("platform_boundary_owners.txt")
    assert rows, "owners file must not be empty"
    assert all(len(r) == 2 and r[0] and r[1] for r in rows)
    assert len({tuple(r) for r in rows}) == len(rows), "duplicate (path, owner) row"


def test_every_baseline_path_is_owned():
    base = _baseline_paths()
    _assert_nonvacuous(base, REPO)
    owners = {}
    for p, o in _rows("platform_boundary_owners.txt"):
        owners.setdefault(p, set()).add(o)
    missing = sorted(p for p in base if not any(not o.startswith("ABSENT-") for o in owners.get(p, ())))
    assert not missing, missing


def test_no_baseline_path_has_absent_owner():
    base = _baseline_paths()
    bad = sorted(p for p, o in _rows("platform_boundary_owners.txt") if o.startswith("ABSENT-") and p in base)
    assert not bad, bad


def test_nonvacuity_guard_depends_on_final_marker(tmp_path, monkeypatch):
    import pytest
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "platform_boundary_baseline.txt").write_text("")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(AssertionError):  # marker absent: empty baseline fails
        _assert_nonvacuous(set(), tmp_path)
    (tmp_path / "scripts" / "platform_boundary_final").write_text("")
    _assert_nonvacuous(set(), tmp_path)  # marker present: empty baseline passes
