"""Tests for shared.schedule — heartbeat write/read/is_stale and CLI main().

All tests are hermetic:
- Use tmp_path (pytest fixture) instead of the real ~/.secops-forge/.
- No network, no Task Scheduler, no real home directory.
- Clock-independent where possible; explicit timestamps otherwise.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from shared.schedule import heartbeat_path, is_stale, main, read_heartbeat, write_heartbeat


# ── heartbeat_path() ──────────────────────────────────────────────────────────

def test_heartbeat_path_is_under_secops_forge_dir(tmp_path, monkeypatch):
    """heartbeat_path() must resolve to ~/.secops-forge/pim-schedule-last-run.json."""
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    p = heartbeat_path()
    assert p.name == "pim-schedule-last-run.json"
    assert p.parent.name == ".secops-forge"


def test_heartbeat_path_creates_parent(tmp_path, monkeypatch):
    """heartbeat_path() creates the parent directory on first call."""
    # Redirect Path.home() to tmp_path so we don't touch the real home.
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    p = heartbeat_path()
    assert p.parent.is_dir()


# ── write_heartbeat() ─────────────────────────────────────────────────────────

def test_write_heartbeat_creates_file(tmp_path):
    """write_heartbeat creates the JSON file at the given path."""
    p = tmp_path / "hb.json"
    write_heartbeat(exit_code=0, roles_activated=3, detail="ok", path=p)
    assert p.exists()


def test_write_heartbeat_round_trip(tmp_path):
    """write_heartbeat + read_heartbeat returns a dict with all expected keys."""
    p = tmp_path / "hb.json"
    write_heartbeat(exit_code=0, roles_activated=5, detail="planes=both", path=p)
    hb = read_heartbeat(path=p)
    assert hb is not None
    assert hb["exit_code"] == 0
    assert hb["roles_activated"] == 5
    assert hb["detail"] == "planes=both"
    assert "timestamp" in hb


def test_write_heartbeat_timestamp_is_utc_aware(tmp_path):
    """The timestamp stored by write_heartbeat is timezone-aware UTC ISO-8601."""
    p = tmp_path / "hb.json"
    write_heartbeat(exit_code=0, roles_activated=0, path=p)
    hb = read_heartbeat(path=p)
    assert hb is not None
    ts = datetime.fromisoformat(hb["timestamp"])
    # Must be timezone-aware (not naive)
    assert ts.tzinfo is not None
    # Must be within a few seconds of now (UTC)
    now = datetime.now(timezone.utc)
    delta = abs((now - ts).total_seconds())
    assert delta < 5, f"Timestamp too far from now: {delta}s"


def test_write_heartbeat_is_atomic(tmp_path, monkeypatch):
    """A crash during write (simulated by patching os.replace) leaves no partial file."""
    import os
    p = tmp_path / "hb.json"

    # Simulate a crash after the .tmp is written but before os.replace completes.
    def _failing_replace(src, dst):
        # The .tmp sibling exists at this point; simulating the crash means we
        # leave it in place (don't call the real replace) and raise.
        raise OSError("simulated disk-full crash")

    monkeypatch.setattr(os, "replace", _failing_replace)
    # write_heartbeat must absorb the error (never raise)
    write_heartbeat(exit_code=0, roles_activated=0, path=p)

    # The target file must NOT exist (only the .tmp sibling might, left by the crash).
    assert not p.exists(), "Target heartbeat must not exist after simulated crash"


def test_write_heartbeat_overwrites_previous(tmp_path):
    """A second write replaces the first atomically."""
    p = tmp_path / "hb.json"
    write_heartbeat(exit_code=0, roles_activated=1, detail="first", path=p)
    write_heartbeat(exit_code=1, roles_activated=0, detail="second", path=p)
    hb = read_heartbeat(path=p)
    assert hb is not None
    assert hb["exit_code"] == 1
    assert hb["detail"] == "second"


def test_write_heartbeat_default_detail_is_empty_string(tmp_path):
    """detail defaults to empty string when not supplied."""
    p = tmp_path / "hb.json"
    write_heartbeat(exit_code=0, roles_activated=0, path=p)
    hb = read_heartbeat(path=p)
    assert hb is not None
    assert hb["detail"] == ""


def test_write_heartbeat_never_raises_on_io_error(tmp_path, monkeypatch):
    """write_heartbeat absorbs I/O errors silently — never raises."""
    import os
    monkeypatch.setattr(os, "replace", lambda *_: (_ for _ in ()).throw(OSError("fail")))
    # Should not raise
    write_heartbeat(exit_code=0, roles_activated=0, path=tmp_path / "hb.json")


# ── read_heartbeat() ──────────────────────────────────────────────────────────

def test_read_heartbeat_missing_file_returns_none(tmp_path):
    """read_heartbeat returns None for a nonexistent file."""
    p = tmp_path / "does_not_exist.json"
    assert read_heartbeat(path=p) is None


def test_read_heartbeat_corrupt_json_returns_none(tmp_path):
    """read_heartbeat returns None (never raises) for corrupt JSON."""
    p = tmp_path / "hb.json"
    p.write_text("NOT JSON {{{{", encoding="utf-8")
    assert read_heartbeat(path=p) is None


def test_read_heartbeat_non_dict_json_returns_none(tmp_path):
    """read_heartbeat returns None for valid JSON that is not a dict."""
    p = tmp_path / "hb.json"
    p.write_text(json.dumps([1, 2, 3]), encoding="utf-8")
    assert read_heartbeat(path=p) is None


def test_read_heartbeat_valid_returns_dict(tmp_path):
    """read_heartbeat returns the dict for a valid heartbeat file."""
    p = tmp_path / "hb.json"
    payload = {"timestamp": "2026-06-28T07:00:00+00:00", "exit_code": 0,
               "roles_activated": 2, "detail": "ok"}
    p.write_text(json.dumps(payload), encoding="utf-8")
    hb = read_heartbeat(path=p)
    assert hb == payload


# ── is_stale() ────────────────────────────────────────────────────────────────

def test_is_stale_none_is_stale():
    """None heartbeat is always stale."""
    assert is_stale(None) is True


def test_is_stale_missing_timestamp_key_is_stale():
    """A dict without 'timestamp' is stale."""
    assert is_stale({"exit_code": 0}) is True


def test_is_stale_empty_timestamp_is_stale():
    """An empty timestamp string is stale."""
    assert is_stale({"timestamp": ""}) is True


def test_is_stale_unparseable_timestamp_is_stale():
    """An unparseable timestamp is stale."""
    assert is_stale({"timestamp": "not-a-date"}) is True


def test_is_stale_fresh_timestamp_is_not_stale():
    """A timestamp 1 hour old is NOT stale with max_age_hours=26."""
    ts = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    hb = {"timestamp": ts, "exit_code": 0, "roles_activated": 0, "detail": ""}
    assert is_stale(hb, max_age_hours=26) is False


def test_is_stale_old_timestamp_is_stale():
    """A timestamp 30 hours old IS stale with max_age_hours=26."""
    ts = (datetime.now(timezone.utc) - timedelta(hours=30)).isoformat()
    hb = {"timestamp": ts, "exit_code": 0, "roles_activated": 0, "detail": ""}
    assert is_stale(hb, max_age_hours=26) is True


def test_is_stale_exactly_at_boundary():
    """A timestamp exactly at max_age_hours is stale (strictly greater check)."""
    ts = (datetime.now(timezone.utc) - timedelta(hours=26, seconds=1)).isoformat()
    hb = {"timestamp": ts}
    assert is_stale(hb, max_age_hours=26) is True


def test_is_stale_just_under_boundary():
    """A timestamp just under max_age_hours is NOT stale."""
    ts = (datetime.now(timezone.utc) - timedelta(hours=25, minutes=59)).isoformat()
    hb = {"timestamp": ts}
    assert is_stale(hb, max_age_hours=26) is False


def test_is_stale_custom_max_age():
    """max_age_hours is configurable."""
    ts = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
    hb = {"timestamp": ts}
    assert is_stale(hb, max_age_hours=2) is True
    assert is_stale(hb, max_age_hours=4) is False


def test_is_stale_naive_timestamp_treated_as_utc():
    """A naive ISO timestamp is treated as UTC (defensive; write always writes aware)."""
    # write_heartbeat always writes timezone-aware, but read_heartbeat is liberal.
    ts = (datetime.now(timezone.utc) - timedelta(hours=1)).replace(tzinfo=None).isoformat()
    hb = {"timestamp": ts}
    # 1 hour old, max_age 26h → not stale
    assert is_stale(hb, max_age_hours=26) is False


def test_write_then_is_stale_fresh(tmp_path):
    """A freshly written heartbeat is not stale (end-to-end)."""
    p = tmp_path / "hb.json"
    write_heartbeat(exit_code=0, roles_activated=2, detail="test", path=p)
    hb = read_heartbeat(path=p)
    assert is_stale(hb, max_age_hours=26) is False


# ── main() CLI ────────────────────────────────────────────────────────────────
# All CLI tests redirect heartbeat output via monkeypatched Path.home so the
# real ~/.secops-forge/pim-schedule-last-run.json is never touched.

def test_cli_write_basic(tmp_path, monkeypatch):
    """main(['write','--exit-code','3','--detail','x']) writes exit_code=3, detail='x'."""
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    rc = main(["write", "--exit-code", "3", "--detail", "x"])
    assert rc == 0
    hb_file = tmp_path / ".secops-forge" / "pim-schedule-last-run.json"
    assert hb_file.exists(), "Heartbeat file must be created by CLI"
    hb = json.loads(hb_file.read_text(encoding="utf-8"))
    assert hb["exit_code"] == 3
    assert hb["detail"] == "x"


def test_cli_write_roles_default_zero(tmp_path, monkeypatch):
    """--roles defaults to 0 when omitted."""
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    main(["write", "--exit-code", "0"])
    hb_file = tmp_path / ".secops-forge" / "pim-schedule-last-run.json"
    hb = json.loads(hb_file.read_text(encoding="utf-8"))
    assert hb["roles_activated"] == 0


def test_cli_write_roles_explicit(tmp_path, monkeypatch):
    """--roles N is recorded as roles_activated=N."""
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    main(["write", "--exit-code", "0", "--roles", "7"])
    hb_file = tmp_path / ".secops-forge" / "pim-schedule-last-run.json"
    hb = json.loads(hb_file.read_text(encoding="utf-8"))
    assert hb["roles_activated"] == 7


def test_cli_write_timestamp_utc_aware(tmp_path, monkeypatch):
    """The timestamp written via CLI is timezone-aware UTC."""
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    main(["write", "--exit-code", "1", "--detail", "cli-ts-test"])
    hb_file = tmp_path / ".secops-forge" / "pim-schedule-last-run.json"
    hb = json.loads(hb_file.read_text(encoding="utf-8"))
    ts = datetime.fromisoformat(hb["timestamp"])
    assert ts.tzinfo is not None, "Timestamp must be timezone-aware"
    delta = abs((datetime.now(timezone.utc) - ts).total_seconds())
    assert delta < 5, f"Timestamp too far from now: {delta}s"


def test_cli_write_detail_default_empty(tmp_path, monkeypatch):
    """--detail defaults to empty string when omitted."""
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    main(["write", "--exit-code", "0"])
    hb_file = tmp_path / ".secops-forge" / "pim-schedule-last-run.json"
    hb = json.loads(hb_file.read_text(encoding="utf-8"))
    assert hb["detail"] == ""


def test_cli_no_subcommand_returns_nonzero(capsys):
    """main() with no subcommand returns 1 (usage error)."""
    rc = main([])
    assert rc == 1


def test_cli_write_exit_code_zero(tmp_path, monkeypatch):
    """main() returns 0 on a successful write."""
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    rc = main(["write", "--exit-code", "0"])
    assert rc == 0
