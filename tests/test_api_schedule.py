"""Hermetic tests for api.pim GET /schedule and PUT /schedule routes.

Mocks:
- subprocess.run (no real Task Scheduler)
- api.pim.read_heartbeat (no real heartbeat file)

Config writes use a tmp_path repo root so write_pim_schedule / load_config
both operate on throwaway files.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

import api.pim as pim
from server import app
from tests.forge_client import forge_headers


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as c:
        yield c


def _status_json(registered: bool = True) -> str:
    """Minimal pim-schedule.ps1 Status output (matching real script schema)."""
    if not registered:
        return json.dumps({
            "registered": False,
            "task_name": "\\SECOPS\\SECOPS-FORGE-PIM-Daily",
            "last_run_time": None,
            "last_task_result": None,
            "next_run_time": None,
        })
    return json.dumps({
        "registered": True,
        "task_name": "\\SECOPS\\SECOPS-FORGE-PIM-Daily",
        "task_state": "Ready",
        "trigger_time": "07:00",
        "last_run_time": "2026-06-28T07:00:00+00:00",
        "last_task_result": 0,
        "next_run_time": "2026-06-29T07:00:00+00:00",
    })


def _mock_subprocess(stdout: str = "", returncode: int = 0):
    """Return a CompletedProcess-like mock suitable for subprocess.run."""
    return CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr="")


@pytest.fixture
def fresh_config(tmp_path, monkeypatch):
    """Redirect config I/O to tmp_path so tests don't touch the real config.local.toml.

    Also stubs rw_is_unlocked() to True so existing schedule-write tests pass
    without unlocking credentials.  Tests that verify the RW gate explicitly
    override this with patch.object(sec, "rw_is_unlocked", return_value=False).
    """
    import api.secrets as _sec
    monkeypatch.setattr("shared.config._repo_root", lambda: tmp_path)
    # Also redirect pim settings path (for completeness; not exercised by schedule routes).
    settings_path = tmp_path / "pim-settings.json"
    monkeypatch.setattr("shared.config.pim_settings_path", lambda: settings_path)
    monkeypatch.setattr(_sec, "rw_is_unlocked", lambda: True)
    return tmp_path


@pytest.fixture
def fresh_heartbeat():
    """Return a recent (non-stale) heartbeat dict."""
    from datetime import datetime, timezone
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "exit_code": 0,
        "roles_activated": 3,
        "detail": "",
    }


# ---------------------------------------------------------------------------
# GET /schedule
# ---------------------------------------------------------------------------

async def test_get_schedule_returns_config_and_status(client, fresh_config, fresh_heartbeat):
    """GET /schedule returns schedule config fields + Task Scheduler status."""
    mock_cp = _mock_subprocess(stdout=_status_json(registered=True))
    with patch.object(pim.subprocess, "run", return_value=mock_cp), \
         patch("api.pim.read_heartbeat", return_value=fresh_heartbeat):
        r = await client.get("/api/pim/schedule")

    assert r.status_code == 200
    data = r.json()

    # Config fields (from defaults since fresh_config has no local toml)
    assert data["enabled"] is False
    assert data["time"] == "07:00"
    assert isinstance(data["justification"], str)
    assert isinstance(data["planes"], str)

    # Task Scheduler fields (from mocked Status output)
    assert data["registered"] is True
    assert data["last_run"] == "2026-06-28T07:00:00+00:00"
    assert data["last_result"] == 0
    assert data["next_run"] == "2026-06-29T07:00:00+00:00"

    # Heartbeat (fresh → not stale)
    assert data["heartbeat_stale"] is False


async def test_get_schedule_task_absent(client, fresh_config, fresh_heartbeat):
    """GET /schedule returns registered=False when task is not registered."""
    mock_cp = _mock_subprocess(stdout=_status_json(registered=False))
    with patch.object(pim.subprocess, "run", return_value=mock_cp), \
         patch("api.pim.read_heartbeat", return_value=fresh_heartbeat):
        r = await client.get("/api/pim/schedule")

    assert r.status_code == 200
    data = r.json()
    assert data["registered"] is False
    assert data["last_run"] is None
    assert data["last_result"] is None
    assert data["next_run"] is None


async def test_get_schedule_degrades_when_subprocess_raises(client, fresh_config):
    """GET /schedule returns 200 with None fields if PowerShell cannot be reached."""
    with patch.object(pim.subprocess, "run", side_effect=Exception("powershell not found")), \
         patch("api.pim.read_heartbeat", return_value=None):
        r = await client.get("/api/pim/schedule")

    assert r.status_code == 200
    data = r.json()
    assert data["registered"] is None
    assert data["last_run"] is None
    assert data["heartbeat_stale"] is True  # None heartbeat → stale


async def test_get_schedule_heartbeat_stale_when_old(client, fresh_config):
    """heartbeat_stale=True when heartbeat is older than 26h."""
    from datetime import datetime, timedelta, timezone
    old_hb = {
        "timestamp": (datetime.now(timezone.utc) - timedelta(hours=27)).isoformat(),
        "exit_code": 0,
        "roles_activated": 2,
        "detail": "",
    }
    mock_cp = _mock_subprocess(stdout=_status_json(registered=True))
    with patch.object(pim.subprocess, "run", return_value=mock_cp), \
         patch("api.pim.read_heartbeat", return_value=old_hb):
        r = await client.get("/api/pim/schedule")

    assert r.status_code == 200
    assert r.json()["heartbeat_stale"] is True


# ---------------------------------------------------------------------------
# PUT /schedule — validation
# ---------------------------------------------------------------------------

async def test_put_schedule_rejects_invalid_time_25_00(client, fresh_config):
    """PUT /schedule returns 422 for out-of-range hour (25:00)."""
    with patch.object(pim.subprocess, "run", return_value=_mock_subprocess()), \
         patch("api.pim.read_heartbeat", return_value=None):
        r = await client.put("/api/pim/schedule", json={
            "enabled": True,
            "time": "25:00",
        })
    assert r.status_code == 422


async def test_put_schedule_rejects_informal_time_format(client, fresh_config):
    """PUT /schedule returns 422 for non-HH:MM formats like '7am'."""
    with patch.object(pim.subprocess, "run", return_value=_mock_subprocess()), \
         patch("api.pim.read_heartbeat", return_value=None):
        r = await client.put("/api/pim/schedule", json={
            "enabled": True,
            "time": "7am",
        })
    assert r.status_code == 422


async def test_put_schedule_rejects_missing_leading_zero(client, fresh_config):
    """PUT /schedule rejects '7:00' (must be '07:00')."""
    with patch.object(pim.subprocess, "run", return_value=_mock_subprocess()), \
         patch("api.pim.read_heartbeat", return_value=None):
        r = await client.put("/api/pim/schedule", json={
            "enabled": True,
            "time": "7:00",
        })
    assert r.status_code == 422


async def test_put_schedule_accepts_valid_times(client, fresh_config, fresh_heartbeat):
    """PUT /schedule accepts valid 24-hour times."""
    mock_cp_status = _mock_subprocess(stdout=_status_json(registered=True))
    mock_cp_register = _mock_subprocess()
    with patch.object(pim.subprocess, "run", side_effect=[mock_cp_register, mock_cp_status]), \
         patch("api.pim.read_heartbeat", return_value=fresh_heartbeat), \
         patch("api.pim.write_pim_schedule", return_value=True) as mock_write:
        r = await client.put("/api/pim/schedule", json={
            "enabled": True,
            "time": "23:59",
            "justification": "Test run",
            "planes": "entra",
        })

    assert r.status_code == 200
    mock_write.assert_called_once_with(
        enabled=True,
        time="23:59",
        justification="Test run",
        planes="entra",
    )


# ---------------------------------------------------------------------------
# PUT /schedule — persistence
# ---------------------------------------------------------------------------

async def test_put_schedule_persists_via_write_pim_schedule(client, fresh_config, fresh_heartbeat):
    """PUT /schedule calls write_pim_schedule with the supplied values."""
    mock_cp_status = _mock_subprocess(stdout=_status_json(registered=False))
    mock_cp_register = _mock_subprocess()
    with patch.object(pim.subprocess, "run", side_effect=[mock_cp_register, mock_cp_status]), \
         patch("api.pim.read_heartbeat", return_value=fresh_heartbeat), \
         patch("api.pim.write_pim_schedule", return_value=True) as mock_write:
        r = await client.put("/api/pim/schedule", json={
            "enabled": True,
            "time": "08:30",
            "justification": "Morning PIM",
            "planes": "both",
        })

    assert r.status_code == 200
    mock_write.assert_called_once_with(
        enabled=True,
        time="08:30",
        justification="Morning PIM",
        planes="both",
    )


async def test_put_schedule_persists_to_toml_with_tmp_root(client, fresh_config, fresh_heartbeat):
    """Integration: write_pim_schedule actually writes config.local.toml in tmp_path."""
    # Don't mock write_pim_schedule — let the real function run against fresh_config
    mock_cp_status = _mock_subprocess(stdout=_status_json(registered=True))
    mock_cp_register = _mock_subprocess()
    with patch.object(pim.subprocess, "run", side_effect=[mock_cp_register, mock_cp_status]), \
         patch("api.pim.read_heartbeat", return_value=fresh_heartbeat):
        r = await client.put("/api/pim/schedule", json={
            "enabled": True,
            "time": "09:15",
            "justification": "Daily SOC",
            "planes": "arm",
        })

    assert r.status_code == 200
    local_toml = fresh_config / "config.local.toml"
    assert local_toml.exists(), "config.local.toml should have been written"
    text = local_toml.read_text(encoding="utf-8")
    assert "09:15" in text
    assert "Daily SOC" in text
    assert "arm" in text


# ---------------------------------------------------------------------------
# PUT /schedule — subprocess dispatch
# ---------------------------------------------------------------------------

async def test_put_schedule_enabled_calls_register(client, fresh_config, fresh_heartbeat):
    """PUT /schedule with enabled=True calls Register -Time."""
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        # First call = Register; second call = Status (from _schedule_payload)
        if "-Action" in cmd and "Register" in cmd:
            return _mock_subprocess()
        return _mock_subprocess(stdout=_status_json(registered=True))

    with patch.object(pim.subprocess, "run", side_effect=fake_run), \
         patch("api.pim.read_heartbeat", return_value=fresh_heartbeat), \
         patch("api.pim.write_pim_schedule", return_value=True):
        r = await client.put("/api/pim/schedule", json={
            "enabled": True,
            "time": "07:30",
        })

    assert r.status_code == 200
    # Find the Register call
    register_calls = [c for c in calls if "Register" in c]
    assert register_calls, "Expected a Register call"
    reg_cmd = register_calls[0]
    assert "-Action" in reg_cmd
    assert "Register" in reg_cmd
    assert "-Time" in reg_cmd
    assert "07:30" in reg_cmd


async def test_put_schedule_disabled_calls_unregister(client, fresh_config, fresh_heartbeat):
    """PUT /schedule with enabled=False calls Unregister."""
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if "-Action" in cmd and "Unregister" in cmd:
            return _mock_subprocess()
        return _mock_subprocess(stdout=_status_json(registered=False))

    with patch.object(pim.subprocess, "run", side_effect=fake_run), \
         patch("api.pim.read_heartbeat", return_value=fresh_heartbeat), \
         patch("api.pim.write_pim_schedule", return_value=True):
        r = await client.put("/api/pim/schedule", json={
            "enabled": False,
            "time": "07:00",
        })

    assert r.status_code == 200
    unregister_calls = [c for c in calls if "Unregister" in c]
    assert unregister_calls, "Expected an Unregister call"


# ---------------------------------------------------------------------------
# PUT /schedule — optional fields inherit current config
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# RW auth gate — PUT /schedule (regression: gate unconfirmed in live audit)
# ---------------------------------------------------------------------------

async def test_put_schedule_requires_rw_unlock_409(client, fresh_config):
    """PUT /api/pim/schedule must return 409 when RW credentials are locked.

    Regression guard: same missing-gate class as PUT /settings (confirmed HIGH
    finding in live credential-validation audit).  Schedule writes (enabled,
    time, justification) register/unregister the Windows Scheduled Task and must
    require RW unlock.
    """
    import api.secrets as sec
    with patch.object(sec, "rw_is_unlocked", return_value=False):
        r = await client.put("/api/pim/schedule", json={
            "enabled": True,
            "time": "07:00",
        })
    assert r.status_code == 409, (
        f"Expected 409 when RW locked; got {r.status_code}: {r.text}"
    )


async def test_put_schedule_allowed_when_rw_unlocked(client, fresh_config, fresh_heartbeat):
    """PUT /api/pim/schedule succeeds (200) when RW credentials are unlocked."""
    mock_cp_status = _mock_subprocess(stdout=_status_json(registered=True))
    mock_cp_register = _mock_subprocess()
    import api.secrets as sec
    with patch.object(sec, "rw_is_unlocked", return_value=True), \
         patch.object(pim.subprocess, "run", side_effect=[mock_cp_register, mock_cp_status]), \
         patch("api.pim.read_heartbeat", return_value=fresh_heartbeat), \
         patch("api.pim.write_pim_schedule", return_value=True):
        r = await client.put("/api/pim/schedule", json={
            "enabled": True,
            "time": "07:00",
        })
    assert r.status_code == 200


# ---------------------------------------------------------------------------
# PUT /schedule — optional fields inherit current config
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# PIM-03 — multi-time scheduling
# ---------------------------------------------------------------------------

async def test_get_schedule_returns_times_list_falls_back_to_single_time(
    client, fresh_config, fresh_heartbeat,
):
    """GET /schedule returns a `times` list; an untouched config falls back to
    [schedule_time] -- back-compat for a pre-PIM-03 deployment."""
    mock_cp = _mock_subprocess(stdout=_status_json(registered=True))
    with patch.object(pim.subprocess, "run", return_value=mock_cp), \
         patch("api.pim.read_heartbeat", return_value=fresh_heartbeat):
        r = await client.get("/api/pim/schedule")

    assert r.status_code == 200
    data = r.json()
    assert data["times"] == ["07:00"]
    assert data["time"] == "07:00"  # legacy field stays in sync with times[0]


async def test_put_schedule_rejects_invalid_entry_in_times_list(client, fresh_config):
    """PUT /schedule 422s when ANY entry in `times` fails HH:MM validation."""
    with patch.object(pim.subprocess, "run", return_value=_mock_subprocess()), \
         patch("api.pim.read_heartbeat", return_value=None):
        r = await client.put("/api/pim/schedule", json={
            "enabled": True,
            "time": "07:00",
            "times": ["07:00", "25:00"],
        })
    assert r.status_code == 422


async def test_put_schedule_accepts_valid_times_list(client, fresh_config, fresh_heartbeat):
    """PUT /schedule with a valid `times` list persists all entries and
    registers one trigger per entry via -Times (comma-separated)."""
    mock_cp_status = _mock_subprocess(stdout=_status_json(registered=True))
    mock_cp_register = _mock_subprocess()
    with patch.object(pim.subprocess, "run", side_effect=[mock_cp_register, mock_cp_status]), \
         patch("api.pim.read_heartbeat", return_value=fresh_heartbeat), \
         patch("api.pim.write_pim_schedule", return_value=True) as mock_write:
        r = await client.put("/api/pim/schedule", json={
            "enabled": True,
            "time": "07:00",
            "times": ["07:00", "13:00", "19:00"],
            "justification": "Multi-window",
            "planes": "both",
        })

    assert r.status_code == 200
    mock_write.assert_called_once_with(
        enabled=True,
        time="07:00",
        justification="Multi-window",
        planes="both",
        times=["07:00", "13:00", "19:00"],
    )


async def test_put_schedule_multi_time_dispatches_dash_times_flag(
    client, fresh_config, fresh_heartbeat,
):
    """PUT /schedule with `times` calls pim-schedule.ps1 -Action Register -Times
    <comma-separated>, NOT the legacy single -Time flag."""
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if "-Action" in cmd and "Register" in cmd:
            return _mock_subprocess()
        return _mock_subprocess(stdout=_status_json(registered=True))

    with patch.object(pim.subprocess, "run", side_effect=fake_run), \
         patch("api.pim.read_heartbeat", return_value=fresh_heartbeat), \
         patch("api.pim.write_pim_schedule", return_value=True):
        r = await client.put("/api/pim/schedule", json={
            "enabled": True,
            "time": "07:00",
            "times": ["07:00", "19:00"],
        })

    assert r.status_code == 200
    register_calls = [c for c in calls if "Register" in c]
    assert register_calls, "Expected a Register call"
    reg_cmd = register_calls[0]
    assert "-Times" in reg_cmd
    assert "07:00,19:00" in reg_cmd
    assert "-Time" not in reg_cmd  # legacy flag must not ALSO be sent


async def test_put_schedule_legacy_single_time_still_uses_dash_time_flag(
    client, fresh_config, fresh_heartbeat,
):
    """Omitting `times` entirely preserves the exact pre-PIM-03 -Time dispatch."""
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if "-Action" in cmd and "Register" in cmd:
            return _mock_subprocess()
        return _mock_subprocess(stdout=_status_json(registered=True))

    with patch.object(pim.subprocess, "run", side_effect=fake_run), \
         patch("api.pim.read_heartbeat", return_value=fresh_heartbeat), \
         patch("api.pim.write_pim_schedule", return_value=True):
        r = await client.put("/api/pim/schedule", json={
            "enabled": True,
            "time": "07:30",
        })

    assert r.status_code == 200
    register_calls = [c for c in calls if "Register" in c]
    reg_cmd = register_calls[0]
    assert "-Time" in reg_cmd
    assert "-Times" not in reg_cmd
    assert "07:30" in reg_cmd


async def test_put_schedule_inherits_justification_when_omitted(client, fresh_config, fresh_heartbeat):
    """PUT /schedule without justification inherits the current config value."""
    mock_cp_status = _mock_subprocess(stdout=_status_json(registered=False))
    mock_cp_register = _mock_subprocess()
    with patch.object(pim.subprocess, "run", side_effect=[mock_cp_register, mock_cp_status]), \
         patch("api.pim.read_heartbeat", return_value=fresh_heartbeat), \
         patch("api.pim.write_pim_schedule", return_value=True) as mock_write:
        r = await client.put("/api/pim/schedule", json={
            "enabled": True,
            "time": "07:00",
        })

    assert r.status_code == 200
    _call_kwargs = mock_write.call_args
    # justification should be the default string, not None or empty
    saved_justification = _call_kwargs.kwargs["justification"]
    assert saved_justification  # non-empty
    assert saved_justification is not None
