"""Unit tests for IntervalRegulator state I/O."""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from utilities.azure_pim_troubleshooter import (
    IntervalRegulator,
    RegulatorConfig,
    SidecarState,
)


def _cfg(env_path: Path, state_path: Path, log_path: Path) -> RegulatorConfig:
    return RegulatorConfig(
        env_file=env_path,
        state_file=state_path,
        log_file=log_path,
        min_seconds=30,
        max_seconds=600,
        default_seconds=60,
        anti_thrash_window=timedelta(minutes=5),
        recovery_window=timedelta(hours=6),
        rolling_429_window=timedelta(hours=1),
    )


class TestSidecarLoad:
    def test_load_when_missing_returns_default(self, tmp_env_file, tmp_state_file, tmp_log_file):
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        assert reg.state.current_interval_seconds == 60
        assert reg.state.last_429_timestamps == []

    def test_load_existing_state(self, tmp_env_file, tmp_state_file, tmp_log_file):
        tmp_state_file.write_text(json.dumps({
            "version": 1,
            "last_429_timestamps": ["2026-05-26T14:00:00+00:00"],
            "current_interval_seconds": 120,
            "last_adjustment_at": None,
            "last_adjustment_reason": None,
        }))
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        assert reg.state.current_interval_seconds == 120
        assert len(reg.state.last_429_timestamps) == 1

    def test_corrupt_state_archives_and_resets(self, tmp_env_file, tmp_state_file, tmp_log_file):
        tmp_state_file.write_text("{ not valid json")
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        # Reset to default; corrupt file archived.
        assert reg.state.current_interval_seconds == 60
        backups = list(tmp_state_file.parent.glob("state.json.bak.*"))
        assert len(backups) == 1


class TestSidecarSave:
    def test_save_round_trip(self, tmp_env_file, tmp_state_file, tmp_log_file):
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        reg.state.current_interval_seconds = 240
        reg._save_state()
        loaded = json.loads(tmp_state_file.read_text())
        assert loaded["current_interval_seconds"] == 240


class TestPruning:
    def test_records_older_than_7_days_are_pruned_on_save(self, tmp_env_file, tmp_state_file, tmp_log_file):
        old = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
        recent = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        reg.state.last_429_timestamps = [old, recent]
        reg._save_state()
        loaded = json.loads(tmp_state_file.read_text())
        assert len(loaded["last_429_timestamps"]) == 1
        assert loaded["last_429_timestamps"][0] == recent

    def test_prune_drops_unparseable_and_naive(self, tmp_env_file, tmp_state_file, tmp_log_file):
        """Naive timestamps and garbage strings must not crash; they're dropped/normalized."""
        naive = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")  # today, no tz info
        garbage = "not-a-date"
        recent_aware = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        reg.state.last_429_timestamps = [naive, garbage, recent_aware]
        reg._save_state()  # must not raise
        loaded = json.loads(tmp_state_file.read_text())
        # naive treated as UTC and kept (recent); garbage dropped; recent_aware kept
        assert garbage not in loaded["last_429_timestamps"]
        assert recent_aware in loaded["last_429_timestamps"]
        assert naive in loaded["last_429_timestamps"]

    def test_prune_to_empty_is_valid(self, tmp_env_file, tmp_state_file, tmp_log_file):
        old = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        reg.state.last_429_timestamps = [old, old]
        reg._save_state()
        loaded = json.loads(tmp_state_file.read_text())
        assert loaded["last_429_timestamps"] == []


class TestDryRun:
    def test_dry_run_does_not_write(self, tmp_env_file, tmp_state_file, tmp_log_file):
        cfg = _cfg(tmp_env_file, tmp_state_file, tmp_log_file)
        cfg.dry_run = True
        reg = IntervalRegulator(cfg)
        reg.state.current_interval_seconds = 999
        reg._save_state()
        assert not tmp_state_file.exists()


from utilities.azure_pim_troubleshooter import AdjustmentDecision, Direction


class TestBumpPolicy:
    def test_first_429_triggers_bump(self, tmp_env_file, tmp_state_file, tmp_log_file):
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        now = datetime.now(timezone.utc)
        decision = reg.record_429(now)
        assert decision.direction == Direction.BUMP
        assert decision.new_seconds == 120  # doubled from default 60

    def test_second_429_within_anti_thrash_does_not_bump_again(self, tmp_env_file, tmp_state_file, tmp_log_file):
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        now = datetime.now(timezone.utc)
        reg.record_429(now)
        # Second 429, 30 seconds later — inside the 5-min anti-thrash gate.
        decision = reg.record_429(now + timedelta(seconds=30))
        assert decision.direction == Direction.NONE

    def test_429_after_anti_thrash_bumps_again(self, tmp_env_file, tmp_state_file, tmp_log_file):
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        now = datetime.now(timezone.utc)
        reg.record_429(now)  # 60 -> 120
        decision = reg.record_429(now + timedelta(minutes=6))  # past anti-thrash
        assert decision.direction == Direction.BUMP
        assert decision.new_seconds == 240

    def test_bump_caps_at_max(self, tmp_env_file, tmp_state_file, tmp_log_file):
        cfg = _cfg(tmp_env_file, tmp_state_file, tmp_log_file)
        reg = IntervalRegulator(cfg)
        reg.state.current_interval_seconds = 500
        decision = reg.record_429(datetime.now(timezone.utc))
        assert decision.new_seconds == 600  # capped at max, not 1000

    def test_bump_already_at_max_returns_none(self, tmp_env_file, tmp_state_file, tmp_log_file):
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        reg.state.current_interval_seconds = 600  # already at max
        decision = reg.record_429(datetime.now(timezone.utc))
        assert decision.direction == Direction.NONE
        assert decision.new_seconds == 600


class TestRecoveryPolicy:
    def test_recovery_after_quiet_window(self, tmp_env_file, tmp_state_file, tmp_log_file):
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        reg.state.current_interval_seconds = 240
        # No 429s recorded, well past the 6h recovery window
        decision = reg.maybe_recover(datetime.now(timezone.utc))
        assert decision.direction == Direction.RECOVER
        assert decision.new_seconds == 120

    def test_no_recovery_when_recent_429(self, tmp_env_file, tmp_state_file, tmp_log_file):
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        reg.state.current_interval_seconds = 240
        reg.state.last_429_timestamps = [(datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()]
        decision = reg.maybe_recover(datetime.now(timezone.utc))
        assert decision.direction == Direction.NONE

    def test_no_recovery_when_at_min(self, tmp_env_file, tmp_state_file, tmp_log_file):
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        reg.state.current_interval_seconds = 30  # already at min
        decision = reg.maybe_recover(datetime.now(timezone.utc))
        assert decision.direction == Direction.NONE

    def test_recovery_floors_at_min(self, tmp_env_file, tmp_state_file, tmp_log_file):
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        reg.state.current_interval_seconds = 40  # halving would underflow min
        decision = reg.maybe_recover(datetime.now(timezone.utc))
        assert decision.new_seconds == 30  # floored, not 20


class TestEnvFileRewrite:
    def test_rewrites_existing_line(self, tmp_env_file, tmp_state_file, tmp_log_file):
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        reg.write_interval_to_env_file(180)
        content = tmp_env_file.read_text(encoding="utf-8")
        assert 'set "PIM_POLL_INTERVAL_SECONDS=180"' in content
        # Ensure the original 60 line is gone.
        assert 'set "PIM_POLL_INTERVAL_SECONDS=60"' not in content
        # Ensure other lines preserved.
        assert 'set "PIM_MIN_POLL_INTERVAL_SECONDS=30"' in content

    def test_appends_when_missing(self, tmp_path, tmp_state_file, tmp_log_file):
        env = tmp_path / "pim.env.bat"
        env.write_text("@echo off\nrem nothing here\n", encoding="utf-8")
        reg = IntervalRegulator(_cfg(env, tmp_state_file, tmp_log_file))
        reg.write_interval_to_env_file(150)
        assert 'set "PIM_POLL_INTERVAL_SECONDS=150"' in env.read_text(encoding="utf-8")

    def test_write_failure_logs_but_does_not_raise(self, tmp_path, tmp_state_file, tmp_log_file, monkeypatch):
        env = tmp_path / "pim.env.bat"
        env.write_text('set "PIM_POLL_INTERVAL_SECONDS=60"\n', encoding="utf-8")
        reg = IntervalRegulator(_cfg(env, tmp_state_file, tmp_log_file))
        monkeypatch.setattr("os.replace", lambda a, b: (_ for _ in ()).throw(OSError("locked")))
        # Must not raise
        reg.write_interval_to_env_file(180)


class TestSetxMirror:
    def test_setx_called_with_value(self, tmp_env_file, tmp_state_file, tmp_log_file, mocker):
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        run = mocker.patch("subprocess.run", return_value=mocker.Mock(returncode=0))
        reg.setx_interval(240)
        run.assert_called_once()
        args = run.call_args[0][0]
        assert args[0] == "setx"
        assert args[1] == "PIM_POLL_INTERVAL_SECONDS"
        assert args[2] == "240"

    def test_setx_failure_does_not_raise(self, tmp_env_file, tmp_state_file, tmp_log_file, mocker):
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        mocker.patch("subprocess.run", side_effect=FileNotFoundError("no setx"))
        reg.setx_interval(240)  # must not raise

    def test_updates_current_process_env(self, tmp_env_file, tmp_state_file, tmp_log_file, mocker, monkeypatch):
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        mocker.patch("subprocess.run", return_value=mocker.Mock(returncode=0))
        monkeypatch.delenv("PIM_POLL_INTERVAL_SECONDS", raising=False)
        ok = reg.apply_new_interval(240)
        assert ok is True
        assert os.environ.get("PIM_POLL_INTERVAL_SECONDS") == "240"

    def test_apply_new_interval_returns_true_on_success(self, tmp_env_file, tmp_state_file, tmp_log_file, mocker):
        mocker.patch("subprocess.run", return_value=mocker.Mock(returncode=0))
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        ok = reg.apply_new_interval(240)
        assert ok is True
        assert os.environ.get("PIM_POLL_INTERVAL_SECONDS") == "240"

    def test_apply_new_interval_aborts_on_file_failure(self, tmp_env_file, tmp_state_file, tmp_log_file, mocker, monkeypatch):
        # Force the file write to fail; setx and os.environ MUST NOT run.
        run = mocker.patch("subprocess.run", return_value=mocker.Mock(returncode=0))
        monkeypatch.delenv("PIM_POLL_INTERVAL_SECONDS", raising=False)
        monkeypatch.setattr("os.replace", lambda a, b: (_ for _ in ()).throw(OSError("locked")))
        reg = IntervalRegulator(_cfg(tmp_env_file, tmp_state_file, tmp_log_file))
        ok = reg.apply_new_interval(240)
        assert ok is False
        assert not run.called  # setx was NOT invoked
        assert "PIM_POLL_INTERVAL_SECONDS" not in os.environ  # current-process env NOT mutated
