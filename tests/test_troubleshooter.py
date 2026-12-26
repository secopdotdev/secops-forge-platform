"""Unit tests for HttpTroubleshooter facade."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from utilities.azure_pim_troubleshooter import (
    ErrorClass,
    HttpTroubleshooter,
    TroubleshooterConfig,
)


def _build(tmp_env_file, tmp_state_file, tmp_log_file, *, disabled=False, dry_run=False):
    return HttpTroubleshooter(TroubleshooterConfig(
        env_file=tmp_env_file,
        state_file=tmp_state_file,
        log_file=tmp_log_file,
        disabled=disabled,
        dry_run=dry_run,
    ))


class TestObserveDispatch:
    def test_2xx_is_no_op(self, tmp_env_file, tmp_state_file, tmp_log_file, fake_response_factory, mocker):
        ts = _build(tmp_env_file, tmp_state_file, tmp_log_file)
        run = mocker.patch("subprocess.run")
        ts.observe(fake_response_factory(200), ctx={"url": "https://x"})
        assert not run.called
        assert tmp_log_file.exists() is False

    def test_429_bumps_interval_and_escalates(self, tmp_env_file, tmp_state_file, tmp_log_file, fake_response_factory, mocker):
        mocker.patch("subprocess.run", return_value=mocker.Mock(returncode=0, stdout="BURNT_TOAST_FIRED"))
        ts = _build(tmp_env_file, tmp_state_file, tmp_log_file)
        ts.observe(fake_response_factory(429), ctx={"url": "https://x", "tenant_id": "t1"})
        assert tmp_log_file.exists()
        env_text = tmp_env_file.read_text()
        assert 'set "PIM_POLL_INTERVAL_SECONDS=120"' in env_text

    def test_disabled_is_full_no_op(self, tmp_env_file, tmp_state_file, tmp_log_file, fake_response_factory, mocker):
        run = mocker.patch("subprocess.run")
        ts = _build(tmp_env_file, tmp_state_file, tmp_log_file, disabled=True)
        ts.observe(fake_response_factory(429), ctx={"url": "https://x"})
        assert not run.called
        assert tmp_log_file.exists() is False

    def test_403_scope_missing_escalates(self, tmp_env_file, tmp_state_file, tmp_log_file, fake_response_factory, mocker):
        mocker.patch("subprocess.run", return_value=mocker.Mock(returncode=0, stdout="BURNT_TOAST_FIRED"))
        ts = _build(tmp_env_file, tmp_state_file, tmp_log_file)
        ts.observe(
            fake_response_factory(403, text='{"error":{"code":"InsufficientPrivileges"}}'),
            ctx={"url": "https://management.azure.com/subscriptions/abc"},
        )
        log_lines = tmp_log_file.read_text().strip().split("\n")
        assert any("scope_missing" in line for line in log_lines)


class TestExpectedStatuses:
    _EXPECTED = {403: frozenset({"Authorization_RequestDenied"})}

    def test_observe_skips_an_expected_status_and_code(self, tmp_env_file, tmp_state_file, tmp_log_file, fake_response_factory, mocker):
        run = mocker.patch("subprocess.run")
        ts = _build(tmp_env_file, tmp_state_file, tmp_log_file)
        ts.observe(
            fake_response_factory(403, text='{"error":{"code":"Authorization_RequestDenied"}}'),
            ctx={"url": "https://graph.microsoft.com/v1.0/me", "expected_statuses": self._EXPECTED},
        )
        assert tmp_log_file.exists() is False
        assert not run.called

    def test_observe_escalates_the_expected_status_with_another_code(self, tmp_env_file, tmp_state_file, tmp_log_file, fake_response_factory, mocker):
        mocker.patch("subprocess.run", return_value=mocker.Mock(returncode=0, stdout="BURNT_TOAST_FIRED"))
        ts = _build(tmp_env_file, tmp_state_file, tmp_log_file)
        ts.observe(
            fake_response_factory(403, text='{"error":{"code":"InsufficientPrivileges"}}'),
            ctx={"url": "https://graph.microsoft.com/v1.0/me", "expected_statuses": self._EXPECTED},
        )
        assert any("scope_missing" in line for line in tmp_log_file.read_text().strip().split("\n"))

    def test_observe_still_escalates_an_unexpected_status_when_expected_is_set(self, tmp_env_file, tmp_state_file, tmp_log_file, fake_response_factory, mocker):
        mocker.patch("subprocess.run", return_value=mocker.Mock(returncode=0, stdout="BURNT_TOAST_FIRED"))
        ts = _build(tmp_env_file, tmp_state_file, tmp_log_file)
        ts.observe(
            fake_response_factory(503, text=""),
            ctx={"url": "https://graph.microsoft.com/v1.0/me", "expected_statuses": self._EXPECTED},
        )
        assert any("upstream_down" in line for line in tmp_log_file.read_text().strip().split("\n"))


class TestObserveException:
    def test_ssl_error_escalates(self, tmp_env_file, tmp_state_file, tmp_log_file, mocker):
        mocker.patch("subprocess.run", return_value=mocker.Mock(returncode=0, stdout="BURNT_TOAST_FIRED"))
        import requests
        ts = _build(tmp_env_file, tmp_state_file, tmp_log_file)
        ts.observe_exception(
            requests.exceptions.SSLError("certificate verify failed"),
            ctx={"url": "https://x"},
        )
        text = tmp_log_file.read_text()
        assert "network_broken" in text


class TestNeverRaises:
    def test_observe_does_not_raise_when_save_state_fails(self, tmp_env_file, tmp_state_file, tmp_log_file, fake_response_factory, mocker):
        mocker.patch(
            "utilities.azure_pim_troubleshooter.IntervalRegulator._save_state",
            side_effect=PermissionError("disk locked"),
        )
        ts = _build(tmp_env_file, tmp_state_file, tmp_log_file)
        # Must not raise
        ts.observe(fake_response_factory(429), ctx={"url": "https://x"})

    def test_observe_does_not_raise_when_escalator_fails(self, tmp_env_file, tmp_state_file, tmp_log_file, fake_response_factory, mocker):
        mocker.patch(
            "utilities.azure_pim_troubleshooter.ToastEscalator.escalate",
            side_effect=RuntimeError("escalator boom"),
        )
        ts = _build(tmp_env_file, tmp_state_file, tmp_log_file)
        ts.observe(fake_response_factory(429), ctx={"url": "https://x"})

    def test_observe_exception_does_not_raise(self, tmp_env_file, tmp_state_file, tmp_log_file, mocker):
        mocker.patch(
            "utilities.azure_pim_troubleshooter.ToastEscalator.escalate",
            side_effect=RuntimeError("escalator boom"),
        )
        import requests
        ts = _build(tmp_env_file, tmp_state_file, tmp_log_file)
        ts.observe_exception(
            requests.exceptions.SSLError("certificate verify failed"),
            ctx={"url": "https://x"},
        )


class TestModuleLogging:
    def test_handler_attached_when_enabled(self, tmp_env_file, tmp_state_file, tmp_log_file):
        import logging
        import logging.handlers
        from shared.log_queue import deferred_targets
        _build(tmp_env_file, tmp_state_file, tmp_log_file)
        log = logging.getLogger("azure_pim_troubleshooter")
        assert any(isinstance(h, logging.handlers.RotatingFileHandler) for h in deferred_targets(log))

    def test_handler_idempotent(self, tmp_env_file, tmp_state_file, tmp_log_file):
        import logging
        import logging.handlers
        from shared.log_queue import deferred_targets
        _build(tmp_env_file, tmp_state_file, tmp_log_file)
        log = logging.getLogger("azure_pim_troubleshooter")
        count_before = sum(1 for h in deferred_targets(log) if isinstance(h, logging.handlers.RotatingFileHandler))
        _build(tmp_env_file, tmp_state_file, tmp_log_file)  # re-build
        count_after = sum(1 for h in deferred_targets(log) if isinstance(h, logging.handlers.RotatingFileHandler))
        assert count_before == count_after


class TestRateLimitedPersistenceFailure:
    def test_escalation_message_reflects_persistence_failure(
        self, tmp_env_file, tmp_state_file, tmp_log_file, fake_response_factory, mocker, monkeypatch
    ):
        # Force apply_new_interval to fail by blocking os.replace
        monkeypatch.setattr("os.replace", lambda a, b: (_ for _ in ()).throw(OSError("locked")))
        mocker.patch("subprocess.run", return_value=mocker.Mock(returncode=0, stdout=""))
        ts = _build(tmp_env_file, tmp_state_file, tmp_log_file)
        ts.observe(fake_response_factory(429), ctx={"url": "https://x"})
        # Check log: fix_hint should mention "COULD NOT be persisted"
        import json as _json
        lines = [_json.loads(l) for l in tmp_log_file.read_text().strip().split("\n")]
        rl_lines = [l for l in lines if l["error_class"] == "rate_limited"]
        assert len(rl_lines) == 1
        assert "COULD NOT be persisted" in rl_lines[0]["fix_hint"]
