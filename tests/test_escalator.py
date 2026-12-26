"""Unit tests for ToastEscalator."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from utilities.azure_pim_troubleshooter import (
    Escalation,
    ErrorClass,
    ToastEscalator,
    EscalatorConfig,
)


def _esc(cls: ErrorClass, env_var: str | None = None, value: str | None = None) -> Escalation:
    return Escalation(
        error_class=cls,
        one_line=f"{cls.value} occurred",
        fix_hint="Try fixing it",
        suspect_env_var=env_var,
        suspect_value=value,
    )


class TestStderrBanner:
    def test_stderr_written(self, tmp_log_file, capsys):
        esc = ToastEscalator(EscalatorConfig(log_file=tmp_log_file, enable_toast=False))
        esc.escalate(_esc(ErrorClass.SCOPE_MISSING))
        captured = capsys.readouterr()
        assert "[PIM-TROUBLESHOOTER]" in captured.err
        assert "scope_missing" in captured.err.lower()


class TestJsonlLog:
    def test_log_line_appended(self, tmp_log_file):
        esc = ToastEscalator(EscalatorConfig(log_file=tmp_log_file, enable_toast=False))
        esc.escalate(_esc(ErrorClass.TENANT_MISROUTED, "AZURE_TENANT_IDS", "abc-123"))
        lines = tmp_log_file.read_text(encoding="utf-8").strip().split("\n")
        assert len(lines) == 1
        record = json.loads(lines[0])
        assert record["error_class"] == "tenant_misrouted"
        assert record["suspect_env_var"] == "AZURE_TENANT_IDS"
        assert record["suspect_value"] == "abc-123"


class TestToastDispatch:
    def test_toast_calls_subprocess_when_enabled(self, tmp_log_file, mocker):
        mocker.patch.object(ToastEscalator, "_is_interactive_session", return_value=True)
        run = mocker.patch("subprocess.run", return_value=mocker.Mock(returncode=0, stdout="BURNT_TOAST_FIRED"))
        esc = ToastEscalator(EscalatorConfig(log_file=tmp_log_file, enable_toast=True))
        esc.escalate(_esc(ErrorClass.RATE_LIMITED))
        # At least one PowerShell or msg invocation.
        assert run.called

    def test_toast_subprocess_failure_does_not_raise(self, tmp_log_file, mocker):
        mocker.patch.object(ToastEscalator, "_is_interactive_session", return_value=True)
        mocker.patch("subprocess.run", side_effect=OSError("nope"))
        esc = ToastEscalator(EscalatorConfig(log_file=tmp_log_file, enable_toast=True))
        # Must not raise.
        esc.escalate(_esc(ErrorClass.RATE_LIMITED))

    def test_burnttoast_absent_falls_back_to_msg(self, tmp_log_file, mocker):
        """When BurntToast is not installed, PS exits 0 with empty stdout — must NOT count as fired; fallback runs."""
        mocker.patch.object(ToastEscalator, "_is_interactive_session", return_value=True)
        run = mocker.patch("subprocess.run", return_value=mocker.Mock(returncode=0, stdout=""))
        esc = ToastEscalator(EscalatorConfig(log_file=tmp_log_file, enable_toast=True))
        esc.escalate(_esc(ErrorClass.RATE_LIMITED))
        # Two subprocess calls: PowerShell BurntToast attempt + msg * fallback.
        assert run.call_count == 2
        # The two calls should be: ['powershell.exe', ...] and ['msg', '*', ...]
        all_args = [c[0][0] for c in run.call_args_list]
        assert all_args[0][0] == "powershell.exe"
        assert all_args[1][0] == "msg"
        # gap: msg fallback must stay on-screen until the operator manually
        # dismisses it (/TIME:0), not auto-close after msg.exe's short default.
        assert "/TIME:0" in all_args[1]

    def test_burnttoast_present_does_not_fallback(self, tmp_log_file, mocker):
        """When BurntToast fires (sentinel present), msg * MUST NOT also run."""
        mocker.patch.object(ToastEscalator, "_is_interactive_session", return_value=True)
        run = mocker.patch("subprocess.run", return_value=mocker.Mock(returncode=0, stdout="BURNT_TOAST_FIRED"))
        esc = ToastEscalator(EscalatorConfig(log_file=tmp_log_file, enable_toast=True))
        esc.escalate(_esc(ErrorClass.RATE_LIMITED))
        # Exactly one subprocess call (BurntToast). No msg fallback.
        assert run.call_count == 1
        assert run.call_args_list[0][0][0][0] == "powershell.exe"


class TestToastThrottle:
    def test_duplicate_within_window_is_throttled(self, tmp_log_file, mocker):
        mocker.patch.object(ToastEscalator, "_is_interactive_session", return_value=True)
        run = mocker.patch("subprocess.run", return_value=mocker.Mock(returncode=0, stdout="BURNT_TOAST_FIRED"))
        esc = ToastEscalator(EscalatorConfig(
            log_file=tmp_log_file,
            enable_toast=True,
            throttle_window=timedelta(minutes=10),
        ))
        e = _esc(ErrorClass.SCOPE_MISSING, "AZURE_TENANT_IDS", "abc-123")
        esc.escalate(e)
        first_count = run.call_count
        esc.escalate(e)
        # No new subprocess call for the same (class, value) pair within window.
        assert run.call_count == first_count

    def test_different_value_not_throttled(self, tmp_log_file, mocker):
        mocker.patch.object(ToastEscalator, "_is_interactive_session", return_value=True)
        run = mocker.patch("subprocess.run", return_value=mocker.Mock(returncode=0, stdout="BURNT_TOAST_FIRED"))
        esc = ToastEscalator(EscalatorConfig(
            log_file=tmp_log_file,
            enable_toast=True,
            throttle_window=timedelta(minutes=10),
        ))
        esc.escalate(_esc(ErrorClass.SCOPE_MISSING, "AZURE_TENANT_IDS", "abc-123"))
        first = run.call_count
        esc.escalate(_esc(ErrorClass.SCOPE_MISSING, "AZURE_TENANT_IDS", "xyz-789"))
        assert run.call_count > first


class TestNonInteractiveSession:
    """Session 0 / no-logged-on-user: BurntToast and msg.exe both silently fail or
    reach no one there. Root cause of the reported bug — operator only ever saw the
    stderr banner because the toast attempt was made blind in a headless context."""

    def test_no_subprocess_call_when_non_interactive(self, tmp_log_file, mocker):
        mocker.patch.object(ToastEscalator, "_is_interactive_session", return_value=False)
        run = mocker.patch("subprocess.run")
        esc = ToastEscalator(EscalatorConfig(log_file=tmp_log_file, enable_toast=True))
        esc.escalate(_esc(ErrorClass.UPSTREAM_DOWN))
        # No wasted/blind popup attempt when there is no session to receive it.
        assert not run.called

    def test_log_records_no_session_channel(self, tmp_log_file, mocker):
        mocker.patch.object(ToastEscalator, "_is_interactive_session", return_value=False)
        mocker.patch("subprocess.run")
        esc = ToastEscalator(EscalatorConfig(log_file=tmp_log_file, enable_toast=True))
        esc.escalate(_esc(ErrorClass.UPSTREAM_DOWN))
        record = json.loads(tmp_log_file.read_text(encoding="utf-8").strip())
        assert record["toast_delivered"] is False
        assert record["delivery_channel"] == "no_session"

    def test_log_records_delivered_channel_when_interactive(self, tmp_log_file, mocker):
        mocker.patch.object(ToastEscalator, "_is_interactive_session", return_value=True)
        mocker.patch("subprocess.run", return_value=mocker.Mock(returncode=0, stdout="BURNT_TOAST_FIRED"))
        esc = ToastEscalator(EscalatorConfig(log_file=tmp_log_file, enable_toast=True))
        esc.escalate(_esc(ErrorClass.UPSTREAM_DOWN))
        record = json.loads(tmp_log_file.read_text(encoding="utf-8").strip())
        assert record["toast_delivered"] is True
        assert record["delivery_channel"] == "burnt_toast"

    def test_log_records_delivery_failed_when_both_paths_fail(self, tmp_log_file, mocker):
        mocker.patch.object(ToastEscalator, "_is_interactive_session", return_value=True)
        mocker.patch("subprocess.run", side_effect=OSError("nope"))
        esc = ToastEscalator(EscalatorConfig(log_file=tmp_log_file, enable_toast=True))
        esc.escalate(_esc(ErrorClass.UPSTREAM_DOWN))
        record = json.loads(tmp_log_file.read_text(encoding="utf-8").strip())
        assert record["toast_delivered"] is False
        assert record["delivery_channel"] == "delivery_failed"
