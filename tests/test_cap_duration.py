"""Unit tests for _cap_duration_to_eligibility (azure-pim-requestor.py).

Verifies that activation duration is correctly capped to the remaining
eligibility window so PIM does not return HTTP 400 ExpirationRule.
"""
from __future__ import annotations

import importlib.util
import pathlib
from datetime import datetime, timedelta, timezone

import pytest

# Load the hyphenated script without placing it on sys.path.
# The module must be registered in sys.modules before exec_module so that
# @dataclasses.dataclass can resolve the class module reference.
import sys as _sys
_SCRIPT = pathlib.Path(__file__).parent.parent / "utilities" / "azure-pim-requestor.py"
_spec = importlib.util.spec_from_file_location("azure_pim_requestor", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
_sys.modules["azure_pim_requestor"] = _mod
# The module executes argparse + asyncio.run at bottom only when __name__ == "__main__",
# so import is safe.
_spec.loader.exec_module(_mod)

cap = _mod._cap_duration_to_eligibility
_MARGIN = _mod._ELIGIBILITY_SAFETY_MARGIN_HOURS

_NOW = datetime(2026, 5, 29, 12, 0, 0, tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class TestCapDurationToEligibility:
    """Tests for _cap_duration_to_eligibility."""

    def test_none_end_time_returns_max(self, monkeypatch):
        """Permanent eligibility (endDateTime=None) — return max unchanged."""
        monkeypatch.setattr(_mod, "datetime", _fake_datetime(_NOW))
        result = cap(8.0, None, "TestRole")
        assert result == 8.0

    def test_past_end_time_returns_max(self, monkeypatch):
        """Expired eligibility — return max so API rejects with a useful error."""
        monkeypatch.setattr(_mod, "datetime", _fake_datetime(_NOW))
        past = _iso(_NOW - timedelta(hours=1))
        result = cap(8.0, past, "TestRole")
        assert result == 8.0

    def test_remaining_greater_than_max_returns_max(self, monkeypatch):
        """Plenty of time left — policy max governs, no cap needed."""
        monkeypatch.setattr(_mod, "datetime", _fake_datetime(_NOW))
        future = _iso(_NOW + timedelta(hours=10))
        result = cap(8.0, future, "TestRole")
        assert result == 8.0

    def test_remaining_less_than_max_caps_correctly(self, monkeypatch):
        """Tight eligibility window — cap to remaining minus safety margin."""
        monkeypatch.setattr(_mod, "datetime", _fake_datetime(_NOW))
        future = _iso(_NOW + timedelta(hours=4))
        result = cap(8.0, future, "TestRole")
        expected = 4.0 - _MARGIN
        assert abs(result - expected) < 1e-9

    def test_very_short_remaining_returns_minimum_quarter_hour(self, monkeypatch):
        """Remaining time too small — floor at 0.25h so we don't request 0s."""
        monkeypatch.setattr(_mod, "datetime", _fake_datetime(_NOW))
        # Only 1 minute of eligibility left
        future = _iso(_NOW + timedelta(minutes=1))
        result = cap(8.0, future, "TestRole")
        assert result == 0.25

    def test_unparseable_string_returns_max(self, monkeypatch):
        """Garbage endDateTime — fall back to policy max silently."""
        monkeypatch.setattr(_mod, "datetime", _fake_datetime(_NOW))
        result = cap(8.0, "not-a-date", "TestRole")
        assert result == 8.0

    def test_utc_z_suffix_parsed_correctly(self, monkeypatch):
        """ISO-8601 string ending in Z is parsed as UTC (not overriding offset)."""
        monkeypatch.setattr(_mod, "datetime", _fake_datetime(_NOW))
        future = _iso(_NOW + timedelta(hours=3))  # ends in Z
        result = cap(8.0, future, "TestRole")
        expected = 3.0 - _MARGIN
        assert abs(result - expected) < 1e-9

    def test_offset_aware_string_parsed_correctly(self, monkeypatch):
        """ISO-8601 string with explicit +00:00 offset is handled correctly."""
        monkeypatch.setattr(_mod, "datetime", _fake_datetime(_NOW))
        future_str = (_NOW + timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
        result = cap(8.0, future_str, "TestRole")
        expected = 3.0 - _MARGIN
        assert abs(result - expected) < 1e-9


# ---------------------------------------------------------------------------
# Monkeypatch helper — replace datetime.now() while keeping fromisoformat
# ---------------------------------------------------------------------------

class _FakeDatetime:
    """Thin shim so monkeypatching datetime.now() doesn't break fromisoformat."""

    def __init__(self, now: datetime) -> None:
        self._now = now

    def now(self, tz=None) -> datetime:
        if tz is not None:
            return self._now.astimezone(tz)
        return self._now

    def fromisoformat(self, s: str) -> datetime:
        return datetime.fromisoformat(s)


def _fake_datetime(now: datetime) -> _FakeDatetime:
    return _FakeDatetime(now)
