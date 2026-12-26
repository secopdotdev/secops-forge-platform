"""Tests for shared/kql.py query-literal guards.

Covers the FQL input-boundary validator (is_fql_safe / validate_fql_literal) that rejects
values able to break out of a single-quoted FQL literal, plus the existing escapers.
"""
from __future__ import annotations

import pytest

from shared.kql import (
    FqlValidationError,
    escape_fql_literal,
    escape_kql_literal,
    is_fql_safe,
    validate_fql_literal,
)


# ---------------------------------------------------------------------------
# FQL boundary validation (reject, don't trust the escape grammar)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "value",
    [
        "WIN-01.corp.local",      # hostname
        "host-name_2",
        "8.8.8.8",                # ip
        "evil.example.com",       # domain
        "a" * 64,                 # sha256-shaped
        "http://x.test/path?q=1&r=2",  # percent-encoded url chars are fine
    ],
)
def test_is_fql_safe_accepts_legitimate_values(value):
    assert is_fql_safe(value) is True
    assert validate_fql_literal(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "x' + hostname:'*",       # break out of the literal + inject a predicate
        "a'b",                    # bare single quote
        "a\\b",                   # backslash (escape char)
        "name\twith\ttabs",       # control char
        "line\nbreak",            # control char
    ],
)
def test_validate_fql_literal_rejects_unsafe_values(value):
    assert is_fql_safe(value) is False
    with pytest.raises(FqlValidationError):
        validate_fql_literal(value)


# ---------------------------------------------------------------------------
# Escapers (defense-in-depth; behaviour pinned)
# ---------------------------------------------------------------------------

def test_escape_kql_literal_orders_backslash_first():
    # backslash escaped before quotes so an embedded quote is not double-escaped
    assert escape_kql_literal("a\\b'c\"d") == 'a\\\\b\\\'c\\"d'


def test_escape_fql_literal_is_noop_on_validated_value():
    # after validate_fql_literal there is nothing left to escape — layered, not redundant
    safe = validate_fql_literal("WIN-01.corp.local")
    assert escape_fql_literal(safe) == safe


def test_escape_fql_literal_combined_backslash_and_quote():
    # backslash+quote combo: backslash must be doubled BEFORE the quote is escaped so
    # the backslash is not re-interpreted as an escape of the already-escaped quote.
    # Input 3 chars: a, \, '  =>  expected 5 chars: a, \, \, \, '
    result = escape_fql_literal("a\\'")
    assert result == "a\\\\\\'"
    # No bare unescaped single quote remains
    assert "'" not in result.replace("\\'", "")


# ---------------------------------------------------------------------------
# KQL helper functions (run_sentinel_kql, run_advanced_hunting)
# ---------------------------------------------------------------------------

from unittest.mock import AsyncMock


class TestRunSentinelKql:
    async def test_delegates_to_client_run_kql(self):
        from shared.kql import run_sentinel_kql

        fake_client = AsyncMock()
        fake_client.run_kql = AsyncMock(return_value=[{"a": 1}])
        rows = await run_sentinel_kql(fake_client, "SigninLogs | take 1", timespan="P1D")
        fake_client.run_kql.assert_awaited_once_with("SigninLogs | take 1", timespan="P1D")
        assert rows == [{"a": 1}]


class TestRunAdvancedHunting:
    async def test_delegates_to_client_run_hunting_query(self):
        from shared.kql import run_advanced_hunting

        fake_client = AsyncMock()
        fake_client.run_hunting_query = AsyncMock(return_value=[{"b": 2}])
        rows = await run_advanced_hunting(fake_client, "DeviceEvents | take 1", timespan="P7D")
        fake_client.run_hunting_query.assert_awaited_once_with(
            "DeviceEvents | take 1", timespan="P7D"
        )
        assert rows == [{"b": 2}]
