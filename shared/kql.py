"""KQL (Kusto Query Language) utilities for Sentinel and Defender queries."""
from __future__ import annotations

import re
from typing import Protocol


def escape_kql_literal(value: str) -> str:
    """Escape a string value for safe embedding in a KQL where clause.

    Escapes backslashes, single quotes, and double quotes so a user-supplied
    value like a UPN or hostname cannot break out of a KQL string literal.

    Example:
        kql = f"SigninLogs | where UserPrincipalName == '{escape_kql_literal(upn)}'"
    """
    value = value.replace("\\", "\\\\")
    value = value.replace("'", "\\'")
    value = value.replace('"', '\\"')
    return value


def escape_fql_literal(value: str) -> str:
    """Escape a string value for safe embedding in a CrowdStrike FQL string literal.

    FQL string equality is ``field:'value'``; escape backslashes and single quotes so a
    user-supplied value cannot break out of the literal (sibling of escape_kql_literal,
    mirrors the IOC-hygiene discipline). FQL wildcards (`*`) are a separate concern.

    Example:
        fql = f"hostname:'{escape_fql_literal(hostname)}'"
    """
    value = value.replace("\\", "\\\\")
    value = value.replace("'", "\\'")
    return value


class FqlValidationError(ValueError):
    """Raised when a value contains characters unsafe for an FQL string literal."""


# FQL string literals are delimited by single quotes. CrowdStrike does not document the
# escape grammar for FQL *value lookups* with an authoritative example (the indicator
# filter even carries an "ASSUMPTION ... confirm at live verification" note), so rather
# than trust an unconfirmed escaper we REJECT values that contain the literal delimiter,
# the escape character, or control characters. Legitimate hostnames, file hashes, IPs,
# domains, and percent-encoded URLs never contain any of these — so the allowlist costs
# nothing while removing the entire break-out-of-the-literal class of injection.
_FQL_UNSAFE_RE = re.compile(r"['\\\\\x00-\x1f\x7f]")


def is_fql_safe(value: str) -> bool:
    """Return True if ``value`` can be safely embedded in a single-quoted FQL literal."""
    return _FQL_UNSAFE_RE.search(value) is None


def validate_fql_literal(value: str) -> str:
    """Return ``value`` unchanged if FQL-safe; raise ``FqlValidationError`` otherwise.

    Use at the input boundary for any CSV- or API-derived value (hostname, IOC) that is
    interpolated into an FQL ``field:'value'`` filter, ahead of (not instead of) any
    escaping. Fails loud so a crafted value can never expand a query's match set.
    """
    if not is_fql_safe(value):
        raise FqlValidationError(
            f"value contains characters unsafe for an FQL literal: {value!r}"
        )
    return value


# ---------------------------------------------------------------------------
# KQL helper functions for platform clients
# ---------------------------------------------------------------------------


class _SentinelRunner(Protocol):
    async def run_kql(self, kql: str, timespan: str = ...) -> list[dict]: ...


class _HuntingRunner(Protocol):
    async def run_hunting_query(self, kql: str, timespan: str = ...) -> list[dict]: ...


async def run_sentinel_kql(
    client: _SentinelRunner,
    kql: str,
    timespan: str = "PT24H",
) -> list[dict]:
    """Execute KQL against Sentinel via a SentinelClient and return rows."""
    return await client.run_kql(kql, timespan=timespan)


async def run_advanced_hunting(
    client: _HuntingRunner,
    kql: str,
    timespan: str = "P30D",
) -> list[dict]:
    """Execute Advanced Hunting KQL via a GraphClient or DefenderClient and
    return rows."""
    return await client.run_hunting_query(kql, timespan=timespan)
