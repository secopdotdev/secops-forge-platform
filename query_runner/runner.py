"""QueryRunner — async KQL execution with Sentinel/Defender fallback logic.

Zero imports from shared/ or any toolkit module. Accepts callables conforming
to SentinelQueryFn and DefenderQueryFn protocols.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Protocol

_LOG = logging.getLogger(__name__)


class SentinelQueryFn(Protocol):
    """Protocol for a Sentinel query callable."""

    async def __call__(self, kql: str, timespan: str | None) -> list[dict]: ...


class DefenderQueryFn(Protocol):
    """Protocol for a Defender XDR query callable."""

    async def __call__(self, kql: str) -> list[dict]: ...


class FallbackError(Exception):
    """Raised when Sentinel returned 0 rows and the Defender fallback failed."""


@dataclass
class QueryResult:
    """Result of a query execution, including provenance metadata."""

    rows: list[dict]
    backend: str          # "sentinel" | "defender" | "both" | "none"
    source: str           # same as backend (for __source__ column)
    partial: bool = False
    fallback_used: bool = False


class QueryRunner:
    """Executes KQL against Sentinel and/or Defender with configurable fallback."""

    def __init__(
        self,
        sentinel_fn: SentinelQueryFn | None = None,
        defender_fn: DefenderQueryFn | None = None,
    ) -> None:
        self._sentinel_fn = sentinel_fn
        self._defender_fn = defender_fn

    async def run(
        self,
        kql: str,
        *,
        timespan: str | None = None,
        mode: str = "fallback",
        no_defender: bool = False,
    ) -> QueryResult:
        """Execute KQL with the given mode.

        Modes:
          fallback  — Sentinel first; Defender only if Sentinel returns [].
          sentinel  — Sentinel only, no fallback.
          defender  — Defender only.
          both      — Run both independently; merge rows; tag each row with __source__.

        HTTP errors from callables propagate up (caller handles exit).
        Returns QueryResult(rows=[], backend="none", source="none") when both empty.
        Raises FallbackError when Sentinel returns [] and Defender errors.
        """
        effective_defender = None if no_defender else self._defender_fn

        if mode == "sentinel":
            return await self._run_sentinel_only(kql, timespan)
        elif mode == "defender":
            return await self._run_defender_only(kql, effective_defender)
        elif mode == "both":
            return await self._run_both(kql, timespan, effective_defender)
        else:
            # Default: "fallback"
            return await self._run_fallback(kql, timespan, effective_defender)

    # ------------------------------------------------------------------
    # Internal mode implementations
    # ------------------------------------------------------------------

    async def _run_sentinel_only(
        self, kql: str, timespan: str | None
    ) -> QueryResult:
        """Sentinel-only run; no fallback."""
        if self._sentinel_fn is None:
            raise RuntimeError("[query-runner] No Sentinel provider configured")
        rows = await self._sentinel_fn(kql, timespan)
        if not rows:
            return QueryResult(rows=[], backend="sentinel", source="sentinel")
        return QueryResult(rows=rows, backend="sentinel", source="sentinel")

    async def _run_defender_only(
        self, kql: str, defender_fn: DefenderQueryFn | None
    ) -> QueryResult:
        """Defender-only run."""
        if defender_fn is None:
            raise RuntimeError("[query-runner] No Defender provider configured")
        rows = await defender_fn(kql)
        if not rows:
            return QueryResult(rows=[], backend="defender", source="defender")
        return QueryResult(rows=rows, backend="defender", source="defender")

    async def _run_fallback(
        self,
        kql: str,
        timespan: str | None,
        defender_fn: DefenderQueryFn | None,
    ) -> QueryResult:
        """Sentinel first; Defender only if Sentinel returns empty list.

        Sentinel HTTP errors propagate directly (hard fail — not a fallback trigger).
        Defender errors after Sentinel empty raise FallbackError.
        """
        if self._sentinel_fn is None:
            raise RuntimeError("[query-runner] No Sentinel provider configured")

        sentinel_rows = await self._sentinel_fn(kql, timespan)

        if sentinel_rows:
            return QueryResult(rows=sentinel_rows, backend="sentinel", source="sentinel")

        # Sentinel returned []; attempt Defender fallback
        if defender_fn is None:
            _LOG.debug("[query-runner] Sentinel empty; no Defender provider for fallback")
            return QueryResult(rows=[], backend="sentinel", source="sentinel")

        try:
            defender_rows = await defender_fn(kql)
        except Exception as exc:
            raise FallbackError(
                f"Sentinel returned 0 rows and Defender fallback failed: {exc}"
            ) from exc

        if not defender_rows:
            return QueryResult(rows=[], backend="none", source="none")

        return QueryResult(
            rows=defender_rows,
            backend="defender",
            source="defender",
            fallback_used=True,
        )

    async def _run_both(
        self,
        kql: str,
        timespan: str | None,
        defender_fn: DefenderQueryFn | None,
    ) -> QueryResult:
        """Run both backends independently; merge rows; tag each with __source__."""
        merged: list[dict] = []

        if self._sentinel_fn is not None:
            sentinel_rows = await self._sentinel_fn(kql, timespan)
            for row in sentinel_rows:
                tagged = dict(row)
                tagged["__source__"] = "sentinel"
                merged.append(tagged)

        if defender_fn is not None:
            defender_rows = await defender_fn(kql)
            for row in defender_rows:
                tagged = dict(row)
                tagged["__source__"] = "defender"
                merged.append(tagged)

        if not merged:
            return QueryResult(rows=[], backend="none", source="none")

        return QueryResult(rows=merged, backend="both", source="both")
