# NOTE: live verification pending credentials — unit-tested against mocks only.
"""Threat-hunt mini-harness — the ONLY network-touching component of the hunt library.

A hunt module is PURE: it declares metadata + `build_queries(params) -> {platform: query}` +
`normalize(rows, platform) -> [_NORM_COLS dict]`. The harness selects an executor per platform,
runs the selected platforms concurrently, normalizes each platform's rows via the module,
concatenates into a single list of _NORM_COLS-shaped dicts, and returns (rows, summary).

Output rows are _NORM_COLS dicts (NOT a ResultRow — the documented Spec 7 §4 exception: a hunt
row is a normalized event, matching the existing notebook normalizer's schema).
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any, Awaitable, Callable, Protocol

LOG = logging.getLogger(__name__)

PLATFORM_DEFENDER = "defender"      # Defender Advanced Hunting (KQL)
PLATFORM_SENTINEL = "sentinel"      # Sentinel / Log Analytics (KQL)
PLATFORM_CROWDSTRIKE = "crowdstrike"  # CrowdStrike Falcon (FQL)
PLATFORMS = (PLATFORM_DEFENDER, PLATFORM_SENTINEL, PLATFORM_CROWDSTRIKE)

# The notebook's normalized schema (lowercase/hyphenated). Every hunt row carries these keys.
_NORM_COLS = [
    "ts", "platform", "event-type", "source-table", "hostname", "upn", "source-ip",
    "dest-ip", "dest-port", "process-name", "process-path", "command-line", "file-name",
    "sha256", "severity", "description",
]

# An executor takes a platform query string and returns raw result rows (list of dicts).
Executor = Callable[[str], Awaitable[list[dict[str, Any]]]]


class HuntModule(Protocol):
    """The pure contract every hunt module implements (no network imports)."""
    name: str
    mitre: str
    description: str

    def build_queries(self, params: dict[str, Any]) -> dict[str, str]:
        """Return {platform: query} for the platforms this hunt covers."""
        ...

    def normalize(self, rows: list[dict[str, Any]], platform: str) -> list[dict[str, Any]]:
        """Map a platform's raw rows to _NORM_COLS dicts."""
        ...


def _ensure_cols(row: dict[str, Any]) -> dict[str, Any]:
    """Guarantee every _NORM_COLS key is present (missing -> "")."""
    return {col: row.get(col, "") for col in _NORM_COLS}


async def run_hunt(
    module: HuntModule,
    params: dict[str, Any],
    platforms: list[str],
    executors: dict[str, Executor],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run a hunt across the selected platforms concurrently and return (rows, summary).

    Only platforms that BOTH have a query (from build_queries) AND an executor are run. A
    platform executor that raises degrades gracefully: that platform contributes no rows and a
    warning is logged — the hunt never aborts wholesale.
    """
    queries = module.build_queries(params)
    selected = [p for p in platforms if p in queries and p in executors]

    async def _one(platform: str) -> list[dict[str, Any]]:
        try:
            raw = await executors[platform](queries[platform])
        except Exception as exc:  # graceful: one dead executor never aborts the hunt
            LOG.warning("hunt %s platform %s skipped: %s", module.name, platform, exc)
            return []
        return [_ensure_cols(r) for r in module.normalize(raw, platform)]

    results = await asyncio.gather(*[_one(p) for p in selected])
    rows = [r for sub in results for r in sub]
    by_platform: dict[str, int] = {}
    for r in rows:
        by_platform[r["platform"]] = by_platform.get(r["platform"], 0) + 1
    summary = {"hunt": module.name, "mitre": module.mitre, "total": len(rows),
               "by_platform": by_platform, "platforms_run": selected}
    return rows, summary
