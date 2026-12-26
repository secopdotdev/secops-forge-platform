"""Tests verifying that normalize() errors propagate out of the hunt harness.

The blanket except in _one() used to catch BOTH executor failures AND normalize() errors,
silently returning [] when normalize() crashed. After the fix, executor failures are still
caught and degraded gracefully, but normalize() errors propagate to the caller.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

# threat-hunting/ on sys.path so `workflows.<name>` resolves (mirrors run-hunt.py).
_HUNT_DIR = Path(__file__).resolve().parent.parent.parent / "threat-hunting"
sys.path.insert(0, str(_HUNT_DIR))

from workflows._harness import run_hunt  # noqa: E402


class _BrokenNormalize:
    """Hunt module whose normalize() raises TypeError — simulates a normalize coding error."""
    name = "broken"
    mitre = "T9999"
    description = "broken normalize test hunt"

    def build_queries(self, params):
        return {"defender": "SELECT 1"}

    def normalize(self, rows, platform):
        raise TypeError("intentional normalize crash")


async def test_normalize_error_propagates_not_swallowed():
    """TypeError from module.normalize() must propagate, not be caught and logged as empty."""
    mod = _BrokenNormalize()

    async def exec_ok(q):
        return [{"ts": "2026-01-01T00:00:00Z"}]

    with pytest.raises(TypeError, match="intentional normalize crash"):
        await run_hunt(mod, {}, ["defender"], {"defender": exec_ok})
