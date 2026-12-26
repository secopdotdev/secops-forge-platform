"""Tests for the threat-hunt harness + the FQL injection guard.

Hermetic — a fake pure hunt module drives the harness with mocked executors (no network).
Coverage: escape_fql_literal injection guard; harness concat across platforms; normalize
called once per platform with that platform's rows; executor selection by platform key;
graceful per-platform degradation (one executor raises -> its rows absent, others present).
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

# threat-hunting/ on sys.path so `workflows.<name>` resolves (mirrors run-hunt.py).
_HUNT_DIR = Path(__file__).resolve().parent.parent / "threat-hunting"
sys.path.insert(0, str(_HUNT_DIR))

from shared.kql import escape_fql_literal          # noqa: E402
from workflows._harness import _NORM_COLS, run_hunt  # noqa: E402


# ---------------------------------------------------------------------------
# FQL injection guard
# ---------------------------------------------------------------------------

def test_escape_fql_literal_escapes_quote_and_backslash():
    assert escape_fql_literal("a'b") == "a\\'b"        # single quote escaped
    assert escape_fql_literal("a\\b") == "a\\\\b"      # backslash escaped
    # cannot break out of hostname:'...'
    payload = "x' + delete_all:'"
    assert "\\'" in escape_fql_literal(payload)
    assert "'" not in escape_fql_literal(payload).replace("\\'", "")


# ---------------------------------------------------------------------------
# Fake pure hunt module
# ---------------------------------------------------------------------------

class _FakeHunt:
    name = "fake"
    mitre = "T0000"
    description = "test hunt"

    def __init__(self):
        self.normalize_calls = []

    def build_queries(self, params):
        return {"defender": "KQL-D", "crowdstrike": "FQL-C"}

    def normalize(self, rows, platform):
        self.normalize_calls.append((platform, list(rows)))
        return [{"platform": platform, "hostname": r["h"], "description": "hit"} for r in rows]


# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------

async def test_run_hunt_concat_and_normalize_dispatch():
    mod = _FakeHunt()

    async def def_exec(q): return [{"h": "d1"}, {"h": "d2"}]
    async def cs_exec(q): return [{"h": "c1"}]

    rows, summary = await run_hunt(
        mod, {}, ["defender", "crowdstrike"], {"defender": def_exec, "crowdstrike": cs_exec},
    )
    # concat of both platforms' normalized rows
    assert {(r["platform"], r["hostname"]) for r in rows} == {
        ("defender", "d1"), ("defender", "d2"), ("crowdstrike", "c1")}
    # every row carries the full _NORM_COLS keys
    assert all(set(_NORM_COLS) <= set(r) for r in rows)
    # normalize called once per platform with that platform's raw rows
    platforms_normalized = {c[0] for c in mod.normalize_calls}
    assert platforms_normalized == {"defender", "crowdstrike"}
    assert summary["total"] == 3
    assert summary["by_platform"] == {"defender": 2, "crowdstrike": 1}


async def test_run_hunt_executor_selection_skips_unqueried_platform():
    mod = _FakeHunt()  # build_queries returns only defender + crowdstrike (no sentinel)

    async def exec_ok(q): return [{"h": "x"}]

    # sentinel is requested but the module has no sentinel query -> skipped
    rows, summary = await run_hunt(
        mod, {}, ["defender", "sentinel", "crowdstrike"],
        {"defender": exec_ok, "sentinel": exec_ok, "crowdstrike": exec_ok},
    )
    assert "sentinel" not in summary["platforms_run"]
    assert set(summary["by_platform"]) == {"defender", "crowdstrike"}


async def test_run_hunt_graceful_platform_degradation():
    mod = _FakeHunt()

    async def def_exec(q): return [{"h": "d1"}]
    async def cs_exec(q): raise RuntimeError("falcon down")

    rows, summary = await run_hunt(
        mod, {}, ["defender", "crowdstrike"], {"defender": def_exec, "crowdstrike": cs_exec},
    )
    # crowdstrike raised -> its rows absent; defender rows still present; no abort
    assert [r["platform"] for r in rows] == ["defender"]
    assert summary["total"] == 1
