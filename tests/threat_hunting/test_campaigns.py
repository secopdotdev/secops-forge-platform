"""Tests for threat-hunting/workflows/campaigns.py (HUNT-04 campaign-composite hunt).

Hermetic — mocked platform executors, no network. This module lives in
tests/threat_hunting/ (no __init__.py) so pytest assigns it a bare module name; sys.path
must be seeded manually so `workflows.*` resolves (mirrors test_harness.py / test_run_hunt.py).
"""
from __future__ import annotations

import sys
from pathlib import Path

_REPO = Path(__file__).resolve().parents[2]
if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))

_HUNT_DIR = _REPO / "threat-hunting"
if str(_HUNT_DIR) not in sys.path:
    sys.path.insert(0, str(_HUNT_DIR))

from workflows.campaigns import build_timeline, run_phishing_to_persistence  # noqa: E402


def _defender_rows_for(query: str) -> list[dict]:
    """Route mocked Defender rows based on which hunt's query is asking (union subquery
    text differs between phishing.py and persistence.py — sniff the table names)."""
    if "EmailEvents" in query:
        return [{
            "Timestamp": "2026-01-01T10:00:00Z", "HuntEventType": "email",
            "Upn": "alice@corp.com", "Sender": "evil@bad.com", "Subject": "Invoice",
            "ThreatTypes": "Phish", "ActionType": "Delivered", "NetworkMessageId": "m1",
        }]
    if "DeviceRegistryEvents" in query:
        return [{
            "Timestamp": "2026-01-01T11:00:00Z", "HuntEventType": "registry",
            "DeviceName": "ws-7", "Detail": r"...\Run :: evil = C:\bad.exe",
            "InitiatingProcessFileName": "reg.exe", "Account": "alice",
        }, {
            "Timestamp": "2026-01-01T11:05:00Z", "HuntEventType": "registry",
            "DeviceName": "ws-9", "Detail": r"...\Run :: unrelated = C:\ok.exe",
            "InitiatingProcessFileName": "reg.exe", "Account": "someone-else",
        }]
    return []


async def _defender_exec(query: str) -> list[dict]:
    return _defender_rows_for(query)


async def _sentinel_exec(query: str) -> list[dict]:
    return []  # no SecurityEvent 7045 rows in this fixture


def _executors() -> dict:
    return {"defender": _defender_exec, "sentinel": _sentinel_exec}


async def test_campaign_scopes_persistence_to_phishing_recipients():
    phishing_rows, persistence_rows, persistence_scoped, summary = await run_phishing_to_persistence(
        {"hours": 24}, ["defender", "sentinel"], _executors(),
    )
    assert len(phishing_rows) == 1
    assert phishing_rows[0]["upn"] == "alice@corp.com"

    # Full persistence hunt is untouched (2 rows: alice's + the unrelated one).
    assert len(persistence_rows) == 2

    # Scoped view only keeps the row whose Account local-part matches a phishing recipient.
    assert len(persistence_scoped) == 1
    assert persistence_scoped[0]["hostname"] == "ws-7"

    assert summary["campaign"] == "phishing-to-persistence"
    assert summary["phishing_total"] == 1
    assert summary["persistence_total"] == 2
    assert summary["persistence_scoped_to_campaign"] == 1
    assert summary["affected_accounts"] == ["alice"]


async def test_campaign_no_phishing_hits_yields_empty_scoped_persistence():
    """No phishing rows -> affected_accounts is empty -> nothing scoped (never accidentally
    'matches everything' when there's no identity to scope by)."""
    async def _no_email(query: str) -> list[dict]:
        if "DeviceRegistryEvents" in query:
            return _defender_rows_for(query)
        return []

    _, persistence_rows, persistence_scoped, summary = await run_phishing_to_persistence(
        {"hours": 24}, ["defender"], {"defender": _no_email, "sentinel": _sentinel_exec},
    )
    assert len(persistence_rows) == 2   # persistence hunt itself still runs fully
    assert persistence_scoped == []      # but nothing is scoped without an identity to match
    assert summary["affected_accounts"] == []


def test_build_timeline_tags_stage_and_preserves_all_rows():
    phishing_rows = [{"ts": "2026-01-01T10:00:00Z", "upn": "alice@corp.com"}]
    persistence_rows = [{"ts": "2026-01-01T11:00:00Z", "hostname": "ws-7"}]
    timeline = build_timeline(phishing_rows, persistence_rows)
    assert len(timeline) == 2
    stages = {row["stage"] for row in timeline}
    assert stages == {"phishing", "persistence"}
    # Original row data preserved verbatim under the new "stage" key
    assert any(r.get("upn") == "alice@corp.com" and r["stage"] == "phishing" for r in timeline)
    assert any(r.get("hostname") == "ws-7" and r["stage"] == "persistence" for r in timeline)
