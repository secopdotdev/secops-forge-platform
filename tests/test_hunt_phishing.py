"""Hermetic tests for the phishing hunt module (T1566).

No network, no credentials — exercises build_queries (static KQL shape) and normalize
(raw EmailEvents/UrlClickEvents rows -> _NORM_COLS dicts).
"""
from __future__ import annotations

import sys
from pathlib import Path

# threat-hunting/ on sys.path so `workflows.<name>` resolves (mirrors run-hunt.py + harness test).
_HUNT_DIR = Path(__file__).resolve().parent.parent / "threat-hunting"
sys.path.insert(0, str(_HUNT_DIR))

from workflows._harness import _NORM_COLS  # noqa: E402
from workflows import phishing  # noqa: E402


def test_metadata():
    assert phishing.name == "phishing"
    assert phishing.mitre == "T1566"
    assert isinstance(phishing.description, str) and phishing.description


def test_build_queries_defender_only_with_window():
    q = phishing.build_queries({"hours": 24})
    assert set(q) == {"defender"}            # phishing is Defender-only (no Sentinel/CrowdStrike)
    kql = q["defender"]
    assert "ago(24h)" in kql
    assert "EmailEvents" in kql and "UrlClickEvents" in kql


def test_build_queries_honours_hours():
    assert "ago(72h)" in phishing.build_queries({"hours": 72})["defender"]
    # default when absent
    assert "ago(24h)" in phishing.build_queries({})["defender"]


def test_normalize_email_row():
    raw = [{
        "Timestamp": "2026-06-06T01:00:00Z", "HuntEventType": "email",
        "Upn": "victim@corp.com", "Sender": "attacker@evil.test",
        "Subject": "Invoice overdue", "ThreatTypes": "Phish", "ActionType": "Delivered",
    }]
    rows = phishing.normalize(raw, "defender")
    assert len(rows) == 1
    row = rows[0]
    assert set(row.keys()) == set(_NORM_COLS)         # exactly the normalized schema
    assert row["platform"] == "defender"
    assert row["event-type"] == "email"
    assert row["source-table"] == "EmailEvents"
    assert row["upn"] == "victim@corp.com"
    assert "Invoice overdue" in row["description"]
    assert "Phish" in row["description"]


def test_normalize_url_click_row():
    raw = [{
        "Timestamp": "2026-06-06T02:00:00Z", "HuntEventType": "url-click",
        "Upn": "victim@corp.com", "Url": "https://evil.test/login",
        "ThreatTypes": "Phish", "ActionType": "ClickAllowed",
    }]
    row = phishing.normalize(raw, "defender")[0]
    assert set(row.keys()) == set(_NORM_COLS)
    assert row["event-type"] == "url-click"
    assert row["source-table"] == "UrlClickEvents"
    assert "evil.test/login" in row["description"]
