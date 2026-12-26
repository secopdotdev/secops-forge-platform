"""Hermetic tests for the c2-beaconing hunt module (T1071)."""
from __future__ import annotations

import sys
from pathlib import Path

_HUNT_DIR = Path(__file__).resolve().parent.parent / "threat-hunting"
sys.path.insert(0, str(_HUNT_DIR))

from workflows._harness import _NORM_COLS  # noqa: E402
from workflows import c2_beaconing as c2  # noqa: E402


def test_metadata():
    assert c2.name == "c2-beaconing"
    assert c2.mitre == "T1071"


def test_build_queries_defender_only_aggregation():
    q = c2.build_queries({"hours": 24})
    assert set(q) == {"defender"}                       # network telemetry: Defender only in v1
    kql = q["defender"]
    assert "ago(24h)" in kql
    assert "DeviceNetworkEvents" in kql
    assert "summarize" in kql and "ConnCount" in kql
    assert "make_list(Timestamp" in kql                 # HUNT-02 v2: raw intervals for scoring


def test_normalize_beacon_candidate():
    raw = [{
        "DeviceName": "WS06", "RemoteIP": "203.0.113.5",
        "InitiatingProcessFileName": "svchost.exe", "ConnCount": 144,
        "FirstSeen": "2026-06-06T00:00:00Z", "LastSeen": "2026-06-06T09:00:00Z",
        "DurationMin": 540, "Ports": [443, 8443],
    }]
    row = c2.normalize(raw, "defender")[0]
    assert set(row.keys()) == set(_NORM_COLS)
    assert row["event-type"] == "beacon-candidate"
    assert row["ts"] == "2026-06-06T09:00:00Z"          # ts <- LastSeen (no per-event Timestamp)
    assert row["dest-ip"] == "203.0.113.5"
    assert "ConnCount=144" in row["description"]
    # No Timestamps list -> insufficient_data, but must not raise and must still normalize
    assert "Periodicity=insufficient_data" in row["description"]
    assert row["severity"] == "medium"


def test_normalize_beacon_candidate_with_regular_timestamps_scores_high_severity():
    """A regularly-spaced Timestamps list drives classification to likely_beacon and
    bumps severity to high — proving the v2 score is actually wired into normalize()."""
    timestamps = [f"2026-06-06T{h:02d}:00:00Z" for h in range(0, 12)]  # hourly, 12 samples
    raw = [{
        "DeviceName": "WS06", "RemoteIP": "203.0.113.5",
        "InitiatingProcessFileName": "svchost.exe", "ConnCount": 12,
        "FirstSeen": timestamps[0], "LastSeen": timestamps[-1],
        "DurationMin": 660, "Ports": [443], "Timestamps": timestamps,
    }]
    row = c2.normalize(raw, "defender")[0]
    assert "Periodicity=likely_beacon" in row["description"]
    assert row["severity"] == "high"
