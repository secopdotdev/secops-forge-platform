"""Tests verifying the phishing hunt KQL predicate uses AND, not OR.

Using `or DeliveryAction in (...)` without first matching ThreatTypes would return ALL
inbound email that was delivered or junked — regardless of whether it's phishing/malware.
The correct predicate is `and DeliveryAction` to require BOTH conditions simultaneously.
"""
from __future__ import annotations

import sys
from pathlib import Path

# threat-hunting/ on sys.path so `workflows.<name>` resolves (mirrors run-hunt.py + harness test).
_HUNT_DIR = Path(__file__).resolve().parent.parent.parent.parent / "threat-hunting"
sys.path.insert(0, str(_HUNT_DIR))

from workflows import phishing  # noqa: E402


def test_email_predicate_uses_and_not_or():
    """Predicate must be AND — OR returns every delivered/junked email regardless of ThreatTypes."""
    q = phishing.build_queries({"hours": 24})["defender"]
    assert "or DeliveryAction" not in q
    assert "and DeliveryAction" in q
