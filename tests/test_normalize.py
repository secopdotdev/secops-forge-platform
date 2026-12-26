"""Tests for shared/normalize.py — the cross-platform host correlation key."""
from __future__ import annotations

from shared.normalize import norm_host


def test_fqdn_to_short_name():
    assert norm_host("WEB01.corp.local") == "web01"


def test_lowercases():
    assert norm_host("Host-A") == "host-a"


def test_strips_whitespace():
    assert norm_host("  web02  ") == "web02"


def test_short_name_unchanged():
    assert norm_host("db1") == "db1"


def test_empty_input():
    assert norm_host("") == ""


def test_cs_short_correlates_with_defender_fqdn():
    # The whole point: CS short name and Defender FQDN normalize to the same key.
    assert norm_host("web01") == norm_host("WEB01.corp.local")
