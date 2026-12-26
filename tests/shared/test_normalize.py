"""Tests for shared/normalize.py — norm_host edge cases: None and IPv4."""
from __future__ import annotations

from shared.normalize import norm_host


def test_norm_host_none_returns_empty():
    """None input must return '' not raise AttributeError."""
    assert norm_host(None) == ""


def test_norm_host_ipv4_passthrough():
    """IPv4 addresses must NOT be truncated at the first dot."""
    assert norm_host("192.168.1.1") == "192.168.1.1"


def test_norm_host_fqdn_strips_to_shortname():
    assert norm_host("DC01.corp.example.com") == "dc01"


def test_norm_host_empty_string():
    assert norm_host("") == ""
