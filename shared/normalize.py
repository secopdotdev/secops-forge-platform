"""Shared normalization helpers for cross-platform correlation.

Single source of truth for the host correlation key used to bridge findings across
CrowdStrike (short hostnames) and Microsoft Defender (FQDNs). Diverging copies of this
logic silently break correlation, so it lives here and is imported by every consumer
(falcon-spotlight-export, defender-mdvm-export, vuln-report, and future identity reports).
"""
from __future__ import annotations

import re

_IPv4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def norm_host(hostname: str | None) -> str:
    """Return the cross-platform host correlation key: short name, lowercased.

    Strips any domain suffix (CS emits short names, Defender emits FQDNs) and lowercases
    (casing varies by workspace). Empty / whitespace input returns "". None returns "".
    IPv4 addresses are returned as-is (truncating '192.168.1.1' to '192' is always wrong).

    >>> norm_host("WEB01.corp.local")
    'web01'
    >>> norm_host("  Host-A  ")
    'host-a'
    >>> norm_host("")
    ''
    >>> norm_host(None)
    ''
    >>> norm_host("192.168.1.1")
    '192.168.1.1'
    """
    h = str(hostname or "").strip().lower()
    if not h:
        return ""
    if _IPv4_RE.match(h):
        return h
    return h.split(".")[0]
