"""Every known credential gets an expiry row; populated <FAMILY>_EXPIRES (YYYY-MM-DD) -> reminder state;
unpopulated -> 'none' (shown as "no expiry recorded"); unparseable values are never echoed."""
from __future__ import annotations

from datetime import date, timedelta
from pathlib import Path

import pytest

from shared import credential_expiry as ce

ROOT = Path(__file__).resolve().parent.parent
TODAY = date(2026, 10, 17)


def _one(env: dict, key: str) -> ce.ExpiryStatus:
    return next(s for s in ce.expiry_statuses(env, TODAY) if s.key == key)


@pytest.mark.parametrize("days,state", [
    (31, "ok"), (30, "due-30"), (15, "due-30"), (14, "due-14"), (8, "due-14"),
    (7, "due-7"), (1, "due-7"), (0, "due-7"), (-1, "expired"), (-400, "expired"),
])
def test_thresholds(days, state):
    s = _one({"DEFENDER_RO_EXPIRES": (TODAY + timedelta(days=days)).isoformat()}, "DEFENDER_RO_EXPIRES")
    assert (s.family, s.tier, s.state, s.days_left) == ("DEFENDER_RO", "ro", state, days)
    assert s.expires == (TODAY + timedelta(days=days)).isoformat()


def test_every_known_credential_is_shown_even_when_unpopulated():
    rows = ce.expiry_statuses({}, TODAY)
    assert [s.key for s in rows] == sorted(ce.KNOWN_EXPIRY_KEYS) and len(rows) == 15
    assert all(s.state == "none" and s.expires is None and s.days_left is None for s in rows)


def test_blank_counts_as_unpopulated_and_extra_populated_keys_are_added():
    rows = {s.key: s for s in ce.expiry_statuses({"GRAPH_RO_EXPIRES": "  ", "NEWTHING_RO_EXPIRES": "2027-01-01",
                                                  "lower_expires": "2027-01-01", "C_RO_CLIENT_ID": "x"}, TODAY)}
    assert rows["GRAPH_RO_EXPIRES"].state == "none"
    assert rows["NEWTHING_RO_EXPIRES"].state == "ok" and "lower_expires" not in rows and "C_RO_CLIENT_ID" not in rows


@pytest.mark.parametrize("raw", ["canary-secret-value-not-real", "2026-13-01", "2026/10/30", "30-10-2026", "2026-02-30"])
def test_unparseable_values_are_never_echoed(raw):
    s = _one({"GRAPH_RW_EXPIRES": raw}, "GRAPH_RW_EXPIRES")
    assert (s.state, s.tier, s.expires, s.days_left) == ("invalid", "rw", None, None)
    assert raw not in repr(s)


def test_tier_follows_the_key_name():
    tiers = {s.key: s.tier for s in ce.expiry_statuses({}, TODAY)}
    assert tiers["AZURE_RW_EXPIRES"] == "rw" and tiers["SENTINEL_INGEST_EXPIRES"] == "ro"


def test_known_keys_equal_the_templates():
    from shared.secrets import parse_env_keys
    keys = set()
    for name in ("ro-template.env", "rw-template.env"):
        keys |= {k for k in parse_env_keys((ROOT / name).read_text(encoding="utf-8")) if k.endswith(ce.EXPIRES_SUFFIX)}
    assert set(ce.KNOWN_EXPIRY_KEYS) == keys
