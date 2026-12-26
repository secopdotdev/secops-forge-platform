"""Hermetic tests for shared.beacon_score (HUNT-02 v2 beacon jitter/periodicity scoring).

Synthetic datasets:
  - true-positive: fixed-interval and jittered-interval beacon patterns -> "likely_beacon"
  - true-negative: bursty/irregular legitimate traffic pattern -> "irregular"
  - v1-vs-v2 comparison: a naive fixed-count/fixed-duration check (v1's actual logic) cannot
    distinguish a jittered beacon from bursty traffic with the same count+duration; v2's
    interval-dispersion score does.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from shared.beacon_score import score_beacon_periodicity


def _ts_series(start: datetime, interval_s: float, n: int, jitter_frac: float = 0.0,
                seed: int = 42) -> list[str]:
    """Generate n ISO timestamps at interval_s apart, optionally jittered by +/- jitter_frac."""
    rng = random.Random(seed)
    out = []
    t = start
    for _ in range(n):
        out.append(t.isoformat())
        delta = interval_s * (1 + rng.uniform(-jitter_frac, jitter_frac))
        t = t + timedelta(seconds=delta)
    return out


_START = datetime(2026, 1, 1, tzinfo=timezone.utc)


# ── True positives: beacon-like patterns ────────────────────────────────────────

def test_fixed_interval_beacon_classified_likely_beacon():
    """A perfectly fixed 300s-interval beacon (no jitter) is the easy case both v1 and v2 catch."""
    ts = _ts_series(_START, interval_s=300, n=30, jitter_frac=0.0)
    score = score_beacon_periodicity(ts)
    assert score.classification == "likely_beacon"
    assert score.dispersion < 0.05
    assert score.sample_count == 29


def test_jittered_beacon_classified_likely_beacon():
    """A beacon with realistic +/-20% jitter (evasion technique) must still be caught.

    This is the case v1 (ConnCount + DurationMin only) DOES flag, but for the wrong
    reason (no interval awareness at all) — v2 confirms it via genuine periodicity.
    """
    ts = _ts_series(_START, interval_s=300, n=30, jitter_frac=0.20)
    score = score_beacon_periodicity(ts)
    assert score.classification == "likely_beacon"
    assert score.dispersion <= 0.6


def test_moderately_jittered_beacon_still_beacon_like():
    """+/-35% jitter — still inside the beacon-consistent dispersion band."""
    ts = _ts_series(_START, interval_s=600, n=25, jitter_frac=0.35)
    score = score_beacon_periodicity(ts)
    assert score.classification == "likely_beacon"


# ── True negatives: legitimate irregular/bursty traffic ────────────────────────

def test_bursty_random_traffic_classified_irregular():
    """Wide-uniform-spread bursty inter-arrival traffic (e.g. ad-hoc browsing across a
    broad range) is NOT beacon-like."""
    rng = random.Random(7)
    ts = []
    t = _START
    for _ in range(30):
        ts.append(t.isoformat())
        # Uniform random gap over a wide range (30s-3600s) — clearly irregular
        t = t + timedelta(seconds=rng.uniform(30, 3600))
    score = score_beacon_periodicity(ts)
    assert score.classification == "irregular"
    assert score.dispersion > 0.6


def test_known_limitation_small_sample_poisson_can_false_positive():
    """HONEST, TRACKED LIMITATION (see beacon_score.py's _BEACON_DISPERSION_MAX comment):
    a genuinely Poisson-distributed inter-arrival process — the textbook model for
    legitimate uncorrelated bursty traffic — has an ASYMPTOTIC dispersion around 0.69
    (above the 0.6 threshold), but at REALISTIC SMALL SAMPLE SIZES (n~19, typical for a
    24h hunt window) its empirical dispersion is noisy and can land below 0.6,
    misclassifying it as likely_beacon. This test locks in that KNOWN behavior with this
    specific seed so it is documented and visible in the suite, not silently hidden by
    only testing distributions chosen to pass. v2 is still a strict information gain over
    v1 (which had ZERO interval-regularity signal), but this test is proof v2 has NOT
    been validated to reduce the false-positive rate on every traffic shape — tightening
    the threshold to fix this trades away detection of genuinely jittered beacons and
    needs a labeled dataset to tune correctly, which is out of scope for this pass.
    """
    rng = random.Random(99)
    mean_interval = 300
    ts = []
    t = _START
    for _ in range(20):
        ts.append(t.isoformat())
        t = t + timedelta(seconds=rng.expovariate(1 / mean_interval))
    score = score_beacon_periodicity(ts)
    # Documented false positive: small-sample Poisson traffic scores as likely_beacon.
    assert score.classification == "likely_beacon"


def test_same_conncount_bursty_vs_beacon_differ():
    """The core HUNT-02 claim: v1's ConnCount (+DurationMin) heuristic treats these two
    groups as equally "beacon-like" (identical ConnCount=20; v1 has zero interval-shape
    awareness), but v2's interval-dispersion scoring correctly separates the
    deliberately-periodic (possibly jittered) beacon from genuinely bursty/irregular
    legitimate traffic — the improvement this task requires.
    """
    n = 20

    # Group A: beacon — fixed base interval with realistic +/-15% jitter.
    beacon_ts = _ts_series(_START, interval_s=300, n=n, jitter_frac=0.15)

    # Group B: bursty — deterministic geometrically-growing gaps (10, 20, 40, 80, ... s).
    # No RNG dependency: a geometric progression has MAD/median close to 1.0 regardless
    # of seed, giving a robust, reproducible "irregular" case (unlike a small-sample
    # exponential/Poisson draw, whose empirical dispersion is noisy at n=20).
    gaps = [10 * (2 ** i) for i in range(n - 1)]
    t = _START
    bursty_ts = [t.isoformat()]
    for g in gaps:
        t = t + timedelta(seconds=g)
        bursty_ts.append(t.isoformat())

    score_beacon = score_beacon_periodicity(beacon_ts)
    score_bursty = score_beacon_periodicity(bursty_ts)

    assert score_beacon.classification == "likely_beacon"
    assert score_bursty.classification == "irregular"
    # The measurable improvement: dispersion of the bursty group must be materially
    # higher than the beacon group even though ConnCount (v1's primary signal) is equal
    # for both by construction.
    assert score_bursty.dispersion > score_beacon.dispersion


# ── Edge cases ───────────────────────────────────────────────────────────────────

def test_insufficient_samples_returns_insufficient_data():
    ts = _ts_series(_START, interval_s=300, n=3)  # only 2 intervals — below _MIN_SAMPLES
    score = score_beacon_periodicity(ts)
    assert score.classification == "insufficient_data"


def test_empty_timestamps_returns_insufficient_data():
    score = score_beacon_periodicity([])
    assert score.classification == "insufficient_data"
    assert score.sample_count == 0


def test_unparseable_timestamps_ignored_gracefully():
    ts = ["not-a-timestamp", "", None] + _ts_series(_START, interval_s=300, n=10)
    score = score_beacon_periodicity(ts)
    assert score.sample_count == 9  # 10 valid timestamps -> 9 intervals
    assert score.classification == "likely_beacon"


def test_duplicate_timestamps_do_not_crash():
    """All-identical timestamps -> zero median interval; must not raise ZeroDivisionError."""
    ts = [_START.isoformat()] * 10
    score = score_beacon_periodicity(ts)
    assert score.classification == "irregular"
