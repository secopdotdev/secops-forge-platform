# NOTE: live verification pending credentials — unit-tested against mocks only.
"""Campaign-composite hunts (HUNT-04): chain a phishing hunt into a persistence hunt
scoped to the identities affected by the phishing stage.

Unlike the pure hunt modules in this package (metadata + build_queries + normalize,
zero network I/O — see _harness.py), a campaign composite has to run TWO hunts and
correlate their results, so it necessarily touches the harness's run_hunt() (the only
network-touching entry point). It lives beside the pure modules rather than inside
_harness.py itself to keep _harness.py generic (it has no phishing/persistence-specific
knowledge) and keep this file the single place campaign-specific logic grows.

Stage 1 (phishing): run workflows.phishing across the selected platforms for the given
window -- who received/clicked something malicious (rows carry `upn`, the recipient
email).

Stage 2 (persistence): run workflows.persistence for the SAME window, then filter its
rows to only those whose `upn` slot (which persistence.py actually populates with the
raw OS Account name, e.g. "jdoe" -- Defender/Sentinel persistence telemetry has no email
identity) matches a Stage-1 recipient's email LOCAL PART (jdoe@corp.com -> "jdoe"). This
mirrors the existing local-part-matching pattern in shared/hunt/hunts.py's
hunt_lateral_movement (`clean_ioc(ctx.upn).split("@")[0]`) -- the same real-world
limitation applies here: a local username collision across a large tenant can produce a
false-positive campaign link, so `affected_accounts` is always reported in the summary
for analyst review, not silently trusted.
"""
from __future__ import annotations

import asyncio
from typing import Any

from . import persistence, phishing
from ._harness import Executor, run_hunt


def _local_part(upn: str) -> str:
    return upn.strip().lower().split("@")[0] if upn else ""


async def run_phishing_to_persistence(
    params: dict[str, Any],
    platforms: list[str],
    executors: dict[str, Executor],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """2-stage campaign hunt: phishing -> persistence, scoped to affected identities.

    Returns (phishing_rows, persistence_rows_all, persistence_rows_scoped, summary).
    persistence_rows_all is the FULL, unscoped persistence hunt result (nothing is
    dropped from the underlying hunt) -- persistence_rows_scoped is the campaign-relevant
    subset, i.e. persistence events on accounts that also appear in the phishing stage.
    """
    # The two hunts are fully independent -- correlation happens client-side below,
    # after both complete -- so run them concurrently instead of sequentially
    # (adversarial-review finding: an earlier version awaited them one after another
    # for no reason, doubling wall-clock time for no benefit).
    (phishing_rows, phishing_summary), (persistence_rows, persistence_summary) = await asyncio.gather(
        run_hunt(phishing, params, platforms, executors),
        run_hunt(persistence, params, platforms, executors),
    )

    affected_accounts = {
        _local_part(row.get("upn", ""))
        for row in phishing_rows
        if row.get("upn")
    }
    affected_accounts.discard("")

    persistence_scoped = [
        row for row in persistence_rows
        if affected_accounts and _local_part(row.get("upn", "")) in affected_accounts
    ]

    summary = {
        "campaign": "phishing-to-persistence",
        "mitre": f"{phishing.mitre},{persistence.mitre}",
        "phishing_total": len(phishing_rows),
        "persistence_total": len(persistence_rows),
        "persistence_scoped_to_campaign": len(persistence_scoped),
        "affected_accounts": sorted(affected_accounts),
        "phishing_by_platform": phishing_summary.get("by_platform", {}),
        "persistence_by_platform": persistence_summary.get("by_platform", {}),
    }
    return phishing_rows, persistence_rows, persistence_scoped, summary


def build_timeline(
    phishing_rows: list[dict[str, Any]],
    persistence_rows_scoped: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Merge the two stages into one chronological timeline (phishing event -> persistence
    event), tagging each row with a `stage` column so an analyst can see the campaign
    narrative in one sorted view. Does NOT sort -- callers (e.g. write_timeline_xlsx) sort
    on `ts`; this just tags and concatenates so the function stays trivially testable.
    """
    timeline: list[dict[str, Any]] = []
    for row in phishing_rows:
        timeline.append({"stage": "phishing", **row})
    for row in persistence_rows_scoped:
        timeline.append({"stage": "persistence", **row})
    return timeline
