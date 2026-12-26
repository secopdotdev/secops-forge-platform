"""ADDON wrapper for kpi-reporting/secops-metrics.py.

Aggregates SOC KPIs across platforms. When all clients are None (offline / no
credentials), run() returns an empty list without raising. Individual platform
fetchers degrade gracefully even when only some clients are available.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "secops-metrics.py"
_spec = importlib.util.spec_from_file_location("secops_metrics_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(ctx, *, hours: int = 168, platforms: str = "all"):
    """Aggregate SOC KPI metrics across platforms.

    requires=("sentinel|defender|falcon",): call_addon raises MissingCredentialsError when all are
    absent (the [] guard only serves direct calls).
    Individual planes degrade gracefully when their client is unavailable.
    """
    if ctx.sentinel is None and ctx.defender is None and ctx.falcon is None:
        return []

    from datetime import datetime, timezone

    snapshot = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    all_planes = set(_module._ALL_PLATFORMS)
    if platforms == "all":
        planes = all_planes
    else:
        planes = {p.strip() for p in platforms.split(",") if p.strip() in all_planes}

    skipped: list[str] = []
    rows = []

    if "sentinel" in planes and ctx.sentinel is not None:
        rows += await _module._safe("sentinel", _module._fetch_sentinel(ctx.sentinel, hours, snapshot), skipped)
    if "defender" in planes and ctx.defender is not None:
        rows += await _module._safe("defender", _module._fetch_defender(ctx.defender, hours, snapshot), skipped)
    if "crowdstrike" in planes and ctx.falcon is not None:
        rows += await _module._safe("crowdstrike", _module._fetch_cs_platform(ctx.falcon, hours, snapshot), skipped)

    return [
        {
            "snapshot_utc": r.snapshot_utc,
            "platform": r.platform,
            "metric": r.metric,
            "dimension": r.dimension,
            "value": r.value,
            "unit": r.unit,
            "status": r.status,
        }
        for r in rows
    ]


ADDON = AddonSpec(
    id="secops-metrics",
    title="SecOps KPI Metrics",
    category="kpi",
    run=run,
    summary="Cross-platform SOC KPI snapshot (CSV).",
    creds="SENTINEL_RO + DEFENDER_RO + FALCON_RO",
    requires=("sentinel|defender|falcon",),
    params=(
        ParamSpec("hours", "int", "Window (hours)", default=168),
        ParamSpec("platforms", "str", "Platforms subset"),
    ),
    tier="ro",
)
