"""ADDON wrapper for kpi-reporting/mdca-alerts-export.py.

Exports MDCA alerts/activities. `_collect_alerts` takes a GraphClient; `_collect_activities`
takes a DefenderClient. A missing Graph/Defender credential raises MissingCredentialsError
(via ctx.client in the script's run) -- never an empty list.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "mdca-alerts-export.py"
_spec = importlib.util.spec_from_file_location("mdca_alerts_export_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(ctx, **kw):
    """Thin wrapper: the logic lives in the script's ``run`` (``run.__module__`` stays here)."""
    return await _module.run(ctx, **kw)


ADDON = AddonSpec(
    id="mdca-alerts-export",
    title="MDCA Alerts Export",
    category="kpi",
    run=run,
    summary="Defender for Cloud Apps alerts/activities. Severity/status filters are CLI-only.",
    creds="DEFENDER_RO",
    params=(
        ParamSpec(
            "source", "enum", "Source",
            required=True, default="alerts",
            choices=("alerts", "activities", "both"),
        ),
        ParamSpec("hours", "int", "Look-back (hours)", default=24),
        ParamSpec("limit", "int", "Activities row cap", default=5000),
    ),
    tier="ro",
)
