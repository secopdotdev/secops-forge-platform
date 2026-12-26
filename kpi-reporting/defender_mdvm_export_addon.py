"""ADDON wrapper for kpi-reporting/defender-mdvm-export.py.

Exports Defender Vulnerability Management findings. A missing Defender credential raises
MissingCredentialsError (via ctx.client) -- never an empty list.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "defender-mdvm-export.py"
_spec = importlib.util.spec_from_file_location("defender_mdvm_export_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(ctx, **kw):
    """Thin wrapper: the logic lives in the script's ``run`` (``run.__module__`` stays here)."""
    return await _module.run(ctx, **kw)


ADDON = AddonSpec(
    id="defender-mdvm-export",
    title="Defender MDVM Export",
    category="kpi",
    run=run,
    summary="Defender Vulnerability Management findings (host-joined).",
    creds="DEFENDER_RO",
    params=(
        ParamSpec(
            "severity", "enum", "Severity",
            required=True, default="all",
            choices=("all", "high-crit"),
        ),
        ParamSpec("no_host_join", "bool", "Skip host-name join"),
    ),
    tier="ro",
)
