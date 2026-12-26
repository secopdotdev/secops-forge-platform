"""ADDON wrapper for defender-identity-alerts.py — Defender for Identity alerts via Graph.

The script's core functions (build_filter, collect) are called directly via the loaded module.

A missing Graph credential raises MissingCredentialsError (via ctx.client) -- never [].
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "defender-identity-alerts.py"
_spec = importlib.util.spec_from_file_location("defender_identity_alerts_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(ctx, **kw):
    """Thin wrapper: the logic lives in the script's ``run`` (``run.__module__`` stays here)."""
    return await _module.run(ctx, **kw)


ADDON = AddonSpec(
    id="defender-identity-alerts",
    title="Defender Identity Alerts",
    category="investigation",
    run=run,
    summary="Defender Identity Protection alerts.",
    creds="DEFENDER_RO",
    params=(
        ParamSpec("hours", "int", "Look-back window (hours)", default=24),
        ParamSpec("severity", "enum", "Severity filter", default="medium",
                  choices=("low", "medium", "high", "informational")),
        ParamSpec("upn", "str", "Filter to alerts for this UPN", default=""),
    ),
)
