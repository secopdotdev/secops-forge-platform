"""ADDON wrapper for shift-handoff-brief.py — SOC shift handoff brief.

Delegates entirely to the script's own run(ctx, **params) — the production script now
holds the full CrowdStrike/Defender fetch logic; this module only adapts it to the
AddonSpec shape.

Both clients are optional — run() degrades gracefully when one is absent.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "shift-handoff-brief.py"
_spec = importlib.util.spec_from_file_location("shift_handoff_brief_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(ctx, *, hours: int = 8):
    """Delegates entirely to the script's own run(ctx, **params) — same shape, same
    shape (call_addon raises MissingCredentialsError via requires= when every client is None) and same
    per-platform graceful degradation on a call failure."""
    return await _module.run(ctx, hours=hours)


ADDON = AddonSpec(
    id="shift-handoff-brief",
    title="Shift Handoff Brief",
    category="investigation",
    run=run,
    summary="SOC shift handoff brief.",
    creds="FALCON_RO + DEFENDER_RO",
    requires=("falcon|defender",),
    params=(
        ParamSpec("hours", "int", "Look-back window (hours)", default=8),
    ),
    tier="ro",
)
