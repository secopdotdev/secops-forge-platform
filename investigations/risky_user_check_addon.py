"""ADDON wrapper for risky-user-check.py — imported via spec_from_file_location because the
production script's filename is hyphenated (not a valid module name).  The CLI script itself
is unchanged; this module only adapts its core function to the AddonContext/AddonSpec shape.

requires=("graph",): call_addon raises MissingCredentialsError before run() when Graph is unavailable;
the script's own None guard only matters for direct run() calls.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "risky-user-check.py"
_spec = importlib.util.spec_from_file_location("risky_user_check_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(ctx, *, upns: str = "", all_risky: bool = False, include_sentinel: bool = False):
    """Delegates entirely to the script's own run(ctx, **params) — same shape, same
    shape. The framework (requires=) rejects a missing Graph client before this runs."""
    return await _module.run(ctx, upns=upns, all_risky=all_risky, include_sentinel=include_sentinel)


ADDON = AddonSpec(
    id="risky-user-check",
    title="Risky User Check",
    category="investigation",
    run=run,
    summary="Entra ID Protection risk state + optional Sentinel sign-in anomalies.",
    creds="DEFENDER_RO + SENTINEL_RO",
    requires=("graph",),
    params=(
        ParamSpec("upns", "str", "UPNs (comma-separated)",
                  help="e.g. jdoe@contoso.com, asmith@contoso.com"),
        ParamSpec("all_risky", "bool", "All medium+ risk users"),
        ParamSpec("include_sentinel", "bool", "Include Sentinel sign-in anomalies"),
    ),
)
