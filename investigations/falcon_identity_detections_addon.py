"""ADDON wrapper for falcon-identity-detections.py — CrowdStrike Falcon Identity Protection.

The script's core functions (build_idp, collect) are called directly via the loaded module.
FalconPy owns its own token lifecycle — ctx.falcon.auth is the OAuth2 object already
initialised by AddonContext.

A missing Falcon credential raises MissingCredentialsError (via ctx.client) -- never [].
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "falcon-identity-detections.py"
_spec = importlib.util.spec_from_file_location("falcon_identity_detections_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(ctx, **kw):
    """Thin wrapper: the logic lives in the script's ``run`` (``run.__module__`` stays here)."""
    return await _module.run(ctx, **kw)


ADDON = AddonSpec(
    id="falcon-identity-detections",
    title="Falcon Identity Detections",
    category="investigation",
    run=run,
    summary="CrowdStrike Falcon identity detections.",
    creds="FALCON_RO",
    params=(
        ParamSpec("min_severity", "enum", "Minimum severity", default="medium",
                  choices=("low", "medium", "high")),
        ParamSpec("max_entities", "int", "Pagination cap", default=500),
    ),
)
