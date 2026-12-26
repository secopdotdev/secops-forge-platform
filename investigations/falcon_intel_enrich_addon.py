"""ADDON wrapper for falcon-intel-enrich.py — CrowdStrike Falcon Intelligence enrichment.

The script's core functions (_build_intel, _enrich_indicator, _enrich_actor) are called via
the loaded module. FalconPy owns its own token lifecycle — ctx.falcon.auth is re-used.

A missing Falcon credential raises MissingCredentialsError (via ctx.client) -- never [].
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "falcon-intel-enrich.py"
_spec = importlib.util.spec_from_file_location("falcon_intel_enrich_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(ctx, **kw):
    """Thin wrapper: the logic lives in the script's ``run`` (``run.__module__`` stays here)."""
    return await _module.run(ctx, **kw)


ADDON = AddonSpec(
    id="falcon-intel-enrich",
    title="Falcon Intel Enrichment",
    category="investigation",
    run=run,
    summary="CrowdStrike Falcon intelligence enrichment.",
    creds="FALCON_RO",
    params=(
        ParamSpec("value", "str", "Indicator value", required=True),
        ParamSpec("type", "enum", "Indicator type", required=True,
                  choices=("hash", "ip", "domain", "url")),
    ),
)
