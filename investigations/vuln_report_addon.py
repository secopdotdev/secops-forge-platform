"""ADDON wrapper for vuln-report.py — correlated Falcon Spotlight + Defender MDVM vulnerability report.

This addon always runs in LIVE mode (equivalent to --query on the CLI), pulling both platforms
live and correlating by hostname. The script's ``run(ctx, severity)`` returns the raw
``(spotlight, mdvm)`` pair and its ``_report`` shapes the CSV rows, so this wrapper is a result
shaper rather than a pass-through.

A missing Falcon/Defender credential raises MissingCredentialsError (via ctx.client) -- never [].
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "vuln-report.py"
_spec = importlib.util.spec_from_file_location("vuln_report_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(ctx, *, severity: str = "all", top: int = 25):
    """Generate a correlated vulnerability report (live --query mode).

    The script's ``run`` pulls both platforms on the context's clients; a missing client or a
    failing query raises (MissingCredentialsError / the query's own exception) -- never ``[]``.
    This wrapper only shapes the raw ``(spotlight, mdvm)`` pair into the report's CSV rows.
    """
    spotlight, mdvm = await _module.run(ctx, severity)
    union_rows, _markdown = _module._report(spotlight, mdvm, severity, top)
    return union_rows


ADDON = AddonSpec(
    id="vuln-report",
    title="Vulnerability Report",
    category="investigation",
    run=run,
    summary="Vulnerability report across Falcon Spotlight and Defender TVM.",
    creds="FALCON_RO + DEFENDER_RO",
    params=(
        ParamSpec("severity", "enum", "Severity filter", default="all",
                  choices=("all", "high-crit")),
        ParamSpec("top", "int", "Host/CVE table length", default=25),
    ),
    tier="ro",
)
