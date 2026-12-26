"""ADDON wrapper for utilities/ioc-enrich.py — imported via spec_from_file_location
because the production script's filename is hyphenated.  The CLI script itself is
unchanged; this module only adapts its core logic to the AddonContext/AddonSpec shape.

A missing Falcon credential raises MissingCredentialsError (via ctx.client in the script's
run) -- never an empty list.  This addon is read-only (Falcon Intelligence READ scopes only).

IOC input format for the `iocs` parameter: comma-separated "type:value" pairs,
e.g. "ip:1.2.3.4,domain:evil.com".  Rows with an unrecognised format are skipped.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "ioc-enrich.py"
_spec = importlib.util.spec_from_file_location("ioc_enrich_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(
    ctx,
    *,
    iocs: str = "",
    apply_suggestion: bool = False,
    min_confidence: str = "",
):
    """Enrich IOCs via Falcon Intelligence in an already-authenticated AddonContext.

    Parses the ``type:value`` tokens (the addon's own input format; malformed or unknown-type
    tokens are skipped with a warning) into the ioc dicts the script's ``run`` takes, which does the
    enrichment. A missing Falcon credential raises MissingCredentialsError (via ctx.client) -- never
    an empty list; an empty ``iocs`` returns an empty list once the client is confirmed.
    """
    parsed: list[dict[str, str]] = []
    for ioc_str in (i.strip() for i in iocs.split(",") if i.strip()):
        parts = ioc_str.split(":", 1)
        if len(parts) != 2:
            ctx.log.warning("ioc-enrich: skipping malformed IOC token %r", ioc_str)
            continue
        ioc_type, ioc_value = parts[0].strip().lower(), parts[1].strip()
        if ioc_type not in _module._VALID_TYPES:
            ctx.log.warning("ioc-enrich: unknown ioc_type %r — skipping", ioc_type)
            continue
        parsed.append({"ioc_type": ioc_type, "ioc_value": ioc_value,
                       "action": "detect", "expiration_days": ""})
    return await _module.run(
        ctx, iocs=parsed, apply_suggestion=apply_suggestion, min_confidence=min_confidence,
    )


ADDON = AddonSpec(
    id="ioc-enrich",
    title="IOC Enrich",
    category="utility",
    run=run,
    summary="Enrich IOCs via Falcon Intelligence and recommend an action.",
    creds="FALCON_RO_CLIENT_ID + FALCON_RO_CLIENT_SECRET",
    params=(
        ParamSpec(
            "iocs", "str", "IOCs as type:value pairs (comma-separated)",
            help="e.g. ip:1.2.3.4,domain:evil.com",
        ),
        ParamSpec("apply_suggestion", "bool", "Apply suggested action to action field"),
        ParamSpec(
            "min_confidence", "enum", "Minimum confidence threshold",
            choices=("", "low", "medium", "high"),
            default="",
        ),
    ),
)
