"""ADDON wrapper for utilities/kql-translate.py — bidirectional Sentinel ↔ Defender XDR KQL translator.

This addon is FULLY OFFLINE: translate() operates on locally bundled mapping tables
and requires no network connection and no authenticated client.  No ctx client check
is needed; run() always returns a result dict (or None when query is empty).

The production CLI script is unchanged; this module adapts its translate() call to
the AddonContext/AddonSpec shape.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "kql-translate.py"
_spec = importlib.util.spec_from_file_location("kql_translate_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(
    ctx,
    *,
    frm: str = "sentinel",
    to: str = "xdr",
    query: str = "",
):
    """Translate a KQL query between Sentinel and Defender XDR dialects.

    Returns a dict with 'text' (full output including verdict header and any
    warnings) and 'verdict' (EXACT | APPROXIMATE | UNSUPPORTED), or None when
    query is empty.  No network connection is made.
    """
    if not query:
        return None

    from shared.kql_translate.translate import translate

    result = translate(query, frm=frm, to=to)
    return [{"text": result.text, "verdict": result.verdict}]


ADDON = AddonSpec(
    id="kql-translate",
    title="KQL Translate",
    category="utility",
    run=run,
    summary=(
        "Bidirectional Sentinel ↔ Defender XDR KQL translator (fully offline). "
        "Emits VERDICT: EXACT|APPROXIMATE|UNSUPPORTED and WARNING lines per semantic delta."
    ),
    creds="none (offline)",
    tier="ro",
    params=(
        ParamSpec(
            "frm",
            "enum",
            "Source KQL dialect",
            required=True,
            choices=("sentinel", "xdr"),
            default="sentinel",
        ),
        ParamSpec(
            "to",
            "enum",
            "Target KQL dialect",
            required=True,
            choices=("sentinel", "xdr"),
            default="xdr",
        ),
        ParamSpec(
            "query",
            "str",
            "KQL query string to translate",
            required=True,
            help="e.g. SigninLogs | where ResultType == 0",
        ),
    ),
)
