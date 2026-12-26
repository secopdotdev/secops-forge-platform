"""ADDON wrapper for identity-risk-correlate.py — cross-platform identity risk correlation.

The script's _correlate() pure function is called after independently fetching each plane.
Each plane is gracefully skipped when its client is absent.

Offline guard: returns [] when both ctx.graph and ctx.falcon are None.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "identity-risk-correlate.py"
_spec = importlib.util.spec_from_file_location("identity_risk_correlate_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(
    ctx,
    *,
    hours: int = 24,
    min_severity: str = "medium",
    platforms: str = "all",
):
    """Correlate identity risk across Defender and Falcon by UPN.

    Returns a list of row dicts. requires=("graph|falcon",) makes call_addon raise
    MissingCredentialsError when both are absent (the [] guard only serves direct calls).
    """
    if ctx.graph is None and ctx.falcon is None:
        return []

    import os

    from shared.config import load as load_config
    from shared.http import make_client

    cfg = load_config()

    # Resolve which planes to query
    all_planes = ("cs", "mdi", "entra")
    if platforms.lower() == "all":
        selected = set(all_planes)
    else:
        selected = {p.strip() for p in platforms.split(",") if p.strip() in all_planes}
    if not selected:
        selected = set(all_planes)

    cs_rows = []
    mdi_rows = []
    entra_risky = []
    entra_detections = []

    # --- CrowdStrike IDP ---
    if "cs" in selected and ctx.falcon is not None:
        try:
            # collect() is async and takes the FalconClient wrapper directly (it calls
            # falcon.call_raw(IdentityProtection, "graphql", ...) internally) — no separate
            # FalconPy service object or executor dispatch needed.
            cs_mod = _module._load_module(
                "investigations/falcon-identity-detections.py", "falcon_identity_detections"
            )
            cs_rows = await cs_mod.collect(ctx.falcon, min_severity, 500)
        except Exception:
            ctx.log.warning("identity-risk-correlate: CrowdStrike plane fetch failed", exc_info=True)

    # --- Defender (MDI) + Entra ---
    if ("mdi" in selected or "entra" in selected) and ctx.graph is not None:
        try:
            if "mdi" in selected:
                mdi_mod = _module._load_module(
                    "investigations/defender-identity-alerts.py",
                    "defender_identity_alerts",
                )
                flt = mdi_mod.build_filter(hours, None, None)
                mdi_rows = await mdi_mod.collect(ctx.graph, flt)

            if "entra" in selected:
                ru_raw = await _module._odata_values(ctx.graph, "/identityProtection/riskyUsers")
                rd_raw = await _module._odata_values(ctx.graph, "/identityProtection/riskDetections")
                entra_risky = [
                    {
                        "upn": u.get("userPrincipalName"),
                        "risk_level": u.get("riskLevel"),
                        "risk_state": u.get("riskState"),
                    }
                    for u in ru_raw
                ]
                entra_detections = [
                    {
                        "upn": d.get("userPrincipalName"),
                        "risk_event_type": d.get("riskEventType"),
                    }
                    for d in rd_raw
                ]
        except Exception:
            ctx.log.warning("identity-risk-correlate: MDI/Entra plane fetch failed", exc_info=True)

    rows = _module._correlate(cs_rows, mdi_rows, entra_risky, entra_detections, min_severity)
    return [r.to_dict() for r in rows]


ADDON = AddonSpec(
    id="identity-risk-correlate",
    title="Identity Risk Correlation",
    category="investigation",
    run=run,
    summary="Correlate identity risk across Defender and Falcon.",
    creds="DEFENDER_RO + FALCON_RO",
    requires=("graph|falcon",),
    params=(
        ParamSpec("hours", "int", "Look-back window for MDI + Entra (hours)", default=24),
        ParamSpec("min_severity", "enum", "Minimum composite severity", default="medium",
                  choices=("low", "medium", "high")),
        ParamSpec("platforms", "str", "Comma subset of cs,mdi,entra (default all)", default="all"),
    ),
    tier="ro",
)
