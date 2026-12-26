"""ADDON wrapper for kpi-reporting/netbox-ipam-export.py.

Exports NetBox IPAM/DCIM data as a list of row dicts. The script normally writes
zip output to a directory; the addon returns the unified all-IP-data rows directly.
When NETBOX_URL / NETBOX_RO_API_KEY are absent from the environment, run() raises
MissingCredentialsError.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path

from shared.addons.context import MissingCredentialsError
from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "netbox-ipam-export.py"
_spec = importlib.util.spec_from_file_location("netbox_ipam_export_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(ctx, *, endpoints: str = ""):
    """Export NetBox IPAM data as a list of unified row dicts.

    Raises MissingCredentialsError when NETBOX_URL or NETBOX_RO_API_KEY are missing.
    Script uses Token auth, bypassing shared.auth — checks env directly.
    """
    netbox_url = os.environ.get("NETBOX_URL", "")
    netbox_token = os.environ.get("NETBOX_RO_API_KEY", "")
    if not netbox_url or not netbox_token:
        raise MissingCredentialsError(
            "netbox-ipam-export: NETBOX_URL or NETBOX_RO_API_KEY not set"
        )

    from shared.config import load as load_config
    from shared.http import make_client
    from shared.netbox import build_headers, clean_base_url, fetch_all

    cfg = load_config()
    base_url = clean_base_url(netbox_url)
    headers = build_headers(netbox_token)
    page_size = int(os.environ.get("NETBOX_PAGE_SIZE", str(cfg.netbox.page_size)))

    if endpoints:
        wanted = [e.strip() for e in endpoints.split(",") if e.strip()]
        endpoint_map = {e: _module.IPAM_ENDPOINTS[e] for e in wanted if e in _module.IPAM_ENDPOINTS}
        if not endpoint_map:
            return []
    else:
        endpoint_map = dict(_module.IPAM_ENDPOINTS)

    frames = {}
    try:
        async with make_client(cfg) as client:
            for name, api_path in endpoint_map.items():
                rows = await fetch_all(client, base_url, api_path, headers, page_size)
                df = _module.stringify_complex_columns(_module.to_dataframe(rows))
                frames[name] = df
    except Exception as exc:
        ctx.log.error("netbox-ipam-export failed: %s", exc)
        return []

    unified = _module.build_unified(frames)
    if unified.empty:
        return []
    return unified.to_dict(orient="records")


ADDON = AddonSpec(
    id="netbox-ipam-export",
    title="NetBox IPAM Export",
    category="kpi",
    run=run,
    summary="NetBox IPAM/DCIM objects — per-type CSVs + a unified all-IP-data CSV.",
    creds="NETBOX_RO",
    params=(
        ParamSpec("endpoints", "str", "Endpoints subset (comma-separated)"),
    ),
    tier="ro",
)
