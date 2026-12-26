"""Tests for kpi-reporting/netbox_ipam_export_addon.py AddonSpec wrapper.

Covers:
- Addon registered in kpi_reporting_addons with correct id and category
- run() raises MissingCredentialsError when NETBOX_URL/NETBOX_RO_API_KEY absent (offline)
"""
import asyncio

import pytest

from shared.addons.context import AddonContext, MissingCredentialsError
from shared.config import load as load_config


def test_netbox_ipam_export_addon_registered():
    from shared.addons.registry import discover_addon_tree

    addons = {a.id: a for a in discover_addon_tree()}
    assert "netbox-ipam-export" in addons
    assert addons["netbox-ipam-export"].category == "kpi"


def test_netbox_ipam_export_addon_run_no_creds_raises():
    from shared.addons.registry import discover_addon_tree

    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    # NetBox uses env vars directly (not ctx client); ensure they are absent
    import os
    saved_url = os.environ.pop("NETBOX_URL", None)
    saved_key = os.environ.pop("NETBOX_RO_API_KEY", None)
    try:
        with pytest.raises(MissingCredentialsError):
            asyncio.run(addons["netbox-ipam-export"].run(ctx))
    finally:
        if saved_url is not None:
            os.environ["NETBOX_URL"] = saved_url
        if saved_key is not None:
            os.environ["NETBOX_RO_API_KEY"] = saved_key
