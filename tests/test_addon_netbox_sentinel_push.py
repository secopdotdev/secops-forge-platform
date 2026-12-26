"""Tests for kpi-reporting/netbox_sentinel_push_addon.py AddonSpec wrapper.

Covers:
- Addon registered in kpi_reporting_addons with correct id, category, and auto_rw tier
- run() raises MissingCredentialsError when NETBOX_URL/NETBOX_RO_API_KEY absent (offline)
- run() accepts dry_run kwarg (auto_rw tier contract)
- run() converts a SystemExit from the delegated script's run() (missing SENTINEL_INGEST_AUTO_RW_*
  creds at live-push time) into MissingCredentialsError, rather than letting it escape raw
"""
import asyncio
import os
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from shared.addons.context import AddonContext
from shared.config import load as load_config


def test_netbox_sentinel_push_addon_registered():
    from shared.addons.registry import discover_addon_tree

    addons = {a.id: a for a in discover_addon_tree()}
    assert "netbox-sentinel-push" in addons
    addon = addons["netbox-sentinel-push"]
    assert addon.category == "response"
    assert addon.tier == "auto_rw"


def test_netbox_sentinel_push_addon_run_no_creds_raises():
    import pytest
    from shared.addons.registry import discover_addon_tree
    from shared.addons.context import MissingCredentialsError

    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))

    saved_url = os.environ.pop("NETBOX_URL", None)
    saved_key = os.environ.pop("NETBOX_RO_API_KEY", None)
    try:
        with pytest.raises(MissingCredentialsError):
            asyncio.run(addons["netbox-sentinel-push"].run(ctx, dry_run=True))
    finally:
        if saved_url is not None:
            os.environ["NETBOX_URL"] = saved_url
        if saved_key is not None:
            os.environ["NETBOX_RO_API_KEY"] = saved_key


class _AsyncCM:
    async def __aenter__(self):
        return MagicMock()

    async def __aexit__(self, *_a):
        return False


def test_netbox_sentinel_push_addon_live_push_missing_sentinel_creds_raises_missing_creds(monkeypatch):
    """SENTINEL_INGEST_AUTO_RW_* (or DCE/DCR/stream) missing at live-push time surfaces as
    SystemExit from the delegated script's getenv_required() calls — the addon must convert
    that to MissingCredentialsError, not let a raw SystemExit escape into the FORGE UI."""
    import importlib.util
    from shared.addons.context import MissingCredentialsError

    from shared.addons.registry import discover_addon_tree

    addons = {a.id: a for a in discover_addon_tree()}
    addon_path = Path(__file__).resolve().parent.parent / "kpi-reporting" / "netbox_sentinel_push_addon.py"
    spec = importlib.util.spec_from_file_location("netbox_sentinel_push_addon_t20b", addon_path)
    addon_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(addon_mod)

    monkeypatch.setenv("NETBOX_URL", "https://nb.test")
    monkeypatch.setenv("NETBOX_RO_API_KEY", "tok")
    # Deliberately leave SENTINEL_* env vars unset.
    for k in (
        "SENTINEL_DCE_URI", "SENTINEL_DCR_IMMUTABLE_ID", "SENTINEL_INGEST_STREAM",
        "SENTINEL_INGEST_AUTO_RW_CLIENT_ID", "SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET",
    ):
        monkeypatch.delenv(k, raising=False)

    script_mod = addon_mod._module
    monkeypatch.setattr(script_mod, "ensure_secrets_loaded", AsyncMock())
    cfg = MagicMock()
    cfg.netbox.page_size = 100
    monkeypatch.setattr(script_mod, "make_client", lambda c: _AsyncCM())
    monkeypatch.setattr(script_mod, "fetch_all", AsyncMock(return_value=[{"address": "10.0.0.1/24"}]))

    cfg_real = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg_real, env={}))
    ctx.cfg = cfg

    with pytest.raises(MissingCredentialsError):
        asyncio.run(addon_mod.run(ctx, dry_run=False))


def test_netbox_sentinel_push_addon_fetch_failure_degrades_to_error_row(monkeypatch):
    """A non-credential NetBox fetch failure (network error, bad response) must degrade to a
    clean error row, matching the addon's pre-migration behavior, not propagate."""
    import importlib.util

    addon_path = Path(__file__).resolve().parent.parent / "kpi-reporting" / "netbox_sentinel_push_addon.py"
    spec = importlib.util.spec_from_file_location("netbox_sentinel_push_addon_t20b_fetch", addon_path)
    addon_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(addon_mod)

    monkeypatch.setenv("NETBOX_URL", "https://nb.test")
    monkeypatch.setenv("NETBOX_RO_API_KEY", "tok")

    script_mod = addon_mod._module
    monkeypatch.setattr(script_mod, "ensure_secrets_loaded", AsyncMock())
    cfg = MagicMock()
    cfg.netbox.page_size = 100
    monkeypatch.setattr(script_mod, "make_client", lambda c: _AsyncCM())
    monkeypatch.setattr(
        script_mod, "fetch_all", AsyncMock(side_effect=ConnectionError("Name or service not known"))
    )

    cfg_real = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg_real, env={}))
    ctx.cfg = cfg

    result = asyncio.run(addon_mod.run(ctx, dry_run=True))
    assert result == [
        {"status": "error", "detail": "Name or service not known", "records_sent": 0, "records_failed": 0}
    ]
