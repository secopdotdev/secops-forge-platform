"""ADDON wrapper for kpi-reporting/netbox-sentinel-push.py.

Pushes NetBox IPAM data into Sentinel via the Logs Ingestion API. This is an
auto_rw tier addon — STAGE calls run(ctx, dry_run=True), SUBMIT calls
run(ctx, dry_run=False).

Offline guard: raises MissingCredentialsError when NETBOX_URL / NETBOX_RO_API_KEY or
SENTINEL_INGEST_AUTO_RW_CLIENT_ID / SECRET are absent from the environment.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path

from shared.addons.context import MissingCredentialsError
from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "netbox-sentinel-push.py"
_spec = importlib.util.spec_from_file_location("netbox_sentinel_push_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(ctx, *, dry_run: bool = False, limit: int = 0):
    """Push NetBox IPAM records into Sentinel.

    STAGE (dry_run=True): fetches and maps records, returns preview rows without uploading.
    SUBMIT (dry_run=False): fetches, maps, and uploads to Sentinel.

    Raises MissingCredentialsError when NETBOX_URL / NETBOX_RO_API_KEY are absent (offline
    guard, kept here because the script's own NetBox-fetch path still uses getenv_required()
    internally, which raises SystemExit rather than the catchable MissingCredentialsError the
    FORGE UI needs). Delegates the fetch/map/dry-run-check/upload logic to the script's own
    run(ctx, ...). A SystemExit from the script's own getenv_required() calls (e.g. missing
    SENTINEL_INGEST_AUTO_RW_* creds at live-push time) is converted to MissingCredentialsError
    too, for the same reason. A non-credential fetch failure (network error, bad response)
    is caught and degraded to a clean error row, matching the addon's behavior before the
    migration.
    """
    netbox_url = os.environ.get("NETBOX_URL", "")
    netbox_token = os.environ.get("NETBOX_RO_API_KEY", "")
    if not netbox_url or not netbox_token:
        raise MissingCredentialsError(
            "netbox-sentinel-push: NETBOX_URL or NETBOX_RO_API_KEY not set"
        )

    try:
        return await _module.run(ctx, dry_run=dry_run, limit=(limit or None))
    except SystemExit as exc:
        raise MissingCredentialsError(f"netbox-sentinel-push: {exc}") from exc
    except Exception as exc:
        ctx.log.error("netbox-sentinel-push fetch failed: %s", exc)
        return [{"status": "error", "detail": str(exc)[:200], "records_sent": 0, "records_failed": 0}]


ADDON = AddonSpec(
    id="netbox-sentinel-push",
    title="NetBox → Sentinel Push",
    category="response",
    run=run,
    summary="Ingest NetBox IPAM data into a Sentinel custom log table.",
    creds="SENTINEL_INGEST_AUTO_RW",
    params=(
        ParamSpec("limit", "int", "Record cap (testing)"),
    ),
    tier="auto_rw",
)
