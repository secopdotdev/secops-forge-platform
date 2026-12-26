"""ADDON wrapper for incident-response/defender-unisolate-devices.py — imported via
spec_from_file_location because the production script's filename is hyphenated.
The CLI script itself is unchanged; this module only adapts its core logic to
the AddonContext/AddonSpec shape.

STAGE (dry_run=True): returns one dry-run row per target with zero API calls.
SUBMIT (dry_run=False): resolves each target independently via the CLI script's
_resolve_device_ids_at_submit (RO, require_unique), then unisolates the resolved set
with the DEFENDER_RW app; rows are keyed by the operator's raw target id.
Raises MissingCredentialsError if RW credentials are not loaded.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.spec import AddonSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "defender-unisolate-devices.py"
_spec = importlib.util.spec_from_file_location("defender_unisolate_devices_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]

from shared.addons.inputs import parse_targets
from shared.addons.spec import InputSpec

_INPUT = InputSpec(kind="csv", label="Devices (CSV)",
                   help="CSV with a device_id (40-hex) or hostname column",
                   id_columns=("device_id", "hostname"))


async def run(ctx, *, dry_run: bool = False, input_text: str | None = None):
    """STAGE: one dry-run row per target, zero calls (RES-01). SUBMIT: resolve each
    target independently (RO, require_unique), then unisolate the resolved set with
    the DEFENDER_RW app; rows are keyed by the operator's raw target id."""
    targets = parse_targets(_INPUT, input_text)
    if dry_run:
        return [{"target_id": t.target_id, "status": "dry-run", "detail": "would unisolate"}
                for t in targets]

    # Build an RW-backed DefenderClient (MissingCredentialsError if RW not loaded).
    # ctx.client("defender", write=True) is strict RW-only (never an RO fallback,
    # never consults ctx.tier/platforms) and returns a ready async .post()-capable
    # DefenderClient -- never pass ctx.creds(...)'s raw (client_id, secret) tuple
    # directly to process_devices(). Never use ctx.defender here: that client is
    # built by AddonContext.from_env with RO-preferring fallback for the "ro" tier
    # and could silently use RO creds instead of the RW app this write action needs.
    # ctx.client() caches this object in ctx._write_clients; ctx.aclose() (called by
    # shared/addons/dispatch.py::call_addon's own finally) is the sole closer -- an
    # extra manual aclose() here would double-close (harmless since
    # PlatformClient.aclose() is idempotent, but redundant and a single owner is
    # clearer).
    defender = ctx.client("defender", write=True)

    raw_by_native: dict[str, str] = {}
    rows: list[dict] = []
    for t in targets:
        resolved, errors = await _module._resolve_device_ids_at_submit([t.target_id])
        if resolved:
            raw_by_native[resolved[0]] = t.target_id
        else:
            detail = errors[0]["detail"] if errors else "unresolved"
            rows.append({"target_id": t.target_id, "status": "error", "detail": detail})
            ctx.progress(t.target_id, "error", detail)
    if raw_by_native:
        _failures, results = await _module.process_devices(defender, list(raw_by_native))
        for r in results:
            raw = raw_by_native.get(r["device_id"], r["device_id"])
            row = {**r, "target_id": raw}
            rows.append(row)
            ctx.progress(raw, "ok" if r["status"] == "ok" else "error", r.get("detail", ""))
    return rows


ADDON = AddonSpec(
    id="defender-unisolate-devices",
    title="Unisolate Defender Devices",
    category="response",
    tier="rw",
    run=run,
    summary="Lift network isolation on Microsoft Defender for Endpoint devices. Retries after cancelling a blocking isolate action if needed.",
    creds="DEFENDER_RW_CLIENT_ID + DEFENDER_RW_CLIENT_SECRET (RW unlock required)",
    confirm_phrase="lift network isolation on the listed Defender devices",
    input=_INPUT,
    emits_per_target_progress=True,
)
