"""ADDON wrapper for incident-response/falcon-contain-device.py — imported via
spec_from_file_location because the production script's filename is hyphenated.
The CLI script itself is unchanged; this module only adapts its core logic to
the AddonContext/AddonSpec shape.

This is the only RW-tier addon among the initial set.  run() does NOT unlock
RW credentials itself — RW unlock (shared/secrets.py::unlock_rw) is the
caller's responsibility, exactly as it is for ActionSpec tier="rw" actions in
api/actions.py's STAGE→PAUSE→SUBMIT flow.  run() raises RuntimeError when
ctx.falcon is None so that the offline / no-credential case always fails
closed rather than silently no-oping a destructive write action.
"""
from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path

from shared.addons.inputs import parse_targets
from shared.addons.spec import AddonSpec, InputSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "falcon-contain-device.py"
_spec = importlib.util.spec_from_file_location("falcon_contain_device_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]

_INPUT = InputSpec(kind="tokens", label="Devices",
                    help="Falcon device IDs, comma/newline separated")


async def run(ctx, *, dry_run: bool = False, input_text: str | None = None, action: str = "contain"):
    """Contain or lift containment on Falcon-managed hosts using an already-RW-unlocked
    AddonContext.

    When dry_run=True, resolves target devices and returns a preview with no live
    containment writes. When dry_run=False (default), performs the actual containment action.
    Each target reports its own progress row (emits_per_target_progress) so a mixed-outcome
    SUBMIT shows live per-device status instead of one aggregate row.

    Raises RuntimeError when ctx.falcon is None — a RW write action must never
    silently succeed without credentials.
    """
    if ctx.falcon is None:
        raise RuntimeError(
            "falcon-contain-device requires Falcon credentials; ctx.falcon is None. "
            "RW unlock (shared/secrets.py::unlock_rw) is the caller's responsibility."
        )

    targets = parse_targets(_INPUT, input_text)
    ids = [t.target_id for t in targets]

    loop = asyncio.get_running_loop()
    # Use the public .auth property, never the private ._auth attribute.
    falcon_hosts = ctx.falcon.service("Hosts")

    if dry_run:
        # Preview mode: fetch device details without performing any containment write.
        resp = await loop.run_in_executor(None, lambda: falcon_hosts.get_device_details(ids=ids))
        resources = resp.get("body", {}).get("resources", [])
        rows = [
            {
                "target_id": t.target_id,
                "device_id": r.get("device_id", t.target_id),
                "hostname": r.get("hostname", ""),
                "current_status": r.get("status", "unknown"),
                "would_action": action,
            }
            for t, r in zip(targets, resources or [{} for _ in targets])
        ]
        for row in rows:
            ctx.progress(row["target_id"], "dry-run", f"would {action}")
        return rows

    # Live mode: perform the actual containment action. _contain_devices takes an
    # already-built write-scope FalconClient (ctx.client("falcon", write=True) --
    # strict RW-only, never an RO fallback) rather than building its own.
    rows = await _module._contain_devices(ctx.client("falcon", write=True), ids, action, False)
    for row in rows:
        row["target_id"] = row.get("device_id", "")
        ctx.progress(row["target_id"], row.get("status", "error"), row.get("detail", ""))
    return rows


ADDON = AddonSpec(
    id="falcon-contain-device",
    title="Falcon Contain Device",
    category="response",
    tier="rw",
    run=run,
    summary="Contain or lift containment on CrowdStrike-managed hosts.",
    creds="FALCON_RW_CLIENT_ID + FALCON_RW_CLIENT_SECRET (RW unlock required)",
    confirm_phrase="This will change network containment on live, CrowdStrike-managed hosts.",
    input=_INPUT,
    emits_per_target_progress=True,
    params=(
        ParamSpec(
            "action", "enum", "Containment action",
            choices=("contain", "lift"), default="contain",
        ),
    ),
)
