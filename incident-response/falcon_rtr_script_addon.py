"""ADDON wrapper for falcon-rtr-script — admin-tier CrowdStrike RTR script runner (AF-01, AF-03, OD-1).

Unlike falcon-rtr-run (named RTR commands), this addon runs a PowerShell SCRIPT via the
CrowdStrike RTR admin-tier `runscript` command. Script content is passed as script_text
(not a file path).

Safety model:
- dry_run=True (STAGE): resolves hostnames via the OD-1 auto-pick resolver (RO-only,
  no credentials written) and returns one dry-run row per resolved device showing the
  device_id, tier, and optional auto-pick disclosure. The script SHA256 is shown; the
  script body is NEVER exposed in output (Pitfall 5 from falcon-rtr-run's docstring).
- dry_run=False (SUBMIT): uploads the script ONCE to the RTR cloud library, runs it via
  `runscript -CloudFile='<uuid>'` across all targeted devices concurrently, then deletes
  the library entry unconditionally in a finally block. No fabricated rows: every result
  comes from a real execute_rtr invocation.

requires_admin_ack=True triggers the second server-side acknowledgment gate at both
STAGE and SUBMIT.

FalconPy is synchronous; FalconClient.call/call_raw (shared.platform.falcon) run each
live call in a worker thread internally, so no run_in_executor is needed here.

The run() and resolve_hosts() helpers are imported from falcon_rtr_run_addon so there
is exactly one copy of the legacy module in-process.
"""
from __future__ import annotations

import uuid

from shared.addons.inputs import AddonInputError, parse_targets
from shared.addons.registry import REPO_ROOT, load_addon_module
from shared.addons.spec import AddonSpec, InputSpec, ParamSpec, ScriptSpec

# Load the run addon module (already in sys.modules once discovery ran it first).
# _rtr exposes the legacy falcon-rtr-run module including execute_rtr, _script_sha256, etc.
_run_addon = load_addon_module(REPO_ROOT / "incident-response" / "falcon_rtr_run_addon.py")
_rtr = _run_addon._rtr        # legacy module — patched by tests via _m()._rtr
_INPUT = _run_addon._INPUT    # reuse the same InputSpec so IDs always match
_SCRIPT = ScriptSpec(
    label="PowerShell script",
    help=(
        "Uploaded once to the CrowdStrike RTR cloud library, run via "
        "runscript -CloudFile='<uuid>' on every target host, deleted afterwards. "
        "Script body is never logged; only its SHA256 appears in the dry-run preview."
    ),
)


async def run(
    ctx,
    *,
    dry_run: bool = False,
    input_text: str | None = None,
    script_text: str | None = None,
    poll_timeout: int = 60,
    concurrency: int = 5,
) -> list[dict]:
    """Run a PowerShell script across Falcon-managed hosts via admin-tier RTR.

    STAGE (dry_run=True): resolves hostnames (OD-1 auto-pick) and returns one dry-run
    row per resolved device. The row includes the script SHA256 and any auto-pick
    disclosure text so the operator can verify the target before the admin ack.

    SUBMIT (dry_run=False): uploads the script ONCE (create_scripts_v2), runs
    `runscript -CloudFile='<uuid>'` via execute_rtr, streams per-device progress,
    deletes the library entry in a finally block.

    An empty or whitespace-only script_text raises AddonInputError immediately.
    """
    targets = parse_targets(_INPUT, input_text)
    if not (script_text or "").strip():
        raise AddonInputError("a non-empty script is required")
    sha = _rtr._script_sha256(script_text)
    if dry_run:
        # OD-1: RO-only resolution at STAGE so the picked device is in the preview
        by_device, errors, disclosures = await _run_addon.resolve_hosts(
            ctx, targets, auto_pick=True
        )
        dry_run_rows = [
            {
                "target_id": raw,
                "device_id": d,
                "status": "dry-run",
                "detail": "; ".join(
                    filter(None, [f"tier=admin; script_sha256={sha}", disclosures.get(raw, "")])
                ),
            }
            for d, raw in by_device.items()
        ]
        return errors + dry_run_rows
    # SUBMIT: generate a unique library name so concurrent runs never collide
    name = str(uuid.uuid4())
    return await _run_addon.execute_for_targets(
        ctx, targets, [f"runscript -CloudFile='{name}'"], "admin",
        poll_timeout=poll_timeout, concurrency=concurrency,
        script_name=name, script_body=script_text, auto_pick=True,
    )


ADDON = AddonSpec(
    id="falcon-rtr-script",
    title="CrowdStrike RTR Script",
    category="response",
    tier="rw",
    run=run,
    summary=(
        "Run a PowerShell script across CrowdStrike Falcon-managed hosts via admin-tier "
        "Real Time Response. Script is uploaded once, executed via runscript -CloudFile, "
        "and deleted afterwards. STAGE resolves hostnames (OD-1 auto-pick) and shows "
        "script SHA256 for operator review before the admin double-ack."
    ),
    creds="FALCON_RW_CLIENT_ID + FALCON_RW_CLIENT_SECRET (RW unlock required)",
    confirm_phrase="run the RTR PowerShell script on the listed CrowdStrike hosts",
    requires_admin_ack=True,
    emits_per_target_progress=True,
    input=_INPUT,
    script=_SCRIPT,
    params=(
        ParamSpec(
            "poll_timeout", "int", "Poll timeout (seconds)",
            default=60,
            help="Max seconds to wait for script output per device.",
        ),
        ParamSpec(
            "concurrency", "int", "Concurrent hosts",
            default=5,
            help="Maximum number of simultaneous RTR sessions.",
        ),
    ),
)
