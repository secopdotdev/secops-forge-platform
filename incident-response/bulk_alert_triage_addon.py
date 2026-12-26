"""ADDON wrapper for incident-response/bulk-alert-triage.py — imported via
spec_from_file_location because the production script's filename is hyphenated.
The CLI script itself is unchanged; this module only adapts its core logic to
the AddonContext/AddonSpec shape.

Runs triage_alerts in-process with CSV input; emits per-alert progress via
shared.progress.report.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.inputs import parse_targets
from shared.addons.spec import AddonSpec, InputSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "bulk-alert-triage.py"
_spec = importlib.util.spec_from_file_location("bulk_alert_triage_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]

_INPUT = InputSpec(kind="csv", label="Alerts (CSV)", help="CSV with an alert_id column",
                   id_columns=("alert_id",))


async def run(
    ctx,
    *,
    dry_run: bool = False,
    input_text: str | None = None,
    action: str = "close",
    classification: str = "",
    assigned_to: str = "",
):
    """Bulk-close or bulk-assign Defender alerts.

    Thin delegator to the script's own run() (shared core): adapts the
    addon's CSV input into a comma-joined alert_ids string and passes through.
    dry_run=True makes zero credential/API calls; dry_run=False unlocks RW (via
    ctx.ensure_rw(), a no-op if the FORGE server already unlocked it before
    SUBMIT) and builds the write-scope DefenderClient via
    ctx.client("defender", write=True) -- all inside the script's run().

    Emits per-alert progress and returns rows with target_id set to alert_id.
    """
    ids = [t.target_id for t in parse_targets(_INPUT, input_text)]
    rows = await _module.run(
        ctx,
        alert_ids=",".join(ids),
        action=action,
        classification=classification,
        assigned_to=assigned_to,
        dry_run=dry_run,
    )
    return [{**r, "target_id": r.get("alert_id", "")} for r in rows]


ADDON = AddonSpec(
    id="bulk-alert-triage",
    title="Bulk Alert Triage",
    category="response",
    tier="rw",
    run=run,
    summary="Bulk close or assign Defender alerts.",
    creds="DEFENDER_RW_CLIENT_ID + DEFENDER_RW_CLIENT_SECRET (RW unlock required)",
    confirm_phrase="close/assign the listed Defender alerts",
    input=_INPUT,
    emits_per_target_progress=True,
    params=(
        ParamSpec(
            "action", "enum", "Action",
            required=True, default="close", choices=("close", "assign"),
        ),
        ParamSpec(
            "classification", "enum", "Classification (close)",
            choices=("FalsePositive", "TruePositive", "BenignPositive"),
        ),
        ParamSpec(
            "assigned_to", "str", "Assignee UPN (assign)",
            help="e.g. jdoe@contoso.com",
        ),
    ),
)
