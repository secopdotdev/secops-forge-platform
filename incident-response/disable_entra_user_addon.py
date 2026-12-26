"""ADDON wrapper for incident-response/disable-entra-user.py — imported via
spec_from_file_location because the production script's filename is hyphenated.
The CLI script itself is unchanged; this module only adapts its core logic to
the AddonContext/AddonSpec shape.

run() calls _module.submit_account_changes(ctx, ...) in-process -- ctx itself
carries the credential-building capability (ctx.client("graph", write=True,
tenant_id=...)) now, so no local get_rw_creds/unlock closure is needed here;
the FORGE server wires ctx.unlock/ensure_rw before SUBMIT dispatch, same as
every other RW-tier addon. MissingCredentialsError propagates freely (HTTP 503)
when GRAPH_RW creds are absent.

Backward compat: when input_text is None (old tests calling run() directly without
the framework), the pre-Task-16 stub behavior is preserved (dry-run → one row,
no input → empty list).
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.inputs import parse_targets
from shared.addons.spec import AddonSpec, InputSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "disable-entra-user.py"
_spec = importlib.util.spec_from_file_location("disable_entra_user_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]

_INPUT = InputSpec(kind="csv", label="Users (CSV)", help="CSV with a upn or user_id column",
                   id_columns=("upn", "user_id"))


async def run(
    ctx,
    *,
    dry_run: bool = False,
    input_text: str | None = None,
    action: str = "disable",
):
    """Disable or re-enable Entra ID user accounts.

    Accepts CSV input with upn or user_id columns. When dry_run=True (STAGE),
    returns per-user dry-run rows without any credential or API calls (RES-01/D1).
    When dry_run=False (SUBMIT), calls submit_account_changes() in-process;
    MissingCredentialsError propagates when GRAPH_RW creds are absent (→ HTTP 503).

    Backward compat: when input_text is None (direct run() call without the
    framework), returns the pre-Task-16 stub response.
    """
    if input_text is None:
        # Backward compat: preserve old stub behavior when called without input_text
        if dry_run:
            return [{"status": "dry-run", "action": action,
                     "detail": "No user identifiers provided via params — file-based input not yet wired for AddonSpec"}]
        return []

    targets = parse_targets(_INPUT, input_text)
    if dry_run:  # STAGE is credential-free and unresolved (RES-01/D1)
        return [{"target_id": t.target_id, "action": action, "status": "dry-run", "detail": ""}
                for t in targets]

    inputs = [(t.target_id, bool(t.row.get("upn"))) for t in targets]

    return await _module.submit_account_changes(ctx, inputs, action, ctx.tenant_id())


ADDON = AddonSpec(
    id="disable-entra-user",
    title="Disable / Enable Entra User",
    category="response",
    tier="rw",
    run=run,
    summary="Disable or re-enable Microsoft Entra ID user accounts (User.EnableDisableAccount.All).",
    creds="GRAPH_RW_CLIENT_ID + GRAPH_RW_CLIENT_SECRET (RW unlock required)",
    confirm_phrase="disable or enable the listed Entra user accounts",
    emits_per_target_progress=True,
    input=_INPUT,
    params=(
        ParamSpec(
            "action", "enum", "Action",
            required=True,
            choices=("disable", "enable"),
        ),
    ),
)
