"""ADDON wrapper for incident-response/defender-machine-action.py — imported via
spec_from_file_location because the production script's filename is hyphenated.
The CLI script itself is unchanged; this module only adapts its core logic to
the AddonContext/AddonSpec shape.

run() calls resolve_machine_targets() then execute_machine_actions() in-process.
ctx.app_for("DEFENDER", write=True) is used — never unlock_rw() directly.
MissingCredentialsError propagates freely (→ HTTP 503) when DEFENDER_RW creds absent.

Backward compat: when input_text is None (old tests calling run() directly without
the framework), the pre-Task-16 stub behavior is preserved.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.inputs import AddonInputError, parse_targets
from shared.addons.spec import AddonSpec, InputSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "defender-machine-action.py"
_spec = importlib.util.spec_from_file_location("defender_machine_action_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]

_INPUT = InputSpec(kind="csv", label="Devices (CSV)",
                   help="CSV with a device_id or hostname column (optional sha1 column for file actions)",
                   id_columns=("device_id", "hostname"))


async def run(
    ctx,
    *,
    dry_run: bool = False,
    input_text: str | None = None,
    action: str = "",
    comment: str = "",
    scan_type: str = "",
    isolation_type: str = "",
):
    """Run a Defender for Endpoint machine action (isolate / scan / collect / restrict / …).

    Accepts CSV input with device_id or hostname columns (optional sha1 for
    stop-quarantine). When dry_run=True (STAGE), returns per-device dry-run rows
    without any credential or API calls. When dry_run=False (SUBMIT), calls
    resolve_machine_targets() then execute_machine_actions() in-process;
    MissingCredentialsError propagates when DEFENDER_RW creds are absent (→ HTTP 503).

    Backward compat: when input_text is None (direct run() call without the
    framework), returns the pre-Task-16 stub response.
    """
    if input_text is None:
        # Backward compat: preserve old stub behavior when called without input_text
        if dry_run:
            return [{"status": "dry-run", "action": action, "comment": comment,
                     "scan_type": scan_type or "Quick", "isolation_type": isolation_type or "Full",
                     "detail": "No device IDs provided via params — file-based input not yet wired for AddonSpec"}]
        return []

    targets = parse_targets(_INPUT, input_text)
    pairs = [(t.target_id, t.row.get("sha1", "")) for t in targets]
    if dry_run:
        return [{"target_id": raw, "action": action, "status": "dry-run", "detail": ""}
                for raw, _ in pairs]

    if not comment.strip():
        raise AddonInputError("comment is required to execute a machine action")

    resolved, error_rows = await _module.resolve_machine_targets(pairs, action)
    # ctx.client() is strict RW-only (never an RO fallback) and returns a ready
    # DefenderClient (not an MSAL app) -- pass it via the `defender=` kwarg so
    # execute_machine_actions never builds (or closes) a second client; ctx.aclose()
    # (shared/addons/dispatch.py::call_addon's own finally) is the sole closer,
    # since ctx.client() caches this object in ctx._write_clients.
    results = (
        await _module.execute_machine_actions(
            ctx.cfg, resolved, action, comment,
            isolation_type=isolation_type or None, scan_type=scan_type or None,
            poll_timeout=300, concurrency=1, defender=ctx.client("defender", write=True),
        )
        if resolved else []
    )
    raw_by_native = {native: raw for raw, native, _ in resolved}
    rows = [{**r.model_dump(), "target_id": raw_by_native.get(r.device_id, r.device_id)}
            for r in results]
    rows += [{**r.model_dump(), "target_id": r.device_id} for r in error_rows]
    return rows


ADDON = AddonSpec(
    id="defender-machine-action",
    title="Defender Machine Action",
    category="response",
    tier="rw",
    run=run,
    summary="Defender for Endpoint machine action (isolate / scan / collect / restrict / …).",
    creds="DEFENDER_RW_CLIENT_ID + DEFENDER_RW_CLIENT_SECRET (RW unlock required)",
    confirm_phrase="run the selected machine action on the listed devices",
    emits_per_target_progress=True,
    input=_INPUT,
    params=(
        ParamSpec(
            "action", "enum", "Action",
            required=True,
            choices=("isolate", "unisolate", "scan", "collect-package",
                     "restrict", "unrestrict", "stop-quarantine"),
        ),
        ParamSpec("comment", "str", "Comment (required to execute)"),
        ParamSpec(
            "scan_type", "enum", "Scan type",
            choices=("Quick", "Full"),
        ),
        ParamSpec(
            "isolation_type", "enum", "Isolation type",
            choices=("Full", "Selective", "UnManagedDevice"),
        ),
    ),
)
