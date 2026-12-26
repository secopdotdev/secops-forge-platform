"""ADDON wrapper for incident-response/defender-rtr-script.py — imported via
spec_from_file_location because the production script's filename is hyphenated.
The CLI script itself is unchanged; this module only adapts its core logic to
the AddonContext/AddonSpec shape.

This is a Wave 2 admin-tier addon: requires_admin_ack=True (second gate),
emits_per_target_progress=True (per-device job columns), job_id_kwarg="job_id"
(resume token via kwarg). Script body and targets arrive as strings (not file
paths); the framework handles the admin acknowledgment gates that the CLI
script implements as --admin/--i-understand-admin/--execute flags.

dry_run=True: returns a plan preview (tenants × target tokens × script info)
without any Defender API calls — used by STAGE to render the confirmation modal.

dry_run=False: calls the imported module's async execution logic (per-tenant
library upload + PutFile/RunScript chain, concurrent) and returns each device's
result as a dict. The _emit_progress() lines the module prints to stdout are the
per-device progress rows the FORGE job table consumes.

Offline guard: raises MissingCredentialsError when ctx.defender is None (SUBMIT only;
STAGE dry-run preview never needs credentials).
"""
from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import os
import tempfile
from pathlib import Path
from typing import Any

from shared.addons.context import MissingCredentialsError
from shared.addons.spec import AddonSpec, InputSpec, ParamSpec, ScriptSpec

# ---------------------------------------------------------------------------
# Load the production script module (hyphenated filename → spec_from_file_location)
# ---------------------------------------------------------------------------

_SCRIPT_PATH = Path(__file__).resolve().parent / "defender-rtr-script.py"
_spec = importlib.util.spec_from_file_location("defender_rtr_script_module", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# Helper: parse a newline/comma/semicolon-delimited target string
# ---------------------------------------------------------------------------

def _parse_targets_str(targets: str) -> list[str]:
    """Split a newline/comma/semicolon-delimited string of target identifiers
    (hostnames or 40-hex Defender device IDs) into a deduplicated list."""
    import re
    tokens = re.split(r"[\n\r,;]+", targets)
    seen: dict[str, None] = {}
    for t in tokens:
        t = t.strip()
        if t:
            seen[t] = None
    return list(seen)


# ---------------------------------------------------------------------------
# Dry-run preview builder (no Defender API calls)
# ---------------------------------------------------------------------------

def _build_dry_run_preview(
    *,
    tenant_ids: str,
    targets: str,
    script_content: str,
    script_name: str,
    script_args: str,
    comment: str,
    resume_job_id: str,
    job_id: str,
    match_mode: str,
    soft_cap: int,
) -> list[dict[str, Any]]:
    """Return a plan preview list — one dict per tenant-target pair (or a
    summary when no explicit targets given). No network calls."""
    parsed_tenants = [t.strip() for t in tenant_ids.split(",") if t.strip()]
    parsed_targets = _parse_targets_str(targets)

    effective_script_name = script_name or "script"
    content_len = len(script_content.encode("utf-8")) if script_content else 0
    plan_note = (
        f"dry-run: {len(parsed_tenants)} tenant(s), {len(parsed_targets)} target token(s)"
        if parsed_tenants and parsed_targets
        else "dry-run: no tenant_ids or targets supplied — nothing to execute"
    )

    if resume_job_id:
        plan_note += f"; resume_job_id={resume_job_id}"

    # Build one row per (tenant, target) if both are present; otherwise one summary row.
    if parsed_tenants and parsed_targets:
        rows = []
        for tenant_id in parsed_tenants:
            for target in parsed_targets:
                rows.append({
                    "status": "dry-run",
                    "target_id": f"{tenant_id}:{target}",
                    "tenant_id": tenant_id,
                    "target": target,
                    "script_name": effective_script_name,
                    "script_args": script_args,
                    "script_content_bytes": content_len,
                    "comment": comment,
                    "match_mode": match_mode,
                    "job_id": job_id,
                    "detail": plan_note,
                })
        return rows

    # Fallback: single summary row
    return [
        {
            "status": "dry-run",
            "tenant_ids": tenant_ids,
            "targets": targets,
            "script_name": effective_script_name,
            "script_args": script_args,
            "script_content_bytes": content_len,
            "comment": comment,
            "match_mode": match_mode,
            "soft_cap": soft_cap,
            "job_id": job_id,
            "detail": plan_note,
        }
    ]


# ---------------------------------------------------------------------------
# run() — the AddonSpec entry point
# ---------------------------------------------------------------------------

async def run(
    ctx,
    *,
    dry_run: bool = False,
    tenant_ids: str = "",
    input_text: str | None = None,
    script_text: str | None = None,
    script_name: str = "",
    script_args: str = "",
    comment: str = "",
    resume_job_id: str = "",
    job_id: str = "",
    match_mode: str = "most-recent",
    match_timeout_per_device: int = 600,
    busy_retry_attempts: int = 3,
    busy_retry_delay: float = 60,
    soft_cap: int = 250,
    delete_library_file_after_run: bool = False,
    i_understand_library_deletion: bool = False,
) -> list[dict]:
    """Run an operator-supplied PowerShell script across Defender for Endpoint
    devices spanning one or more tenants.

    When dry_run=True (STAGE), returns a plan preview (tenant × target × script
    info) without any Defender API calls.

    When dry_run=False (SUBMIT), calls the imported script's async execution
    logic: per-tenant library upload + PutFile/RunScript chain, concurrent.
    Each device's result is returned as a dict. The _emit_progress() lines
    printed to stdout are the per-device FORGE job rows.

    Offline guard: raises MissingCredentialsError when ctx.defender is None and dry_run=False.
    STAGE (dry_run=True) never needs credentials and is always available.
    """
    # Offline guard for live execution only — dry_run preview doesn't need creds.
    if not dry_run and ctx.defender is None:
        raise MissingCredentialsError(
            "defender-rtr-script: no Defender credentials — DEFENDER_RW_CLIENT_ID / SECRET not set"
        )

    if dry_run:
        return _build_dry_run_preview(
            tenant_ids=tenant_ids,
            targets=input_text or "",
            script_content=script_text or "",
            script_name=script_name,
            script_args=script_args,
            comment=comment,
            resume_job_id=resume_job_id,
            job_id=job_id,
            match_mode=match_mode,
            soft_cap=soft_cap,
        )

    # -----------------------------------------------------------------------
    # Live execution path (dry_run=False)
    # -----------------------------------------------------------------------
    # Raises MissingCredentialsError if either credential is absent — propagates
    # through call_addon → HTTP 503 rather than silently returning error rows.
    client_id, client_secret = ctx.creds("DEFENDER", write=True)

    if not script_text:
        return [{"status": "error", "detail": "script_text is required for a live run"}]

    # Validate script args against Defender's forbidden-character set (D-23).
    from shared.live_response import ScriptArgsError, validate_script_args
    try:
        validated_args = validate_script_args(script_args)
    except ScriptArgsError as exc:
        return [{"status": "error", "detail": f"script_args rejected: {exc}"}]

    parsed_tenants = [t.strip() for t in tenant_ids.split(",") if t.strip()]
    if not parsed_tenants:
        return [{"status": "error", "detail": "tenant_ids is required for a live run"}]

    # Load AppConfig for make_client / get_confidential_app calls inside _run_tenant.
    from shared.config import load as load_config
    cfg = load_config()

    # Write script_content to a temp file (cleaned up in finally).
    tmp_script: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".ps1", delete=False, encoding="utf-8"
        ) as f:
            f.write(script_text)
            tmp_script = Path(f.name)

        # Compute version decision from the local index (STAGE can render this
        # with zero Defender calls; here on SUBMIT it governs the upload path).
        body_sha256 = hashlib.sha256(script_text.encode("utf-8")).hexdigest()
        effective_script_name = script_name or tmp_script.stem
        from shared.script_library import (
            LocalScriptIndex,
            sanitize_base_name,
            decide_version,
            script_library_settings,
        )
        base_name = sanitize_base_name(effective_script_name)
        library_index = LocalScriptIndex.load()
        version_decision = _module.decide_version(library_index, base_name, body_sha256)
        library_file_name = version_decision.file_name

        # Resolve targets.
        from shared.config import TENANT_NAME_UNSET, tenant_display_name
        from shared.resolve import _tenant_name_map_from_env
        tenant_names = _tenant_name_map_from_env()

        from shared.device_identity import MultiTenantMode, parse_target_tokens
        mode = MultiTenantMode.FAN_OUT if match_mode == "fan-out" else MultiTenantMode.MOST_RECENT

        targets_list: list[tuple[str, str]] = []
        disclosure_by_target: dict[tuple[str, str], str] = {}
        resolve_error_rows = []
        degraded_tenants_tuple: tuple[str, ...] = ()
        raw_token_by_target: dict[tuple[str, str], str] = {}
        hostname_by_target: dict[tuple[str, str], str] = {}

        if resume_job_id:
            # D-18 resume: extract non-terminal targets from a prior job file.
            try:
                raw_tokens = _module.read_job_targets_for_resume(
                    resume_job_id, expected_action_id=_module._STEM
                )
            except ValueError as exc:
                return [{"status": "error", "detail": f"resume refused: {exc}"}]
            if not raw_tokens:
                return [{"status": "error", "detail": f"resume job {resume_job_id} has no non-terminal devices"}]
            (
                targets_list, disclosure_by_target, resolve_error_rows,
                degraded_tenants_tuple, raw_token_by_target, hostname_by_target,
            ) = await _module._resolve_targets_file(raw_tokens, tenant_ids=parsed_tenants, mode=mode)
        elif input_text:
            raw_tokens = parse_target_tokens(input_text)
            if raw_tokens:
                (
                    targets_list, disclosure_by_target, resolve_error_rows,
                    degraded_tenants_tuple, raw_token_by_target, hostname_by_target,
                ) = await _module._resolve_targets_file(raw_tokens, tenant_ids=parsed_tenants, mode=mode)
        else:
            return [{"status": "error", "detail": "Either targets or resume_job_id is required for a live run"}]

        if not targets_list:
            err_details = "; ".join(r.detail for r in resolve_error_rows)
            return [{"status": "error", "detail": f"0 targets resolved: {err_details}" or "0 targets resolved"}]

        degraded_tenants_str = "; ".join(degraded_tenants_tuple)
        resolved_target_count = len(targets_list)
        soft_cap_exceeded = str(soft_cap) if resolved_target_count > soft_cap else ""

        # Set up report directory and write manifest.
        report_dir = _module._resolve_report_dir(None)
        _module._write_manifest(report_dir, job_id=job_id or "", action_id=_module._STEM)

        # D-13/D-14: shared governor and regulator for the whole run.
        from shared.api_throttle import ConcurrencyRegulator, RateGovernor
        governor = RateGovernor()
        regulator = ConcurrencyRegulator()

        # D-12: outer tenant fan-out, concurrent.
        from shared.http import make_client
        rows = []
        uploaded_this_run: set[str] = set()

        tenant_entries = [
            (tid, [d for t, d in targets_list if t == tid])
            for tid in parsed_tenants
        ]
        tenant_entries = [(tid, devs) for tid, devs in tenant_entries if devs]

        async with make_client(cfg) as client:
            tenant_results = await asyncio.gather(
                *(
                    _module._run_tenant(
                        client,
                        tenant_id=tid, tenant_devices=devs,
                        client_id=client_id, client_secret=client_secret, cfg=cfg,
                        library_file_name=library_file_name, script_name=effective_script_name,
                        script_args=validated_args, script_body=script_text,
                        comment=comment,
                        match_timeout=match_timeout_per_device,
                        busy_retry_attempts=busy_retry_attempts,
                        busy_retry_delay=busy_retry_delay,
                        report_dir=report_dir,
                        governor=governor, regulator=regulator,
                        library_index=library_index,
                        version_decision=version_decision,
                        base_name=base_name, body_sha256=body_sha256,
                        tenant_name=tenant_display_name(tid, tenant_names) or TENANT_NAME_UNSET,
                        hostname_by_target=hostname_by_target,
                        job_id=job_id or "",
                    )
                    for tid, devs in tenant_entries
                ),
                return_exceptions=True,
            )

        for (tid, devs), result in zip(tenant_entries, tenant_results):
            if isinstance(result, BaseException):
                detail = f"tenant-level failure: {result!r}"[:300]
                from shared.result import LiveResponseResultRow
                for device_id in devs:
                    row = LiveResponseResultRow.error(
                        tenant_id=tid,
                        tenant_name=tenant_display_name(tid, tenant_names) or TENANT_NAME_UNSET,
                        device_id=device_id,
                        hostname=hostname_by_target.get((tid, device_id), ""),
                        script_name=effective_script_name,
                        detail=detail,
                    )
                    rows.append(row)
                    _module._emit_progress(f"{tid}:{device_id}", row.status, row.detail)
                continue
            tenant_rows, uploaded = result
            rows.extend(tenant_rows)
            if uploaded:
                uploaded_this_run.add(tid)

        # D-09/D-21: reconcile raw-token job rows with resolved composite rows.
        if raw_token_by_target:
            status_by_composite = {(r.tenant_id, r.device_id): r.status for r in rows}
            row_by_composite = {(r.tenant_id, r.device_id): r for r in rows}
            targets_by_token: dict[str, list[tuple[str, str]]] = {}
            for composite, token in raw_token_by_target.items():
                targets_by_token.setdefault(token, []).append(composite)
            from typing import Any as _Any
            for token, composites in targets_by_token.items():
                statuses = [status_by_composite.get(c, "error") for c in composites]
                agg_status = "ok" if statuses and all(s == "ok" for s in statuses) else "error"
                ok_count = sum(1 for s in statuses if s == "ok")
                extra: dict[str, _Any] = {}
                if len(composites) == 1:
                    t_id, d_id = composites[0]
                    extra["resolved_target_id"] = f"{t_id}:{d_id}"
                    matched_row = row_by_composite.get(composites[0])
                    if matched_row is not None:
                        extra["tenant_name"] = matched_row.tenant_name
                        extra["hostname"] = matched_row.hostname
                        if matched_row.exit_code is not None:
                            extra["exit_code"] = matched_row.exit_code
                        if matched_row.output_head:
                            extra["output_head"] = matched_row.output_head
                _module._emit_progress(token, agg_status, f"{ok_count}/{len(statuses)} device(s) ok", extra or None)

        # D-04: SharePoint mirror (non-fatal).
        if uploaded_this_run:
            from shared.auth import acquire_token_async, get_confidential_app
            from shared.script_library import mirror_script_to_sharepoint
            mirror_group_id, mirror_folder, _mirror_site = script_library_settings()
            if mirror_group_id:
                try:
                    mirror_tenant = os.environ.get("AZURE_TENANT_ID") or parsed_tenants[0]
                    mirror_app = get_confidential_app(mirror_tenant, client_id, client_secret, cfg)
                    mirror_token = await acquire_token_async(mirror_app, ["https://graph.microsoft.com/.default"])
                    async with make_client(cfg) as mirror_client:
                        await mirror_script_to_sharepoint(
                            mirror_client, group_id=mirror_group_id, folder=mirror_folder,
                            file_name=library_file_name, body=script_text,
                            index_payload=library_index.to_payload(), access_token=mirror_token,
                        )
                except Exception as exc:  # noqa: BLE001 — mirror failure is non-fatal (D-04)
                    from shared.result import LiveResponseResultRow
                    rows.append(LiveResponseResultRow.skipped(
                        tenant_id="", device_id="", script_name=effective_script_name,
                        detail=f"SharePoint mirror failed (non-fatal): {exc}"[:300],
                    ))

        # D-06: opt-in post-run library deletion.
        if delete_library_file_after_run and i_understand_library_deletion:
            from shared.auth import acquire_token_async, get_confidential_app
            from shared.live_response import LR_RESOURCE, LiveResponseError, delete_library_file
            error_tenants = {r.tenant_id for r in rows if r.status == "error"}
            targeted_tenants = {t for t, _d in targets_list}
            for tid in parsed_tenants:
                if tid not in targeted_tenants or tid in error_tenants:
                    continue
                del_app = get_confidential_app(tid, client_id, client_secret, cfg)
                del_token = await acquire_token_async(del_app, [f"{LR_RESOURCE}/.default"])
                async with make_client(cfg) as del_client:
                    try:
                        await delete_library_file(
                            del_client, del_token, file_name=library_file_name,
                            governor=governor, tenant_id=tid,
                        )
                        from shared.result import LiveResponseResultRow
                        rows.append(LiveResponseResultRow.ok(
                            tenant_id=tid, device_id="", script_name=effective_script_name,
                            detail=f"library file {library_file_name} deleted (D-06 opt-in)",
                        ))
                    except LiveResponseError as exc:
                        from shared.result import LiveResponseResultRow
                        rows.append(LiveResponseResultRow.error(
                            tenant_id=tid, device_id="", script_name=effective_script_name,
                            detail=f"library delete failed: {exc}"[:300],
                        ))

        rows = rows + resolve_error_rows
        _module._stamp_run_facts(
            rows, degraded_tenants=degraded_tenants_str,
            resolved_target_count=resolved_target_count, soft_cap_exceeded=soft_cap_exceeded,
        )

        return [r.to_dict() for r in rows]

    finally:
        if tmp_script is not None:
            try:
                tmp_script.unlink(missing_ok=True)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# AddonSpec declaration
# ---------------------------------------------------------------------------

ADDON = AddonSpec(
    id="defender-rtr-script",
    title="Defender Live Response Script",
    category="response",
    tier="rw",
    requires_admin_ack=True,
    emits_per_target_progress=True,
    job_id_kwarg="job_id",
    run=run,
    summary=(
        "Run an operator-supplied PowerShell script across Defender for Endpoint "
        "devices spanning one or more tenants using the PutFile/RunScript chain "
        "(admin-tier; supports resume via job_id)."
    ),
    creds="DEFENDER_RW_CLIENT_ID + DEFENDER_RW_CLIENT_SECRET (RW unlock required)",
    confirm_phrase=(
        "run the PowerShell script on all listed devices — this is admin-tier "
        "arbitrary code execution and cannot be undone"
    ),
    input=InputSpec(
        kind="tokens",
        label="Targets (hostnames or device ids)",
        help="One per line or comma-separated",
    ),
    script=ScriptSpec(
        label="PowerShell script",
        help="Uploaded to the tenant live-response library",
    ),
    params=(
        ParamSpec(
            "tenant_ids", "str", "Tenant IDs",
            required=True,
            help="Comma-separated Azure AD tenant GUIDs to target.",
        ),
        ParamSpec(
            "script_name", "str", "Script name",
            help="Operator-facing label; defaults to 'script'. Used for the library file name.",
        ),
        ParamSpec(
            "script_args", "str", "Script arguments",
            help="Arguments passed to RunScript. Validated: ; & | ! $ are rejected.",
        ),
        ParamSpec(
            "comment", "str", "Operator comment",
            required=True,
            help="Comment recorded on the live response run.",
        ),
        ParamSpec(
            "resume_job_id", "str", "Resume job ID",
            help="D-18: resume a prior run against only its non-terminal devices.",
        ),
        ParamSpec(
            "match_mode", "enum", "Multi-tenant match mode",
            default="most-recent",
            choices=("most-recent", "fan-out"),
            help="How a hostname matching multiple tenants is handled.",
        ),
        ParamSpec(
            "match_timeout_per_device", "int", "Per-device timeout (seconds)",
            default=600,
            help="RunScript completion poll deadline per device (max 600).",
        ),
        ParamSpec(
            "busy_retry_attempts", "int", "Busy retry attempts",
            default=3,
            help="D-17: retry passes for a device rejected as busy.",
        ),
        ParamSpec(
            "soft_cap", "int", "Soft target cap",
            default=250,
            help="D-15: print a warning when resolved targets exceed this count.",
        ),
        ParamSpec(
            "delete_library_file_after_run", "bool", "Delete library file after run",
            default=False,
            help="D-06: delete uploaded script from each clean tenant's library after run.",
        ),
        ParamSpec(
            "i_understand_library_deletion", "bool", "Acknowledge library deletion",
            default=False,
            help="Required alongside delete_library_file_after_run.",
        ),
    ),
)
