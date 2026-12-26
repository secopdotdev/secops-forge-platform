#!/usr/bin/env python3
# NOTE: live-run status: see "What has and has not been run live" in README.md.
"""defender-rtr-script — Microsoft Defender Live Response PowerShell script runner (WRITE-SCOPE, admin-tier).

Runs an operator-supplied PowerShell script across Defender for Endpoint devices spanning one or
more tenants, using the full documented live response command chain in a single
``runliveresponse`` call: ``PutFile`` (uploads the library-managed script to the device) ->
``RunScript`` (executes it) -> optionally ``GetFile`` (D-25). This is the Microsoft Defender
counterpart to ``falcon-rtr-run.py``'s CrowdStrike RTR admin path.

SAFETY (STAGE -> PAUSE -> SUBMIT): dry-run is the DEFAULT. Without ``--execute`` the script only
prints the plan and emits dry-run rows — a forgotten flag NEVER runs arbitrary code on a device.
Admin-tier PowerShell execution additionally needs ``--admin`` (checked before ANY plan is even
staged) AND ``--i-understand-admin`` on top of ``--execute`` — the same double-gate shape
``falcon-rtr-run.py``'s ``--script-file`` path uses. ``--comment`` is required before any live
action.

D-06: an uploaded live response library file is NOT deleted by default (unlike
``falcon-rtr-run.py``'s throwaway-and-delete model) — it persists in the tenant's Defender live
response library, version-suffixed (``<name>-v1.ps1``), for reuse across runs. Do not paste a
secret into a script body: it remains in the tenant's Defender library after this run
(treat the library copy as readable by tenant admins).

Environment variables:
    DEFENDER_RW_CLIENT_ID / DEFENDER_RW_CLIENT_SECRET   Required (write-scope app); unlocked via unlock_rw()
    AZURE_TENANT_IDS      Not read directly — tenant scope comes from --tenant-ids (D-22's picker).
    DEFENDER_TENANT_ID    Not used here — every tenant is explicit via --tenant-ids.
    AZURE_TENANT_ID       Not used here — every tenant is explicit via --tenant-ids.

Permissions on the DEFENDER_RW app (application, admin consent, per tenant in --tenant-ids):
    Machine.LiveResponse     submit the live response run (runliveresponse)
    Library.Manage           upload the script to the tenant's live response library
    Machine.ReadWrite.All    download results (GetLiveResponseResultDownloadLink) — the
                             APPLICATION permission for this endpoint; the DELEGATED permission
                             is Machine.LiveResponse. Coding against the delegated answer yields
                             a confusing 403.

Deployment precondition (D-24, no preflight probe): the target tenant's Defender "Advanced
Features" toggle allowing unsigned PowerShell script execution must already be enabled. A tenant
missing it surfaces as a real execution error, not a friendly pre-check message.

CSV columns (LiveResponseResultRow):
    timestamp_utc, status, detail, tenant_id, tenant_name, device_id, hostname, script_name,
    machine_action_id, action_status, exit_code, transcript_path, output_head, attempt,
    degraded_tenants, resolved_target_count, soft_cap_exceeded

Fleet execution (14-04): tenants run concurrently with each other (asyncio.gather,
return_exceptions=True -- a tenant-level failure never aborts another tenant, T-14-04-04);
within a tenant, devices run concurrently bounded ONLY by shared.api_throttle.
ConcurrencyRegulator.semaphore(tenant_id) (D-12/D-14 -- never a per-script asyncio.Semaphore
constant). Each device's RunScript poll gets its own --match-timeout-per-device deadline
(D-16: a timeout is a row, never a run-ending event). A device rejected as busy (HTTP 400
ActiveRequestAlreadyExists) is queued and retried after the tenant's first pass (D-17),
never inline. Script arguments (--args) are validated against Defender's documented
forbidden-character set before any credential is touched (D-23). Degraded tenants and a
soft resolved-target-count cap breach both ride the STAGE CSV as columns and print as
boxed warnings -- the run always proceeds (D-11, D-15).

Output (14-05): every device's COMPLETE, untruncated PutFile/RunScript/GetFile transcript lands
as its own local-disk-only text file (D-19/D-20 -- the job-progress ``detail`` field the FORGE UI
sees is truncated to 200 chars; the transcript never is), indexed by the same repo-standard
results CSV holding a relative ``transcript_path`` per device. A per-device job row additionally
carries ``tenant_name``/``hostname``/``exit_code``/``output_head`` (D-21), additive and optional --
the four pre-existing progress-emitting actions are unaffected. A run interrupted mid-sweep is
resumable via ``--resume-job``/``resume_job_id`` against only its non-terminal devices, through the
IDENTICAL admin-ack/RW-unlock gate a fresh run takes (D-18):
    Per-device transcript: <report-dir>/<tenant_id>_<device_id>.txt
    Index CSV: defender-rtr-script-results-{YYYY-MM-DD-HH-MM}.csv (or --output-csv PATH), written
    into <report-dir> by default.
    Manifest: <report-dir>/manifest.json (report_dir, job_id, action_id, timestamp).

Usage:
    python defender-rtr-script.py --tenant-ids t1 --device-ids d1 --script-file remediate.ps1 --admin
        # dry-run (default) — prints the plan, zero HTTP calls
    python defender-rtr-script.py --tenant-ids t1 --device-ids d1 --script-file remediate.ps1 \\
        --admin --i-understand-admin --execute --yes --comment "IR-123"
    # free-form target list (hostnames and/or device ids, D-09) instead of --device-ids:
    python defender-rtr-script.py --tenant-ids t1,t2 --targets-file targets.txt \\
        --script-file remediate.ps1 --admin --i-understand-admin --execute --yes --comment "IR-123"
    # resume a prior run against only its non-terminal devices (D-18) -- same gate as a fresh run:
    python defender-rtr-script.py --tenant-ids t1 --resume-job <job-id> \\
        --script-file remediate.ps1 --admin --i-understand-admin --execute --yes --comment "IR-123"
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import re
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from shared.api_throttle import ConcurrencyRegulator, RateGovernor, ThrottleOutcome
from shared.auth import acquire_token_async, get_confidential_app
from shared.cli import run_script
from shared.config import ensure_secrets_loaded
from shared.config import tenant_ids as resolve_tenant_ids_fn
from shared.device_identity import MultiTenantMode, parse_target_tokens, resolve_targets
from shared.errors import AsyncClient
from shared.http import make_client
from shared.io import atomic_write_text, write_results_csv
from shared.live_response import (
    LR_RESOURCE,
    LiveResponseError,
    ScriptArgsError,
    build_commands,
    delete_library_file,
    fetch_command_result,
    list_library_files,
    parse_runscript_transcript,
    poll_machine_action,
    run_live_response,
    transcript_relative_name,
    upload_library_file,
    validate_script_args,
    write_device_transcript,
)
from shared.platform.credentials import require_pair
from shared.config import TENANT_NAME_UNSET, tenant_display_name
from shared.resolve import _tenant_name_map_from_env
from shared.result import LiveResponseResultRow
from shared.progress import report
from shared.script_library import (
    LocalScriptIndex,
    ScriptVersion,
    VersionDecision,
    decide_version,
    mirror_script_to_sharepoint,
    sanitize_base_name,
    script_library_settings,
)
from shared.secrets import unlock_rw

LOG = logging.getLogger(__name__)

_STEM = "defender-rtr-script"
_LIBRARY_CHARSET_RE = re.compile(r"[^A-Za-z0-9._-]")


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------

def _split_csv(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


# fix-290: mirrors shared/resolve.py's _DEFENDER_ID_RE (40-hex) -- the bare
# --device-ids/--tenant-ids CLI path never goes through shared.resolve.classify(),
# so this file needs its own format gate before either value reaches a REST URL
# path segment or a transcript filename.
_TENANT_ID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_DEFENDER_DEVICE_ID_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def _sanitize_library_name(name: str) -> str:
    """Keep only Defender's documented library charset (alphanumeric plus -, _, .),
    lowercased to match D-02's own worked example (Remediate.ps1 -> remediate-v1.ps1).

    Retained from the 14-01/14-02 tracer for its own existing unit tests; the real
    delivery flow uses shared.script_library.sanitize_base_name
    instead, which additionally strips a trailing .ps1 and hyphenates disallowed
    characters rather than deleting them."""
    sanitized = _LIBRARY_CHARSET_RE.sub("", name).lower()
    return sanitized or "script"


def _env_flag(name: str) -> bool:
    """Parse a boolean-ish env var (D-06's DEFENDER_RTR_DELETE_LIBRARY_FILE dotenv default)."""
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _record_tenant_upload(
    index: LocalScriptIndex, decision: VersionDecision, base_name: str, body_sha256: str, tenant_id: str,
) -> None:
    """After a successful upload_library_file() call, record this tenant against the
    decided version -- merging into any already-recorded tenant_ids for that exact
    version rather than clobbering them, then persisting immediately (durable per
    tenant, not batched to end-of-run, so a mid-run crash still leaves prior tenants'
    uploads recorded)."""
    existing = index.latest(base_name)
    if existing is not None and existing.version == decision.version:
        tenant_ids = tuple(dict.fromkeys((*existing.tenant_ids, tenant_id)))
        uploaded_at = existing.uploaded_at
    else:
        tenant_ids = (tenant_id,)
        uploaded_at = datetime.now(timezone.utc).isoformat()
    index.record(ScriptVersion(
        base_name=base_name, version=decision.version, file_name=decision.file_name,
        sha256=body_sha256, uploaded_at=uploaded_at, tenant_ids=tenant_ids,
    ))
    index.save()


class ReportDirHazardError(Exception):
    """Raised when an explicitly-passed --report-dir resolves inside the process's
    own temp directory. api/actions.py's ``_run`` deletes its subprocess tempdir in
    a ``finally`` block the instant the subprocess exits -- a report directory
    living there would be destroyed before any operator or the FORGE UI could ever
    read a transcript from it."""


def _resolve_report_dir(explicit: str | None) -> Path:
    """D-19's durable local report directory. NEVER the runner's tempdir — api/actions.py's
    ``_run`` deletes its tempdir in a ``finally`` block, which would destroy the transcript the
    instant the subprocess exits (see this task's own action-text warning). An explicit
    --report-dir resolving inside the OS temp directory is refused outright (T-14-05 hazard
    guard) rather than silently accepted and later destroyed."""
    if explicit:
        p = Path(explicit)
        resolved = p.resolve()
        tmp_root = Path(tempfile.gettempdir()).resolve()
        # api/actions.py::_run's own tempdir is ALWAYS created directly under the
        # OS temp root (tempfile.mkdtemp(prefix="forge-action-"), no dir= nesting)
        # -- so the real hazard is the temp root itself or a DIRECT child of it,
        # never a deeply-nested path that merely happens to live under the OS temp
        # root for an unrelated reason (e.g. a test harness's own tmp_path fixture,
        # which nests several directories deep and is never at risk of this
        # deletion). Checking containment at any depth would false-positive on
        # every such unrelated nested path.
        if resolved == tmp_root or resolved.parent == tmp_root:
            raise ReportDirHazardError(
                f"--report-dir {explicit!r} resolves inside the process temp directory "
                f"({tmp_root}) -- api/actions.py's runner deletes its own tempdir in a "
                "finally block the instant the subprocess exits, which would destroy every "
                "transcript before it could ever be read. Choose a durable path outside the "
                "OS temp directory."
            )
    else:
        base = Path(os.environ.get("USERPROFILE", str(Path.home())))
        run_id = f"{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:8]}"
        p = base / ".secops-forge" / "reports" / run_id
    p.mkdir(parents=True, exist_ok=True)
    return p


def _write_manifest(report_dir: Path, *, job_id: str, action_id: str) -> None:
    """A small manifest recording this run's OWN report directory
    (absolute path), job id, action id and run timestamp -- so 14-06's
    transcript-read endpoint can resolve a job id to a report directory without
    guessing, and a resume writes its own distinct manifest rather than
    ever opening the original run's."""
    manifest = {
        "report_dir": str(report_dir.resolve()),
        "job_id": job_id,
        "action_id": action_id,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    atomic_write_text(report_dir / "manifest.json", json.dumps(manifest))


# D-18: mirrors api/actions.py::_JOB_TERMINAL_STATUSES exactly -- a job row NOT
# in this set (pending/running) is what a resume re-executes.
_RESUME_TERMINAL_STATUSES = frozenset({"ok", "error", "cancelled"})


def _load_resume_job(job_id: str, *, expected_action_id: str) -> dict[str, Any]:
    """Read the SAME disk-backed job file api/actions.py's own
    ``_read_job_file`` writes/reads (``%USERPROFILE%/.secops-forge/jobs/{job_id}.json``).

    The job id is validated as a well-formed UUID BEFORE any filesystem path is
    built from it -- mirrors ``api/actions.py::_validate_job_id``'s
    path-traversal guard exactly, so a traversal-shaped ``job_id`` never reaches
    a ``Path`` construction at all. Raises :class:`ValueError` (never touches
    the filesystem on an invalid id) when the id is malformed, the job file is
    absent/unparseable, or the job belongs to a DIFFERENT action id (T-14-05-08:
    cross-action job-file reuse, e.g. resuming a ``close-incidents`` job as a
    live response run).
    """
    try:
        validated = str(uuid.UUID(job_id))
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError(f"resume job id {job_id!r} is not a well-formed UUID") from exc
    jobs_dir = Path(os.environ.get("USERPROFILE", str(Path.home()))) / ".secops-forge" / "jobs"
    path = jobs_dir / f"{validated}.json"
    try:
        job = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"resume job file for {validated} is missing or unreadable: {exc}") from exc
    if job.get("action_id") != expected_action_id:
        raise ValueError(
            f"resume job {validated} belongs to action {job.get('action_id')!r}, "
            f"not {expected_action_id!r}"
        )
    return job


def read_job_targets_for_resume(job_id: str, *, expected_action_id: str) -> tuple[str, ...]:
    """D-18: return the ``target_id`` of every row in the resumed job whose
    status is NOT in :data:`_RESUME_TERMINAL_STATUSES` -- pending or running
    only. These are the operator's original RAW tokens (``_extract_targets``
    pre-seeds a defender-rtr-script job from the raw token list, not resolved
    composite ids), so the resumed run re-enters the identical resolution path
    a fresh ``--targets-file`` run takes -- no weaker path to code execution.
    """
    job = _load_resume_job(job_id, expected_action_id=expected_action_id)
    return tuple(
        str(row.get("target_id"))
        for row in job.get("targets", [])
        if row.get("status") not in _RESUME_TERMINAL_STATUSES
    )


def _emit_progress(target_id: str, status: str, detail: str, extra: dict[str, Any] | None = None) -> None:
    """Incremental-progress contract, identical to
    ``incident-response/close-incidents.py::_emit_progress`` / ``defender-machine-action.py``'s
    inline emission — one flushed JSON line per completed target, detail sliced to 200 chars.

    ``extra`` (fix-286/fix-294) carries keys from ``api/actions.py``'s
    ``_PROGRESS_EXTRA_FIELDS``/``_PROGRESS_RESOLVED_TARGET_ID_FIELD`` allowlists only —
    ``_update_job_target`` on the server side ignores anything else."""
    report(target_id, status, detail, **(extra or {}))


def _write_rows(rows: list[LiveResponseResultRow], output_csv: str | None, report_dir: Path) -> Path:
    if output_csv:
        return write_results_csv(rows, _STEM, output_path=Path(output_csv))
    return write_results_csv(rows, _STEM, output_dir=report_dir)


def _stamp_run_facts(
    rows: list[LiveResponseResultRow], *,
    degraded_tenants: str, resolved_target_count: int, soft_cap_exceeded: str,
) -> None:
    """D-11/D-15: stamp the three run-level STAGE facts onto every row -- dry-run
    and live alike -- so the FORGE frontend derives both the degraded-tenant
    banner and the soft-cap warning purely from these STAGE CSV columns. The
    SUBMIT modal is built BEFORE resolution runs (it is constructed before
    ``_doStage()`` even executes), so the STAGE CSV is the ONLY channel either
    signal has -- exactly how ``actPerTenantCounts()`` already derives a
    close-incidents render from STAGE CSV columns. D-11 deliberately adds no
    third acknowledgment beyond the existing two."""
    for row in rows:
        row.degraded_tenants = degraded_tenants
        row.resolved_target_count = resolved_target_count
        row.soft_cap_exceeded = soft_cap_exceeded


def _print_boxed_warning(lines: list[str]) -> None:
    """A prominent, hard-to-miss multi-line stdout warning (D-11/D-15) -- the
    run always proceeds after printing it; this is never a refusal path."""
    border = "=" * 78
    print(border)
    for line in lines:
        print(f"WARNING: {line}")
    print(border)


def _candidate_line(c: Any) -> str:
    return (
        f"{c.platform}: {c.label or c.native_id} -> {c.native_id} in tenant "
        f"{tenant_display_name(c.tenant_id, {c.tenant_id.lower(): c.tenant_name}) or TENANT_NAME_UNSET}, "
        f"last_seen={c.last_seen}"
    )


async def _resolve_targets_file(
    tokens: tuple[str, ...], *, tenant_ids: list[str], mode: MultiTenantMode,
) -> tuple[
    list[tuple[str, str]], dict[tuple[str, str], str], list[LiveResponseResultRow], tuple[str, ...],
    dict[tuple[str, str], str], dict[tuple[str, str], str],
]:
    """Resolve --targets-file's free-form tokens (D-09) via the D-10 cross-platform
    facade (``shared.device_identity.resolve_targets``), restricted to Defender
    providers only and bounded to the --tenant-ids scope (D-22 bounds D-07's
    cross-tenant device-id probe to the selected tenants). Called BEFORE the
    dry-run gate -- RO-only, no RW unlock needed -- mirroring
    ``incident-response/falcon-rtr-run.py``'s own D-08 precedent of resolving at
    STAGE so an auto-pick + every rejected candidate reach the operator's
    acknowledgment, never a silent pick.

    Returns ``(targets, disclosure_by_target, error_rows)``:
      - ``targets``: resolved ``(tenant_id, native_id)`` pairs, scoped to
        ``tenant_ids``. In ``fan-out`` mode a single token can expand to
        several entries -- one per chosen candidate.
      - ``disclosure_by_target``: for a ``most-recent`` auto-pick with one or
        more rejected candidates, ``(tenant_id, native_id) -> `` a
        human-readable string naming the pick and every rejected candidate's
        tenant + ``last_seen`` -- consumed by both the STAGE console
        disclosure (:func:`_print_resolution_disclosure`) and the dry-run
        CSV's ``detail`` column.
      - ``error_rows``: one ``LiveResponseResultRow.error()`` per token that
        resolved to zero in-scope targets (no match anywhere, or every match
        fell outside the selected ``--tenant-ids`` scope).
      - ``degraded_tenants``: the sorted, deduplicated union of every
        resolution's ``TargetResolution.degraded_sources`` -- D-11's
        proceed-on-partial-failure signal, distinct from a clean no-match
        (never populated when every provider searched cleanly, even if it
        found nothing).
      - ``raw_token_by_target``: ``(tenant_id, native_id) -> `` the operator's
        original raw token that resolved to it -- the reconciliation
        between the pre-seeded raw-token job rows and the resolved composite
        per-device rows (D-09/D-21).
      - ``hostname_by_target``: ``(tenant_id, native_id) -> `` the resolved
        candidate's ``label`` (hostname), for D-21's per-device UI row.
    """
    # fix-289: scope the live provider fan-out itself to the operator's selected
    # tenants -- resolve_targets() used to always build one provider per tenant
    # configured in AZURE_TENANT_IDS and call every one of them live, filtering
    # out-of-scope results only AFTER those calls already ran. The tenant_scope
    # filter below stays as defense-in-depth (e.g. a Falcon CID landing outside
    # the Azure tenant scope), not as the only gate.
    resolutions = await resolve_targets(tokens, mode=mode, platforms=["defender"], tenant_ids=tenant_ids)
    tenant_scope = set(tenant_ids)
    targets: list[tuple[str, str]] = []
    disclosure_by_target: dict[tuple[str, str], str] = {}
    error_rows: list[LiveResponseResultRow] = []
    degraded: set[str] = set()
    raw_token_by_target: dict[tuple[str, str], str] = {}
    hostname_by_target: dict[tuple[str, str], str] = {}

    for res in resolutions:
        degraded.update(res.degraded_sources)
        # STAGE disclosure (D-08/D-10, T-14-02-01): print every resolved token's
        # chosen target(s), and every rejected candidate's tenant + last_seen
        # when the mode auto-picked -- BEFORE either operator acknowledgment.
        if res.chosen:
            chosen_str = "; ".join(_candidate_line(c) for c in res.chosen)
            print(f"  {res.raw_token!r} -> {chosen_str}")
            for c in res.rejected:
                print(f"      rejected: {_candidate_line(c)}")

        if not res.chosen:
            detail = "; ".join(res.errors) if res.errors else f"0 targets matched {res.raw_token!r}"
            error_rows.append(LiveResponseResultRow.error(
                tenant_id="", device_id=res.raw_token, detail=detail[:300],
            ))
            continue

        in_scope = [c for c in res.chosen if c.tenant_id in tenant_scope]
        for c in res.chosen:
            if c.tenant_id not in tenant_scope:
                error_rows.append(LiveResponseResultRow.error(
                    tenant_id=c.tenant_id, device_id=res.raw_token,
                    detail="resolved to a tenant outside the selected scope. Fix: add that tenant to the selection"[:300],
                ))
        if not in_scope:
            continue

        for c in in_scope:
            targets.append((c.tenant_id, c.native_id))
            raw_token_by_target[(c.tenant_id, c.native_id)] = res.raw_token
            if c.label:
                hostname_by_target[(c.tenant_id, c.native_id)] = c.label

        if res.rejected:
            picked_str = "; ".join(_candidate_line(c) for c in in_scope)
            rejected_str = "; ".join(_candidate_line(c) for c in res.rejected)
            detail = (
                f"{res.raw_token!r} matched {len(res.chosen) + len(res.rejected)} candidate(s) -- "
                f"auto-selected: {picked_str}. Rejected: {rejected_str}"
            )
            for c in in_scope:
                disclosure_by_target[(c.tenant_id, c.native_id)] = detail[:2000]

    return (
        targets, disclosure_by_target, error_rows, tuple(sorted(degraded)),
        raw_token_by_target, hostname_by_target,
    )


# ---------------------------------------------------------------------------
# Per-device live lifecycle
# ---------------------------------------------------------------------------

async def _run_one_device(
    client: AsyncClient, token: str, *,
    tenant_id: str, device_id: str, library_file_name: str, script_name: str,
    script_args: str, comment: str, poll_timeout: int, report_dir: Path, attempt: int,
    tenant_name: str = "", hostname: str = "", job_id: str = "",
    governor: RateGovernor | None = None, regulator: ConcurrencyRegulator | None = None,
) -> tuple[LiveResponseResultRow | None, bool]:
    """Run the PutFile/RunScript/GetFile chain on one device, once.

    Returns ``(row, busy)``. ``busy=True`` (with ``row=None``) means the
    submission was rejected as ``ThrottleOutcome.DEVICE_BUSY`` (D-17) -- the
    caller queues the device for a later retry pass rather than recording a
    row for this attempt at all. Otherwise ``row`` is always set and
    ``busy=False``.
    """
    commands = build_commands(library_file_name=library_file_name, args=script_args)
    run_script_index = next(i for i, c in enumerate(commands) if c["type"] == "RunScript")

    try:
        # fix-293: "ramping" means the tenant's concurrency ceiling hasn't yet
        # reached its configured max -- i.e. this run is still actively probing
        # a higher concurrency level for this tenant, the only context in which
        # a session-cap rejection is plausible.
        ramping = (
            regulator is not None
            and regulator.current(tenant_id) < regulator.budget.max_concurrency
        )
        ma_id = await run_live_response(
            client, token, machine_id=device_id, commands=commands, comment=comment,
            governor=governor, tenant_id=tenant_id, ramping=ramping,
        )
    except LiveResponseError as exc:
        outcome = exc.outcome or ThrottleOutcome.OTHER_ERROR
        if outcome is ThrottleOutcome.DEVICE_BUSY:
            # D-17: a busy device is a per-device conflict, not a tenant
            # concurrency signal -- neither record_success nor
            # record_rejection fires here. The caller's retry lane handles it.
            return None, True
        # D-14: the run-live-response SUBMIT is the one call that actually opens
        # a concurrent live-response SESSION -- its outcome is what the tenant
        # concurrency ceiling adapts on. Poll/fetch failures below never touch it.
        if regulator is not None:
            regulator.record_rejection(tenant_id, outcome)
        return LiveResponseResultRow.error(
            tenant_id=tenant_id, tenant_name=tenant_name, device_id=device_id, hostname=hostname,
            script_name=script_name, detail=f"submit failed: {exc}"[:300], attempt=attempt,
        ), False

    if regulator is not None:
        regulator.record_success(tenant_id)

    try:
        status = await poll_machine_action(
            client, token, machine_action_id=ma_id, deadline_s=poll_timeout,
            governor=governor, tenant_id=tenant_id,
        )
    except LiveResponseError as exc:
        return LiveResponseResultRow.error(
            tenant_id=tenant_id, tenant_name=tenant_name, device_id=device_id, hostname=hostname,
            script_name=script_name, machine_action_id=ma_id,
            detail=f"poll failed: {exc}"[:300], attempt=attempt,
        ), False

    if status != "Succeeded":
        # D-16: a per-device timeout (action_status == "TimeOut", the synthetic
        # status poll_machine_action returns on deadline) is a normal error row,
        # never a run-ending event -- it never affects any other device or tenant.
        return LiveResponseResultRow.error(
            tenant_id=tenant_id, tenant_name=tenant_name, device_id=device_id, hostname=hostname,
            script_name=script_name, machine_action_id=ma_id, action_status=status,
            detail=f"action {status}", attempt=attempt,
        ), False

    try:
        raw = await fetch_command_result(
            client, token, machine_action_id=ma_id, index=run_script_index, governor=governor,
            tenant_id=tenant_id,
        )
        transcript = parse_runscript_transcript(json.loads(raw))
    except (LiveResponseError, ValueError) as exc:
        return LiveResponseResultRow.error(
            tenant_id=tenant_id, tenant_name=tenant_name, device_id=device_id, hostname=hostname,
            script_name=script_name, machine_action_id=ma_id, action_status=status,
            detail=f"result fetch failed: {exc}"[:300], attempt=attempt,
        ), False

    ran_at = datetime.now(timezone.utc).isoformat()
    transcript_rel = write_device_transcript(
        report_dir, tenant_id=tenant_id, tenant_name=tenant_name, hostname=hostname,
        device_id=device_id, machine_action_id=ma_id, script_name=script_name,
        exit_code=transcript.exit_code, script_output=transcript.script_output,
        script_errors=transcript.script_errors, ran_at=ran_at, job_id=job_id,
    )

    output_head = next(iter(transcript.script_output.splitlines()), "")[:200]

    # fix-287: the Defender machine-action itself succeeding (status == "Succeeded")
    # only means the RunScript command completed -- it says nothing about whether the
    # PowerShell script it ran exited cleanly. A non-zero exit_code is the script's own
    # failure signal and must not be reported as "ok".
    if transcript.exit_code not in (0, None):
        return LiveResponseResultRow.error(
            tenant_id=tenant_id, tenant_name=tenant_name, device_id=device_id, hostname=hostname,
            script_name=script_name, machine_action_id=ma_id, action_status=status,
            exit_code=transcript.exit_code, transcript_path=transcript_rel,
            output_head=output_head, attempt=attempt,
            detail=f"script exited {transcript.exit_code}"[:300],
        ), False

    return LiveResponseResultRow.ok(
        tenant_id=tenant_id, tenant_name=tenant_name, device_id=device_id, hostname=hostname,
        script_name=script_name, machine_action_id=ma_id, action_status=status,
        exit_code=transcript.exit_code, transcript_path=transcript_rel,
        output_head=output_head, attempt=attempt,
    ), False


async def _run_tenant_devices(
    client: AsyncClient, token: str, *,
    tenant_id: str, devices: list[str], library_file_name: str, script_name: str,
    script_args: str, comment: str, match_timeout: int, report_dir: Path,
    busy_retry_attempts: int, busy_retry_delay: float,
    governor: RateGovernor | None, regulator: ConcurrencyRegulator,
    tenant_name: str = "", hostname_by_target: dict[tuple[str, str], str] | None = None,
    job_id: str = "",
) -> list[LiveResponseResultRow]:
    """Inner fan-out (D-12): one coroutine per device, bounded ONLY by
    ``regulator.semaphore(tenant_id)`` -- never a second, per-script
    ``asyncio.Semaphore`` constant, or D-14's adaptive discovery is bypassed.

    Owns the D-17 busy-device retry lane: a device rejected as busy is queued
    and retried AFTER this pass completes (never inline), draining up to
    ``busy_retry_attempts`` times with ``busy_retry_delay`` seconds between
    passes. A device still busy after the final pass becomes a normal error
    row naming the conflict and the total number of attempts made. Every
    device's progress JSON line is emitted exactly once, at its terminal
    outcome -- a device sitting in the retry queue stays ``running`` in the
    job file rather than flapping between statuses.
    """

    hostnames = hostname_by_target or {}

    async def _attempt(device_id: str, attempt: int) -> tuple[str, LiveResponseResultRow | None, bool]:
        device_hostname = hostnames.get((tenant_id, device_id), "")
        try:
            async with regulator.semaphore(tenant_id):
                row, busy = await _run_one_device(
                    client, token, tenant_id=tenant_id, device_id=device_id,
                    library_file_name=library_file_name, script_name=script_name,
                    script_args=script_args, comment=comment, poll_timeout=match_timeout,
                    report_dir=report_dir, attempt=attempt, tenant_name=tenant_name,
                    hostname=device_hostname, job_id=job_id,
                    governor=governor, regulator=regulator,
                )
            return device_id, row, busy
        except Exception as exc:  # noqa: BLE001 -- per-device isolation, mirrors
            # defender-machine-action.py's own gather-then-salvage pattern: an
            # unexpected exception from one device becomes an error row for
            # THAT device only, never an unhandled failure of the gather.
            return device_id, LiveResponseResultRow.error(
                tenant_id=tenant_id, tenant_name=tenant_name, device_id=device_id,
                hostname=device_hostname, script_name=script_name,
                detail=f"unexpected error: {exc!r}"[:300], attempt=attempt,
            ), False

    rows: list[LiveResponseResultRow] = []

    def _collect(results: list[tuple[str, LiveResponseResultRow | None, bool]]) -> list[str]:
        still_busy: list[str] = []
        for device_id, row, busy in results:
            if busy:
                still_busy.append(device_id)
                continue
            assert row is not None
            rows.append(row)
            _emit_progress(f"{tenant_id}:{device_id}", row.status, row.detail)
        return still_busy

    first_pass = await asyncio.gather(*(_attempt(d, 1) for d in devices))
    retry_queue = _collect(first_pass)

    pass_number = 1
    remaining_attempts = busy_retry_attempts
    while retry_queue and remaining_attempts > 0:
        pass_number += 1
        remaining_attempts -= 1
        await asyncio.sleep(busy_retry_delay)
        current_queue, retry_queue = retry_queue, []
        results = await asyncio.gather(*(_attempt(d, pass_number) for d in current_queue))
        retry_queue = _collect(results)

    for device_id in retry_queue:
        row = LiveResponseResultRow.error(
            tenant_id=tenant_id, tenant_name=tenant_name, device_id=device_id,
            hostname=hostnames.get((tenant_id, device_id), ""), script_name=script_name,
            detail=(
                f"device busy after {pass_number} attempt(s) -- concurrent live response "
                "session conflict (HTTP 400 ActiveRequestAlreadyExists)"
            )[:300],
            attempt=pass_number,
        )
        rows.append(row)
        _emit_progress(f"{tenant_id}:{device_id}", row.status, row.detail)

    return rows


async def _run_tenant(
    client: AsyncClient, *,
    tenant_id: str, tenant_devices: list[str], client_id: str, client_secret: str, cfg: Any,
    library_file_name: str, script_name: str, script_args: str, script_body: str, comment: str,
    match_timeout: int, busy_retry_attempts: int, busy_retry_delay: float, report_dir: Path,
    governor: RateGovernor, regulator: ConcurrencyRegulator,
    library_index: LocalScriptIndex, version_decision: VersionDecision, base_name: str, body_sha256: str,
    tenant_name: str = "", hostname_by_target: dict[tuple[str, str], str] | None = None,
    job_id: str = "",
) -> tuple[list[LiveResponseResultRow], bool]:
    """Outer fan-out (D-12): one coroutine per tenant, isolated end to end.

    Owns this tenant's own token, its own hybrid check-then-upload (D-01),
    and its own device fan-out. A tenant-level exception (auth failure, an
    unexpected bug) is converted into error rows scoped to THIS tenant's
    devices only (T-14-04-04) -- it never aborts the other tenants running
    concurrently in the caller's ``asyncio.gather``. Returns
    ``(rows, uploaded_this_run)``.
    """
    hostnames = hostname_by_target or {}

    def _tenant_error_rows(detail: str) -> list[LiveResponseResultRow]:
        out = []
        for device_id in tenant_devices:
            row = LiveResponseResultRow.error(
                tenant_id=tenant_id, tenant_name=tenant_name, device_id=device_id,
                hostname=hostnames.get((tenant_id, device_id), ""),
                script_name=script_name, detail=detail[:300],
            )
            out.append(row)
            _emit_progress(f"{tenant_id}:{device_id}", row.status, row.detail)
        return out

    try:
        app = get_confidential_app(tenant_id, client_id, client_secret, cfg)
        token = await acquire_token_async(app, [f"{LR_RESOURCE}/.default"])

        # D-01 hybrid delivery: check the tenant's library by name first; upload only
        # ONCE for the whole run (never once per device) when absent.
        try:
            existing = await list_library_files(client, token, governor=governor, tenant_id=tenant_id)
            names = {f.get("fileName") for f in existing}
        except LiveResponseError as exc:
            return _tenant_error_rows(f"library list failed: {exc}"), False

        uploaded = False
        if library_file_name not in names:
            try:
                await upload_library_file(
                    client, token, file_name=library_file_name, content=script_body,
                    description=f"SecOps Forge defender-rtr-script upload ({script_name})",
                    governor=governor, tenant_id=tenant_id,
                )
            except LiveResponseError as exc:
                return _tenant_error_rows(f"library upload failed: {exc}"), False
            # D-01/D-03: a real upload happened -- record this tenant against the
            # decided version in the durable local index (the authority) and mark
            # the run as having produced a fresh upload for the D-04 mirror.
            _record_tenant_upload(library_index, version_decision, base_name, body_sha256, tenant_id)
            uploaded = True

        device_rows = await _run_tenant_devices(
            client, token, tenant_id=tenant_id, devices=tenant_devices,
            library_file_name=library_file_name, script_name=script_name, script_args=script_args,
            comment=comment, match_timeout=match_timeout, report_dir=report_dir,
            busy_retry_attempts=busy_retry_attempts, busy_retry_delay=busy_retry_delay,
            governor=governor, regulator=regulator, tenant_name=tenant_name,
            hostname_by_target=hostname_by_target, job_id=job_id,
        )
        return device_rows, uploaded
    except Exception as exc:  # noqa: BLE001 -- T-14-04-04: tenant-level isolation
        return _tenant_error_rows(f"tenant-level failure: {exc!r}"), False


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Defender Live Response PowerShell script runner (admin-tier, write-scope; dry-run default).",
    )
    p.add_argument("--tenant-ids", required=True, help="Comma-separated Azure AD tenant GUIDs to target")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--device-ids", help="Comma-separated Defender machine (device) IDs")
    src.add_argument("--targets-file", metavar="PATH",
                     help="Path to a free-form target list -- hostnames and/or 40-hex Defender "
                          "device ids, newline/comma/semicolon/space-delimited, optional header row (D-09)")
    src.add_argument(
        "--resume-job", dest="resume_job", metavar="JOB_ID",
        help="D-18: resume a previous run against only its non-terminal devices, identified by "
             "the job id from that run's job file. Mutually exclusive with --device-ids and "
             "--targets-file. Takes the IDENTICAL --admin/--i-understand-admin/--execute gate as "
             "a fresh run -- there is no weaker path to code execution.",
    )
    p.add_argument("--match-mode", choices=["fan-out", "most-recent"],
                   default=os.environ.get("DEFENDER_RTR_MATCH_MODE", "most-recent"),
                   help="D-08: how a --targets-file hostname resolving in more than one tenant is "
                        "handled -- 'fan-out' (act on every match) or 'most-recent' (auto-pick the "
                        "most-recently-seen candidate, disclosing every rejected one). Default comes "
                        "from DEFENDER_RTR_MATCH_MODE, else 'most-recent' (D-26).")
    p.add_argument("--script-file", required=True, metavar="PATH", help="Path to the PowerShell script body to run")
    p.add_argument("--script-name", help="Operator-facing script name (default: --script-file's stem)")
    p.add_argument(
        "--args", dest="script_args",
        default=os.environ.get("DEFENDER_RTR_SCRIPT_ARGS", ""),
        help="Arguments passed to the RunScript command (D-23: validated against Defender's "
             "documented forbidden-character set -- ; & | ! $ -- before any plan is printed; "
             "default from DEFENDER_RTR_SCRIPT_ARGS, else empty)",
    )
    p.add_argument("--comment", help="Comment recorded on the live response run (required for --execute)")
    p.add_argument("--report-dir", metavar="PATH",
                   help="Durable report directory (default: %%USERPROFILE%%/.secops-forge/reports/<run-id>)")
    p.add_argument(
        "--match-timeout-per-device", dest="match_timeout_per_device", type=int,
        default=os.environ.get("DEFENDER_RTR_DEVICE_TIMEOUT_S", "600"),
        help="Per-device RunScript completion poll deadline, seconds (D-16: at or under "
             "Defender's documented 10-minute RunScript cap; default from "
             "DEFENDER_RTR_DEVICE_TIMEOUT_S, else 600)",
    )
    p.add_argument(
        "--busy-retry-attempts", dest="busy_retry_attempts", type=int,
        default=os.environ.get("DEFENDER_RTR_BUSY_RETRY_ATTEMPTS", "3"),
        help="D-17: number of retry passes for a device rejected as busy (HTTP 400 "
             "ActiveRequestAlreadyExists) before it is reported as an error (default from "
             "DEFENDER_RTR_BUSY_RETRY_ATTEMPTS, else 3)",
    )
    p.add_argument(
        "--busy-retry-delay", dest="busy_retry_delay", type=float,
        default=os.environ.get("DEFENDER_RTR_BUSY_RETRY_DELAY_S", "60"),
        help="D-17: seconds to sleep between busy-device retry passes (default from "
             "DEFENDER_RTR_BUSY_RETRY_DELAY_S, else 60)",
    )
    p.add_argument(
        "--soft-cap", dest="soft_cap", type=int,
        default=os.environ.get("DEFENDER_RTR_SOFT_CAP", "250"),
        help="D-15: resolved-target-count soft cap -- exceeding it prints a prominent warning "
             "but the run still proceeds (no hard refusal); default from DEFENDER_RTR_SOFT_CAP, "
             "else 250",
    )
    p.add_argument(
        "--job-id", dest="job_id", default="",
        help="Optional job id (usually supplied by the FORGE server via api/actions.py's "
             "job_id_flag) stamped into this run's manifest.json and transcript headers -- "
             "never affects which devices run.",
    )
    p.add_argument("--output-csv", metavar="PATH", help="Override output CSV path")
    p.add_argument("--admin", action="store_true", help="Unlock the admin command tier (arbitrary PowerShell execution)")
    p.add_argument("--i-understand-admin", dest="i_understand_admin", action="store_true",
                   help="Acknowledge admin-tier risk (required with --execute)")
    p.add_argument("--execute", action="store_true", help="Perform the live action (default: dry-run)")
    p.add_argument("--yes", "--force", dest="yes", action="store_true", help="Skip the interactive CONFIRM prompt")
    p.add_argument(
        "--delete-library-file-after-run", dest="delete_library_file_after_run",
        action="store_true", default=_env_flag("DEFENDER_RTR_DELETE_LIBRARY_FILE"),
        help="D-06: after a successful live run, delete the uploaded library file from "
             "each clean tenant's live response library (a tenant with any error row is "
             "skipped). Off by default (env DEFENDER_RTR_DELETE_LIBRARY_FILE, default "
             "off). Requires --i-understand-library-deletion too, and never fires on a "
             "dry-run.",
    )
    p.add_argument(
        "--i-understand-library-deletion", dest="i_understand_library_deletion",
        action="store_true",
        help="Acknowledge D-06 library-file deletion risk -- required alongside "
             "--delete-library-file-after-run for deletion to actually happen.",
    )
    parsed = p.parse_args(argv)
    if parsed.match_timeout_per_device > 600:
        p.error(
            "--match-timeout-per-device must be at or under 600 seconds -- the Live Response "
            f"API reference documents RunScript as timing out after 10 minutes (got "
            f"{parsed.match_timeout_per_device})"
        )
    return parsed


async def main(cfg: Any) -> int:
    await ensure_secrets_loaded()
    args = _parse_args()

    # D-23: validated BEFORE the plan is even printed, before the --admin gate,
    # before any credential is touched -- a refusal here performs zero HTTP
    # calls and exits with a code distinct from 1 (no targets) and 2 (missing
    # admin flag) so the FORGE error surface can tell the three refusals apart.
    try:
        script_args = validate_script_args(args.script_args)
    except ScriptArgsError as exc:
        print(str(exc), file=sys.stderr)
        return 3

    tenant_ids = resolve_tenant_ids_fn(os.environ, args.tenant_ids, list_key=None, single_keys=())
    tenant_names = _tenant_name_map_from_env()
    raw_tokens: tuple[str, ...] = ()
    resume_original_count: int | None = None
    if args.resume_job:
        # D-18: a resume derives its raw-token list from a PREVIOUS job file's
        # non-terminal rows instead of --targets-file/--device-ids, then feeds
        # them through the IDENTICAL resolution path below -- no weaker path to
        # code execution exists. Refuses (never touches credentials, never
        # makes an HTTP call) on a missing/malformed/cross-action job, or one
        # whose every device already reached a terminal state.
        try:
            resume_job = _load_resume_job(args.resume_job, expected_action_id=_STEM)
        except ValueError as exc:
            print(f"Refused: {exc}", file=sys.stderr)
            return 5
        resume_original_count = len(resume_job.get("targets", []))
        raw_tokens = tuple(
            str(row.get("target_id"))
            for row in resume_job.get("targets", [])
            if row.get("status") not in _RESUME_TERMINAL_STATUSES
        )
        if not raw_tokens:
            print(
                f"Refused: job {args.resume_job} has no non-terminal devices -- every device "
                "already reached a terminal state.",
                file=sys.stderr,
            )
            return 5
        device_ids = list(raw_tokens)
    elif args.targets_file:
        raw_tokens = parse_target_tokens(Path(args.targets_file).read_text(encoding="utf-8"))
        device_ids = list(raw_tokens)   # PLAN-line count only -- pre-resolution
    else:
        device_ids = _split_csv(args.device_ids) if args.device_ids else []
        # fix-290: --targets-file/--resume-job route every token through
        # resolve_targets() classification before it ever becomes a `targets`
        # composite id, but this bare --device-ids/--tenant-ids path never
        # resolves at all -- these raw operator strings become the tenant_id/
        # device_id used verbatim in the Live Response REST URL path segment AND
        # in write_device_transcript's filename (tenant_id_device_id.txt), whose
        # own docstring assumes a UUID-shaped tenant id and 40-hex device id with
        # "no further sanitization." Reject anything else here, before any
        # credential is touched, rather than let a malformed value (e.g. one
        # containing "/" or "..") reach either sink.
        bad_tenants = [t for t in tenant_ids if not _TENANT_ID_RE.match(t)]
        bad_devices = [d for d in device_ids if not _DEFENDER_DEVICE_ID_RE.match(d)]
        if bad_tenants or bad_devices:
            print(
                "Refused: --tenant-ids/--device-ids must be well-formed "
                f"(tenant id: UUID, device id: 40-hex) -- got bad tenant id(s) {bad_tenants!r}, "
                f"bad device id(s) {bad_devices!r}.",
                file=sys.stderr,
            )
            return 6
    targets = [(t, d) for t in tenant_ids for d in device_ids]

    script_name = args.script_name or Path(args.script_file).stem
    # D-01/D-02/D-03: the real version-managed delivery flow replaces the tracer's
    # hardcoded "-v1" filename. STAGE makes zero Defender calls here -- the version
    # decision is rendered from the local index alone (D-05: Library.Manage sits on
    # DEFENDER_RW, so STAGE cannot verify a library write will succeed).
    script_body = Path(args.script_file).read_text(encoding="utf-8")
    body_sha256 = hashlib.sha256(script_body.encode("utf-8")).hexdigest()
    base_name = sanitize_base_name(script_name)
    library_index = LocalScriptIndex.load()
    version_decision = decide_version(library_index, base_name, body_sha256)
    library_file_name = version_decision.file_name

    resume_note = ""
    if args.resume_job:
        # D-18: the STAGE plan output names the originating job id and EXACTLY
        # how many devices this resume will execute on -- the modal renders
        # from this output, same as a fresh run's own device count.
        resume_note = (
            f" resume_job={args.resume_job} original_target_count={resume_original_count} "
            f"resuming_devices={len(device_ids)}"
        )
    print(
        f"DEFENDER LIVE RESPONSE PLAN: tenants={len(tenant_ids)} devices={len(device_ids)} "
        f"targets={len(targets)} script={script_name!r} args={script_args!r} "
        f"library_file={library_file_name} (v{version_decision.version}, "
        f"{'new upload expected' if version_decision.is_new else 'reuse expected'} -- "
        f"{version_decision.reason}){resume_note}"
    )

    # Admin-tier gate: refused before ANY plan is staged with credentials, before dry-run even.
    if not args.admin:
        print("Refused: --admin is required to unlock the admin-tier RunScript command.", file=sys.stderr)
        return 2

    try:
        report_dir = _resolve_report_dir(args.report_dir)
    except ReportDirHazardError as exc:
        print(str(exc), file=sys.stderr)
        return 4

    # D-10 target resolution (D-08's multi-tenant match mode): RO-only, no RW
    # unlock needed, so this runs BEFORE the dry-run gate -- same STAGE-timing
    # precedent as falcon-rtr-run.py's D-08 auto-pick -- so the STAGE preview
    # (dry-run or not) discloses exactly what was picked and what was rejected.
    # A resume re-enters this SAME resolution path against its
    # job-derived raw_tokens -- never a shortcut around it.
    resolve_error_rows: list[LiveResponseResultRow] = []
    disclosure_by_target: dict[tuple[str, str], str] = {}
    degraded_tenants_tuple: tuple[str, ...] = ()
    raw_token_by_target: dict[tuple[str, str], str] = {}
    hostname_by_target: dict[tuple[str, str], str] = {}
    if args.targets_file or args.resume_job:
        (
            targets, disclosure_by_target, resolve_error_rows, degraded_tenants_tuple,
            raw_token_by_target, hostname_by_target,
        ) = await _resolve_targets_file(
            raw_tokens, tenant_ids=tenant_ids, mode=args.match_mode,
        )

    # D-11/D-15: two run-level facts, computed once resolution has run, and
    # stamped onto EVERY row this run produces (dry-run and live alike) --
    # the STAGE CSV is the ONLY channel the FORGE frontend has for either
    # signal, because the SUBMIT modal is built BEFORE resolution runs.
    degraded_tenants_str = "; ".join(degraded_tenants_tuple)
    resolved_target_count = len(targets)
    soft_cap_exceeded = str(args.soft_cap) if resolved_target_count > args.soft_cap else ""

    if soft_cap_exceeded:
        _print_boxed_warning([
            f"resolved target count ({resolved_target_count}) exceeds the configured soft "
            f"cap ({args.soft_cap}) -- the run will proceed.",
        ])
    if degraded_tenants_tuple:
        _print_boxed_warning([
            f"{len(degraded_tenants_tuple)} source(s) degraded during resolution: "
            f"{degraded_tenants_str} -- the run will proceed on the existing acknowledgments.",
        ])

    # PAUSE: dry-run is the DEFAULT. For --device-ids this is truly zero HTTP
    # calls; for --targets-file, D-10's RO-only resolution above already ran
    # (never a Defender WRITE call, and no RW unlock) so the disclosure above
    # can actually be shown before either acknowledgment.
    if not args.execute:
        library_detail = (
            f"library={library_file_name} v{version_decision.version} "
            f"({'upload expected' if version_decision.is_new else 'reuse expected'})"
        )
        rows = [
            LiveResponseResultRow.dry_run(
                tenant_id=t, tenant_name=tenant_display_name(t, tenant_names) or TENANT_NAME_UNSET,
                device_id=d, hostname=hostname_by_target.get((t, d), ""), script_name=script_name,
                detail=disclosure_by_target.get((t, d)) or f"dry-run (use --execute to run live); {library_detail}",
            )
            for t, d in targets
        ]
        dry_run_rows = rows + resolve_error_rows
        _stamp_run_facts(
            dry_run_rows, degraded_tenants=degraded_tenants_str,
            resolved_target_count=resolved_target_count, soft_cap_exceeded=soft_cap_exceeded,
        )
        out = _write_rows(dry_run_rows, args.output_csv, report_dir)
        print(f"[dry-run] {len(rows)} target(s) planned, no API call made -> {out}")
        return 0

    # SUBMIT gate: the admin-tier double-ack + --comment, all before any credential unlock.
    if not args.i_understand_admin:
        print("Refused: --i-understand-admin is required with --execute for this admin-tier action.", file=sys.stderr)
        return 2
    if not args.comment:
        print("Refused: --comment is required for --execute.", file=sys.stderr)
        return 2
    if not targets:
        if resolve_error_rows:
            out = _write_rows(resolve_error_rows, args.output_csv, report_dir)
            print(f"Refused: 0 target(s) resolved to a unique device -> {out}")
        else:
            print("Refused: no targets resolved (0 tenant x device pairs).", file=sys.stderr)
        return 1

    if not args.yes and sys.stdin.isatty():
        if input("Type 'CONFIRM' to proceed: ").strip() != "CONFIRM":
            print("Aborted.", file=sys.stderr)
            return 1
    elif args.yes:
        LOG.warning("CONFIRM prompt skipped via --yes/--force (automation override).")

    for row in resolve_error_rows:
        _emit_progress(f"{row.tenant_id}:{row.device_id}" if row.tenant_id else row.device_id,
                        row.status, row.detail)

    # Unlock RW credentials (session-only passphrase; refuses non-TTY by design)
    await unlock_rw()

    client_id, client_secret = require_pair("DEFENDER_RW")
    # script_body/body_sha256 were already read/hashed above (before the dry-run
    # gate) so STAGE could render the version decision with zero Defender calls.

    # D-13/D-14: one shared governor paces every outbound Defender call by
    # endpoint class; one shared regulator discovers/persists each tenant's
    # concurrency ceiling. Constructed once per run, threaded into every call.
    governor = RateGovernor()
    regulator = ConcurrencyRegulator()

    # This run's own manifest -- report_dir (absolute), job id
    # (stamped by the FORGE server via --job-id, "" for a bare CLI run),
    # action id and timestamp. A resume writes its OWN distinct manifest here
    # (report_dir is already a fresh directory by this point) -- it never
    # touches the resumed run's manifest.
    _write_manifest(report_dir, job_id=args.job_id or "", action_id=_STEM)

    rows: list[LiveResponseResultRow] = []
    uploaded_this_run: set[str] = set()
    async with make_client(cfg) as client:
        # D-12: outer fan-out -- one coroutine per tenant, run CONCURRENTLY
        # with every other tenant (never sequentially). A tenant-level failure
        # is isolated by _run_tenant's own try/except; return_exceptions=True
        # here is defense-in-depth (T-14-04-04), mirroring
        # defender-machine-action.py's gather-then-salvage pattern.
        tenant_entries = [
            (tenant_id, [d for t, d in targets if t == tenant_id])
            for tenant_id in tenant_ids
        ]
        tenant_entries = [(tid, devs) for tid, devs in tenant_entries if devs]

        tenant_results = await asyncio.gather(
            *(
                _run_tenant(
                    client, tenant_id=tid, tenant_devices=devs,
                    client_id=client_id, client_secret=client_secret, cfg=cfg,
                    library_file_name=library_file_name, script_name=script_name,
                    script_args=script_args, script_body=script_body, comment=args.comment,
                    match_timeout=args.match_timeout_per_device,
                    busy_retry_attempts=args.busy_retry_attempts,
                    busy_retry_delay=args.busy_retry_delay, report_dir=report_dir,
                    governor=governor, regulator=regulator, library_index=library_index,
                    version_decision=version_decision, base_name=base_name, body_sha256=body_sha256,
                    tenant_name=tenant_display_name(tid, tenant_names) or TENANT_NAME_UNSET,
                    hostname_by_target=hostname_by_target, job_id=args.job_id or "",
                )
                for tid, devs in tenant_entries
            ),
            return_exceptions=True,
        )
        for (tenant_id, tenant_devices), result in zip(tenant_entries, tenant_results):
            if isinstance(result, BaseException):
                detail = f"tenant-level failure: {result!r}"[:300]
                for device_id in tenant_devices:
                    row = LiveResponseResultRow.error(
                        tenant_id=tenant_id, tenant_name=tenant_display_name(tenant_id, tenant_names) or TENANT_NAME_UNSET,
                        device_id=device_id, hostname=hostname_by_target.get((tenant_id, device_id), ""),
                        script_name=script_name, detail=detail,
                    )
                    rows.append(row)
                    _emit_progress(f"{tenant_id}:{device_id}", row.status, row.detail)
                continue
            tenant_rows, uploaded = result
            rows.extend(tenant_rows)
            if uploaded:
                uploaded_this_run.add(tenant_id)

    # Reconcile the pre-seeded RAW-token job rows with the
    # per-composite-device rows just produced. _extract_targets seeds the job
    # with the operator's raw tokens (14-01 task 3); fan-out mode can expand ONE
    # raw token into SEVERAL composite (tenant, device) targets. Emit, for each
    # raw token, one additional progress line keyed on that raw token carrying
    # the aggregate outcome across every composite target it expanded to -- in
    # addition to (never instead of) the per-composite-target lines already
    # emitted above/inside _run_tenant(_devices). This keeps the pre-seeded row
    # honest, exactly as defender-machine-action.py keys its own progress on
    # raw_id rather than the resolved native id.
    if raw_token_by_target:
        status_by_composite = {(r.tenant_id, r.device_id): r.status for r in rows}
        row_by_composite = {(r.tenant_id, r.device_id): r for r in rows}
        targets_by_token: dict[str, list[tuple[str, str]]] = {}
        for composite, token in raw_token_by_target.items():
            targets_by_token.setdefault(token, []).append(composite)
        for token, composites in targets_by_token.items():
            statuses = [status_by_composite.get(c, "error") for c in composites]
            agg_status = "ok" if statuses and all(s == "ok" for s in statuses) else "error"
            ok_count = sum(1 for s in statuses if s == "ok")
            # fix-286: the raw token expanded to exactly one composite (tenant, device) --
            # the common case -- so this token's pre-seeded row can be unambiguously renamed
            # to that composite id. A token that fan-out expanded to SEVERAL devices has no
            # single composite to rename to; its row stays keyed on the raw token, same as
            # before this fix (per-device transcript lookup for that case is a separate,
            # untracked gap).
            extra: dict[str, Any] = {}
            if len(composites) == 1:
                tenant_id, device_id = composites[0]
                extra["resolved_target_id"] = f"{tenant_id}:{device_id}"
                matched_row = row_by_composite.get(composites[0])
                if matched_row is not None:
                    extra["tenant_name"] = matched_row.tenant_name
                    extra["hostname"] = matched_row.hostname
                    if matched_row.exit_code is not None:
                        extra["exit_code"] = matched_row.exit_code
                    if matched_row.output_head:
                        extra["output_head"] = matched_row.output_head
            _emit_progress(token, agg_status, f"{ok_count}/{len(statuses)} device(s) ok", extra or None)

    # D-04: mirror the versioned body + index to the group's SharePoint drive once
    # for the run -- never once per tenant/device. A mirror failure is non-fatal
    # (recorded as a "skipped" warning row, never an abort): the local index above
    # remains the authority regardless of mirror outcome.
    if uploaded_this_run:
        mirror_group_id, mirror_folder, _mirror_site = script_library_settings()
        if mirror_group_id:
            try:
                mirror_tenant = os.environ.get("AZURE_TENANT_ID") or tenant_ids[0]
                mirror_app = get_confidential_app(mirror_tenant, client_id, client_secret, cfg)
                mirror_token = await acquire_token_async(mirror_app, ["https://graph.microsoft.com/.default"])
                await mirror_script_to_sharepoint(
                    cfg, group_id=mirror_group_id, folder=mirror_folder, file_name=library_file_name,
                    body=script_body, index_payload=library_index.to_payload(), access_token=mirror_token,
                )
            except Exception as exc:  # noqa: BLE001 -- mirror failure is non-fatal (D-04)
                rows.append(LiveResponseResultRow.skipped(
                    tenant_id="", device_id="", script_name=script_name,
                    detail=f"SharePoint mirror failed (non-fatal, local index remains authoritative): {exc}"[:300],
                ))

    # D-06: opt-in post-run deletion. Deliberately diverges from
    # falcon-rtr-run.py's unconditional cleanup in a `finally` block -- D-01/D-02's
    # versioned-reuse model depends on the uploaded file PERSISTING by default, and
    # the SharePoint copy persists regardless of what happens here. Fires only when
    # BOTH flags are present (live-only reach -- this code path is only entered on
    # --execute already), and only for a tenant whose device rows are all non-error.
    if args.delete_library_file_after_run and args.i_understand_library_deletion:
        error_tenants = {r.tenant_id for r in rows if r.status == "error"}
        targeted_tenants = {t for t, _d in targets}
        for tenant_id in tenant_ids:
            if tenant_id not in targeted_tenants or tenant_id in error_tenants:
                continue
            print(f"Deleting library file {library_file_name!r} from tenant {tenant_id} (D-06 opt-in cleanup)...")
            del_app = get_confidential_app(tenant_id, client_id, client_secret, cfg)
            del_token = await acquire_token_async(del_app, [f"{LR_RESOURCE}/.default"])
            async with make_client(cfg) as del_client:
                try:
                    await delete_library_file(
                        del_client, del_token, file_name=library_file_name,
                        governor=governor, tenant_id=tenant_id,
                    )
                    rows.append(LiveResponseResultRow.ok(
                        tenant_id=tenant_id, device_id="", script_name=script_name,
                        detail=f"library file {library_file_name} deleted (D-06 opt-in cleanup)",
                    ))
                except LiveResponseError as exc:
                    rows.append(LiveResponseResultRow.error(
                        tenant_id=tenant_id, device_id="", script_name=script_name,
                        detail=f"library delete failed: {exc}"[:300],
                    ))

    rows = rows + resolve_error_rows
    _stamp_run_facts(
        rows, degraded_tenants=degraded_tenants_str,
        resolved_target_count=resolved_target_count, soft_cap_exceeded=soft_cap_exceeded,
    )
    out = _write_rows(rows, args.output_csv, report_dir)
    ok = sum(1 for r in rows if r.status == "ok")
    errors = sum(1 for r in rows if r.status == "error")
    print(f"Wrote {len(rows)} row(s) ({ok} ok, {errors} error) -> {out}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(run_script(main))
