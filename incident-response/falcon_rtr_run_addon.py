"""ADDON wrapper for incident-response/falcon-rtr-run.py (AF-03, AF-13, OD-1).

Exposes the RTR command runner as an in-process AddonSpec with a CSV host-list
input, STAGE-time hostname resolution (OD-1: auto-picks the most-recently-seen
device on an ambiguous match) and SUBMIT execution via the extracted execute_rtr
core from the legacy script.

Safety model (mirrors the CLI script's dry-run-first discipline):
- dry_run=True (STAGE): resolves hostnames (OD-1, RO-only auto-pick) and returns
  one dry-run row per resolved device showing the picked device_id + tier.
- dry_run=False (SUBMIT): builds the write-scope FalconClient via
  ctx.client("falcon", write=True) (ONE FALCON PATH), executes via
  execute_rtr, streams per-device progress via ctx.progress.

requires_admin_ack=True triggers the second server-side gate at STAGE and SUBMIT.

FalconPy is synchronous — FalconClient.call/call_raw already run every live call
in a worker thread (asyncio.to_thread), so this wrapper needs no run_in_executor
of its own.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.inputs import AddonInputError, parse_targets
from shared.addons.spec import AddonSpec, InputSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "falcon-rtr-run.py"
_spec = importlib.util.spec_from_file_location("falcon_rtr_run_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]

_rtr = _module  # alias for clarity: the loaded legacy falcon-rtr-run module
_INPUT = InputSpec(
    kind="csv",
    label="Hosts (CSV)",
    help="CSV with a device_id or hostname column. Device IDs are used directly; "
         "hostnames are resolved to Falcon device IDs at STAGE (auto-pick: most-recently-seen).",
    id_columns=("device_id", "hostname"),
)
# Map user-facing tier string -> internal _COMMAND_TIER value
_TIER_PARAM: dict[str, str] = {
    "read": "read",
    "active-responder": "active_responder",
    "admin": "admin",
}


async def resolve_hosts(
    ctx,
    targets,
    *,
    auto_pick: bool = False,
) -> tuple[dict[str, str], list[dict], dict[str, str]]:
    """Resolve targets to Falcon device_ids.

    Parameters
    ----------
    ctx:
        AddonContext; ctx.progress is called for error rows.
    targets:
        Parsed list of Target objects from parse_targets.
    auto_pick:
        When True, hostname resolution uses _resolve_hostnames_for_script (OD-1:
        ambiguous matches auto-pick the most-recently-seen candidate and disclose
        the pick in a non-error row). When False, uses _resolve_hostnames_via_shared
        (strict unique, refuses on ambiguity — the legacy CLI --command path).

    Returns
    -------
    by_device:
        dict mapping device_id -> original target_id (e.g. hostname or device_id).
    error_rows:
        List of {"target_id": ..., "status": "error", "detail": ...} for targets
        that could not be resolved.
    disclosure_map:
        dict mapping target_id -> disclosure_detail for auto-picked hostnames.
        Empty when auto_pick=False or when there was no ambiguity.
    """
    by_device: dict[str, str] = {}
    errors: list[dict] = []
    disclosure_map: dict[str, str] = {}
    for t in targets:
        if t.row.get("device_id"):
            # Direct device_id — no resolution needed
            by_device[t.row["device_id"]] = t.target_id
            continue
        if auto_pick:
            ids, rows = await _rtr._resolve_hostnames_for_script([t.target_id])
        else:
            ids, rows = await _rtr._resolve_hostnames_via_shared([t.target_id])
        if ids:
            by_device[ids[0]] = t.target_id
            # Collect the disclosure detail from the first non-error row (auto-pick case)
            for row in rows:
                if row.status != "error" and row.detail:
                    disclosure_map[t.target_id] = row.detail
                    break
        else:
            detail = rows[0].detail if rows else "unresolved"
            errors.append({"target_id": t.target_id, "status": "error", "detail": detail})
            ctx.progress(t.target_id, "error", detail)
    return by_device, errors, disclosure_map


async def execute_for_targets(
    ctx,
    targets,
    commands: list[str],
    tier: str,
    *,
    poll_timeout: int,
    concurrency: int,
    script_name: str = "",
    script_body: str | None = None,
    auto_pick: bool = False,
) -> list[dict]:
    """Resolve, build FalconPy clients, and execute RTR commands.

    Streams per-device progress to ctx.progress. Returns a flat list of result
    dicts with a target_id key mapping back to the original operator input.
    """
    cloud = ctx.env.get("FALCON_CLOUD", "us-1")
    if cloud not in _rtr._VALID_CLOUDS:
        raise AddonInputError(
            f"FALCON_CLOUD={cloud!r} is not one of {sorted(_rtr._VALID_CLOUDS)}"
        )
    by_device, rows, disclosure_map = await resolve_hosts(ctx, targets, auto_pick=auto_pick)
    if not by_device:
        return rows

    # ONE FALCON PATH: every Falcon script/addon builds its write-scope
    # client through ctx.client("falcon", write=True) exactly as the shared framework
    # builds it -- never a throwaway client (ctx.creds + _build_rtr, retired).
    falcon = ctx.client("falcon", write=True)

    def _done(device_id: str, host_rows: list) -> None:
        raw = by_device.get(device_id, device_id)
        ok = all(r.status == "ok" for r in host_rows)
        ctx.progress(
            raw,
            "ok" if ok else "error",
            "; ".join(r.detail for r in host_rows if r.detail)[:200],
        )

    results = await _rtr.execute_rtr(
        falcon, list(by_device), commands, tier,
        queue_offline=False, poll_timeout=poll_timeout, persist=False,
        concurrency=concurrency, script_name=script_name, script_body=script_body,
        on_host_done=_done,
    )
    for r in results:
        raw = by_device.get(r.device_id, r.device_id)
        disc = disclosure_map.get(raw, "")
        detail_str = "; ".join(filter(None, [disc, r.detail]))[:200]
        rows.append({**r.model_dump(), "target_id": raw, "detail": detail_str})
    return rows


async def run(
    ctx,
    *,
    dry_run: bool = False,
    input_text: str | None = None,
    command: str = "",
    poll_timeout: int = 120,
    tier: str = "read",
) -> list[dict]:
    """Run a CrowdStrike RTR command across Falcon-managed hosts.

    STAGE (dry_run=True): resolves hostnames via the OD-1 auto-pick resolver so the
    operator sees which device each host maps to before the admin ack. Returns one
    dry-run row per resolved device with tier and optional auto-pick disclosure.

    SUBMIT (dry_run=False): calls execute_rtr with a FalconClient built from RW
    credentials. Streams per-device progress to ctx.progress.

    FalconPy is synchronous; FalconClient.call/call_raw run each live call in a
    worker thread internally, so no run_in_executor is needed here.
    """
    targets = parse_targets(_INPUT, input_text)
    try:
        actual = _rtr._tier_for(command)
    except ValueError as exc:
        raise AddonInputError(str(exc)) from None
    if actual != _TIER_PARAM[tier]:
        raise AddonInputError(
            f"command {command!r} is tier {actual}, not the selected tier {tier}"
        )
    if dry_run:
        # OD-1: resolve at STAGE (RO, auto-pick) so the picked device is visible in the
        # STAGE preview before the operator's admin double-ack.
        by_device, errors, disclosures = await resolve_hosts(ctx, targets, auto_pick=True)
        dry_run_rows = [
            {
                "target_id": raw,
                "device_id": d,
                "status": "dry-run",
                "detail": "; ".join(
                    filter(None, [f"tier={actual}", disclosures.get(raw, "")])
                ),
            }
            for d, raw in by_device.items()
        ]
        return errors + dry_run_rows
    return await execute_for_targets(
        ctx, targets, [command], actual,
        poll_timeout=poll_timeout, concurrency=5, auto_pick=True,
    )


ADDON = AddonSpec(
    id="falcon-rtr-run",
    title="CrowdStrike RTR Run",
    category="response",
    tier="rw",
    run=run,
    summary=(
        "Run a CrowdStrike Real Time Response command across Falcon-managed hosts. "
        "Supports read-only, active-responder, and admin tiers. "
        "STAGE resolves hostnames (OD-1 auto-pick) so the operator sees the exact device "
        "before the admin acknowledgment. SUBMIT streams per-device progress."
    ),
    creds="FALCON_RW_CLIENT_ID + FALCON_RW_CLIENT_SECRET (RW unlock required)",
    confirm_phrase="run the RTR command on the listed CrowdStrike hosts",
    requires_admin_ack=True,
    emits_per_target_progress=True,
    input=_INPUT,
    params=(
        ParamSpec(
            "command", "str", "RTR command",
            required=True,
            help="RTR command string, e.g. 'ps' or 'get C:/file.txt'",
        ),
        ParamSpec(
            "tier", "enum", "Command tier",
            required=True,
            default="read",
            choices=("read", "active-responder", "admin"),
        ),
        ParamSpec(
            "poll_timeout", "int", "Poll timeout (seconds)",
            default=120,
            help="Max seconds to wait for RTR command output per device.",
        ),
    ),
)
