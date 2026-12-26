"""api/actions.py -- run read-only toolkit scripts from the web UI (Wave 1, Tier A).

A declarative registry of READ-ONLY actions, each executed by a hardened subprocess runner.
Security: only registry entries run (no arbitrary script path from the request); request params
are validated against the action's ParamSpec and bound to an argv LIST (never a shell string);
values use the `--flag=value` form so a value that looks like a flag can't be reparsed. RO creds
are zero-touch (each script loads them from the keyring itself), so no secret ever transits here.
"""
from __future__ import annotations

import asyncio
import base64
import csv
import fnmatch
import hashlib
import io
import json
import logging
import os
import re
import shutil
import sys
import tempfile
import threading
import uuid
import zipfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Literal, Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel

from shared.config import tenant_display_name, tenant_name_map
from shared.errors import HTTPStatusError  # re-export of httpx.HTTPStatusError (platform boundary G1)
from shared.io import atomic_write_text

LOG = logging.getLogger(__name__)
router = APIRouter()

# job_id -> live background Task, for cancel() ONLY. NOT the source of
# truth for polling -- that's always the disk file (Pitfall 4). Empty after a server
# restart; a job's disk state still reads correctly with no live Task present.
_JOBS: dict[str, asyncio.Task] = {}

_REPO_ROOT = Path(__file__).resolve().parent.parent
_VENV_PY = _REPO_ROOT / ".venv" / "Scripts" / "python.exe"


def _resolve_interpreter() -> str:
    """Bundled runtime when installed (no .venv), else the dev .venv -- same rule as api/vault."""
    return str(_VENV_PY) if _VENV_PY.exists() else sys.executable


_PYTHON = _resolve_interpreter()

ParamType = Literal["str", "int", "bool", "enum", "filtertree"]
OutputType = Literal["csv", "markdown", "json", "png", "text", "zip"]


@dataclass(frozen=True)
class ParamSpec:
    name: str                      # JSON key + UI field id
    flag: str                      # the script's CLI flag, e.g. "--hours"
    type: ParamType
    label: str
    required: bool = False
    default: Any = None
    choices: tuple[str, ...] = ()
    help: str = ""


@dataclass(frozen=True)
class ActionSpec:
    id: str
    title: str
    category: Literal["investigations", "exports", "utilities", "response"]
    script: str                    # repo-relative; resolved under _REPO_ROOT, never from request
    output: OutputType
    creds: str                     # informational (RO set), surfaced in the UI
    summary: str
    params: tuple[ParamSpec, ...] = ()
    output_flag: Optional[str] = None   # script arg that takes our temp output FILE path (None -> stdout)
    fixed_args: tuple[str, ...] = ()    # flags always passed (e.g. forcing a script's live mode)
    timeout_s: int = 900  # 15 min floor for very large datasets
    # ── irregular-I/O (B4) — all optional, default off ──
    input_flag: Optional[str] = None        # script arg taking an input-file path; runner writes input_text there
    input_label: str = "Input"              # UI label for the input-text field
    input_help: str = ""                    # UI helper text for the input-text field
    input_optional_at_stage: bool = False   # True only for close-incidents: input_flag is STAGE's OUTPUT
                                             # (the filter tree discovers targets), never an operator-supplied
                                             # STAGE input -- every other input_flag action needs it upfront.
    output_dir_flag: Optional[str] = None   # script's output-DIRECTORY arg; runner passes a temp dir
    output_filename: Optional[str] = None   # for output_dir_flag + single known file (e.g. a fixed PNG name)
    primary_glob: Optional[str] = None      # for output="zip": glob inside the dir for the headline CSV to render
    # ── Tier-B write actions (Wave 2) ──
    tier: Literal["ro", "rw", "auto_rw"] = "ro"  # "rw" => RW unlock required; "auto_rw" => load_auto_rw() (DPAPI keyring, no passphrase)
    stage_args: tuple[str, ...] = ()        # flags for the dry-run STAGE (no creds)
    submit_args: tuple[str, ...] = ()       # flags for the live SUBMIT (RW from session env)
    confirm_phrase: str = ""                # human description shown in the SUBMIT confirm dialog
    stage_run: bool = True                  # False => action has no dry-run (e.g. emailer) -> STAGE echoes params, runs nothing
    # ── Admin-tier RCE gate ──
    requires_admin_ack: bool = False   # True only for falcon-rtr-script; forces a second server-side ack
    script_flag: Optional[str] = None  # mirrors input_flag's tempfile pattern, for a SECOND text-body input
    script_label: str = "Script"       # mirrors input_label's role
    script_help: str = ""              # mirrors input_help's role
    # ──
    job_id_cli_flag: Optional[str] = None  # CLI flag the script stamps its own job id into (e.g. "--job-id");
                                            # parallel to AddonSpec.job_id_kwarg (Python kwarg name).
    # ──
    emits_per_target_progress: bool = False  # True only for defender-rtr-script — tells the
                                              # frontend UP FRONT (before any progress row has
                                              # arrived) to render the Tenant/Device/Exit/Output
                                              # columns in the job table. Never guess from row
                                              # data that is empty on the first snapshot.


# ── Registry — ActionSpec (subprocess-based) entries ────────────────────────────
# NOTE: All investigation, KPI-reporting, utilities, and most incident-response scripts
# were converted from ActionSpec (subprocess) to AddonSpec (in-process) across the
# addon-framework plan. Only the two admin-tier RTR scripts remain as ActionSpec here.
_REGISTRY: tuple[ActionSpec, ...] = (

    # ── Batch 2: investigations (read-only) ──────────────────────────────────────

    # ── Batch 3: KPI / reporting exports (read-only) ─────────────────────────────

    # ── Batch 4: irregular-I/O actions (input-file / output-dir / zip) ────────────

    # ── Wave 2: Tier-B WRITE actions — all converted to AddonSpec ──────────────────
    # NOTE: falcon-rtr-script and defender-rtr-script have been converted to AddonSpec
    # (in-process) and removed from this subprocess registry (commits ba191d11/3ca26c2f).
    # Their registrations now live in incident_response_addons/.
    # bulk-alert-triage, close-incidents, defender-machine-action,
    # defender-unisolate-devices, disable-entra-user, and falcon-rtr-run were also
    # converted to AddonSpec earlier.
)

# ── Addon discovery — native in-process dispatch ───────────────────────
from shared.addons.registry import discover_addon_tree  # noqa: E402
from shared.addons.spec import AddonSpec  # noqa: E402
from shared.addons.context import AddonContext, MissingCredentialsError  # noqa: E402
from shared.addons.dispatch import AddonExecutionError, call_addon  # noqa: E402
from shared.addons.inputs import AddonInputError, parse_targets  # noqa: E402
from shared.addons.params import ParamValidationError, validate_params  # noqa: E402
from shared.addons.serialize import result_rows, to_action_payload  # noqa: E402

_ADDONS: tuple[AddonSpec, ...] = discover_addon_tree(strict=True)
if not _ADDONS:
    raise RuntimeError("addon discovery found 0 addons — broken install (no *_addon.py under ADDON_ROOTS)")
_ADDONS_BY_ID: dict[str, AddonSpec] = {a.id: a for a in _ADDONS}
_REGISTRY_BY_ID: dict[str, ActionSpec] = {a.id: a for a in _REGISTRY}
_ALL_SPECS_BY_ID: dict[str, "ActionSpec | AddonSpec"] = {**_ADDONS_BY_ID, **_REGISTRY_BY_ID}


def resolve_action(action_id: str) -> "ActionSpec | AddonSpec | None":
    """Look up an action/addon by id across the legacy subprocess registry and the native
    in-process addon registry. Both id spaces are disjoint by construction — enforced by
    test_no_id_appears_in_both_registries() — so lookup order carries no precedence
    decision; a real collision here is a registration bug, not a routing choice."""
    return _ALL_SPECS_BY_ID.get(action_id)


# ── Action chaining (FORGE-02) ────────────────────────────────────────────────────
# A small, explicit lookup table -- not a generic inference engine (YAGNI). A completed
# read action's CSV output can pre-populate a related write action's CSV input. The UI
# builds the target's input CSV client-side from the already-rendered result rows: header
# = target_columns, one row per source row where every source_columns value is present.
#
# One chain is wired (upn -> upn, the one field that is identical on both sides,
# so no value transformation is needed):
#   risky-user-check -> disable-entra-user  (Entra ID Protection risk -> disable)
#
# Deliberately NOT chained (see final report for the full reasoning):
#   identity-risk-correlate, falcon-contain-device, bulk-alert-triage — no semantically-clean read-action
#   source in the current registry -- no read action emits a Defender-native alert_id
#   (mdca-alerts-export's alert_id is a different ID space: Cloud Apps, not Defender XDR),
#   and no read action emits a compromise-indicating hostname (vuln-report's hostname
#   reflects CVE exposure, not active compromise -- chaining it into a network-contain
#   action would suggest a container action for the wrong reason).
@dataclass(frozen=True)
class ChainSpec:
    target: str                        # target action id
    source_columns: tuple[str, ...]    # output CSV column(s) to carry over, in order
    target_columns: tuple[str, ...]    # corresponding CSV column header(s) the target expects
    label: str                         # UI button label


_CHAINS: dict[str, tuple[ChainSpec, ...]] = {
    "risky-user-check": (
        ChainSpec(target="disable-entra-user", source_columns=("upn", "user_id"), target_columns=("upn", "user_id"),
                  label="Disable flagged user(s) in Entra"),
    ),
}

def _validate_chains(chains: dict[str, tuple[ChainSpec, ...]], by_id: dict[str, "ActionSpec | AddonSpec"]) -> None:
    """Fail fast on a typo'd source/target id -- never surface a chain button that points
    at an action that doesn't exist, regardless of which registry it lives in."""
    for src_id, specs in chains.items():
        assert src_id in by_id, f"_CHAINS: unknown source action id {src_id!r}"
        for c in specs:
            assert c.target in by_id, f"_CHAINS[{src_id!r}]: unknown target action id {c.target!r}"


_validate_chains(_CHAINS, _ALL_SPECS_BY_ID)


def _spec(action_id: str) -> "ActionSpec | AddonSpec":
    spec = resolve_action(action_id)
    if spec is None:
        raise HTTPException(status_code=404, detail=f"unknown action: {action_id}")
    return spec


# ── Filter-tree validation (CLOSE-08 / T-13-10 / T-13-15) ────────────────────────
# Pinned schema -- the UI builder and close-incidents.py's own
# evaluate_tree() both encode against this exact shape; do not diverge.
#   Group node: {"op": "and"|"or"|"not", "children": [<node>, ...]} -- "not" takes
#     exactly one child.
#   Leaf node:  {"field": <name>, "operator": <op>, "value": <value>}.
_FILTER_TREE_FIELDS: dict[str, frozenset[str]] = {
    "age": frozenset({"older_than", "newer_than"}),
    "title": frozenset({"contains", "not_contains", "regex"}),
    "severity": frozenset({"eq", "in"}),
    "status": frozenset({"eq", "in"}),
    "alert_count": frozenset({"eq", "gt", "gte", "lt", "lte"}),
    "product": frozenset({"eq", "in"}),
    "analytic_rule": frozenset({"eq", "in"}),
}
_FILTER_TREE_OPERATORS: frozenset = frozenset().union(*_FILTER_TREE_FIELDS.values())
_FILTER_TREE_GROUP_OPS: frozenset = frozenset({"and", "or", "not"})
_FILTER_TREE_MAX_NODES = 200  # T-13-17: bounds validation cost against a runaway/hostile tree
_TIMESPEC_UNITS: dict[str, str] = {"m": "minutes", "h": "hours", "d": "days"}


def _normalize_timespec(value: Any, now: datetime) -> dict[str, str]:
    """Resolve an `age` leaf's timespec value to exactly one canonical UTC instant.

    Both a relative ({"mode":"relative","amount":30,"unit":"d"}) and an absolute
    ({"mode":"absolute","iso":...}) timespec that land on the same instant normalize
    to the identical {"mode":"absolute","iso":...} shape -- this is what makes a
    relative and an absolute value resolving to the same instant serialize to a
    byte-identical argv payload. Raises HTTPException(422) on any malformed shape:
    missing/unknown mode, a unit outside m/h/d, a non-integer amount, or an
    unparseable iso string.
    """
    if not isinstance(value, dict):
        raise HTTPException(status_code=422, detail="age leaf value must be a timespec object")
    mode = value.get("mode")
    if mode == "relative":
        amount = value.get("amount")
        unit = value.get("unit")
        if not isinstance(amount, int) or isinstance(amount, bool):
            raise HTTPException(status_code=422, detail="timespec 'amount' must be an integer")
        if unit not in _TIMESPEC_UNITS:
            raise HTTPException(
                status_code=422,
                detail=f"timespec 'unit' must be one of {sorted(_TIMESPEC_UNITS)}, got {unit!r}",
            )
        instant = now - timedelta(**{_TIMESPEC_UNITS[unit]: amount})
    elif mode == "absolute":
        iso = value.get("iso")
        if not isinstance(iso, str):
            raise HTTPException(status_code=422, detail="timespec 'iso' must be a string")
        try:
            instant = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        except ValueError:
            raise HTTPException(
                status_code=422, detail=f"timespec 'iso' is not a valid ISO-8601 timestamp: {iso!r}"
            )
        instant = (
            instant.replace(tzinfo=timezone.utc) if instant.tzinfo is None else instant.astimezone(timezone.utc)
        )
    else:
        raise HTTPException(
            status_code=422, detail=f"timespec 'mode' must be 'relative' or 'absolute', got {mode!r}"
        )
    return {"mode": "absolute", "iso": instant.isoformat()}


def _validate_filter_tree(raw: Any, *, now: Optional[datetime] = None) -> str:
    """Validate an operator-authored filter tree BEFORE it reaches the write-capable
    close-incidents.py subprocess, and return its compact, key-sorted JSON serialization.

    Raises HTTPException(422) naming the specific offender for: a non-dict/non-
    parseable payload; a group with an empty `children` array; a `not` group whose
    `children` length is not exactly 1; an `op` outside and/or/not; a leaf `field`
    outside _FILTER_TREE_FIELDS; an `operator` not allowed for that field; a value
    whose type does not match the field; a malformed timespec (see
    _normalize_timespec); a tree exceeding _FILTER_TREE_MAX_NODES; and -- the
    load-bearing case -- a tree with zero leaf nodes anywhere beneath it, which would
    otherwise mean "match every incident in every selected tenant" (T-13-10).

    `sort_keys=True` on the final dump is what makes an identical tree produce a
    byte-identical argv regardless of how the browser ordered its JSON keys.
    """
    resolved_now = now if now is not None else datetime.now(timezone.utc)
    if isinstance(raw, str):
        try:
            tree = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            raise HTTPException(status_code=422, detail="filter tree is not valid JSON")
    else:
        tree = raw
    if not isinstance(tree, dict):
        raise HTTPException(status_code=422, detail="filter tree must be a JSON object")

    node_count = 0
    leaf_count = 0

    def _walk(node: Any) -> dict[str, Any]:
        nonlocal node_count, leaf_count
        node_count += 1
        if node_count > _FILTER_TREE_MAX_NODES:
            raise HTTPException(status_code=422, detail=f"filter tree exceeds {_FILTER_TREE_MAX_NODES} nodes")
        if not isinstance(node, dict):
            raise HTTPException(status_code=422, detail="filter tree node must be a JSON object")

        if "children" in node or "op" in node:
            op = node.get("op")
            if op not in _FILTER_TREE_GROUP_OPS:
                raise HTTPException(status_code=422, detail=f"unknown filter tree op: {op!r}")
            children = node.get("children")
            if not isinstance(children, list) or not children:
                raise HTTPException(
                    status_code=422, detail=f"filter tree group {op!r} must have at least one child"
                )
            if op == "not" and len(children) != 1:
                raise HTTPException(status_code=422, detail="filter tree 'not' group must have exactly one child")
            return {"op": op, "children": [_walk(c) for c in children]}

        if "field" in node or "operator" in node or "value" in node:
            field = node.get("field")
            operator = node.get("operator")
            value = node.get("value")
            allowed_ops = _FILTER_TREE_FIELDS.get(field)
            if allowed_ops is None:
                raise HTTPException(status_code=422, detail=f"unknown filter tree field: {field!r}")
            if operator not in allowed_ops:
                raise HTTPException(
                    status_code=422, detail=f"operator {operator!r} not allowed for field {field!r}"
                )
            leaf_count += 1
            if field == "age":
                normalized_value: Any = _normalize_timespec(value, resolved_now)
            elif field == "title":
                if not isinstance(value, str):
                    raise HTTPException(status_code=422, detail="title value must be a string")
                normalized_value = value
            elif field == "alert_count":
                if not isinstance(value, int) or isinstance(value, bool):
                    raise HTTPException(status_code=422, detail="alert_count value must be an integer")
                normalized_value = value
            else:  # severity, status, product, analytic_rule
                if operator == "eq" and not isinstance(value, str):
                    raise HTTPException(status_code=422, detail=f"{field} 'eq' value must be a string")
                if operator == "in" and not (
                    isinstance(value, list) and value and all(isinstance(v, str) for v in value)
                ):
                    raise HTTPException(
                        status_code=422, detail=f"{field} 'in' value must be a non-empty list of strings"
                    )
                normalized_value = value
            return {"field": field, "operator": operator, "value": normalized_value}

        raise HTTPException(status_code=422, detail="filter tree node is neither a group nor a leaf")

    normalized_tree = _walk(tree)
    if leaf_count == 0:
        raise HTTPException(status_code=422, detail="filter tree must contain at least one leaf condition")

    return json.dumps(normalized_tree, separators=(",", ":"), sort_keys=True)


def _build_argv(spec: ActionSpec, params: dict[str, Any]) -> list[str]:
    """Validate params against the spec and return an argv list. Raises 422 on bad input.

    Values are emitted as `--flag=value` so a value beginning with '-' is never reparsed as a
    flag. Unknown params are rejected; required params must be present.
    """
    known = {p.name: p for p in spec.params}
    for name in params:
        if name not in known:
            raise HTTPException(status_code=422, detail=f"unknown param: {name}")
    argv: list[str] = list(spec.fixed_args)
    for p in spec.params:
        present = p.name in params and params[p.name] not in (None, "", {})
        if not present:
            if p.required and p.default is None:
                raise HTTPException(status_code=422, detail=f"missing required param: {p.name}")
            if p.required and p.default is not None:
                argv.append(f"{p.flag}={p.default}")
            continue
        val = params[p.name]
        if p.type == "bool":
            if bool(val):
                argv.append(p.flag)
        elif p.type == "enum":
            if str(val) not in p.choices:
                raise HTTPException(status_code=422, detail=f"{p.name} must be one of {list(p.choices)}")
            argv.append(f"{p.flag}={val}")
        elif p.type == "int":
            try:
                argv.append(f"{p.flag}={int(val)}")
            except (TypeError, ValueError):
                raise HTTPException(status_code=422, detail=f"{p.name} must be an integer")
        elif p.type == "filtertree":
            argv.append(f"{p.flag}={_validate_filter_tree(val)}")
        else:  # str
            argv.append(f"{p.flag}={val}")
    return argv


def _csv_payload(text: str) -> dict[str, Any]:
    rows = list(csv.DictReader(io.StringIO(text)))
    return {
        "columns": list(rows[0].keys()) if rows else [],
        "rows": rows[:1000], "row_count": len(rows),
        "truncated": len(rows) > 1000, "csv_text": text,
    }


def _collect_zip(spec: ActionSpec, out_dir: Optional[Path]) -> dict[str, Any]:
    """Zip every file written under out_dir; optionally parse a headline CSV for inline render."""
    files = sorted(p for p in out_dir.rglob("*") if p.is_file()) if out_dir and out_dir.exists() else []
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in files:
            zf.write(f, f.relative_to(out_dir).as_posix())  # type: ignore[arg-type]
    payload: dict[str, Any] = {
        "status": "ok", "output": "zip",
        "manifest": [{"name": f.relative_to(out_dir).as_posix(), "size": f.stat().st_size}  # type: ignore[arg-type]
                     for f in files],
        "file_count": len(files),
        "zip_b64": base64.b64encode(buf.getvalue()).decode(),
    }
    if spec.primary_glob:
        match = next((f for f in files if fnmatch.fnmatch(f.name, spec.primary_glob)), None)
        if match:
            payload.update(_csv_payload(match.read_text(encoding="utf-8")))
            payload["primary"] = match.relative_to(out_dir).as_posix()  # type: ignore[arg-type]
    return payload


def _collect_output(spec: ActionSpec, out_path: Optional[Path], stdout: bytes,
                    out_dir: Optional[Path] = None) -> dict[str, Any]:
    if spec.output == "csv":
        text = out_path.read_text(encoding="utf-8") if out_path and out_path.exists() else ""
        return {"status": "ok", "output": "csv", **_csv_payload(text)}
    if spec.output == "png":
        data = out_path.read_bytes() if out_path and out_path.exists() else b""
        return {"status": "ok", "output": "png", "png_b64": base64.b64encode(data).decode()}
    if spec.output == "zip":
        return _collect_zip(spec, out_dir)
    # markdown / json / text -> captured stdout
    return {"status": "ok", "output": spec.output, "text": stdout.decode("utf-8", "replace")}


async def _read_stdout_incremental(
    proc: "asyncio.subprocess.Process",
    on_target_progress: Callable[[str, str, str, dict[str, Any]], None],
) -> bytes:
    """Read proc.stdout line-by-line, accumulating the full stream (for the normal
    _collect_output path) while defensively dispatching any line that parses as a
    {"target_id","status"} JSON object to on_target_progress. A non-JSON line or a
    dict missing those keys is ordinary stdout (a script's own log/print output)
    and is never treated as progress -- it is still accumulated (T-09-07: the
    reader must never crash or drop output on a malformed/foreign line).

    Any of _PROGRESS_EXTRA_FIELDS present on the parsed
    object is projected into a 4th ``extra`` dict passed to on_target_progress --
    an explicit allowlist, so a script can never grow the job-file schema by
    emitting an arbitrary key. Every existing progress-emitting action simply
    never sends these keys, so ``extra`` is always ``{}`` for them -- byte-for-byte
    unchanged behavior."""
    chunks: list[bytes] = []
    assert proc.stdout is not None  # PIPE was requested at spawn time
    while True:
        line = await proc.stdout.readline()
        if not line:
            break
        chunks.append(line)
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(obj, dict):
            continue
        target_id = obj.get("target_id")
        status = obj.get("status")
        if not isinstance(target_id, str) or not isinstance(status, str):
            continue
        detail = obj.get("detail", "")
        extra = {k: obj[k] for k in _PROGRESS_EXTRA_FIELDS if k in obj}
        if _PROGRESS_RESOLVED_TARGET_ID_FIELD in obj:
            extra[_PROGRESS_RESOLVED_TARGET_ID_FIELD] = obj[_PROGRESS_RESOLVED_TARGET_ID_FIELD]
        on_target_progress(target_id, status, detail if isinstance(detail, str) else str(detail), extra)
    return b"".join(chunks)


async def _drain_stderr(proc: "asyncio.subprocess.Process") -> bytes:
    """Read proc.stderr to EOF concurrently with the stdout reader above.

    MUST run concurrently (asyncio.gather), never sequentially after stdout --
    a chatty subprocess fills the stderr pipe's OS buffer and blocks on write()
    while the parent is still blocked on stdout.readline(), a classic two-pipe
    deadlock. This mirrors what proc.communicate() already does internally for
    the non-progress path."""
    assert proc.stderr is not None
    return await proc.stderr.read()


async def _run(spec: ActionSpec, params: dict[str, Any],
               input_text: Optional[str] = None,
               script_text: Optional[str] = None,
               extra_args: tuple[str, ...] = (),
               require_input: bool = True,
               on_target_progress: Optional[Callable[[str, str, str, dict[str, Any]], None]] = None) -> dict[str, Any]:
    argv = _build_argv(spec, params) + list(extra_args)
    need_tmp = bool(spec.output_flag or spec.output_dir_flag or spec.input_flag or spec.script_flag)
    tmpdir: Optional[Path] = Path(tempfile.mkdtemp(prefix="forge-action-")) if need_tmp else None
    out_path: Optional[Path] = None
    out_dir: Optional[Path] = None
    try:
        if spec.input_flag:
            if input_text and input_text.strip():
                inp = tmpdir / "input.csv"  # type: ignore[union-attr]
                inp.write_text(input_text, encoding="utf-8")
                argv.append(f"{spec.input_flag}={inp}")
            elif require_input:
                raise HTTPException(status_code=422, detail=f"{spec.id} requires input ({spec.input_label})")
            # else: require_input=False (close-incidents STAGE) -- this flag is STAGE's
            # OUTPUT, not an operator-supplied STAGE input, so an absent/blank value here
            # is expected and the flag is simply omitted from argv.
        if spec.script_flag:
            if not script_text or not script_text.strip():
                raise HTTPException(status_code=422, detail=f"{spec.id} requires a script body ({spec.script_label})")
            script_path = tmpdir / "script.ps1"  # type: ignore[union-attr]
            script_path.write_text(script_text, encoding="utf-8")
            argv.append(f"{spec.script_flag}={script_path}")
        if spec.output_flag:
            out_path = tmpdir / ("out.png" if spec.output == "png" else "out.csv")  # type: ignore[union-attr]
            argv.append(f"{spec.output_flag}={out_path}")
        elif spec.output_dir_flag:
            out_dir = tmpdir / "out"  # type: ignore[union-attr]
            out_dir.mkdir()
            argv.append(f"{spec.output_dir_flag}={out_dir}")
            if spec.output_filename:
                out_path = out_dir / spec.output_filename
        # fix-076 diagnostics: log the exact argv BEFORE spawn so a launch-time failure
        # (bad interpreter path, missing script, etc.) is attributable even if the
        # exception below is only visible via uvicorn's generic unhandled-exception
        # logger. Never logs secret VALUES -- argv only ever carries flag=value pairs
        # built by _build_argv from request params, never raw credentials (RO/RW creds
        # are loaded by the child script itself from the keyring/env, never passed as
        # a CLI arg -- see module docstring).
        LOG.info("action %s: spawning %s %s", spec.id, _PYTHON, " ".join(argv))
        try:
            proc = await asyncio.create_subprocess_exec(
                _PYTHON, str(_REPO_ROOT / spec.script), *argv,
                cwd=str(_REPO_ROOT),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                # CRIT-02: redirect stdin to DEVNULL so any child that reaches a
                # getpass()/input()/isatty() gate correctly sees "no interactive session"
                # and fails in ~1s instead of blocking for the full spec.timeout_s on the
                # FORGE server's inherited, unattended console fd. No env= override is
                # added here -- CRIT-01 depends on the child inheriting the parent's full
                # os.environ (including any already-unlocked RO credentials).
                stdin=asyncio.subprocess.DEVNULL,
            )
        except OSError:
            # fix-076 diagnostics: a spawn-time OSError (bad interpreter path, missing
            # script file, permission denial) would otherwise surface only as a bare
            # 500 from FastAPI's generic handler with no action-id context attached.
            # Log with full traceback + argv here, then re-raise unchanged (no status-
            # code/behavior change) so the next live attempt can actually see WHY.
            LOG.exception("action %s: failed to spawn %s %s", spec.id, _PYTHON, " ".join(argv))
            raise
        try:
            if on_target_progress is None:
                # Unchanged path -- every batched action, every /run read, stage_action.
                # Byte-identical to before this task; communicate() semantics preserved.
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=spec.timeout_s)
            else:
                # Additive incremental-read path, ONLY for the 3
                # looping actions _run_job wires a callback for. stdout is read
                # line-by-line so a per-target progress line is dispatched to the
                # callback as soon as it arrives (not just at process exit); stderr
                # is drained CONCURRENTLY via asyncio.gather (never "after" stdout --
                # see _drain_stderr's docstring on the pipe-deadlock risk). The
                # overall spec.timeout_s ceiling is preserved around the whole
                # gather, exactly like the communicate() path above.
                stdout, stderr = await asyncio.wait_for(
                    asyncio.gather(
                        _read_stdout_incremental(proc, on_target_progress),
                        _drain_stderr(proc),
                    ),
                    timeout=spec.timeout_s,
                )
        except asyncio.TimeoutError:
            # fix-077 diagnostics: this branch already kills+reaps the child (verified
            # correct on read -- proc.kill() + await proc.wait() below, mirrored in the
            # CancelledError branch) -- the prior gap was that a timeout logged NOTHING,
            # so a genuinely-hung script and a script that simply exceeded a tight
            # budget were indistinguishable after the fact. Now logged at WARNING with
            # the argv that hung, so the next live attempt has a usable trail.
            LOG.warning("action %s: timed out after %ss, killing subprocess: %s %s",
                        spec.id, spec.timeout_s, _PYTHON, " ".join(argv))
            proc.kill()
            await proc.wait()
            raise HTTPException(status_code=504, detail=f"{spec.id} timed out after {spec.timeout_s}s")
        except asyncio.CancelledError:
            # task.cancel() on a live job raises CancelledError here (the
            # await point inside proc.communicate()). Without killing the child, the
            # subprocess keeps running -- still calling the vendor API, still writing
            # into the tmpdir this function's finally is about to delete -- making the
            # job file's state="cancelled" a lie. Mirrors the TimeoutError kill above.
            LOG.info("action %s: cancelled, killing subprocess", spec.id)
            proc.kill()
            await proc.wait()
            raise
        if proc.returncode != 0:
            tail = stderr.decode("utf-8", "replace")[-1500:]
            LOG.warning("action %s exit %s (argv: %s): %s", spec.id, proc.returncode, " ".join(argv), tail)
            have_file = out_path is not None and out_path.exists() and out_path.stat().st_size > 0
            have_text = spec.output == "text" and bool(stdout)
            if have_file or have_text:
                payload = _collect_output(spec, out_path, stdout, out_dir)
                payload["ok"] = False
                return payload
            raise HTTPException(status_code=502, detail=f"{spec.id} failed (exit {proc.returncode}): {tail}")
        return _collect_output(spec, out_path, stdout, out_dir)
    finally:
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)


# ── Job-file persistence ────────────────────────────
# Disk-backed job state so a SUBMIT-triggered background job survives a FORGE server
# restart mid-run. Directory derivation matches shared/auth.py:_cache_path() and
# shared/config.py:pim_settings_path() EXACTLY (lowercase-hyphenated .secops-forge,
# USERPROFILE with Path.home() fallback) -- resolved at CALL time (never captured at
# import) so a test monkeypatching USERPROFILE correctly redirects it.

_JOB_DETAIL_MAX_CHARS = 1500  # mirrors _run()'s stderr[-1500:] tail-truncation discipline
_JOB_MAX_AGE_DAYS = 7          # D-02
_JOB_TERMINAL_STATUSES = frozenset({"ok", "error", "cancelled"})

# The action ids
# whose underlying script loops per-target and emits an incremental stdout JSON
# progress line. Gated by this known-set rather than a spec flag -- _run_job only
# passes on_target_progress (and skips the blanket pending->running pre-mark below)
# for these, so a batched action's plain stdout (falcon-contain-device, falcon-rtr-run,
# falcon-rtr-script, everything else) is never misparsed as progress and keeps Plan
# 02's exact batch-together model. defender-rtr-script loops per device ACROSS every
# selected tenant (composite tenant:device target ids) -- omitting it here would
# reproduce the exact gap-055 frozen-row failure mode this frozenset exists to close.
_PROGRESS_EMITTING_ACTION_IDS = frozenset({
    "defender-machine-action", "disable-entra-user", "bulk-alert-triage", "close-incidents",
    "defender-rtr-script",
})

# An EXPLICIT allowlist of optional extra keys a progress
# line MAY carry beyond the universal target_id/status/detail -- so a script can
# never grow the job-file schema by emitting an arbitrary key. Every field is
# optional; the four PRE-EXISTING progress-emitting actions never send any of
# these and are therefore byte-for-byte unaffected.
_PROGRESS_EXTRA_FIELDS = frozenset({"tenant_name", "hostname", "exit_code", "output_head"})
_PROGRESS_OUTPUT_HEAD_MAX_CHARS = 200  # independent of whatever the script itself sent (T-14-05-05)

# fix-286: a control field, deliberately kept OUT of _PROGRESS_EXTRA_FIELDS -- it never
# becomes a displayed row column, it REWRITES the row's own target_id. defender-rtr-script
# pre-seeds rows with the operator's raw token (_extract_targets) but resolves each token to
# a tenant:device composite id; the transcript endpoint and any future per-target lookup key
# on the composite form, so the row must be renamed once the script reports which composite
# a raw token resolved to (see _update_job_target below).
_PROGRESS_RESOLVED_TARGET_ID_FIELD = "resolved_target_id"


def _jobs_dir() -> Path:
    """Resolve %USERPROFILE%\\.secops-forge\\jobs (or ~/.secops-forge/jobs) -- read live
    from os.environ on every call, never cached at import, so tests can monkeypatch
    USERPROFILE and immediately redirect where job files land."""
    base = Path(os.environ.get("USERPROFILE", str(Path.home())))
    return base / ".secops-forge" / "jobs"


def _validate_job_id(job_id: str) -> str:
    """Parse job_id as a well-formed UUID before ANY filesystem path is built from it
    (Security V5 -- path-traversal guard, T-09-03). Raises HTTPException 404 on a
    malformed/traversal job_id; never echoes the raw string into the detail message."""
    try:
        return str(uuid.UUID(job_id))
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(status_code=404, detail="unknown job_id")


def _job_file_path(job_id: str) -> Path:
    """Validates job_id FIRST, then builds the on-disk path -- a malformed/traversal
    job_id never reaches path construction."""
    validated = _validate_job_id(job_id)
    return _jobs_dir() / f"{validated}.json"


def _write_job_file(job_id: str, job_dict: dict[str, Any]) -> None:
    """Atomic write via shared/io.py:atomic_write_text -- creates the jobs dir on first
    write (atomic_write_text already mkdirs parents)."""
    atomic_write_text(_job_file_path(job_id), json.dumps(job_dict))


def _read_job_file(job_id: str) -> Optional[dict[str, Any]]:
    """Reads + parses the job file. Returns None if the file does not exist (the poll
    endpoint, wired in a later plan, maps None -> 404). job_id is still validated as a
    UUID first via _job_file_path -- a malformed job_id raises 404, distinct from a
    valid-UUID-but-missing-file, which returns None."""
    path = _job_file_path(job_id)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None


def _update_job_target(
    job_id: str, target_id: str, status: str, detail: str = "",
    extra: Optional[dict[str, Any]] = None,
) -> None:
    """Read-modify-write the target row matching target_id. detail is truncated to
    _JOB_DETAIL_MAX_CHARS (mirrors _run()'s stderr[-1500:] discipline) so a job file
    persisting up to 7 days (D-02) cannot accumulate unbounded/secret-shaped text.

    ``extra`` carries only keys already filtered through
    _PROGRESS_EXTRA_FIELDS by the caller -- copied onto the row additively. A key
    ABSENT from ``extra`` is never written (not even as null), so a row reported
    with no extras keeps EXACTLY its pre-existing key set. ``output_head`` is
    capped here too, independently of whatever the script itself sent (T-14-05-05);
    a non-integer ``exit_code`` is stored as null rather than raising."""
    job = _read_job_file(job_id)
    if job is None:
        return
    bounded_detail = detail[-_JOB_DETAIL_MAX_CHARS:] if detail else detail
    now = datetime.now(timezone.utc).isoformat()
    extra = extra or {}
    for row in job.get("targets", []):
        if row.get("target_id") == target_id:
            resolved_target_id = extra.get(_PROGRESS_RESOLVED_TARGET_ID_FIELD)
            if resolved_target_id:
                row["target_id"] = str(resolved_target_id)
            row["status"] = status
            row["detail"] = bounded_detail
            row["timestamp"] = now
            for key in _PROGRESS_EXTRA_FIELDS:
                if key not in extra:
                    continue
                if key == "exit_code":
                    try:
                        row[key] = int(extra[key])
                    except (TypeError, ValueError):
                        row[key] = None
                elif key == "output_head":
                    row[key] = str(extra[key])[:_PROGRESS_OUTPUT_HEAD_MAX_CHARS]
                else:
                    row[key] = str(extra[key])
            break
    _write_job_file(job_id, job)


def _finalize_job_file(
    job_id: str,
    state: str,
    result: Optional[dict[str, Any]] = None,
    error: Optional[str] = None,
    unreported_status: Optional[str] = None,
    unreported_detail: str = "",
) -> None:
    """Set the job's top-level state (done|error|cancelled) and stamp finished_at.

    PER-ROW-AWARE: fills a terminal status ONLY into rows still at a non-terminal
    status (pending|running); a row already terminal (ok|error|cancelled) is NEVER
    overwritten. state=done -> unreported rows default to "ok"; state=error ->
    unreported rows default to "error"; state=cancelled -> unreported rows become
    "cancelled". This lets the batch model (all rows fill together) and the
    per-target model (rows already reported ok/error survive completion) share one
    finalize call with no risk of overwriting a mid-run error to a wrong-safe ok.

    unreported_status / unreported_detail: when state is done/error and unreported_status
    is set, rows still at a non-terminal status are filled with unreported_status
    (instead of "ok") and their detail is set to unreported_detail. Legacy callers
    pass neither; only _submit_addon_job uses this to mark un-reported input targets
    as error rather than silently promoting them to ok.
    """
    job = _read_job_file(job_id)
    if job is None:
        return
    fill_status = {"done": "ok", "error": "error", "cancelled": "cancelled"}.get(state, "error")
    if state in {"done", "error"} and unreported_status is not None:
        fill_status = unreported_status
    for row in job.get("targets", []):
        if row.get("status") not in _JOB_TERMINAL_STATUSES:
            row["status"] = fill_status
            row["timestamp"] = datetime.now(timezone.utc).isoformat()
            if state in {"done", "error"} and unreported_status is not None:
                row["detail"] = unreported_detail
    job["state"] = state
    job["finished_at"] = datetime.now(timezone.utc).isoformat()
    if result is not None:
        job["result"] = result
    if error is not None:
        job["error"] = error[-_JOB_DETAIL_MAX_CHARS:]
    _write_job_file(job_id, job)


def _extract_targets(spec: ActionSpec, body: "RunBody") -> list[str]:
    """Return a list of stable target-id strings, one per target the action will act on,
    used to pre-seed the job's "targets" rows as pending at submit time.

    Never returns an empty list -- a well-formed-but-target-less body degrades to a
    >=1-row job (a 0-row job would render "No targets" incorrectly in the UI) -- for
    every action EXCEPT close-incidents, which raises instead (see below). A malformed
    CSV surfaces as a normal downstream error, not here, for every action except
    close-incidents.

    close-incidents is the sole exception (T-13-02): the frozen CSV IS the run's
    authorization to close incidents, so an empty or header-only frozen set must fail
    with 422 rather than silently degrading to the generic single-row job every other
    no-target-yet action gets here -- degrading would let a stripped/truncated
    input_text seed a one-row job while the script receives an empty frozen set, the
    "closes everything" failure mode this guard exists to prevent.
    """
    # emailer: input_flag="--csv" is an ATTACHMENT, not a target list -- the target
    # dimension is the recipient, not the attachment CSV's rows (RESEARCH A3).
    if spec.id == "emailer":
        to = (body.params or {}).get("to")
        return [str(to)] if to else ["email"]

    # close-incidents: composite tenant_id:incident_id identity (CLOSE-07) -- matches
    # the target_id close-incidents.py itself emits via _emit_progress(). Defender
    # incident IDs are per-tenant sequence numbers, so a bare incident id would
    # collapse two genuinely distinct targets in different tenants into one job row
    # and silently lose one incident's status. Scope the strictness to this action
    # only -- every other action keeps the ["1"] degradation below untouched.
    if spec.id == "close-incidents":
        text = body.input_text or ""
        if not text.strip():
            raise HTTPException(
                status_code=422, detail="close-incidents requires a non-empty frozen incident set"
            )
        rows = list(csv.DictReader(io.StringIO(text)))
        if not rows:
            raise HTTPException(
                status_code=422, detail="close-incidents requires at least one frozen incident row"
            )
        return [f"{row.get('tenant_id', '')}:{row.get('incident_id', '')}" for row in rows]

    # All other actions with no input_flag (e.g. netbox-sentinel-push, any future
    # AddonSpec without an input column): no per-target dimension -- a single 1-row job.
    if not getattr(spec, 'input_flag', None):
        return ["ingest"]

    # defender-rtr-script: free-form target list (D-09), not CSV. The pre-seeded
    # target ids are the operator's RAW tokens, not the resolved composite ids --
    # 14-05 reconciles the two when the script reports resolution outcomes, exactly
    # as defender-machine-action.py already keys its progress on raw_id rather than
    # the resolved native id.
    #
    # D-18 resume: when body.params carries a non-empty resume_job_id, the
    # pre-seeded rows come from THAT job file's non-terminal target rows instead
    # of body.input_text -- no bypass is added to stage_action/submit_action for
    # this, so a resume still takes the identical admin-ack/RW-unlock gate.
    if spec.id == "defender-rtr-script":
        resume_job_id = (body.params or {}).get("resume_job_id")
        if resume_job_id:
            validated_job_id = _validate_job_id(str(resume_job_id))
            resume_job = _read_job_file(validated_job_id)
            if resume_job is None or resume_job.get("action_id") != spec.id:
                raise HTTPException(
                    status_code=422,
                    detail=f"resume job {validated_job_id} not found for {spec.id}",
                )
            non_terminal = [
                str(row.get("target_id"))
                for row in resume_job.get("targets", [])
                if row.get("status") not in _JOB_TERMINAL_STATUSES
            ]
            if not non_terminal:
                raise HTTPException(
                    status_code=422,
                    detail=f"resume job {validated_job_id} has no non-terminal targets",
                )
            return non_terminal
        from shared.device_identity import parse_target_tokens
        tokens = parse_target_tokens(body.input_text or "")
        if not tokens:
            raise HTTPException(
                status_code=422,
                detail="defender-rtr-script requires at least one target (hostname or device id)",
            )
        return list(tokens)

    # Every other input_flag action: CSV rows ARE the targets. Derive a stable
    # per-row id from the action's identity column, preferring the first present of
    # the known id-shaped columns, falling back to the row index so the count is
    # always correct even when no obvious id column is present.
    text = body.input_text or ""
    if not text.strip():
        return ["1"]
    id_columns = ("device_id", "hostname", "alert_id", "upn", "user_id", "ioc_value", "incident_id")
    rows = list(csv.DictReader(io.StringIO(text)))
    if not rows:
        return ["1"]
    targets: list[str] = []
    for idx, row in enumerate(rows):
        target_id = next((row[c] for c in id_columns if row.get(c)), None)
        targets.append(str(target_id) if target_id else str(idx))
    return targets


def _sweep_old_job_files(now: Optional[datetime] = None) -> int:
    """Delete job files under _jobs_dir() older than _JOB_MAX_AGE_DAYS (D-02).

    A missing jobs dir is a no-op (not an error). A per-file unlink OSError is logged
    (LOG.warning) and does not abort the sweep or crash startup -- mirrors
    shared/audit.py's "never silently swallow errors" discipline. Returns the count of
    files deleted.
    """
    jobs_dir = _jobs_dir()
    if not jobs_dir.is_dir():
        return 0
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=_JOB_MAX_AGE_DAYS)
    deleted = 0
    for f in jobs_dir.glob("*.json"):
        try:
            mtime = datetime.fromtimestamp(f.stat().st_mtime, tz=timezone.utc)
        except OSError as exc:
            LOG.warning("job sweep: could not stat %s: %s", f, exc)
            continue
        if mtime < cutoff:
            try:
                f.unlink()
                deleted += 1
            except OSError as exc:
                LOG.warning("job sweep: could not delete %s: %s", f, exc)
    return deleted


# ── Routes ──────────────────────────────────────────────────────────────────────

def _spec_has_tenant_picker(a: ActionSpec) -> bool:
    """Whether this action's spec declares a `tenant_ids` param (D-22) -- the generic
    tenant-picker capability flag, used by `_action_public` (UI hint) and the generic
    `GET /{action_id}/tenants` endpoint below, replacing an action-id string
    comparison (`close-incidents` was once hardcoded twice)."""
    return any(p.name == "tenant_ids" for p in a.params)


def _action_public(a: "ActionSpec | AddonSpec") -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": a.id, "title": a.title, "category": a.category, "creds": a.creds,
        "summary": a.summary, "tier": a.tier,
        "params": [
            {"name": p.name, "type": p.type, "label": p.label, "required": p.required,
             "default": p.default, "choices": list(p.choices), "help": p.help,
             **({"hidden": True} if isinstance(a, AddonSpec) and getattr(p, "hidden", False) else {})}
            for p in a.params
        ],
    }
    if isinstance(a, ActionSpec):
        out["output"] = a.output  # ActionSpec-only; preserves byte-identical shape vs pre-Task-7 form
        if a.input_flag:   # tells the UI to render a (required) input-text field for this action
            out["input"] = {"label": a.input_label, "help": a.input_help,
                             "optional_at_stage": a.input_optional_at_stage}
        if a.script_flag:  # tells the UI to render a (required) script-body field for this action
            out["script"] = {"label": a.script_label, "help": a.script_help}
    else:
        out["output"] = "csv"  # AddonSpec always serialises via to_action_payload — always CSV
        if a.input is not None:
            out["input"] = {"label": a.input.label, "help": a.input.help,
                             "optional_at_stage": a.input.optional_at_stage}
        if a.script is not None:
            out["script"] = {"label": a.script.label, "help": a.script.help}
    if _spec_has_tenant_picker(a):  # D-22: keys the frontend picker off this flag, not an id string
        out["tenant_picker"] = True
    if a.requires_admin_ack:  # tells the UI to insert a distinct second admin/RCE acknowledgment
        out["requires_admin_ack"] = True
    if a.emits_per_target_progress:
        out["emits_per_target_progress"] = True
    # job_id_kwarg: AddonSpec-only (ActionSpec uses job_id_cli_flag for CLI mechanics)
    job_resume = getattr(a, "job_id_kwarg", None)
    if job_resume:
        out["job_id_kwarg"] = job_resume
    chains = _CHAINS.get(a.id)
    if chains:         # FORGE-02: this action's CSV result can pre-populate a related action
        out["chains"] = [
            {"target": c.target, "target_title": _ALL_SPECS_BY_ID[c.target].title, "label": c.label,
             "source_columns": list(c.source_columns), "target_columns": list(c.target_columns)}
            for c in chains
        ]
    if a.tier in ("rw", "auto_rw"):
        out["confirm_phrase"] = a.confirm_phrase
    if not a.stage_run:
        out["stage_run"] = False
    return out


@router.get("")
async def list_actions() -> dict[str, Any]:
    """Registry for the UI to render action cards + param forms — both legacy ActionSpec
    (subprocess) and native AddonSpec (in-process) entries."""
    return {"actions": [_action_public(a) for a in _ALL_SPECS_BY_ID.values()]}


class RunBody(BaseModel):
    params: dict[str, Any] = {}
    input_text: Optional[str] = None   # CSV text for actions with an input_flag (e.g. ioc-enrich)
    script_text: Optional[str] = None  # PowerShell script body for script_flag actions
    confirm: bool = False              # required true on a write SUBMIT
    admin_ack: bool = False            # required true (with confirm) on a requires_admin_ack SUBMIT


_GUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _upstream_error_detail(exc: HTTPStatusError) -> str:
    """One-line 'what failed: cause. Fix: action' for an upstream HTTP error. Host + path
    only: no query string, no GUIDs, no OData keys, no response body."""
    try:
        status = exc.response.status_code
    except Exception:  # noqa: BLE001
        status = 0
    try:
        url = exc.request.url
        host = url.host or "upstream API"
        path = re.sub(r"\([^)]*\)", "(...)", _GUID_RE.sub("{id}", url.path))[:80]
    except Exception:  # noqa: BLE001
        host, path = "upstream API", ""
    if status == 403:
        return (f"{host} denied access (HTTP 403): the app registration lacks a required API "
                f"permission or role. Fix: grant admin consent / role for {host}{path}.")
    if status == 401:
        return (f"{host} rejected the token (HTTP 401): wrong audience or expired credential. "
                "Fix: check the platform scope and re-unlock secrets.")
    return f"{host} returned HTTP {status or 'error'}. Fix: retry later."


def _unexpected_error_detail(addon_id: str, exc: BaseException) -> str:
    return f"{addon_id} failed unexpectedly ({type(exc).__name__}). Fix: see the server log."


def _missing_credentials_detail(exc: MissingCredentialsError, spec: AddonSpec) -> str:
    """Existing text verbatim, then a one-line Fix naming the locked tier when it is locked."""
    from api import secrets as _sec
    write = bool(getattr(exc, "write", False)) or spec.tier in ("rw", "auto_rw")
    tier, unlocked = ("RW", _sec.rw_is_unlocked) if write else ("RO", _sec.ro_is_unlocked)
    base = str(exc)[:300].rstrip(". ")
    fix = ("Fix: add the missing variables to the secrets bundle." if unlocked()
           else f"Fix: unlock {tier} secrets.")
    return f"{base}. {fix}"


async def _addon_call(spec: AddonSpec, body: "RunBody", *, dry_run: Optional[bool],
                      job_id: Optional[str] = None, progress: Any = None,
                      warnings_out: Optional[list[str]] = None) -> Any:
    """Every AddonSpec invocation from an HTTP route goes through here: builds the
    tier-aware context, maps framework errors to HTTP codes, never leaks SystemExit.
    ``warnings_out`` (when given) receives the run's ``ctx.warnings`` (fan-out partial failures)."""
    from shared.config import load as load_config
    ctx = await AddonContext.from_env(load_config(), tier=spec.tier)
    if progress is not None:
        ctx.progress = progress
    try:
        result = await call_addon(spec, ctx, params=body.params, dry_run=dry_run,
                                  input_text=body.input_text, script_text=body.script_text,
                                  job_id=job_id)
        if warnings_out is not None:
            warnings_out.extend(ctx.warnings)
        return result
    except (ParamValidationError, AddonInputError, AddonExecutionError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)[:500])
    except MissingCredentialsError as exc:
        raise HTTPException(status_code=503, detail=_missing_credentials_detail(exc, spec))
    except HTTPException:
        raise
    except HTTPStatusError as exc:   # also StructuredReadError (subclass)
        raise HTTPException(status_code=502, detail=_upstream_error_detail(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)[:200])
    except Exception as exc:  # noqa: BLE001 - never leak a raw traceback to the client
        LOG.exception("addon %s failed unexpectedly", spec.id)
        raise HTTPException(status_code=500, detail=_unexpected_error_detail(spec.id, exc))


@router.post("/{action_id}/run")
async def run_action(action_id: str, body: RunBody) -> dict[str, Any]:
    """Run a registered READ-ONLY action and return its parsed result."""
    resolved = resolve_action(action_id)
    if resolved is None:
        raise HTTPException(status_code=404, detail=f"Unknown action: {action_id}")

    if isinstance(resolved, AddonSpec):
        addon: AddonSpec = resolved
        if addon.tier in ("rw", "auto_rw"):
            raise HTTPException(status_code=400, detail=f"{addon.id} is a write action — use /stage and /submit")
        from shared.addons.serialize import to_action_payload
        warnings: list[str] = []
        payload = to_action_payload(await _addon_call(addon, body, dry_run=None, warnings_out=warnings))
        if warnings:
            payload["warnings"] = warnings
        return payload

    # existing ActionSpec subprocess path — unchanged
    spec = resolved
    if spec.tier in ("rw", "auto_rw"):
        raise HTTPException(status_code=400, detail=f"{spec.id} is a write action — use /stage and /submit")
    return await _run(spec, body.params, body.input_text, script_text=body.script_text)


def _stage_preview(spec: ActionSpec, params: dict[str, Any]) -> dict[str, Any]:
    """For no-dry-run actions (emailer): echo what WOULD happen, run nothing."""
    lines = [f"{p.label}: {params.get(p.name, '')}" for p in spec.params]
    return {"status": "ok", "output": "text", "staged": True,
            "text": "PREVIEW (no send) — review, then Submit:\n" + "\n".join(lines)}


async def _check_write_gates(spec: "ActionSpec | AddonSpec", body: "RunBody", *, require_confirm: bool = True) -> None:
    """The one place confirm/admin_ack/rw-unlock/auto_rw-load are checked, for BOTH
    ActionSpec and AddonSpec. Previously this logic was inlined separately inside
    submit_action's two branches, and the AddonSpec branch was missing the
    rw_is_unlocked()/load_auto_rw() calls entirely (PR #242 finding #2) — a single
    call site per route means a future spec type can't ship without these gates."""
    if require_confirm and not body.confirm:
        raise HTTPException(status_code=422, detail="explicit confirm required for a live write action")
    if spec.requires_admin_ack and not body.admin_ack:
        raise HTTPException(
            status_code=422,
            detail="explicit admin_ack required for an admin-tier (arbitrary code execution) action",
        )
    if spec.tier == "rw":
        from api.secrets import rw_is_unlocked
        if not rw_is_unlocked():
            raise HTTPException(status_code=409, detail="RW is locked — unlock RW credentials before submitting")
    elif spec.tier == "auto_rw":
        from shared.secrets import load_auto_rw
        try:
            await load_auto_rw()
        except Exception as e:
            raise HTTPException(status_code=503, detail=f"auto_rw credentials unavailable: {str(e)[:120]}")


@router.post("/{action_id}/stage")
async def stage_action(action_id: str, body: RunBody) -> dict[str, Any]:
    """STAGE a write action: dry-run preview. Needs NO credentials and NO RW unlock --
    except requires_admin_ack actions, which require admin_ack + RW unlock at STAGE by
    operator policy (see the gate below for why this is policy, not a technical need)."""
    spec = _spec(action_id)
    if isinstance(spec, AddonSpec):
        if spec.tier not in ("rw", "auto_rw"):
            raise HTTPException(status_code=400, detail=f"{spec.id} is read-only — use /run")
        if spec.requires_admin_ack:
            await _check_write_gates(spec, body, require_confirm=False)
        if not spec.stage_run:
            lines = [f"{p.label}: {body.params.get(p.name, '')}" for p in spec.params]
            return {"status": "ok", "output": "text", "staged": True,
                    "text": "PREVIEW (no run) — review, then Submit:\n" + "\n".join(lines)}
        import inspect as _inspect
        if "dry_run" not in _inspect.signature(spec.run).parameters:
            raise HTTPException(
                status_code=500,
                detail=f"{spec.id}: rw/auto_rw addon run() must declare 'dry_run' as a "
                       "named keyword parameter — a **kwargs catch-all silently ignores it "
                       "and STAGE would execute a live write",
            )
        if spec.input is not None and not spec.input.optional_at_stage \
                and not (body.params or {}).get("resume_job_id"):
            try:
                parse_targets(spec.input, body.input_text)
            except AddonInputError as exc:
                raise HTTPException(status_code=422, detail=str(exc))
        from shared.addons.serialize import to_action_payload
        warnings: list[str] = []
        payload = to_action_payload(await _addon_call(spec, body, dry_run=True, warnings_out=warnings))
        if warnings:
            payload["warnings"] = warnings
        payload["staged"] = True
        return payload
    if spec.tier not in ("rw", "auto_rw"):
        raise HTTPException(status_code=400, detail=f"{spec.id} is read-only — use /run")
    if not spec.stage_run:
        return _stage_preview(spec, body.params)
    if spec.requires_admin_ack:
        if not body.admin_ack:
            raise HTTPException(
                status_code=422,
                detail="explicit admin_ack required for an admin-tier (arbitrary code execution) action",
            )
        # gap-050: this RW-unlock-at-STAGE check is a DELIBERATE OPERATOR POLICY choice (be
        # RW-ready + acknowledge the RCE risk before even previewing an admin-tier action),
        # NOT a technical necessity -- falcon-rtr-run.py's dry-run path returns before
        # unlock_rw()/_build_rtr() (its own comments: "Build write-scope RTR client AFTER the
        # dry-run gate ... Avoids minting write-scope credentials on --dry-run paths"), so
        # --admin without --execute never actually authenticates a write client.
        if spec.tier == "rw":
            from api.secrets import rw_is_unlocked
            if not rw_is_unlocked():
                raise HTTPException(status_code=409, detail="RW is locked — unlock RW credentials before submitting")
    res = await _run(spec, body.params, body.input_text, script_text=body.script_text,
                      extra_args=spec.stage_args, require_input=not spec.input_optional_at_stage)
    res["staged"] = True
    return res


def _extract_addon_targets(spec: AddonSpec, body: "RunBody") -> list[str]:
    """Job-row ids for an addon SUBMIT. Refuses (422) before any job file exists."""
    resume_job_id = (body.params or {}).get("resume_job_id")
    if resume_job_id and spec.job_id_kwarg:
        validated = _validate_job_id(str(resume_job_id))
        prior = _read_job_file(validated)
        if prior is None or prior.get("action_id") != spec.id:
            raise HTTPException(status_code=422, detail=f"resume job {validated} not found for {spec.id}")
        pending = [str(r.get("target_id")) for r in prior.get("targets", [])
                   if r.get("status") not in _JOB_TERMINAL_STATUSES]
        if not pending:
            raise HTTPException(status_code=422, detail=f"resume job {validated} has no non-terminal targets")
        return pending
    if spec.target_resolver is not None:
        try:
            params = validate_params(spec, body.params)
            targets = spec.target_resolver(params, body.input_text)
            if not targets or len(targets) != len(set(targets)):
                raise AddonInputError("selected targets must be nonempty and unique")
            return targets
        except (ValueError, AddonInputError, ParamValidationError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    if spec.input is None:
        return [spec.id]
    try:
        return [t.target_id for t in parse_targets(spec.input, body.input_text)]
    except AddonInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


def _apply_addon_result(job_id: str, spec: AddonSpec, rows: list[dict[str, Any]]) -> None:
    """Final per-target truth from the addon's returned rows. Unknown ids are ignored
    (never create rows the operator did not submit)."""
    if spec.input is None:
        n_ok = sum(1 for r in rows if r.get("status") == "ok")
        _update_job_target(job_id, spec.id, "ok" if n_ok == len(rows) else "error",
                           f"{n_ok}/{len(rows)} ok")
        return
    job = _read_job_file(job_id) or {}
    known = {str(r.get("target_id")) for r in job.get("targets", [])}
    for r in rows:
        tid = str(r.get("target_id", ""))
        if tid in known and r.get("status") != "skipped":  # skipped is non-failing: keep progress status
            _update_job_target(job_id, tid, "ok" if r.get("status") == "ok" else "error",
                               str(r.get("detail", "") or ""))


async def _submit_addon_job(spec: AddonSpec, body: "RunBody") -> JSONResponse:
    try:
        validate_params(spec, body.params)  # 422 BEFORE a job file / audit event exists
    except ParamValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    targets = _extract_addon_targets(spec, body)
    job_id = str(uuid.uuid4())
    _write_job_file(job_id, {
        "job_id": job_id, "action_id": spec.id, "state": "running",
        "started_at": datetime.now(timezone.utc).isoformat(), "finished_at": None,
        "targets": [{"target_id": t, "status": "pending", "detail": "", "timestamp": None}
                    for t in targets],
    })
    script_sha256 = (hashlib.sha256(body.script_text.encode("utf-8")).hexdigest()
                     if body.script_text else None)
    target_count = len(targets) if spec.input is not None or spec.target_resolver is not None else None
    loop = asyncio.get_running_loop()
    loop_thread = threading.get_ident()

    def _apply_progress(target_id: str, status: str, detail: str = "", **extra: Any) -> None:
        allowed = {k: v for k, v in extra.items()
                   if k in _PROGRESS_EXTRA_FIELDS or k == _PROGRESS_RESOLVED_TARGET_ID_FIELD}
        _update_job_target(job_id, str(target_id), status, detail or "", allowed)

    def _progress(target_id: str, status: str, detail: str = "", **extra: Any) -> None:
        if threading.get_ident() == loop_thread:
            _apply_progress(target_id, status, detail, **extra)
        else:
            loop.call_soon_threadsafe(lambda: _apply_progress(target_id, status, detail, **extra))

    async def _run_job() -> None:
        try:
            run_warnings: list[str] = []
            result = await _addon_call(spec, body, dry_run=False, job_id=job_id, progress=_progress,
                                       warnings_out=run_warnings)
            rows = result_rows(result)
            had_results = bool(rows)
            if rows:
                _apply_addon_result(job_id, spec, rows)
            job_targets = (_read_job_file(job_id) or {}).get("targets", [])
            if spec.input is not None or spec.target_resolver is not None:
                reported = {str(row["target_id"]) for row in rows if "target_id" in row}
                by_id = {str(t["target_id"]): t for t in job_targets}
                stubs: list[dict[str, Any]] = []
                for tid, target in by_id.items():
                    if tid in reported:
                        continue
                    if not had_results or target.get("status") not in _JOB_TERMINAL_STATUSES:
                        _update_job_target(job_id, tid, "error", "no result reported by addon")
                        by_id[tid] = {**target, "status": "error",
                                      "detail": "no result reported by addon"}
                        stubs.append({"target_id": target["target_id"], "status": "error",
                                      "detail": "no result reported by addon"})
                # Original addon rows (keyed and keyless, all extra columns) are kept
                # exactly as returned; stubs only for targets newly marked unreported.
                rows = [*rows, *stubs]
                job_targets = [by_id[str(t["target_id"])] for t in job_targets]
            elif not rows:
                rows = [{"target_id": spec.id, "status": "error",
                         "detail": "no result reported by addon"}]
            failures = sum(row.get("status") not in ("ok", "skipped") for row in rows)
            state = "error" if failures or any(
                target.get("status") != "ok" for target in job_targets
            ) else "done"
            payload = to_action_payload(rows)
            payload.update(status="error" if state == "error" else "ok",
                           success_count=len(rows) - failures, error_count=failures)
            if run_warnings:  # stored with the job result, like the run response
                payload["warnings"] = run_warnings
                LOG.warning("addon job %s (%s): %d warning(s): %s", job_id, spec.id,
                            len(run_warnings), "; ".join(run_warnings))
            _finalize_job_file(job_id, state=state, result=payload,
                               error=(f"{spec.id} returned no result rows — nothing was done"
                                      if not had_results else None),
                               unreported_status="error",
                               unreported_detail="no result reported by addon")
        except asyncio.CancelledError:
            _finalize_job_file(job_id, state="cancelled")
            raise
        except HTTPException as exc:
            detail = exc.detail if isinstance(exc.detail, str) else json.dumps(exc.detail)
            _finalize_job_file(job_id, state="error", error=detail)
        except Exception as exc:  # noqa: BLE001 - a background job must never crash the server
            LOG.exception("addon job %s (%s) failed", job_id, spec.id)
            _finalize_job_file(job_id, state="error", error=_unexpected_error_detail(spec.id, exc))
        finally:
            if spec.tier == "rw":
                from api.secrets import touch_rw_activity
                touch_rw_activity()
            from shared.audit import AuditEvent, append_audit_event, current_actor
            append_audit_event(AuditEvent(
                event_type="write", timestamp_utc=datetime.now(timezone.utc).isoformat(),
                tier=spec.tier, mechanism=None, action_id=spec.id, actor=current_actor(),
                script_sha256=script_sha256, target_count=target_count,
            ))
            _JOBS.pop(job_id, None)

    _JOBS[job_id] = asyncio.create_task(_run_job())
    return JSONResponse(status_code=202, content={
        "job_id": job_id, "action_id": spec.id, "target_count": len(targets)})


@router.post("/{action_id}/submit")
async def submit_action(action_id: str, body: RunBody) -> JSONResponse:
    """SUBMIT a write action LIVE (job-based).

    Requires explicit confirm; rw tier also requires RW unlock. All pre-job gates
    (confirm, admin_ack, rw-unlock/auto_rw-load) run here, synchronously, exactly as
    before -- D-06: no action-specific branch. Once the gates pass, a disk-backed job
    is created and the actual subprocess run is dispatched as a cancellable background
    asyncio.Task (NOT BackgroundTasks -- Pattern 1, D-05 needs a live Task handle to
    cancel). The route returns 202 + job_id IMMEDIATELY, before _run() has even started
    -- no more blocking the HTTP response for the full subprocess duration (D-04).

    Poll GET /{action_id}/jobs/{job_id} for the current per-target snapshot; POST
    /{action_id}/jobs/{job_id}/cancel to cancel a running job.
    """
    spec = _spec(action_id)
    if isinstance(spec, AddonSpec):
        if spec.tier not in ("rw", "auto_rw"):
            raise HTTPException(status_code=400, detail=f"{spec.id} is read-only — use /run")
        await _check_write_gates(spec, body)
        return await _submit_addon_job(spec, body)
    if spec.tier not in ("rw", "auto_rw"):
        raise HTTPException(status_code=400, detail=f"{spec.id} is read-only — use /run")
    await _check_write_gates(spec, body)

    # All gates passed -- create the disk-backed job and pre-seed every target "pending".
    job_id = str(uuid.uuid4())
    targets = _extract_targets(spec, body)
    _write_job_file(job_id, {
        "job_id": job_id,
        "action_id": spec.id,
        "state": "running",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "finished_at": None,
        "targets": [
            {"target_id": t, "status": "pending", "detail": "", "timestamp": None}
            for t in targets
        ],
    })

    # Universal, unconditional on EVERY write event (D-05's "usable by any future action"
    # generalization) -- None for actions that don't use script_text/input_flag, never
    # gated on spec.id == "falcon-rtr-script" specifically. Computed here (submit time)
    # so target_count reflects the originally-submitted count (RESEARCH Open Question #3).
    script_sha256 = (
        hashlib.sha256(body.script_text.encode("utf-8")).hexdigest()
        if body.script_text else None
    )
    if spec.id == "defender-rtr-script":
        # Free-form target list (D-09), not CSV -- csv.DictReader would silently
        # miscount (or count a "header" row as data) against this action's input
        # format. Uses the same tokenizer _extract_targets() already applied above.
        from shared.device_identity import parse_target_tokens
        target_count = len(parse_target_tokens(body.input_text)) if body.input_text else None
    else:
        target_count = (
            len(list(csv.DictReader(io.StringIO(body.input_text))))
            if spec.input_flag and body.input_text else None
        )

    emits_progress = spec.id in _PROGRESS_EMITTING_ACTION_IDS

    async def _run_job() -> None:
        # Batch model (still the default for every action NOT in
        # _PROGRESS_EMITTING_ACTION_IDS): every target row transitions from pending
        # to the single terminal outcome together -- _finalize_job_file fills only
        # non-terminal rows, so this plan's per-target signals (below) survive
        # completion unharmed.
        #
        # Genuine per-target model (the 3 looping actions): do NOT
        # blanket-mark every row "running" here -- that would erase the real
        # pending->running transition the script's own incremental progress line
        # is about to report. Rows advance to running/ok/error ONLY from
        # on_target_progress; a target the script never reports on (e.g. the
        # subprocess crashes before iterating that far) is correctly left pending
        # until _finalize_job_file's terminal fill on completion.
        if not emits_progress:
            for t in targets:
                _update_job_target(job_id, t, "running")
        try:
            # on_target_progress is OMITTED entirely (not passed as None) for a
            # non-emitting action -- several existing tests mock act._run with a
            # hand-rolled async def matching _run's PRE-Plan-03 signature (no
            # on_target_progress param); passing the kwarg unconditionally would
            # TypeError inside those mocks before the mock body ever runs.
            run_kwargs: dict[str, Any] = {}
            if emits_progress:
                run_kwargs["on_target_progress"] = (
                    lambda tid, status, detail, extra=None: _update_job_target(
                        job_id, tid, status, detail, extra,
                    )
                )
            # job_id_cli_flag, when set, appends the flag stamping
            # THIS job's own id into the script's argv (e.g. --job-id=<uuid>) --
            # None for every action except defender-rtr-script, so every other
            # action's submit_args reach _run() completely unchanged.
            submit_extra_args = spec.submit_args
            if spec.job_id_cli_flag:
                submit_extra_args = submit_extra_args + (f"{spec.job_id_cli_flag}={job_id}",)
            res = await _run(spec, body.params, body.input_text,
                              script_text=body.script_text, extra_args=submit_extra_args,
                              **run_kwargs)
            _finalize_job_file(job_id, state="done", result=res)
        except asyncio.CancelledError:
            _finalize_job_file(job_id, state="cancelled")
            raise
        except HTTPException as exc:
            detail = exc.detail if isinstance(exc.detail, str) else json.dumps(exc.detail)
            _finalize_job_file(job_id, state="error", error=detail)
        except Exception as exc:  # noqa: BLE001 - a background job must never crash the server
            LOG.exception("action job %s (%s) failed", job_id, spec.id)
            _finalize_job_file(job_id, state="error", error=f"{type(exc).__name__}: {exc}")
        finally:
            # Pitfall 1: audit + touch_rw_activity relocate here (the job's terminal
            # path) -- they must NOT stay in the route body, which now returns before
            # _run() has even started. Fires exactly once, for every outcome
            # (done/error/cancelled), never at 202-return time. Imports stay call-time
            # (not hoisted to module scope) so existing tests that
            # mock.patch("shared.audit.append_audit_event") / mock.patch.object(sec,
            # "touch_rw_activity") continue to intercept the real call.
            if spec.tier == "rw":
                from api.secrets import touch_rw_activity
                touch_rw_activity()
            from shared.audit import AuditEvent, append_audit_event, current_actor
            append_audit_event(AuditEvent(
                event_type="write",
                timestamp_utc=datetime.now(timezone.utc).isoformat(),
                tier=spec.tier,
                mechanism=None,  # no fabricated unlock-correlation id (Pitfall 4) -- auto_rw
                                  # has no preceding interactive unlock; rw's unlock event is
                                  # already recorded separately by api/secrets.py's handlers.
                action_id=spec.id,
                actor=current_actor(),
                script_sha256=script_sha256,
                target_count=target_count,
            ))
            _JOBS.pop(job_id, None)

    _JOBS[job_id] = asyncio.create_task(_run_job())
    return JSONResponse(status_code=202, content={
        "job_id": job_id, "action_id": spec.id, "target_count": len(targets),
    })


@router.get("/{action_id}/jobs/{job_id}")
async def get_job(action_id: str, job_id: str) -> dict[str, Any]:
    """Poll the current per-target snapshot for a SUBMIT job.

    Reads ONLY the disk file -- NEVER _JOBS (Pitfall 4): _JOBS is cancel-only and is
    empty after a server restart, but the job file survives (D-01's whole point). A
    job that shows state="running" on disk with no corresponding live Task (server
    restarted mid-run) still returns the last-known disk state, annotated
    "orphaned": true, rather than 404ing a job that genuinely ran.
    """
    _spec(action_id)  # 404 on an unknown action_id, matching /run and /stage
    validated_id = _validate_job_id(job_id)  # 404 on a malformed/traversal job_id (V5)
    job = _read_job_file(validated_id)
    if job is None:
        raise HTTPException(status_code=404, detail="unknown job_id")
    if job.get("state") == "running" and validated_id not in _JOBS:
        job = {**job, "orphaned": True}
    return job


@router.post("/{action_id}/jobs/{job_id}/cancel")
async def cancel_job(action_id: str, job_id: str) -> dict[str, Any]:
    """Cancel a running SUBMIT job.

    Cancels the live asyncio.Task, which raises CancelledError inside _run_job at its
    next await point (inside _run's proc.communicate() wait); _run_job's
    except-CancelledError branch finalizes the job file state="cancelled" and marks
    still-non-terminal target rows "cancelled". _run's own CancelledError handler
    kills the child subprocess so the cancellation is real, not cosmetic.

    Batched-call actions (falcon-contain-device, falcon-rtr-run, falcon-rtr-script)
    issue ONE subprocess call for the whole target list -- a cancel cannot cleanly
    produce "some ok, some cancelled" for those 3 actions; the vendor call may have
    already partially applied server-side. Documented residual (T-09-01), not hidden.
    """
    _spec(action_id)  # 404 on an unknown action_id
    validated_id = _validate_job_id(job_id)
    task = _JOBS.get(validated_id)
    if task is None or task.done():
        raise HTTPException(status_code=409, detail="job not running or already finished")
    task.cancel()
    return {"job_id": validated_id, "status": "cancelling"}


# ── close-incidents tenant-candidate endpoint (multi-select) ──────

_CLOSE_INCIDENTS_MODULE: Any = None


def _load_close_incidents_module() -> Any:
    """Import incident-response/close-incidents.py via spec_from_file_location -- the
    same hyphenated-script-loading pattern tests/test_bulk_alert_triage.py already
    uses -- so this endpoint reuses the script's own _split_tenant_values()/_UUID_RE
    rather than writing a third, subtly different tenant-list splitter. Cached after
    first load; the script has no import-time side effects (no network/credential
    calls happen until main() runs)."""
    global _CLOSE_INCIDENTS_MODULE
    if _CLOSE_INCIDENTS_MODULE is None:
        import importlib.util

        script_path = _REPO_ROOT / "incident-response" / "close-incidents.py"
        spec = importlib.util.spec_from_file_location("_close_incidents_tenants_helper", script_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _CLOSE_INCIDENTS_MODULE = mod
    return _CLOSE_INCIDENTS_MODULE


def _tenant_candidate_pool() -> dict[str, Any]:
    """Candidate tenant pool shared by every tenant-picker action (D-22: close-incidents,
    defender-rtr-script, and any future one -- `_spec_has_tenant_picker` decides who gets it).

    Reads AZURE_TENANT_IDS, falling back to DEFENDER_TENANT_ID then AZURE_TENANT_ID
    when empty -- exactly close-incidents.py's own _resolve_tenant_ids() precedence
    (D-02: the same candidate pool Azure PIM already sweeps, no new dedicated
    tenant-list env var). display_name is the tenant's configured friendly name
    (AZURE_TENANT_ID_MATCHER_<n>_NAME), else "Tenant N (name not set)" (N = its position in the list):
    never the GUID and never a live lookup here -- D-04's live Graph resolution needs a token, and this
    endpoint is hit at page-render time before any RO unlock or tenant selection has
    happened, so a Graph call here could 401 or hang and take the whole Actions panel
    down with it. The STAGE run resolves each selected tenant's real display name via
    GET /organization and returns it in the preview CSV's tenant_name column, which is
    where the operator actually sees it -- do not "fix" this by adding a Graph call
    here (mirrors close-incidents.py's own _resolve_tenant_name() reasoning).

    Never 500s (same discipline as /api/pim/auth/status) -- any
    unexpected exception degrades to an empty list plus a LOG.warning. Never includes
    a client id or client secret; only tenant GUIDs cross this boundary.
    """
    try:
        mod = _load_close_incidents_module()
        azure_tenant_ids = os.environ.get("AZURE_TENANT_IDS") or ""
        if azure_tenant_ids.strip():
            raw_values = [azure_tenant_ids]
        else:
            raw_values = [os.environ.get("DEFENDER_TENANT_ID") or os.environ.get("AZURE_TENANT_ID") or ""]
        candidates = mod._split_tenant_values(raw_values)
        valid = [t for t in candidates if mod._UUID_RE.match(t)]
        names = tenant_name_map(os.environ)
        return {"tenants": [
            {"tenant_id": t, "display_name": tenant_display_name(t, names) or f"Tenant {i} (name not set)"}
            for i, t in enumerate(valid, 1)
        ]}
    except Exception:  # noqa: BLE001 - a candidate-pool endpoint must never crash the Actions panel
        LOG.warning("_tenant_candidate_pool: failed to resolve tenant candidates", exc_info=True)
        return {"tenants": []}


@router.get("/close-incidents/tenants")
async def list_close_incident_tenants() -> dict[str, Any]:
    """Candidate tenant pool for the close-incidents D-03 multi-select.

    Kept as its own literal route (registered BEFORE the generic `/{action_id}/tenants`
    route below so FastAPI's path matching still resolves this exact path to the
    literal, not the parameterized, route) so no existing frontend call path changes --
    it now just delegates to the shared `_tenant_candidate_pool()` helper.
    """
    return _tenant_candidate_pool()


@router.get("/{action_id}/tenants")
async def list_action_tenants(action_id: str) -> dict[str, Any]:
    """Generic tenant-candidate-pool endpoint for ANY action whose spec declares a
    `tenant_ids` param (D-22) -- e.g. defender-rtr-script -- generalizing the
    close-incidents-only endpoint above rather than duplicating a second hardcoded
    action-id branch. 404s for an action with no tenant
    picker (e.g. risky-user-check); the response body is otherwise identical to
    `GET /close-incidents/tenants`.
    """
    spec = _spec(action_id)
    if not _spec_has_tenant_picker(spec):
        raise HTTPException(status_code=404, detail=f"{spec.id} has no tenant picker")
    return _tenant_candidate_pool()


# ── Per-device transcript endpoint ─────────────────

def _reports_root() -> Path:
    """Mirrors _jobs_dir()'s USERPROFILE-derivation pattern exactly --
    %USERPROFILE%/.secops-forge/reports (or ~/.secops-forge/reports), resolved live
    from os.environ on every call, never cached at import, so a test monkeypatching
    USERPROFILE immediately redirects where report directories live."""
    base = Path(os.environ.get("USERPROFILE", str(Path.home())))
    return base / ".secops-forge" / "reports"


def _find_report_dir_for_job(job_id: str) -> Optional[Path]:
    """Scan every immediate child of the reports root for a manifest.json whose own
    job_id matches -- 14-05's manifest.json is the ONLY job_id -> report_dir mapping
    that exists; there is no separate index. Never raises: a missing reports root, an
    unreadable child directory, or a corrupt/foreign manifest.json is simply skipped
    (matches _tenant_candidate_pool's never-crash-the-panel discipline). Returns the
    report dir resolved (absolute), or None if nothing matches."""
    root = _reports_root()
    try:
        children = sorted(root.iterdir()) if root.exists() else []
    except OSError:
        return None
    for child in children:
        if not child.is_dir():
            continue
        manifest_path = child / "manifest.json"
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue
        if isinstance(manifest, dict) and manifest.get("job_id") == job_id:
            return child.resolve()
    return None


@router.get("/{action_id}/jobs/{job_id}/transcript")
async def get_job_transcript(action_id: str, job_id: str, target_id: str) -> PlainTextResponse:
    """Return one device's complete Live Response transcript text (D-19/D-21).

    Security (T-14-06-01, T-14-06-02): job_id is validated as a well-formed UUID
    BEFORE any filesystem path is built (mirrors _validate_job_id's existing
    path-traversal guard, same as get_job/cancel_job above). target_id must already
    be present in the job file's own targets rows -- an operator-crafted target_id
    that isn't a real row for this job is rejected before any transcript path is
    even computed. The resolved report directory and transcript path are each
    additionally required to live under the reports root -- belt-and-suspenders
    against a future manifest.json or target-id shape that could otherwise escape
    it. Never 500s on a read failure -- degrades to 404 with a generic message,
    matching list_close_incident_tenants's never-crash-the-panel discipline.
    """
    _spec(action_id)  # 404 on an unknown action_id, matching /run, /stage, /jobs/{id}
    validated_id = _validate_job_id(job_id)  # 404 on a malformed/traversal job_id (V5)
    job = _read_job_file(validated_id)
    if job is None or job.get("action_id") != action_id:
        raise HTTPException(status_code=404, detail="unknown job")
    targets = job.get("targets") or []
    if not any(isinstance(t, dict) and t.get("target_id") == target_id for t in targets):
        raise HTTPException(status_code=404, detail="unknown target for this job")

    report_dir = _find_report_dir_for_job(validated_id)
    if report_dir is None:
        raise HTTPException(status_code=404, detail="no report found for this job")
    reports_root = _reports_root().resolve()
    if report_dir != reports_root and reports_root not in report_dir.parents:
        raise HTTPException(status_code=404, detail="no report found for this job")

    tenant_id, sep, device_id = target_id.partition(":")
    if not sep or not tenant_id or not device_id:
        raise HTTPException(status_code=404, detail="unknown target for this job")

    from shared.live_response import transcript_relative_name
    transcript_path = (report_dir / transcript_relative_name(tenant_id, device_id)).resolve()
    if transcript_path != reports_root and reports_root not in transcript_path.parents:
        raise HTTPException(status_code=404, detail="transcript not found")

    try:
        text = transcript_path.read_text(encoding="utf-8")
    except (FileNotFoundError, OSError, UnicodeDecodeError):
        raise HTTPException(status_code=404, detail="transcript not found")
    return PlainTextResponse(text)
