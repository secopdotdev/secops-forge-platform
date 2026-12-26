"""AddonSpec / ParamSpec — the declarative shape every addon module exposes as ADDON.

Union of what ActionSpec (api/actions.py) and @hunt (shared/hunt/results.py) each partially
covered — one shape, one place. A module declares `ADDON = AddonSpec(...)` at module scope;
shared.addons.registry.discover_addons() finds it.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Literal, Mapping, Optional

ParamType = Literal["str", "int", "bool", "enum", "filtertree"]
AddonCategory = Literal["hunt", "kpi", "response", "investigation", "utility"]
AddonTier = Literal["ro", "rw", "auto_rw"]
InputKind = Literal["csv", "tokens", "frozen_csv"]

RESERVED_PARAM_NAMES = frozenset({"ctx", "dry_run", "input_text", "script_text", "job_id"})


@dataclass(frozen=True)
class ParamSpec:
    name: str
    type: ParamType
    label: str
    required: bool = False
    default: Any = None
    choices: tuple[str, ...] = ()
    help: str = ""
    hidden: bool = False


@dataclass(frozen=True)
class InputSpec:
    """Target list the operator pastes/uploads. The framework parses it (shared/addons/
    inputs.py::parse_targets) into the job's target rows and passes the raw text to
    run() as input_text= — the addon parses with the SAME function, so ids match."""
    kind: InputKind
    label: str
    help: str = ""
    # csv: the first non-empty of these columns is a row's target id.
    # frozen_csv: ALL of these columns are required and joined with ":" (e.g. tenant_id:incident_id).
    id_columns: tuple[str, ...] = ()
    optional_at_stage: bool = False


@dataclass(frozen=True)
class ScriptSpec:
    """A script body field; passed to run() as script_text=, hashed into the audit event."""
    label: str
    help: str = ""


@dataclass(frozen=True)
class AddonSpec:
    id: str
    title: str
    category: AddonCategory
    run: Callable[..., Any]
    summary: str
    creds: str = ""
    # Platforms this addon cannot run without: registry names (graph, defender, falcon, ...)
    # or any-of groups "a|b|c" (satisfied when at least one is available). Enforced by
    # call_addon via AddonContext.require -> MissingCredentialsError (HTTP 503), so a
    # missing credential never degrades into an empty "OK". `creds` stays display-only.
    requires: tuple[str, ...] = ()
    params: tuple[ParamSpec, ...] = ()
    tier: AddonTier = "ro"
    stage_run: bool = True        # False => STAGE echoes params without running (e.g. emailer);
                                  # True = normal execution (the default for all other addons)
    confirm_phrase: str = ""     # mirrors ActionSpec: shown in the SUBMIT confirm dialog (rw/auto_rw only)
    requires_admin_ack: bool = False    # mirrors ActionSpec: True forces a second server-side
                                        # acknowledgment gate at STAGE and SUBMIT (admin-tier
                                        # RCE actions — falcon-rtr-run, defender-rtr-script).
    emits_per_target_progress: bool = False  # mirrors ActionSpec (post-Task-2 name): True tells
                                             # the frontend to render per-target progress columns
                                             # (Tenant/Device/Exit/Output) in the job table UP
                                             # FRONT, before any progress row has arrived.
    job_id_kwarg: Optional[str] = None  # mirrors ActionSpec.job_id_cli_flag for in-process
                                         # dispatch: the Python kwarg name the framework passes
                                         # the resume token under. job_id_kwarg="job_id" →
                                         # framework calls run(ctx, job_id="abc123", ...).
                                         # None = not resumable.
    input: Optional[InputSpec] = None   # operator-provided target list; parsed by the framework
    script: Optional[ScriptSpec] = None  # operator-provided script body; hashed into audit events
    # Generic fan-out. "" = run once (every existing addon). "workspace" = call_addon runs the
    # addon once per configured Sentinel workspace (ctx.workspaces()) on a derived ctx whose
    # ctx.workspace / ctx.sentinel are bound to that workspace, then merges the row lists
    # (Tenant + Workspace columns when >= 2 workspaces). Read-tier, row-returning addons only.
    fan_out: str = ""

    # Local preflight using validated params; selects manifest IDs before job creation.
    target_resolver: Callable[[Mapping[str, Any], str | None], list[str]] | None = None

    def __post_init__(self) -> None:
        if self.target_resolver is not None and (self.tier not in ("rw", "auto_rw") or self.input is None):
            raise ValueError(f"{self.id}: target_resolver requires an RW/auto-RW addon with InputSpec")
        if self.fan_out not in ("", "workspace"):
            raise ValueError(f"{self.id}: fan_out must be '' or 'workspace', got {self.fan_out!r}")
        if self.fan_out and self.tier != "ro":
            raise ValueError(f"{self.id}: fan_out is read-only; write-tier addons never fan out implicitly")
        names = [p.name for p in self.params]
        reserved = sorted(set(names) & RESERVED_PARAM_NAMES)
        if reserved:
            raise ValueError(f"{self.id}: param name(s) {reserved} are reserved for the framework")
        dupes = sorted({n for n in names if names.count(n) > 1})
        if dupes:
            raise ValueError(f"{self.id}: duplicate param name(s) {dupes}")
        if self.input is not None and self.input.kind in ("csv", "frozen_csv") and not self.input.id_columns:
            raise ValueError(f"{self.id}: {self.input.kind} InputSpec needs id_columns")
