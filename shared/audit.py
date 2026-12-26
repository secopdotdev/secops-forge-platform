"""shared/audit.py -- minimal append-only JSONL accountability log (LIVE-03).

Records one line per RO/RW unlock event and one line per RW SUBMIT write event, so
an accountability record exists BEFORE any live RW SUBMIT runs. Modeled on the only
existing JSONL-append precedent in this codebase, `shared/troubleshooter.py::
ToastEscalator._write_log`, using the O_APPEND single-line pattern (crash-safe,
atomic for writes smaller than PIPE_BUF on POSIX / FILE_APPEND_DATA on Windows) --
NOT the temp-file+os.replace whole-file pattern in `shared/io.py:atomic_write_text()`,
which would defeat append-only semantics via read-modify-rewrite.

Schema is intentionally metadata-only (see AuditEvent): event_type / timestamp_utc /
tier / mechanism / action_id / actor / key_count. There is NO field capable of
holding a secret, passphrase, token, or write-action parameter value -- this is a
structural guarantee (asserted by tests/test_shared_audit.py::
test_event_schema_cannot_hold_a_secret), not just a convention followed by callers.

Independent event records, not a strict unlock->write parent-child pair (Pitfall 4):
`auto_rw` write actions (e.g. netbox-sentinel-push) reach api/actions.py:submit_action()
with NO preceding interactive unlock event (they load credentials from the DPAPI
keyring via shared.secrets.load_auto_rw()) -- their write event carries mechanism=None
and no fabricated unlock-correlation id, rather than a required foreign key.

Write-failure handling: DELIBERATELY does NOT swallow OSError the way
ToastEscalator._write_log does (try/except OSError -> LOG.warning). Accountability
outranks tolerance here -- a silently-lost audit write defeats the entire point of
LIVE-03 (recording accountability before a destructive RW SUBMIT). append_audit_event()
lets any OSError from the O_APPEND write propagate to the caller.

Write-only, file-on-disk JSONL. No query/read/DB/UI API is provided here --
that fuller surface is deferred to a later version.
"""
from __future__ import annotations

import dataclasses
import getpass
import json
import os
from pathlib import Path
from typing import Iterable, Literal, Optional, get_args

# Why a health-check probe run happened. The one allow-list: AuditEvent refuses anything else.
TriggerName = Literal["auto-first-unlock-ro", "auto-first-unlock-rw", "manual-platform", "manual-all"]
TRIGGERS: tuple = get_args(TriggerName)


@dataclasses.dataclass(frozen=True)
class AuditEvent:
    """One accountability record. Metadata ONLY -- see module docstring.

    Fields:
        event_type: "unlock" (RO/RW credential unlock), "write" (RW SUBMIT), "reset"
            (POST /api/auth/reset scope clear -- 10-06, gap-068/D-02), or "probe" (a health
            check run; one line per bundle tested; tier = that bundle; action_id = comma-joined
            platform names; tier "user" is the signed-in user's token observation of a Run all).
        timestamp_utc: ISO-8601, timezone-aware UTC (datetime.now(timezone.utc).isoformat()).
        tier: "ro" / "rw" / "auto_rw" for unlock/write events; the reset SCOPE
            label ("msal" / "ro" / "rw" / "pim-tenant") for reset events.
        mechanism: "password" / "group" / "keyvault" for unlock events; None for
            auto_rw writes (no interactive unlock to correlate to), reset events,
            or where N/A.
        action_id: the ActionSpec.id for write events; the tenant_id for a
            pim-tenant reset event; None otherwise.
        actor: OS username via getpass.getuser() -- NOT a secret, just an identity
            label; None if the OS lookup fails (e.g. no controlling session).
        key_count: number of credential keys injected, for unlock events; the
            number of accounts/cache-entries/keys actually cleared, for reset
            events; None for write events.
        script_sha256: SHA256 hex digest of a script-body write action's script
            text -- never the body itself; None for non-script-body actions.
        target_count: resolved target host/entity count for a write action, when
            applicable; None otherwise.
        trigger: why a probe run happened (auto-first-unlock-ro / auto-first-unlock-rw /
            manual-platform / manual-all); None for other events.
    """

    event_type: Literal["unlock", "write", "reset", "probe"]
    timestamp_utc: str
    tier: str
    mechanism: Optional[str] = None
    action_id: Optional[str] = None
    actor: Optional[str] = None
    key_count: Optional[int] = None
    script_sha256: Optional[str] = None
    target_count: Optional[int] = None
    trigger: Optional[TriggerName] = None

    def __post_init__(self) -> None:
        if self.trigger is not None and self.trigger not in TRIGGERS:
            raise ValueError("audit event not written: the trigger is not an allowed name. Fix: use one of "
                             + ", ".join(TRIGGERS) + ".")


def _default_log_path() -> Path:
    """Default audit-log location: %USERPROFILE%\\.secops-forge\\audit.jsonl.

    Mirrors shared/troubleshooter.py's sidecar-path convention (state.json /
    azure-pim-troubleshooter.log under the same directory). PROVISIONAL per
    a later move is cheap.
    """
    return (
        Path(os.environ.get("USERPROFILE", str(Path.home())))
        / ".secops-forge"
        / "audit.jsonl"
    )


def current_actor() -> Optional[str]:
    """OS username for the `actor` field. Never raises -- returns None on failure."""
    try:
        return getpass.getuser()
    except Exception:
        return None


def append_audit_events(events: Iterable[AuditEvent], path: Optional[Path] = None) -> None:
    """Append every event as its own JSON line in ONE O_APPEND os.write(): a failure leaves none of them on disk,
    never a partial batch. Same write and OSError rules as append_audit_event.

    path=None resolves the default `_default_log_path()`.
    """
    target = path if path is not None else _default_log_path()
    target.parent.mkdir(parents=True, exist_ok=True)

    payload = b"".join((json.dumps(dataclasses.asdict(e), sort_keys=True) + "\n").encode("utf-8") for e in events)

    fd = os.open(str(target), os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)


def append_audit_event(event: AuditEvent, path: Optional[Path] = None) -> None:
    """Append one JSON line, atomically, to the append-only audit log.

    Uses os.open(..., O_APPEND | O_CREAT | O_WRONLY, 0o600) + a single os.write()
    of one `json.dumps(..., sort_keys=True) + "\\n"` line --
    the append-only-safe analog of shared/io.py:atomic_write_text()'s temp+replace
    pattern, not a substitute for it (whole-file rewrite would defeat append-only
    and risks corrupting concurrent writes from multiple subprocess actions).

    path=None resolves the default `_default_log_path()`.

    Does NOT swallow write failures -- see module docstring. Any OSError from the
    open/write/close sequence propagates to the caller.
    """
    append_audit_events([event], path)
