"""PIM schedule heartbeat writer/reader.

Tiny, fully-typed, hermetic module for the daily PIM auto-activation schedule.
State file: ``~/.secops-forge/pim-schedule-last-run.json`` (alongside the
MSAL token cache — colocated per the locked design decision).

All timestamps are timezone-aware UTC ISO-8601.  Never naive datetimes.
Writes are atomic (temp + os.replace) so a mid-write crash never corrupts the
heartbeat.

CLI:
    python -m shared.schedule write --exit-code N [--roles M] [--detail STR]
    Writes a heartbeat record.  Exit 0 on success; exit 1 on argument error.
    Prints nothing on success.  This is the preferred replacement for the
    inline ``python -c "..."`` form in the PowerShell wrapper because argv
    is never subject to shell string-interpolation / escaping fragility.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


# ── Public helpers ─────────────────────────────────────────────────────────────

def heartbeat_path() -> Path:
    """Return the canonical heartbeat file path.

    Resolves to ``~/.secops-forge/pim-schedule-last-run.json``.
    The parent directory is created (``parents=True, exist_ok=True``) on first
    call so callers can write immediately without a separate mkdir step.
    """
    p = Path.home() / ".secops-forge" / "pim-schedule-last-run.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def last_run_results_path() -> Path:
    """Return the canonical per-role last-run results file path.

    Resolves to ``~/.secops-forge/pim-last-run-results.json`` — separate from
    the heartbeat (which is a small fixed-shape summary written by the
    PowerShell wrapper) because this file carries the full per-role result
    list produced by azure-pim-requestor.py itself (fix-066), so the WebUI
    can show real per-role status/error detail for the last scheduled run
    instead of only an aggregate exit code.
    """
    p = Path.home() / ".secops-forge" / "pim-last-run-results.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def write_last_run_results(results: list, *, path: Optional[Path] = None) -> None:
    """Atomically write the per-role activation results from the last run.

    *results* is the list of per-role dicts azure-pim-requestor.py already
    assembles (role/scope/status/error_code/tenant) — written verbatim plus a
    UTC timestamp. Atomic (temp + os.replace), same pattern as
    :func:`write_heartbeat`. Never raises: an I/O failure here must not mask
    the caller's real exit code or block PIM activation.
    """
    if path is None:
        path = last_run_results_path()
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "results": results,
    }
    try:
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        os.replace(tmp, path)
    except Exception:  # noqa: BLE001 — never mask the caller's exit code
        pass


def read_last_run_results(path: Optional[Path] = None) -> Optional[dict]:
    """Return the parsed last-run-results dict, or ``None`` if absent/corrupt.

    Mirrors :func:`read_heartbeat`'s liberal-parse/never-raise contract.
    """
    if path is None:
        path = last_run_results_path()
    try:
        text = path.read_text(encoding="utf-8")
        data = json.loads(text)
        if not isinstance(data, dict):
            return None
        return data
    except (OSError, ValueError):
        return None


def write_heartbeat(
    *,
    exit_code: int,
    roles_activated: int,
    detail: str = "",
    path: Optional[Path] = None,
) -> None:
    """Write a heartbeat JSON atomically to *path* (default: ``heartbeat_path()``).

    The record contains:

    * ``timestamp`` — UTC ISO-8601 (timezone-aware, never naive)
    * ``exit_code``  — the wrapped ``run.py`` exit code (0 = success)
    * ``roles_activated`` — count of roles the wrapper reports activated
    * ``detail``     — free-form string (e.g. plane flag, error summary)

    Writes are atomic: the payload is first written to a ``.tmp`` sibling, then
    ``os.replace``-d into place, so a crash mid-write never produces a partial
    heartbeat.  The directory must already exist (``heartbeat_path()`` creates
    it); callers that supply a custom *path* are responsible for ensuring the
    parent exists.

    Raises no exceptions — any I/O failure is silently absorbed so a heartbeat
    failure never masks the original ``run.py`` exit code.
    """
    if path is None:
        path = heartbeat_path()
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "exit_code": exit_code,
        "roles_activated": roles_activated,
        "detail": detail,
    }
    try:
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp, path)
    except Exception:  # noqa: BLE001 — never mask the caller's exit code
        pass


def read_heartbeat(path: Optional[Path] = None) -> Optional[dict]:
    """Return the parsed heartbeat dict, or ``None`` if absent or corrupt.

    Reads the JSON at *path* (default: ``heartbeat_path()``).  Returns ``None``
    when the file is missing, unreadable, not valid JSON, or the top-level value
    is not a dict.  Never raises.
    """
    if path is None:
        path = heartbeat_path()
    try:
        text = path.read_text(encoding="utf-8")
        data = json.loads(text)
        if not isinstance(data, dict):
            return None
        return data
    except (OSError, ValueError):
        return None


def is_stale(hb: Optional[dict], *, max_age_hours: float = 26.0) -> bool:
    """Return ``True`` if the heartbeat is missing or older than *max_age_hours*.

    Staleness → loud failure is the safe direction: an absent or unparseable
    heartbeat is treated as stale so the UI/FORGE surfaces a warning immediately
    rather than silently assuming success.

    Args:
        hb: The dict returned by :func:`read_heartbeat`, or ``None``.
        max_age_hours: Age threshold in hours (default 26 — catches a missed
            daily run plus a one-hour skew for clock drift / startup delay).

    Returns:
        ``True`` if ``hb`` is ``None``, missing the ``timestamp`` key, the
        timestamp cannot be parsed, or ``now(UTC) - timestamp > max_age_hours``.
        ``False`` only when a valid, recent timestamp is present.
    """
    if hb is None:
        return True
    ts_raw = hb.get("timestamp")
    if not ts_raw:
        return True
    try:
        ts = datetime.fromisoformat(str(ts_raw))
    except (ValueError, TypeError):
        return True
    # Ensure timezone-aware comparison — convert naive to UTC if needed (defensive;
    # write_heartbeat always produces tz-aware, but read_heartbeat is liberal).
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    age_seconds = (datetime.now(timezone.utc) - ts).total_seconds()
    return age_seconds > max_age_hours * 3600


# ── CLI entry-point ────────────────────────────────────────────────────────────

def main(argv: Optional[list[str]] = None) -> int:
    """CLI entry-point: ``python -m shared.schedule write --exit-code N ...``.

    Subcommands
    -----------
    write
        Write a heartbeat record.  Prints nothing on success (exit 0).

    Arguments for ``write``
    -----------------------
    --exit-code N   (required) Integer exit code to record.
    --roles M       (optional) Number of roles activated; default 0.
    --detail STR    (optional) Free-form detail string; default "".

    This replaces the fragile inline ``python -c "..."`` form in the
    PowerShell wrapper: argv is never subject to shell string-interpolation
    / quoting fragility.  A missing or invalid ``--exit-code`` causes exit 1.
    """
    parser = argparse.ArgumentParser(
        prog="python -m shared.schedule",
        description="PIM schedule heartbeat CLI",
    )
    sub = parser.add_subparsers(dest="command")

    write_p = sub.add_parser("write", help="Write a heartbeat record")
    write_p.add_argument(
        "--exit-code",
        dest="exit_code",
        required=True,
        type=int,
        help="Integer exit code to record (required)",
    )
    write_p.add_argument(
        "--roles",
        dest="roles",
        type=int,
        default=0,
        help="Number of roles activated (default 0)",
    )
    write_p.add_argument(
        "--detail",
        dest="detail",
        type=str,
        default="",
        help="Free-form detail string (default empty)",
    )

    ns = parser.parse_args(argv)
    if ns.command != "write":
        parser.print_help(sys.stderr)
        return 1

    write_heartbeat(
        exit_code=ns.exit_code,
        roles_activated=ns.roles,
        detail=ns.detail,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
