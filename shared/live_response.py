"""shared/live_response.py -- Microsoft Defender for Endpoint Live Response API client.

Implements the PutFile/RunScript/GetFile command chain (D-25) against the Defender
Security API's async machine-action model, mirroring the same async httpx/MSAL,
submit-then-poll pattern already proven in incident-response/defender-machine-action.py
(``_run_action``, ``incident-response/defender-machine-action.py:126-172``).

Every function here is a pure API-client primitive: no argv parsing, no STAGE/SUBMIT
gating, no library-version-index logic (that lands in 14-03) -- callers (today:
incident-response/defender-rtr-script.py) own all of that. Every function takes an
injected ``httpx.AsyncClient`` and bearer ``token`` so tests mock at the client
boundary exactly as ``tests/test_defender_machine_action.py`` does.

Permissions (application, admin-consented per tenant, on DEFENDER_RW):
    Machine.LiveResponse     submit the live response run (runliveresponse)
    Library.Manage           upload to the tenant's live response library
    Machine.ReadWrite.All    download results (GetLiveResponseResultDownloadLink) --
                             the APPLICATION permission for this endpoint; the
                             DELEGATED permission is Machine.LiveResponse. Coding
                             against the delegated answer yields a confusing 403.

Rate limits and timeouts (verified live against
learn.microsoft.com/en-us/defender-endpoint/api/run-live-response,
and related pages):
    runliveresponse    10 calls/min, 50 concurrent sessions tenant-wide.
    RunScript command  times out after 10 minutes (API-initiated -- distinct from the
                        interactive console's 30-minute ``run`` command; the two pages
                        never explicitly reconcile the naming overlap).
    libraryfiles       100 calls/min, 1500/hr, 20 MB max.
    GetLiveResponseResultDownloadLink's link is valid 30 minutes and re-creatable --
    always fetched immediately before use, never cached across a poll/retry boundary.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shared.api_throttle import EndpointClass, RateGovernor, ThrottleOutcome, classify_live_response_error
from shared.errors import AsyncClient, Response
from shared.http import auth_header, bearer_headers, retry_send
from shared.io import atomic_write_text

LR_RESOURCE = "https://api.security.microsoft.com"
LR_API_BASE = f"{LR_RESOURCE}/api"
LR_POLL_INTERVAL_S = 5
LR_TERMINAL_STATUSES: frozenset[str] = frozenset({"Succeeded", "Failed", "TimeOut", "Cancelled"})


FORBIDDEN_ARG_CHARS = frozenset(";&|!$")
"""Defender's own documented forbidden-character set for parameters passed to a
live response script (D-23), quoted verbatim from
learn.microsoft.com/en-us/defender-endpoint/live-response-command-examples:
semicolon, ampersand, pipe, exclamation mark, dollar sign. Validated -- never
escaped -- because the documentation states these characters are DISALLOWED in
a script's Args, not that they require quoting."""


class ScriptArgsError(ValueError):
    """Raised by :func:`validate_script_args` when the argument string contains
    one or more of :data:`FORBIDDEN_ARG_CHARS`. The message names every
    violating character and its zero-based offset in the string, not just the
    first, so an operator can fix a long argument list in one pass."""


def validate_script_args(raw: str | None) -> str:
    """Validate a live response script's ``--args`` string against D-23's
    forbidden-character set.

    An empty or whitespace-only string (including ``None``) is valid and
    normalizes to ``""`` -- :func:`build_commands` then omits the ``Args`` key
    from the ``RunScript`` entry entirely. Otherwise, every forbidden
    character present raises :class:`ScriptArgsError` naming EVERY violation
    (character + zero-based offset), never just the first. This function
    performs no I/O and is called before any credential is loaded or any
    HTTP call is made -- a refusal here costs nothing.
    """
    if raw is None:
        return ""
    stripped = raw.strip()
    if not stripped:
        return ""
    violations = [(ch, i) for i, ch in enumerate(raw) if ch in FORBIDDEN_ARG_CHARS]
    if violations:
        named = ", ".join(f"{ch!r} at offset {i}" for ch, i in violations)
        raise ScriptArgsError(
            f"script args contain {len(violations)} forbidden character(s) "
            f"(Defender's documented disallowed set is {sorted(FORBIDDEN_ARG_CHARS)!r}): {named}"
        )
    return raw


_TRANSCRIPT_OUTPUT_HEADER = "=== script_output ==="
_TRANSCRIPT_ERRORS_HEADER = "=== script_errors ==="


def transcript_relative_name(tenant_id: str, device_id: str) -> str:
    """D-19's per-device transcript file name -- built only from characters
    already constrained upstream (a UUID-shaped tenant id, a 40-hex Defender
    device id), joined by an underscore. No operator-supplied string ever
    reaches this function, so no further sanitization is performed here."""
    return f"{tenant_id}_{device_id}.txt"


def write_device_transcript(
    report_dir: Path, *, tenant_id: str, tenant_name: str, hostname: str,
    device_id: str, machine_action_id: str, script_name: str,
    exit_code: int | None, script_output: str, script_errors: str, ran_at: str,
    job_id: str = "",
) -> str:
    """D-19: write ONE device's complete, untruncated transcript to
    ``report_dir`` -- the durable record the job-progress ``detail`` field
    (truncated to 200 chars before it reaches the FORGE UI,
    ``incident-response/close-incidents.py``'s own ``_emit_progress``) can
    never carry. A device with no output still gets a transcript with both
    section delimiters present but empty, so a MISSING transcript file always
    means a missing run, never an empty one.

    D-20: this function performs NO network I/O of any kind -- the transcript
    never leaves local disk. Returns the file name RELATIVE to ``report_dir``
    (never absolute) -- the report directory's own absolute path is recorded
    separately, once per run, in the run's ``manifest.json``.
    """
    name = transcript_relative_name(tenant_id, device_id)
    header_lines = [
        f"tenant_id: {tenant_id}",
        f"tenant_name: {tenant_name}",
        f"hostname: {hostname}",
        f"device_id: {device_id}",
        f"machine_action_id: {machine_action_id}",
        f"script_name: {script_name}",
        f"exit_code: {exit_code}",
        f"ran_at: {ran_at}",
    ]
    if job_id:
        header_lines.append(f"job_id: {job_id}")
    text = (
        "\n".join(header_lines) + "\n\n"
        f"{_TRANSCRIPT_OUTPUT_HEADER}\n{script_output}\n\n"
        f"{_TRANSCRIPT_ERRORS_HEADER}\n{script_errors}\n"
    )
    atomic_write_text(report_dir / name, text)
    return name


class LiveResponseError(Exception):
    """Raised on any non-2xx response from the Live Response API surface.

    Carries the HTTP status code and a bearer-token-scrubbed body excerpt -- never
    the raw response text, and never the token that authorized the failed call
    (defense in depth, mirrors ``shared/resolve.py::_scrub``'s discipline for this
    same API family).
    """

    def __init__(
        self, message: str, *, status_code: int | None, body_excerpt: str,
        outcome: ThrottleOutcome | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body_excerpt = body_excerpt
        self.outcome = outcome


@dataclass(frozen=True)
class RunScriptTranscript:
    """The parsed RunScript command result -- Defender's documented transcript schema."""
    script_name: str
    exit_code: int | None
    script_output: str
    script_errors: str


def _scrub(text: str, token: str) -> str:
    """Strip an acquired bearer token out of any echoed response body."""
    if not token:
        return text
    return text.replace(token, "***")


def _error(
    resp: Response, token: str, *, prefix: str, outcome: ThrottleOutcome | None = None,
) -> LiveResponseError:
    excerpt = _scrub(resp.text[:200], token)
    return LiveResponseError(
        f"{prefix} HTTP {resp.status_code}: {excerpt}",
        status_code=resp.status_code,
        body_excerpt=excerpt,
        outcome=outcome,
    )


def _record_outcome(
    governor: RateGovernor | None, endpoint_class: EndpointClass, resp: Response,
    tenant_id: str = "",
) -> None:
    """Record a paced call's outcome for D-13's shared governor -- a no-op when
    no governor was supplied (14-01's standalone-client behavior, byte-for-byte
    unchanged for every existing caller/test)."""
    if governor is None:
        return
    if resp.status_code // 100 == 2:
        governor.record(endpoint_class, ThrottleOutcome.OK, tenant_id)
    else:
        governor.record(endpoint_class, classify_live_response_error(resp.status_code, resp.text), tenant_id)


# ---------------------------------------------------------------------------
# Library management (D-01/D-02/D-03 -- version-index logic lands in 14-03;
# these two functions are pure API-client primitives only).
# ---------------------------------------------------------------------------

async def list_library_files(
    client: AsyncClient, token: str, *, governor: RateGovernor | None = None, tenant_id: str = "",
) -> list[dict[str, Any]]:
    """GET /api/libraryfiles -- the tenant's current live response library contents.

    Returns the response's ``value`` list (empty list on a 200 with no ``value`` key).
    ``governor``, when supplied, paces this call under ``EndpointClass.LIBRARY``
    before issuing it and records the outcome afterward (D-13, keyed per
    ``tenant_id`` since fix-291 -- the endpoint's rate limit is per-tenant);
    ``None`` (the default) reproduces 14-01's unpaced behavior exactly.
    """
    if governor is not None:
        await governor.acquire(EndpointClass.LIBRARY, tenant_id)
    resp = await retry_send(client, "get", f"{LR_API_BASE}/libraryfiles", headers=bearer_headers(token))
    _record_outcome(governor, EndpointClass.LIBRARY, resp, tenant_id)
    if resp.status_code // 100 != 2:
        raise _error(resp, token, prefix="list_library_files")
    return list((resp.json() or {}).get("value", []) or [])


async def upload_library_file(
    client: AsyncClient, token: str, *,
    file_name: str, content: bytes | str, description: str,
    parameters_description: str = "", override_if_exists: bool = False,
    governor: RateGovernor | None = None, tenant_id: str = "",
) -> dict[str, Any]:
    """POST /api/libraryfiles as multipart/form-data -- upload a script.

    D-02 keeps ``override_if_exists`` False by default: a differing body becomes a
    NEW version-suffixed name (decided by the caller's version-index logic, 14-03),
    never a silent overwrite of an existing library entry. ``governor`` paces this
    call under ``EndpointClass.LIBRARY`` (D-13), same as :func:`list_library_files`.
    """
    body = content.encode("utf-8") if isinstance(content, str) else content
    files = {"File": (file_name, body)}
    data = {
        "Description": description,
        "ParametersDescription": parameters_description,
        "OverrideIfExists": "true" if override_if_exists else "false",
    }
    # No explicit Content-Type -- httpx sets the multipart boundary itself when
    # `files=` is passed; bearer_headers() would force application/json and break
    # the multipart encoding.
    headers = auth_header(token)
    if governor is not None:
        await governor.acquire(EndpointClass.LIBRARY, tenant_id)
    resp = await retry_send(
        client, "post", f"{LR_API_BASE}/libraryfiles", headers=headers, data=data, files=files,
    )
    _record_outcome(governor, EndpointClass.LIBRARY, resp, tenant_id)
    if resp.status_code // 100 != 2:
        raise _error(resp, token, prefix="upload_library_file")
    return resp.json() or {}


async def delete_library_file(
    client: AsyncClient, token: str, *, file_name: str, governor: RateGovernor | None = None,
    tenant_id: str = "",
) -> bool:
    """DELETE /api/libraryfiles/{file_name} -- D-06's opt-in post-run cleanup.

    Paced under ``EndpointClass.LIBRARY`` (D-13), same budget as
    :func:`list_library_files`/:func:`upload_library_file`. A 404 (the file is
    already absent) is treated as a SUCCESSFUL outcome for a cleanup path, not an
    error -- returns True either way. Raises :class:`LiveResponseError` on any other
    non-2xx.
    """
    if governor is not None:
        await governor.acquire(EndpointClass.LIBRARY, tenant_id)
    resp = await retry_send(
        client, "delete", f"{LR_API_BASE}/libraryfiles/{file_name}", headers=bearer_headers(token),
    )
    _record_outcome(governor, EndpointClass.LIBRARY, resp, tenant_id)
    if resp.status_code == 404:
        return True
    if resp.status_code // 100 != 2:
        raise _error(resp, token, prefix="delete_library_file")
    return True


# ---------------------------------------------------------------------------
# Command chain (D-25): PutFile / RunScript / GetFile in a single runliveresponse.
# ---------------------------------------------------------------------------

def build_commands(
    *, library_file_name: str, args: str = "", get_file_path: str | None = None,
) -> list[dict[str, Any]]:
    """Build the D-25 Commands array: PutFile, RunScript (+ Args if non-empty), and
    an optional trailing GetFile -- omitted entirely when ``get_file_path`` is None.
    """
    commands: list[dict[str, Any]] = [
        {"type": "PutFile", "params": [{"key": "FileName", "value": library_file_name}]},
    ]
    run_params: list[dict[str, str]] = [{"key": "ScriptName", "value": library_file_name}]
    if args:
        run_params.append({"key": "Args", "value": args})
    commands.append({"type": "RunScript", "params": run_params})
    if get_file_path:
        commands.append({"type": "GetFile", "params": [{"key": "Path", "value": get_file_path}]})
    return commands


async def run_live_response(
    client: AsyncClient, token: str, *,
    machine_id: str, commands: list[dict[str, Any]], comment: str,
    governor: RateGovernor | None = None, tenant_id: str = "", ramping: bool = False,
) -> str:
    """POST /api/machines/{machine_id}/runliveresponse -- submit the command chain.

    Returns the machine-action id (str) on success. Raises LiveResponseError carrying
    the HTTP status and a token-scrubbed body excerpt on any non-2xx -- and, per D-17,
    the classified :class:`~shared.api_throttle.ThrottleOutcome` on its ``outcome``
    attribute, so a caller can branch on a device-busy conflict without re-parsing
    the body. ``governor`` paces this call under ``EndpointClass.RUN_LIVE_RESPONSE``
    (D-13) -- the endpoint's own documented 10-calls/min ceiling, materially lower
    than the library/results endpoints (Pitfall 3).

    fix-293: ``ramping`` is this call's own submission-time signal for whether the
    caller is currently probing a higher concurrency ceiling for ``tenant_id`` (see
    ``shared.api_throttle.classify_live_response_error``'s ``ramping`` parameter) --
    without it, a real session-cap rejection was always classified ``OTHER_ERROR``
    and the adaptive-throttling halving this exists for could never fire. The
    caller (this endpoint is the ONLY one whose outcome feeds
    :meth:`ConcurrencyRegulator.record_rejection`) is expected to pass
    ``regulator.current(tenant_id) < regulator.budget.max_concurrency``.
    """
    if governor is not None:
        await governor.acquire(EndpointClass.RUN_LIVE_RESPONSE, tenant_id)
    body = {"Commands": commands, "Comment": comment}
    resp = await retry_send(
        client, "post", f"{LR_API_BASE}/machines/{machine_id}/runliveresponse",
        headers=bearer_headers(token), json=body,
    )
    _record_outcome(governor, EndpointClass.RUN_LIVE_RESPONSE, resp, tenant_id)
    if resp.status_code // 100 != 2:
        raise _error(
            resp, token, prefix="run_live_response",
            outcome=classify_live_response_error(resp.status_code, resp.text, ramping=ramping),
        )
    return str((resp.json() or {}).get("id", ""))


async def poll_machine_action(
    client: AsyncClient, token: str, *, machine_action_id: str, deadline_s: float,
    governor: RateGovernor | None = None, tenant_id: str = "",
) -> str:
    """GET /api/machineactions/{id} until a terminal status, mirroring
    ``defender-machine-action.py::_run_action``'s monotonic-deadline poll loop.

    Returns the terminal status string as soon as it is reached. On reaching
    ``deadline_s`` without a terminal status, returns the synthetic "TimeOut" status
    rather than raising -- the caller builds a normal error row from this (D-16: a
    per-device timeout is a row, not a run-ending exception). ``governor`` paces
    EVERY poll iteration under ``EndpointClass.MACHINES`` (D-13), not just the first.
    """
    start = time.monotonic()
    while True:
        if governor is not None:
            await governor.acquire(EndpointClass.MACHINES, tenant_id)
        resp = await retry_send(
            client, "get", f"{LR_API_BASE}/machineactions/{machine_action_id}",
            headers=bearer_headers(token),
        )
        _record_outcome(governor, EndpointClass.MACHINES, resp, tenant_id)
        if resp.status_code // 100 != 2:
            raise _error(resp, token, prefix="poll_machine_action")
        status = str((resp.json() or {}).get("status", "") or "")
        if status in LR_TERMINAL_STATUSES:
            return status
        if time.monotonic() - start >= deadline_s:
            return "TimeOut"
        await asyncio.sleep(LR_POLL_INTERVAL_S)


async def fetch_command_result(
    client: AsyncClient, token: str, *, machine_action_id: str, index: int,
    governor: RateGovernor | None = None, tenant_id: str = "",
) -> str:
    """GET .../GetLiveResponseResultDownloadLink(index=N), then GET the returned link.

    The link is documented as valid for 30 minutes and re-creatable -- it is fetched
    immediately here, never cached. Returns the decoded body text at the link (a JSON
    transcript payload for a RunScript index, raw file bytes for a GetFile index --
    an assumption, not verified). ``governor`` paces only the
    ``GetLiveResponseResultDownloadLink`` call itself, under ``EndpointClass.RESULTS``
    (D-13) -- the follow-up blob download goes to a pre-authenticated, non-Defender
    URL and is outside Defender's own documented rate limits.
    """
    if governor is not None:
        await governor.acquire(EndpointClass.RESULTS, tenant_id)
    resp = await retry_send(
        client, "get",
        f"{LR_API_BASE}/machineactions/{machine_action_id}/GetLiveResponseResultDownloadLink(index={index})",
        headers=bearer_headers(token),
    )
    _record_outcome(governor, EndpointClass.RESULTS, resp, tenant_id)
    if resp.status_code // 100 != 2:
        raise _error(resp, token, prefix="fetch_command_result")
    link = str((resp.json() or {}).get("value", "") or "")
    if not link:
        raise LiveResponseError(
            "fetch_command_result: no download link in response",
            status_code=resp.status_code, body_excerpt="",
        )
    # The download link is a pre-authenticated (typically SAS-style) URL -- it does
    # NOT take our bearer token, and must not be sent one.
    dl = await retry_send(client, "get", link, headers={})
    if dl.status_code // 100 != 2:
        raise _error(dl, token, prefix="fetch_command_result (download)")
    return dl.text


def parse_runscript_transcript(payload: dict[str, Any]) -> RunScriptTranscript:
    """Map a RunScript results payload's script_name/exit_code/script_output/
    script_errors keys onto RunScriptTranscript. A missing or non-integer exit_code
    coerces to None rather than raising -- Defender's documented schema does not
    guarantee the field is always present."""
    raw_exit = payload.get("exit_code")
    exit_code: int | None
    try:
        exit_code = int(raw_exit) if raw_exit is not None else None
    except (TypeError, ValueError):
        exit_code = None
    return RunScriptTranscript(
        script_name=str(payload.get("script_name", "") or ""),
        exit_code=exit_code,
        script_output=str(payload.get("script_output", "") or ""),
        script_errors=str(payload.get("script_errors", "") or ""),
    )


__all__ = [
    "LR_RESOURCE", "LR_API_BASE", "LR_POLL_INTERVAL_S", "LR_TERMINAL_STATUSES",
    "FORBIDDEN_ARG_CHARS", "ScriptArgsError", "validate_script_args",
    "LiveResponseError", "RunScriptTranscript",
    "transcript_relative_name", "write_device_transcript",
    "list_library_files", "upload_library_file", "delete_library_file",
    "build_commands", "run_live_response", "poll_machine_action",
    "fetch_command_result", "parse_runscript_transcript",
]
