"""shared/pim_engine.py -- importable bridge to the PIM activation engine.

The battle-tested PIM engine lives in ``utilities/azure-pim-requestor.py``. That
filename is hyphenated, so it cannot be imported with a normal ``import``
statement. This module loads it once via ``importlib`` (the repo's documented
pattern for hyphenated scripts) and re-exports the reusable pieces so both the
CLI and ``api/pim.py`` share a single source of truth -- no PIM logic is
reimplemented anywhere else.

The CLI module is import-safe: its top level is only constants, a logger, and a
module-level ``asyncio.Semaphore``; ``main()`` is guarded by
``if __name__ == "__main__"``. Importing it therefore performs no network, no
config load, and no auth.
The web UI and the CLI both build on this module.

"""
from __future__ import annotations

import asyncio
import importlib.util
import logging
import re
import sys
import time
import uuid as _uuid
from pathlib import Path
from types import ModuleType
from typing import Optional

import httpx

from shared import auth as _auth
from shared.auth import AuthError
from shared.errors import TRANSPORT_FIX, describe_exception, is_transport_error, visible_exception
from shared.log_redact import redact_text
from shared import probe_gate as _probe_gate
from shared.probe_gate import GATE
from shared.troubleshooter import (
    ErrorClass, classify_msal_result, extract_aadsts_code, is_expected_response, msal_log_extra, translate_error,
)

LOG = logging.getLogger(__name__)


_SCOPE_NAMES_EXPECTED = {403: frozenset({"AuthorizationFailed", "AuthorizationPermissionMismatch"})}
_ARM_PHRASE = "ARM (Azure Resource Manager) sign-in unavailable"
ARM_LEAD = f"{_ARM_PHRASE} — re-authenticate to include Azure resource roles."
_ARM_ISSUE = "pim-arm-signin-unavailable"
# A persistent ARM sign-in failure is re-hit on every poll tick; one reminder per quarter hour
# is enough (the raw detail stays on disk, and the PIM panel carries the degraded flag).
_ARM_SIGNIN_DEDUP_S = 900.0
_STALE_CLASSES = (ErrorClass.MSAL_TENANT_STALE, ErrorClass.MSAL_STALE_TOKEN, ErrorClass.SCOPE_MISSING)


MAX_JUSTIFICATION_CHARS = 500


def normalize_justification(text: object) -> object:
    """The one normalization: a str is stripped; anything else is returned unchanged."""
    return text.strip() if isinstance(text, str) else text


def justification_error(text: object) -> Optional[str]:
    """One standard-form line when ``text`` is not an acceptable PIM justification, else None.

    Server-side maximum only (UI enforces its own minimum); ``None`` is the
    caller's "not supplied" and is never an error here. The text is never echoed.
    """
    if text is None:
        return None
    if not isinstance(text, str):
        return "Justification must be text. Fix: send it as a string."
    n = len(text.strip())
    if n > MAX_JUSTIFICATION_CHARS:
        return (f"Justification too long: {n} of {MAX_JUSTIFICATION_CHARS} characters. "
                f"Fix: shorten it to {MAX_JUSTIFICATION_CHARS} characters or fewer.")
    return None


def _cold_cache_ui_status(exc_or_text: "BaseException | str") -> Optional[dict]:
    """Return curated-Activity-Log ``extra`` fields for ``exc_or_text``, or ``None``.

    - ``{"ui_issue": "pim-arm-signin-unavailable", "ui_dedup_s": 900.0}`` for the ARM
      "re-authenticate" phrase: the same condition is raised from many call sites, and
      one issue id lets the ring show it once, remind once, then stay silent.
    - ``{"ui_status": "suppress"}`` for a cold-MSAL-cache failure (expected on the first
      poll after launch; not operator-actionable).

    Accepts the exception or its already-formatted text. ``log_pim_failure`` classifies the
    full text BEFORE using this, so a stale cause inside the ARM note is never logged raw.
    """
    text = exc_or_text if isinstance(exc_or_text, str) else str(exc_or_text)
    # Only the bare phrase (or one with a harmless cause) joins the shared issue; a cause carrying
    # AADSTS/Trace ID text that is NOT stale must not take the slot of a genuine stale line.
    if _ARM_PHRASE in text and not _carries_sts_detail(text):
        return {"ui_issue": _ARM_ISSUE, "ui_dedup_s": _ARM_SIGNIN_DEDUP_S}
    if "cache_miss" in text or "Silent acquisition failed" in text:
        return {"ui_status": "suppress"}
    return None


_SEP = r"(?:[\s_\-\u200b-\u200d\u2060\ufeff]|\\[nrt])*"   # disjoint alternatives: linear, no nested ambiguity
_RAW_IDS = re.compile(
    r'"?(?:trace' + _SEP + r'id|correlation' + _SEP + r'id|timestamp)"?(?:[\s\u200b-\u200d\u2060\ufeff]*[:=]|\s)',
    re.I)
_GENERIC_BRIEF = "the sign-in service returned an error"
_SCRUB_MAX = 2000  # inputs are capped before matching; longer text is truncated (never leaks)
_TRIM = " \t\r\n,;{([\"\u200b\u200c\u200d\u2060\ufeff"


def scrub_note(text: Optional[str]) -> Optional[str]:
    """Cut raw STS identifiers (Trace ID / Correlation ID / Timestamp and all after) from ``text``.

    Linear time: input is capped, the label is found by one regex search, and the kept prefix is
    trimmed of trailing separators / JSON-escaped newlines in a plain loop.
    """
    if not text:
        return text
    text = text[:_SCRUB_MAX]
    m = _RAW_IDS.search(text)
    if not m:
        return text.rstrip()
    out = text[:m.start()]
    while out:
        if out[-1] in _TRIM:
            out = out[:-1]
        elif out[-2:] in ("\\r", "\\n", "\\t"):
            out = out[:-2]
        else:
            break
    return out


def _carries_sts_detail(text: str) -> bool:
    """True when ``text`` has an AADSTS code or anything ``scrub_note`` would cut (any id-label spelling)."""
    return "AADSTS" in text or scrub_note(text) != text.rstrip()


def public_arm_note(note: Optional[str]) -> Optional[str]:
    """The text of a note that may reach an HTTP response or the disk cache: never a raw cause.

    An ARM sign-in note (or any stale-sign-in cause) becomes the fixed ``ARM_LEAD`` sentence
    (a leading ``ARM: `` prefix is kept); anything else is scrubbed of raw STS identifiers.
    The cause itself stays in the disk log via ``log_pim_failure``.
    """
    if not note:
        return note
    if _ARM_PHRASE in note:
        return note[:note.index(_ARM_PHRASE)] + ARM_LEAD
    if classify_msal_result({"error": note}) in _STALE_CLASSES:
        return ARM_LEAD
    return scrub_note(note)


def _arm_signin_note(exc: BaseException) -> str:
    """The gap-070 operator note for a failed ARM active-role listing: HTTP status code or the
    exception type name, never a response body (fix-083-class regression)."""
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code if exc.response is not None else "?"
        detail = f"HTTP {code}"
    else:
        detail = type(exc).__name__
    return ("ARM (Azure Resource Manager) sign-in unavailable — "
            f"re-authenticate to include Azure resource roles ({detail}).")


def _ring_issue_id(what: Optional[str] = None, issue: Optional[str] = None) -> str:
    """The ring issue id ``log_pim_failure`` files a non-stale failure of ``what``/``issue`` under."""
    return f"pim-arm-error-{issue or re.sub(r'[^a-z0-9]+', '-', (what or '').lower()).strip('-')}"


def clear_ring_issue(issue_id: Optional[str]) -> None:
    """Forget one Activity-Log issue (its condition recovered). Cheap, never raises, no-op if never raised."""
    try:
        ring = _probe_gate._ring()
        if ring is not None and issue_id:
            ring.clear_issue(issue_id)
    except Exception as exc:  # noqa: BLE001 - a ring fault must not fail the operation that just succeeded
        LOG.debug("could not clear ring issue %s: %s", issue_id, type(exc).__name__)


def clear_ring_issues(prefix: str) -> None:
    """Forget every Activity-Log issue whose id starts with ``prefix``. Cheap, never raises."""
    try:
        ring = _probe_gate._ring()
        if ring is not None and prefix:
            ring.clear_issues_with_prefix(prefix)
    except Exception as exc:  # noqa: BLE001 - a ring fault must not fail the operation that just succeeded
        LOG.debug("could not clear ring issues %s*: %s", prefix, type(exc).__name__)


def log_pim_recovered(what: Optional[str] = None, *, issue: Optional[str] = None) -> None:
    """The counterpart of ``log_pim_failure``: call it when the operation completes WITHOUT raising.

    Clears the ring issue that ``log_pim_failure(what, ..., issue=issue)`` would have filed, so the next
    failure of the same kind speaks again (one line, one reminder, then silent until cleared). Only a
    definitive success may call it: a transient ``unknown`` result and a replay of a stored result must not.
    """
    if what or issue:
        clear_ring_issue(_ring_issue_id(what, issue))


def log_pim_failure(what: str, exc: "BaseException | str", *, enrichment: bool = False,
                    fallback: bool = True, level: int = logging.WARNING,
                    issue: Optional[str] = None, detail: str = "",
                    message: Optional[str] = None, ui_concept: Optional[str] = None) -> bool:
    """Log a PIM/ARM failure: one friendly Activity-Log line for a stale sign-in, raw to disk only.

    The FULL text is classified first (so a stale cause inside the ARM note or behind a cache-miss
    phrase is caught). A stale/consent/scope class is logged raw but marked ``suppress`` (disk only)
    plus, unless ``enrichment``, ONE translated line under the ``ui_issue`` id (shown once, one
    reminder ~15 min later, then silent until cleared). Anything else keeps the plain WARNING (when
    ``fallback``). Returns True when it was a stale-sign-in failure it handled.

    ``what`` names the failure KIND and must stay free of per-role/scope/tenant data; put that in
    ``detail`` (disk-only record). ``issue`` is the explicit dedup key for the non-stale line
    (default: slug of ``what``), so N roles failing for one cause give one ring line.

    ``message`` (a caller-owned one-line sentence) replaces ALL translated/raw text in the ring: the
    cause goes to the disk log only, the ring gets ``scrub_note(message)`` under the exact ``issue`` id
    (required with ``message``; never the ARM id by default) and ``ui_concept``. Returns True when stale.
    ``message`` WITHOUT ``issue`` (or with ``enrichment``) writes NO ring line at all: the cause goes to
    the disk log only (safe, never the ARM id, but silent -- pass ``issue`` whenever you pass ``message``).
    """
    dtl = f" [{detail}]" if detail else ""
    text = exc if isinstance(exc, str) else describe_exception(exc)
    cls = classify_msal_result({"error": text})
    if message is not None:
        LOG.warning("%s failed: %s%s", what, text, dtl, extra={"ui_status": "suppress"})
        if not enrichment and issue:
            extra = {"ui_issue": issue, "ui_dedup_s": _ARM_SIGNIN_DEDUP_S}
            if ui_concept:
                extra["ui_concept"] = ui_concept
            LOG.warning("%s", scrub_note(message) or _GENERIC_BRIEF, extra=extra)
        return cls in _STALE_CLASSES
    if cls in _STALE_CLASSES:
        LOG.warning("%s failed: %s%s", what, text, dtl, extra={"ui_status": "suppress"})
        if not enrichment:
            code = extract_aadsts_code(text)
            extra = msal_log_extra(cls, aadsts_code=code)
            extra.pop("ui_concept")  # ui_issue takes the issue path; both would be ambiguous
            # the code travels in the structured aadsts_code field, never in the message text
            LOG.warning(translate_error(ErrorClass.TENANT_DEGRADED),
                        extra={**extra, "ui_issue": _ARM_ISSUE, "ui_dedup_s": _ARM_SIGNIN_DEDUP_S})
        return True
    if fallback:
        cold = _cold_cache_ui_status(text)
        if cold is None and _carries_sts_detail(text):
            # Non-stale STS failure: raw text to disk only, ONE id-free line in the Activity Log.
            LOG.log(level, "%s failed: %s%s", what, text, dtl, extra={"ui_status": "suppress"})
            # never fall back to the raw text: a label-first cause scrubs to "" and must stay id-free
            brief = (scrub_note(text) or _GENERIC_BRIEF).replace(" (cause: ", ": ")[:200].rstrip(" .")
            LOG.log(level, "%s failed: %s. Fix: see the log", what, brief,
                    extra={"ui_issue": _ring_issue_id(what, issue), "ui_dedup_s": _ARM_SIGNIN_DEDUP_S})
        elif isinstance(exc, BaseException) and is_transport_error(exc):
            # disk keeps the per-call detail; the ring gets one id-free line with a cause and a Fix
            LOG.log(level, "%s failed: %s%s", what, text, dtl, extra={"ui_status": "suppress"})
            shown = visible_exception(exc).rstrip(" .")
            LOG.log(level, "%s failed: %s. Fix: %s.", what, shown, TRANSPORT_FIX,
                    extra={"ui_issue": _ring_issue_id(what, issue), "ui_dedup_s": _ARM_SIGNIN_DEDUP_S})
        else:
            # every persistent failure is an issue (explicit ``issue`` or the slug of ``what``): shown once,
            # one reminder ~15 min later, then silent until ``log_pim_recovered`` (a real success) clears it
            plain = {"ui_issue": _ring_issue_id(what, issue), "ui_dedup_s": _ARM_SIGNIN_DEDUP_S}
            LOG.log(level, "%s failed: %s%s", what, text, dtl, extra=cold or plain)
    return False


def _log_scope_names_failure(what: str, exc: BaseException) -> None:
    """Enrichment lookup failed: an expected 403 is disk-only DEBUG; anything else is ONE ring line."""
    resp = exc.response if isinstance(exc, httpx.HTTPStatusError) else None
    if resp is not None and is_expected_response(resp, _SCOPE_NAMES_EXPECTED):
        LOG.debug("%s unavailable: HTTP 403 (no standing read access; names stay truncated)", what)
        return
    if isinstance(exc, AuthError) and not _auth.has_cached_account():
        LOG.debug("%s unavailable: signed out (no cached account); names stay truncated", what)
        return  # expected after sign out: disk-only, no Activity Log line
    if log_pim_failure(what, exc, enrichment=True, fallback=False):
        return  # stale sign-in: the ARM sign-in issue line already covers it
    cause = f"HTTP {resp.status_code} from Azure Resource Manager" if resp is not None else type(exc).__name__
    log_pim_failure(what, exc, message=f"{what} failed: {cause}. Fix: see the log", issue=_ring_issue_id(what, None))


def log_http_failure(exc: BaseException, context: str) -> None:
    """Best-effort transcript logging for an HTTP failure -- never raises.

    Logs method, URL, status code (when available), and a redacted body
    snippet (first ~500 chars) at WARNING, or ERROR for 5xx responses.
    Matches ``shared/troubleshooter.py``'s HttpTroubleshooter convention of
    never propagating an exception out of a logging helper.
    """
    try:
        method = "?"
        url = "?"
        status_code: object = "?"
        body_snippet = ""
        if isinstance(exc, httpx.HTTPStatusError):
            resp = exc.response
            if resp is not None:
                status_code = resp.status_code
                try:
                    method = resp.request.method
                    url = str(resp.request.url)
                except Exception:  # noqa: BLE001 - best effort only
                    pass
                try:
                    body_snippet = redact_text(resp.text[:500])
                except Exception:  # noqa: BLE001 - best effort only
                    pass
        level = logging.WARNING
        if isinstance(status_code, int) and status_code >= 500:
            level = logging.ERROR
        LOG.log(
            level,
            "%s: HTTP failure %s %s -> %s%s",
            context,
            method,
            url,
            status_code,
            f" | {body_snippet}" if body_snippet else "",
            extra={"ui_status": "suppress"},
        )
    except Exception:  # noqa: BLE001 - logging must never raise
        pass

def _engine_base() -> Path:
    # Under a PyInstaller onefile build the hyphenated engine is baked at <_MEIPASS>/utilities/;
    # otherwise it lives at the repo root (shared/ -> parent -> parent).
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    return Path(__file__).resolve().parent.parent


_ENGINE_PATH = _engine_base() / "utilities" / "azure-pim-requestor.py"
_MODULE_NAME = "_pim_requestor_engine"


def _load_engine() -> ModuleType:
    """Load (once) and return the hyphenated CLI module as an importable object."""
    cached = sys.modules.get(_MODULE_NAME)
    if cached is not None:
        return cached
    if not _ENGINE_PATH.exists():  # pragma: no cover - defensive
        raise ImportError(f"PIM engine not found at {_ENGINE_PATH}")
    spec = importlib.util.spec_from_file_location(_MODULE_NAME, _ENGINE_PATH)
    if spec is None or spec.loader is None:  # pragma: no cover - defensive
        raise ImportError(f"Cannot build import spec for {_ENGINE_PATH}")
    module = importlib.util.module_from_spec(spec)
    # Register before exec so the module's own ``from __future__`` / relative
    # references resolve consistently if it is ever re-entered.
    sys.modules[_MODULE_NAME] = module
    spec.loader.exec_module(module)
    return module


_engine = _load_engine()

# --- Re-exported engine surface (single source of truth) --------------------
PIMActivator = _engine.PIMActivator
_MsalPublicTokenProvider = _engine._MsalPublicTokenProvider
iso_to_hours = _engine.iso_to_hours
hours_to_iso = _engine.hours_to_iso
_cap_duration_to_eligibility = _engine._cap_duration_to_eligibility

# Constants used by callers that build engine requests directly.
GRAPH_BASE = _engine.GRAPH_BASE
ARM_BASE = _engine.ARM_BASE
ARM_VER = _engine.ARM_VER

__all__ = [
    "PIMActivator",
    "WebPIMActivator",
    "iso_to_hours",
    "hours_to_iso",
    "arm_scope_label",
    "GRAPH_BASE",
    "ARM_BASE",
    "ARM_VER",
    "engine",
]


def engine() -> ModuleType:
    """Return the underlying loaded engine module (escape hatch for advanced use)."""
    return _engine


# ---------------------------------------------------------------------------
# Web adapter: read-only enumeration + per-role activation
# ---------------------------------------------------------------------------
#
# WebPIMActivator extends the engine's PIMActivator with the operations the web
# app needs and the CLI does not: list eligible/active *without* activating, and
# activate/deactivate a *specific selected* role for a *specific* duration. It
# reuses every inherited engine internal (paging, retry/troubleshooter, scope
# fallback, policy max-duration lookups, dedup) so there is no duplicated PIM
# logic and the CLI file stays untouched.


SUBSCRIPTION_UNNAMED = "Subscription (name not read)"
MG_UNNAMED = "(name not read)"
_GUID_SHAPED = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")


def _not_an_id(value: str, neutral: str) -> str:
    """``value`` unless it is GUID-shaped (a raw id is never shown); then the fixed neutral label."""
    return neutral if _GUID_SHAPED.fullmatch(value or "") else value


def arm_scope_label(scope: str) -> str:
    """Human-friendly label for an ARM scope path (legacy single-string form).

    Kept for any caller still wanting one combined string; ``arm_scope_parts()``
    below is the structured form used by the web UI's Scope/Target columns and
    resolves subscription/management-group IDs to their display names.
    """
    s = (scope or "").strip("/")
    if not s:
        return "/"
    parts = s.split("/")
    if "resourceGroups" in parts:
        i = parts.index("resourceGroups")
        if i + 1 < len(parts):
            return f"Resource group: {parts[i + 1]}"
    if "managementGroups" in parts:
        i = parts.index("managementGroups")
        if i + 1 < len(parts):
            return f"Mgmt group: {_not_an_id(parts[i + 1], MG_UNNAMED)}"
    if parts[0] == "subscriptions" and len(parts) >= 2:
        return SUBSCRIPTION_UNNAMED
    return scope or "/"


def arm_scope_parts(
    scope: str,
    sub_names: Optional[dict] = None,
    mg_names: Optional[dict] = None,
) -> dict:
    """Split an ARM scope path into a structured ``{scope_type, scope_target}``.

    ``sub_names``/``mg_names`` are optional ``{id: display_name}`` lookups (see
    ``WebPIMActivator._ensure_scope_names``) -- when given, the returned
    ``scope_target`` is the human display name instead of a raw/truncated GUID.
    Without them (or on a cache miss) falls back to the same truncated-GUID
    behaviour ``arm_scope_label`` always used, so a lookup failure degrades to
    the old label rather than blanking the target.
    """
    s = (scope or "").strip("/")
    if not s:
        return {"scope_type": "Directory", "scope_target": "/", "scope_label": "/"}
    parts = s.split("/")
    if "resourceGroups" in parts:
        i = parts.index("resourceGroups")
        target = parts[i + 1] if i + 1 < len(parts) else scope
        return {"scope_type": "Resource Group", "scope_target": target,
                "scope_label": f"Resource group: {target}"}
    if "managementGroups" in parts:
        i = parts.index("managementGroups")
        mg_id = parts[i + 1] if i + 1 < len(parts) else scope
        target = _not_an_id((mg_names or {}).get(mg_id) or mg_id, MG_UNNAMED)
        return {"scope_type": "Management Group", "scope_target": target,
                "scope_label": f"Mgmt group: {target}"}
    if parts[0] == "subscriptions" and len(parts) >= 2:
        sub_id = parts[1]
        named = _not_an_id((sub_names or {}).get(sub_id) or "", "")
        if not named:   # the id is never shown: a fixed neutral label stands in until the name is read
            return {"scope_type": "Subscription", "scope_target": SUBSCRIPTION_UNNAMED,
                    "scope_label": SUBSCRIPTION_UNNAMED}
        return {"scope_type": "Subscription", "scope_target": named,
                "scope_label": f"Subscription {named}"}
    return {"scope_type": "", "scope_target": scope or "/", "scope_label": scope or "/"}


def _entra_scope_label(scope: str) -> str:
    return "Directory" if (scope or "/") == "/" else (scope or "/")


class WebPIMActivator(PIMActivator):  # type: ignore[valid-type, misc]
    """PIMActivator for the web app: read-only listing + selective activation.

    All HTTP/auth/retry/policy logic is inherited from the engine. Methods here
    only orchestrate the inherited primitives into the shapes the API serves.
    """

    # ARM enumeration outcome: None = OK, str = why ARM roles are unavailable
    # (set during list_eligible so the API can tell "no ARM roles" apart from
    # "ARM sign-in/permission missing" instead of silently showing nothing).
    arm_error: Optional[str] = None
    # Partial-enumeration warning. Historically set when one of N per-subscription
    # eligibility queries failed (timeout/network) while others succeeded. With the
    # single tenant-root query this is now mostly moot — a failure of the one call
    # sets ``arm_error`` instead — but the attribute is retained (defaulting None)
    # because the API still surfaces it as ``arm_note`` when present.
    arm_incomplete: Optional[str] = None

    # gap-070: mirrors ``arm_error`` but for the ACTIVE-roles path (``list_active()``)
    # rather than eligible enumeration. ``None`` = ARM active-role listing OK (or not
    # yet attempted); a non-empty string = why ARM active roles are unavailable this
    # call. Declared as a class-level default (same pattern as ``arm_error``/
    # ``arm_incomplete`` above -- this class has no ``__init__`` override) so the
    # attribute always exists even before ``list_active()`` ever runs; reset to
    # ``None`` at the top of every ``list_active()`` call so a stale value from a
    # prior call on a reused instance can never report a phantom degradation.
    active_arm_error: Optional[str] = None

    # -- tenant discovery ---------------------------------------------------
    async def discover_tenants(self) -> list[dict]:
        """Return the tenants this account can reach, via ARM ``GET /tenants``.

        Needs only an ARM-audience token (no Graph permission, no special RBAC).
        Each item is ``{"tenant_id": str, "tenant_name": str, "category": str}``.
        ``tenant_name`` is ``""`` when the directory has no display name (an id is
        never used as a name; the caller shows a neutral label). Reuses the inherited ``_arm_all`` paging/retry primitive so
        no HTTP logic is duplicated here.

        Known limitation: ARM ``/tenants`` lists tenants where the account has an
        ARM footprint (subscriptions / management groups); Entra-only guest
        tenants with no Azure resources can be omitted. The orchestration layer
        unions this with ``AZURE_TENANT_IDS`` and the home tenant to cover that.
        """
        items = await self._arm_all(
            f"{ARM_BASE}/tenants",
            params={"api-version": "2022-12-01"},
        )
        out: list[dict] = []
        for it in items:
            tid = (it.get("tenantId") or "").strip()
            if not tid:
                continue
            name = (it.get("displayName") or "").strip()
            out.append({
                "tenant_id": tid,
                "tenant_name": name,
                "category": it.get("tenantCategory", ""),
            })
        return out

    # -- scope name resolution ------------------------------------------------
    # Instance-cached {id: display_name} lookups so the Scope/Target UI column
    # shows "Contoso Azure Enterprise" instead of a truncated subscription GUID.
    # Best-effort: a fetch failure degrades to the pre-existing truncated-GUID
    # label rather than blocking role listing on a non-critical enrichment call.
    _sub_names: Optional[dict] = None
    _mg_names: Optional[dict] = None

    # Process-wide, per-tenant cache (the probe gate, key ``pim:scopes:<tenant>``; NOT on the
    # instance) -- api/pim.py's _act_for() builds a fresh WebPIMActivator per
    # request/tenant, so an instance-level-only cache never survives past one
    # call. Without this, every /eligible and /active poll re-issues the same
    # tenant-wide GET /subscriptions + GET .../managementGroups calls, and in a
    # tenant where the signed-in account lacks standing (non-PIM-activated)
    # Reader over management groups, that means a fresh 403 -- plus the
    # HttpTroubleshooter escalation + JSONL log write it triggers -- on every
    # single poll (one scope_missing entry per /active poll,
    # for GET .../managementGroups). A short
    # 900 s memo and 900/1800/3600 s negative cache stops the
    # repeat hammering of a call already known to be unauthorized for this
    # tenant, while still refreshing periodically in case scope is granted.
    _scope_names_cache_ttl_s = 900  # the gate's interval, also the first backoff step of an empty result

    async def _ensure_scope_names(self) -> None:
        """Resolve subscription / management-group display names, once per tenant per 15 min.

        Runs under ``GATE`` key ``pim:scopes:<tenant>``; both lookups empty counts as a failure (the
        negative cache is the gate's 900 s first backoff step, then 30 and 60 min). Enrichment only:
        never raises, never writes to the Activity Log. The shared run uses this activator's client.
        """
        async def _probe() -> tuple:
            return await self._lookup_scope_names()

        sub_names, mg_names = await GATE.call(
            f"pim:scopes:{self._tenant_id or ''}", _probe, fail_if=lambda r: not r[0] and not r[1])
        self._sub_names, self._mg_names = dict(sub_names), dict(mg_names)

    async def _lookup_scope_names(self) -> tuple:
        sub_names: dict = {}
        mg_names: dict = {}
        try:
            subs = await self._arm_all(
                f"{ARM_BASE}/subscriptions", params={"api-version": "2022-12-01"},
                expected_statuses=_SCOPE_NAMES_EXPECTED,
            )
            sub_names = {
                s["subscriptionId"]: s.get("displayName", s["subscriptionId"])
                for s in subs if s.get("subscriptionId")
            }
        except Exception as exc:  # noqa: BLE001 - enrichment only, never fatal
            _log_scope_names_failure("Subscription display-name resolution", exc)
        else:
            log_pim_recovered("Subscription display-name resolution")
        try:
            mgs = await self._arm_all(
                f"{ARM_BASE}/providers/Microsoft.Management/managementGroups",
                params={"api-version": "2023-04-01"},
                expected_statuses=_SCOPE_NAMES_EXPECTED,
            )
            mg_names = {
                mg["name"]: mg.get("properties", {}).get("displayName", mg["name"])
                for mg in mgs if mg.get("name")
            }
        except Exception as exc:  # noqa: BLE001 - enrichment only, never fatal
            _log_scope_names_failure("Management-group display-name resolution", exc)
        else:
            log_pim_recovered("Management-group display-name resolution")
        return sub_names, mg_names

    def _apply_scope_parts(self, roles: list[dict]) -> list[dict]:
        """Overwrite each ARM role's scope_label with the resolved structured form."""
        for r in roles:
            if r.get("plane") != "arm":
                continue
            parts = arm_scope_parts(r.get("scope", ""), self._sub_names, self._mg_names)
            r["scope_type"] = parts["scope_type"]
            r["scope_target"] = parts["scope_target"]
            r["scope_label"] = parts["scope_label"]
        return roles

    # -- eligible -----------------------------------------------------------
    async def list_eligible(
        self,
        *,
        defer_max_hours: bool = False,
        planes: tuple[str, ...] = ("entra", "arm"),
    ) -> list[dict]:
        """Enumerate eligible roles for the requested plane(s).

        ``planes`` controls which enumeration paths run:
        - ``("entra", "arm")`` (default) — both planes, current behaviour.
        - ``("entra",)`` — Entra only; ARM paths are completely skipped (fast).
        - ``("arm",)`` — ARM only; Entra paths are completely skipped.

        ``arm_error`` / ``arm_incomplete`` are reset to ``None`` at the start of
        every call; if ARM is not in ``planes`` they stay ``None`` (ARM was not
        checked — callers must not interpret that as "ARM available").

        PIM-01: when both planes are requested, Entra and ARM enumeration are
        independent network round-trips (different APIs, different tokens;
        ``_eligible_arm`` never raises -- it catches its own failures into
        ``self.arm_error``) and are run CONCURRENTLY instead of sequentially.
        This removes purely-serial overhead (the Entra bulk-policy call alone
        is ~13s per ``_entra_max_hours_map``'s docstring) that used to sit
        entirely on top of the ARM tenant-root enumeration time, contributing
        to the measured 317.8s worst case this enumeration path was built to
        cut down (see defer_max_hours and the disk cache
        ).

        FAIL-FAST preserved (adversarial-review fix, 2026-07-03): the ARM
        enumeration is started as a background task via ``asyncio.create_task``
        so it runs concurrently, but Entra is awaited DIRECTLY (not via
        ``asyncio.gather``) -- a fast Entra auth/scope error propagates
        immediately instead of the caller waiting out the full, much slower
        ARM round trip first only to have the ARM result discarded. An
        earlier version used ``asyncio.gather(..., return_exceptions=True)``
        for both, which defeated fail-fast: gather does not return until
        BOTH awaitables complete, so a quick Entra 403 was held back for
        however long the concurrent ARM call took (up to the same 317.8s
        this method exists to cut down).
        """
        self.arm_error = None
        self.arm_incomplete = None
        entra: list[dict] = []
        arm: list[dict] = []
        if "arm" in planes:
            # Runs concurrently with ARM/Entra enumeration below -- a subscription/
            # mgmt-group display-name lookup adds no serial latency on top of the
            # existing 317.8s-worst-case ARM path this method is built to avoid.
            names_task = asyncio.create_task(self._ensure_scope_names())
        else:
            names_task = None
        if set(planes) == {"entra", "arm"}:
            arm_task = asyncio.create_task(self._eligible_arm(defer_max_hours=defer_max_hours))
            try:
                entra = await self._eligible_entra()
            except BaseException:
                arm_task.cancel()
                raise
            arm = await arm_task
        else:
            if "entra" in planes:
                entra = await self._eligible_entra()
            if "arm" in planes:
                arm = await self._eligible_arm(defer_max_hours=defer_max_hours)
        if names_task is not None:
            await names_task
            self._apply_scope_parts(arm)
        return entra + arm

    async def _eligible_entra(self) -> list[dict]:
        try:
            eligible = await self._list_entra_eligible_roles()
        except httpx.HTTPStatusError as exc:
            if exc.response is not None and exc.response.status_code == 403:
                log_http_failure(exc, "Entra eligible-role enumeration (403, probing scope fallback)")
                # .default lacked the scope; probe explicit Graph scopes, then retry.
                if await self._probe_entra_scope_fallback():
                    eligible = await self._list_entra_eligible_roles()
                else:
                    raise
            else:
                log_http_failure(exc, "Entra eligible-role enumeration")
                raise
        discovered = [
            (
                ea["roleDefinitionId"],
                ea.get("roleDefinition", {}).get("displayName", ea["roleDefinitionId"]),
                ea.get("directoryScopeId", "/"),
                ea.get("endDateTime"),
            )
            for ea in eligible
            if ea["roleDefinitionId"] not in self._skip_roles
            and ea.get("roleDefinition", {}).get("displayName", ea["roleDefinitionId"])
            not in self._skip_roles
        ]
        # ONE bulk policy call mapped locally. Per-role parallel lookups were both
        # slower (~88s) and unstable (concurrent policy GETs triggered throttling /
        # 500s); the single bulk call is stable (~13s) and avoids that.
        bulk = await self._entra_max_hours_map()
        max_map = {rec: bulk.get(rec[0], 8.0) for rec in discovered}
        return [
            {
                "plane": "entra",
                "role_definition_id": rid,
                "display_name": rname,
                "scope": scope,
                "scope_label": _entra_scope_label(scope),
                "max_duration_hours": round(float(max_map.get(rec, 8.0)), 2),
                "eligibility_end": end_dt,
            }
            for rec in discovered
            for (rid, rname, scope, end_dt) in (rec,)
        ]

    async def _entra_max_hours_map(self) -> dict:
        """ONE Graph call → {roleDefinitionId: max activation hours} for all
        directory-role PIM policies. Stable alternative to N per-role lookups."""
        out: dict = {}
        try:
            assignments = await self._graph_all(
                "/policies/roleManagementPolicyAssignments",
                params={
                    "$filter": "scopeId eq '/' and scopeType eq 'DirectoryRole'",
                    "$expand": "policy($expand=rules)",
                },
            )
        except Exception as exc:  # noqa: BLE001 - fall back to default cap
            log_pim_failure("Bulk Entra directory-role policy fetch (falling back to default cap)", exc)
            if isinstance(exc, httpx.HTTPStatusError):
                log_http_failure(exc, "Entra bulk directory-role policy fetch")
            return out
        log_pim_recovered("Bulk Entra directory-role policy fetch (falling back to default cap)")
        for a in assignments:
            rid = a.get("roleDefinitionId")
            if not rid:
                continue
            for rule in a.get("policy", {}).get("rules", []):
                if (
                    rule.get("@odata.type")
                    == "#microsoft.graph.unifiedRoleManagementPolicyExpirationRule"
                    and rule.get("id") == "Expiration_EndUser_Assignment"
                ):
                    out[rid] = iso_to_hours(rule.get("maximumDuration", "PT8H"))
                    break
        return out

    async def _eligible_arm(self, *, defer_max_hours: bool = False) -> list[dict]:
        """Enumerate eligible ARM roles via a SINGLE tenant-root ``asTarget()`` query.

        Queries the root scope ``"/"`` once — ``GET {ARM_BASE}//providers/
        Microsoft.Authorization/roleEligibilityScheduleInstances?$filter=asTarget()``
        (note the double slash: root scope ``"/"`` → ``.com//providers/...``). This
        returns ALL eligible role instances across every subscription, management
        group, and resource group for the caller, regardless of which subscriptions
        ``GET /subscriptions`` would list. The old per-subscription fan-out missed
        eligible-but-not-active subscriptions entirely (``/subscriptions`` only lists
        subs the principal can ACTIVELY access), so PIM-eligible roles in those subs
        were invisible. This is what the Azure Portal / ``Get-AzRoleEligibility-
        ScheduleInstance -Scope "/"`` do.

        When ``defer_max_hours=True``, the per-role policy GET (``_arm_max_hours``)
        is skipped entirely; each returned role carries ``max_duration_hours=None``
        and ``max_deferred=True``.  The activation path must resolve the true max
        from the engine before capping when it sees these markers.

        When ``defer_max_hours=False`` (default), existing behaviour is preserved:
        ``_arm_max_hours`` runs per unique role via ``_parallel_map``.
        """
        # Confirm an ARM-audience token first so an auth gap is reported, not hidden.
        try:
            await self._token_provider.get_token(self.ARM_SCOPE)
            log_pim_recovered("ARM token acquisition")
        except AuthError as exc:
            cause = " ".join(redact_text(f"{type(exc).__name__}: {exc}").split())[:160]
            log_pim_failure("ARM token acquisition", cause)
            self.arm_error = ("ARM (Azure Resource Manager) sign-in unavailable — "
                              "re-authenticate to include Azure resource roles."
                              f" (cause: {cause})")
            return []

        # Single root-scope query. Root scope "/" → empty scope segment → the path
        # is "<ARM_BASE>//providers/...". With one call there is no per-subscription
        # partial-failure to track: any failure means the ARM list is unavailable
        # (arm_error), not "incomplete". Degrade gracefully — never crash.
        try:
            instances = await self._arm_all(
                f"{ARM_BASE}//providers/"
                "Microsoft.Authorization/roleEligibilityScheduleInstances",
                params={"api-version": ARM_VER, "$filter": "asTarget()"},
            )
        except httpx.HTTPStatusError as exc:
            log_http_failure(exc, "ARM eligible-role enumeration")
            code = exc.response.status_code if exc.response is not None else "?"
            body_snippet = ""
            if exc.response is not None:
                try:
                    body_snippet = exc.response.text[:200]
                except Exception:  # noqa: BLE001
                    pass
            msg = (
                f"HTTP {code}"
                + (f" — {body_snippet}" if body_snippet else "")
                + "; Azure resource roles are unavailable."
            )
            log_pim_failure("ARM eligible-role enumeration", msg, level=logging.ERROR)
            self.arm_error = f"ARM eligible-role enumeration failed: {msg}"
            return []
        except Exception as exc:  # noqa: BLE001 - report, don't hide
            log_pim_failure("ARM eligible-role enumeration", exc, level=logging.ERROR)
            self.arm_error = f"ARM enumeration failed: {visible_exception(exc)}"
            return []
        log_pim_recovered("ARM eligible-role enumeration")

        # Each instance carries its OWN scope under properties.scope; the first tuple
        # element is only a fallback (use .get to mirror dedup's defensive style).
        collected: list = [
            (ea.get("properties", {}).get("scope", ""), ea) for ea in instances
        ]
        # Dedup is retained though the root query largely eliminates the MG-inherited
        # per-child-sub duplication the per-sub approach caused; it harmlessly
        # collapses any genuine (role GUID, scope) duplicates.
        unique = _engine._dedup_arm_eligible_roles(collected, self._skip_roles)

        if defer_max_hours:
            # Skip per-role policy GETs; the activation path will fetch the real max
            # lazily when it sees max_deferred=True on the chosen role.
            return [
                {
                    "plane": "arm",
                    "role_definition_id": rid,
                    "display_name": rname,
                    "scope": scope,
                    "scope_label": arm_scope_label(scope),
                    "max_duration_hours": None,
                    "max_deferred": True,
                    "eligibility_end": end_dt,
                }
                for rec in unique
                for (rid, rname, scope, end_dt) in (rec,)
            ]

        max_map = await _engine._parallel_map(
            unique, lambda rec: self._arm_max_hours(rec[2], rec[0]), default=8.0
        )
        return [
            {
                "plane": "arm",
                "role_definition_id": rid,
                "display_name": rname,
                "scope": scope,
                "scope_label": arm_scope_label(scope),
                "max_duration_hours": round(float(max_map.get(rec, 8.0)), 2),
                "eligibility_end": end_dt,
            }
            for rec in unique
            for (rid, rname, scope, end_dt) in (rec,)
        ]

    # -- active -------------------------------------------------------------
    async def _list_active_arm_jit_roles(self):  # type: ignore[override]
        """Override the parent per-subscription loop with a single root-scope query.

        Uses the same ``//{ARM_BASE}//providers/…roleAssignmentScheduleInstances``
        root-scope pattern as ``_eligible_arm`` — returns ALL active JIT ARM roles
        in one call, including roles on subscriptions that are only accessible via
        PIM elevation (which ``GET /subscriptions`` would not list yet). Returns
        ``[(scope, instance), …]`` tuples matching the parent's return type so
        ``cancel_arm_roles()`` / ``list_active()`` work unchanged.
        """
        try:
            instances = await self._arm_all(
                f"{ARM_BASE}//providers/"
                "Microsoft.Authorization/roleAssignmentScheduleInstances",
                params={"api-version": ARM_VER, "$filter": "asTarget()"},
            )
        except Exception as exc:  # noqa: BLE001 - non-fatal; caller will show empty
            log_pim_failure("ARM active-role listing at tenant root", exc)
            if isinstance(exc, httpx.HTTPStatusError):
                log_http_failure(exc, "ARM active-role listing (tenant root)")
            # Held for list_active() (gap-070): the note reaches /active and the gate counts a
            # failure. Still returns [] (cancel_arm_roles() relies on it).
            self.active_arm_error = _arm_signin_note(exc)
            return []
        log_pim_recovered("ARM active-role listing at tenant root")
        collected = [
            (inst.get("properties", {}).get("scope", ""), inst) for inst in instances
        ]
        return _engine._dedup_arm_active_roles(collected)

    async def list_active(self) -> list[dict]:
        out: list[dict] = []
        entra_exc: Optional[BaseException] = None
        arm_exc: Optional[BaseException] = None
        # gap-070: reset every call -- this method is called repeatedly per process
        # and a stale value from a prior call would report a phantom degradation.
        self.active_arm_error = None
        try:
            for inst in await self._list_active_entra_jit_roles():
                rid = inst.get("roleDefinitionId", "")
                scope = inst.get("directoryScopeId", "/")
                out.append({
                    "plane": "entra",
                    "role_definition_id": rid,
                    "display_name": inst.get("roleDefinition", {}).get("displayName", rid),
                    "scope": scope,
                    "scope_label": _entra_scope_label(scope),
                    "end_date_time": inst.get("endDateTime"),
                })
        except Exception as exc:  # noqa: BLE001 - held, not swallowed; see below
            entra_exc = exc
            log_pim_failure("Entra active-role listing", exc)
            if isinstance(exc, httpx.HTTPStatusError):
                log_http_failure(exc, "Entra active-role listing")
        else:
            log_pim_recovered("Entra active-role listing")
        try:
            for _sub_id, inst in await self._list_active_arm_jit_roles():
                props = inst.get("properties", {})
                rid = props.get("roleDefinitionId", "")
                scope = props.get("scope", "")
                out.append({
                    "plane": "arm",
                    "role_definition_id": rid,
                    "display_name": props.get("expandedProperties", {})
                    .get("roleDefinition", {})
                    .get("displayName", rid),
                    "scope": scope,
                    "scope_label": arm_scope_label(scope),
                    "end_date_time": props.get("endDateTime"),
                    "linked_eligibility_id": props.get("linkedRoleEligibilityScheduleId", ""),
                })
        except Exception as exc:  # noqa: BLE001 - held, not swallowed; see below
            arm_exc = exc
            log_pim_failure("ARM active-role listing", exc)
            # gap-070: model the wording on the shipped `_eligible_arm` string so the
            # two planes speak with one voice. Include the HTTP status code when the
            # failure is an HTTP status error, else the exception type name -- never a
            # raw response body (fix-083-class regression).
            if isinstance(exc, httpx.HTTPStatusError):
                log_http_failure(exc, "ARM active-role listing")
            self.active_arm_error = _arm_signin_note(exc)
        else:
            log_pim_recovered("ARM active-role listing")
        # A single plane failing while the other succeeds is a real partial result --
        # log-and-continue is correct there (preserves the entra-ok/arm-down and
        # vice-versa case). But when BOTH planes fail, `out` is silently `[]` with
        # zero signal to the caller: api/pim.py's `_list_active_all_tenants._per_tenant`
        # wraps this call in its own try/except specifically to turn a failure into a
        # `tenant_notes` entry -- but that except never fires because this method
        # swallowed everything internally. Re-raise in that case so the existing
        # skip-with-note mechanism actually gets to run.
        if entra_exc is not None and arm_exc is not None:
            raise entra_exc
        await self._ensure_scope_names()
        self._apply_scope_parts(out)
        return out

    # -- activate / deactivate one -----------------------------------------
    async def activate_one(
        self, plane: str, role_definition_id: str, scope: str, hours: float
    ) -> dict:
        if plane == "entra":
            return await self._activate_entra_one(role_definition_id, scope, hours)
        if plane == "arm":
            return await self._activate_arm_one(role_definition_id, scope, hours)
        return {"status": "error", "message": f"unknown plane: {plane}"}

    async def _activate_entra_one(self, rid: str, scope: str, hours: float) -> dict:
        if self.dry_run:
            return {"status": "dry-run", "hours": hours,
                    "request": {"plane": "entra", "role_definition_id": rid,
                                "scope": scope, "duration": hours_to_iso(hours)}}
        body = {
            "action": "selfActivate",
            "principalId": self.me["id"],
            "roleDefinitionId": rid,
            "directoryScopeId": scope,
            "justification": self.justification,
            "scheduleInfo": {
                "startDateTime": _engine._utcnow(),
                "expiration": {"type": "AfterDuration", "duration": hours_to_iso(hours)},
            },
        }
        try:
            resp = await self._send_with_retry(
                "post",
                f"{GRAPH_BASE}/roleManagement/directory/roleAssignmentScheduleRequests",
                headers=await self._g_headers(),
                json=body,
            )
        except Exception as exc:  # noqa: BLE001
            if isinstance(exc, httpx.HTTPStatusError):
                log_http_failure(exc, "Entra activation POST")
            return {"status": "error", "message": _engine._safe_exc_str(exc)}
        return {"status": _engine._parse_status(resp), "hours": hours,
                "error_code": _engine._extract_api_error_code(resp)}

    async def _activate_arm_one(self, rid: str, scope: str, hours: float) -> dict:
        if self.dry_run:
            return {"status": "dry-run", "hours": hours,
                    "request": {"plane": "arm", "role_definition_id": rid,
                                "scope": scope, "duration": hours_to_iso(hours)}}
        req_name = str(_uuid.uuid4())
        body = {
            "properties": {
                "requestType": "SelfActivate",
                "principalId": self.me["id"],
                "roleDefinitionId": rid,
                "scope": scope,
                "justification": self.justification,
                "scheduleInfo": {
                    "startDateTime": _engine._utcnow(),
                    "expiration": {"type": "AfterDuration", "duration": hours_to_iso(hours)},
                },
            }
        }
        try:
            resp = await self._send_with_retry(
                "put",
                f"{ARM_BASE}/{scope.lstrip('/')}/providers/"
                f"Microsoft.Authorization/roleAssignmentScheduleRequests/{req_name}",
                headers=await self._a_headers(),
                json=body,
                params={"api-version": ARM_VER},
            )
        except Exception as exc:  # noqa: BLE001
            if isinstance(exc, httpx.HTTPStatusError):
                log_http_failure(exc, "ARM activation PUT")
            return {"status": "error", "message": _engine._safe_exc_str(exc)}
        return {"status": _engine._parse_status(resp), "hours": hours,
                "error_code": _engine._extract_api_error_code(resp)}

    async def deactivate_one(
        self, plane: str, role_definition_id: str, scope: str,
        linked_eligibility_id: str = "",
    ) -> dict:
        if plane == "entra":
            if self.dry_run:
                return {"status": "dry-run (would deactivate)"}
            body = {
                "action": "selfDeactivate",
                "principalId": self.me["id"],
                "roleDefinitionId": role_definition_id,
                "directoryScopeId": scope,
                "justification": self.justification,
            }
            try:
                resp = await self._send_with_retry(
                    "post",
                    f"{GRAPH_BASE}/roleManagement/directory/roleAssignmentScheduleRequests",
                    headers=await self._g_headers(),
                    json=body,
                )
            except Exception as exc:  # noqa: BLE001
                if isinstance(exc, httpx.HTTPStatusError):
                    log_http_failure(exc, "Entra deactivation POST")
                return {"status": "error", "message": _engine._safe_exc_str(exc)}
            return {"status": _engine._parse_cancel_status(resp)}
        if plane == "arm":
            if self.dry_run:
                return {"status": "dry-run (would deactivate)"}
            req_name = str(_uuid.uuid4())
            props: dict = {
                "requestType": "SelfDeactivate",
                "principalId": self.me["id"],
                "roleDefinitionId": role_definition_id,
                "scope": scope,
                "justification": self.justification,
            }
            if linked_eligibility_id:
                props["linkedRoleEligibilityScheduleId"] = linked_eligibility_id
            try:
                resp = await self._send_with_retry(
                    "put",
                    f"{ARM_BASE}/{scope.lstrip('/')}/providers/"
                    f"Microsoft.Authorization/roleAssignmentScheduleRequests/{req_name}",
                    headers=await self._a_headers(),
                    json={"properties": props},
                    params={"api-version": ARM_VER},
                )
            except Exception as exc:  # noqa: BLE001
                if isinstance(exc, httpx.HTTPStatusError):
                    log_http_failure(exc, "ARM deactivation PUT")
                return {"status": "error", "message": _engine._safe_exc_str(exc)}
            return {"status": _engine._parse_cancel_status(resp)}
        return {"status": "error", "message": f"unknown plane: {plane}"}
