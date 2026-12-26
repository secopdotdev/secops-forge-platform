"""N-tenant / workspace resolution core (spec 2026-10-14 sections B Option 1, C slice 1a).

Pure: no network, no MSAL, no httpx, and it reads ``os.environ`` ONLY to look up a tenant friendly name
(``tenant_label``, when no name is passed) -- every other function
takes an explicit ``env`` mapping (``AddonContext.env`` in production). It holds:

* the model -- ``TenantRef``, ``AccessPath``, ``WorkspaceRef``, ``TenantResult``;
* strict parsers for ``SENTINEL_WORKSPACES`` and ``TENANT_ACCESS`` and the legacy
  ``SENTINEL_WORKSPACE_ID`` binding (``resolve_workspaces``);
* ``describe(...)``: the ONE place a failure becomes a single line
  ``what failed: cause. Fix: action`` (<= 200 chars, host-only URLs, no secrets).

No line built here ever shows a tenant, workspace, subscription or client id (or any prefix of one): a tenant
is shown by its friendly name (``tenant_name``, else the configured ``AZURE_TENANT_ID_MATCHER_<n>_NAME``), and an
unnamed one as ``one tenant``.

Config keys (all additive, ``AZURE_TENANT_IDS`` stays the tenant list):

    SENTINEL_WORKSPACES  ``;``-separated ``tenant=workspaceGuid[,subscriptionId,resourceGroup,name]``
                         (a tenant may repeat; a workspace belongs to exactly one tenant)
    TENANT_ACCESS        ``;``-separated ``tenant=direct`` | ``tenant=lighthouse@<managingTenant>``
                         (default ``direct``)
    SENTINEL_WORKSPACE_ID  legacy single workspace, bound to DEFENDER_TENANT_ID, else
                         AZURE_TENANT_ID, else the sole known tenant

Azure Lighthouse authorization is held by signed-in users (PIM), not by app-only client
credentials. The model keeps the path (``method='lighthouse'``, ``token_tenant`` = managing
tenant, ``via``) so a delegated transport can be added later, but an app-only run is refused
with ``LighthouseAppOnlyError`` before any token is attempted.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Generic, Literal, Mapping, Optional, TypeVar
from urllib.parse import urlsplit

T = TypeVar("T")

MAX_LINE = 200

_WORKSPACES_KEY = "SENTINEL_WORKSPACES"
_ACCESS_KEY = "TENANT_ACCESS"
_LEGACY_KEY = "SENTINEL_WORKSPACE_ID"
_DEFAULT_TENANT_KEYS = ("DEFENDER_TENANT_ID", "AZURE_TENANT_ID")
_WS_FIX = "use tenant=workspaceGuid."
_WS_FIX_FULL = "use tenant=workspaceGuid[,subscriptionId,resourceGroup,name]."
_ACCESS_FIX = "use tenant=direct or tenant=lighthouse@<managingTenant>."

_GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$")
_DISCOVERY_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
# SPN discovery and the verify CLI take a tenant as a GUID or its initial <name>.onmicrosoft.com only (a custom
# domain, a bare word or any other dotted string is refused: a dotted secret has the same shape as a domain).
_DISCOVERY_DOMAIN = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\.onmicrosoft\.com", re.IGNORECASE)
_ARM_NAME_RE = re.compile(r"^[\w.()-]{1,90}$")


# ── names (an id is never shown) ─────────────────────────────────────────────


def tenant_label(tenant_id: Optional[str], tenant_name: Optional[str] = None) -> Optional[str]:
    """The friendly name to show for a tenant, or ``None``: the given ``tenant_name`` when it is a real name, else the
    configured name for ``tenant_id``. A name equal to the id (or GUID-shaped) counts as no name."""
    from shared.config import tenant_display_name

    tid = (tenant_id or "").strip()
    if tenant_name and str(tenant_name).strip():
        given = tenant_display_name(tid or "-", {(tid or "-").lower(): str(tenant_name)})
        if given:
            return given
    return tenant_display_name(tid) if tid else None


def _phrase(tenant_id: Optional[str], tenant_name: Optional[str] = None) -> str:
    """``tenant <name>`` when the tenant is named, else ``one tenant``. Never the id."""
    name = tenant_label(tenant_id, tenant_name)
    return f"tenant {name}" if name else "one tenant"


# ── errors ───────────────────────────────────────────────────────────────────


class TenancyError(RuntimeError):
    """Base: ``str(exc)`` is already the operator-facing one-line message."""


class TenancyConfigError(TenancyError):
    """A tenancy env key is malformed or ambiguous."""


class LighthouseAppOnlyError(TenancyError):
    """An app-only (client credentials) run asked for a Lighthouse access path."""

    def __init__(self, tenant_id: str, tenant_name: Optional[str] = None) -> None:
        self.tenant_id = tenant_id
        super().__init__(
            f"{_phrase(tenant_id, tenant_name)} is reachable only via Azure Lighthouse (signed-in user). "
            "Fix: use direct access for app-only runs, or run from a signed-in PIM session."
        )


class LighthouseNotSupportedError(TenancyError):
    """A signed-in run asked for a Lighthouse path; the delegated transport is a later slice."""

    def __init__(self, tenant_id: str, tenant_name: Optional[str] = None) -> None:
        self.tenant_id = tenant_id
        super().__init__(
            f"{_phrase(tenant_id, tenant_name)} is reachable via Azure Lighthouse, which this build cannot use yet. "
            "Fix: use direct access for this tenant until the delegated transport ships."
        )


class SpnNotInTenantError(TenancyError):
    """Discovery recorded this app as absent from the tenant: AADSTS700016 or AADSTS700011
    (``spn_discovery.PERMANENT_NEGATIVE_CODES``). Raised before any app or token exists.

    One line of at most ``MAX_LINE`` chars. The tenant is shown by its friendly name (never its id; ``one tenant``
    when unnamed); a name longer than 60 chars is cut to 60 plus ``...``, and further only when the optional
    `` (+N more)`` suffix needs the room. The Fix clause is never cut and promises no retry: a recorded absence
    persists until the state file is reset."""

    _HEAD = "tenant "
    _TAIL = (": app not in this tenant (recorded at discovery). "
             "Fix: an admin installs it; the absence lasts until the SPN state file is reset.")
    _TOKEN_MAX = 60

    def __init__(self, tenant_id: str, more: int = 0, tenant_name: Optional[str] = None) -> None:
        self.tenant_id = tenant_id
        suffix = f" (+{more} more)" if more > 0 else ""
        name = tenant_label(tenant_id, tenant_name)
        head = self._HEAD if name else "one "
        room = MAX_LINE - len(head) - len(self._TAIL) - len(suffix)
        token = name or "tenant"
        if len(token) > min(self._TOKEN_MAX, room):
            token = token[: min(self._TOKEN_MAX, room - 3)] + "..."
        super().__init__(f"{head}{token}{self._TAIL}{suffix}")


# ── model ────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class TenantRef:
    id: str
    name: Optional[str] = None


@dataclass(frozen=True)
class AccessPath:
    """How to reach ``resource_tenant``: ``direct`` (token authority == the tenant) or
    ``lighthouse`` (token authority == the managing tenant, ``via`` names it)."""

    resource_tenant: str
    method: Literal["direct", "lighthouse"]
    token_tenant: str
    via: Optional[str] = None


@dataclass(frozen=True)
class WorkspaceRef:
    workspace_id: str
    tenant_id: str
    access: AccessPath
    resource_id: Optional[str] = None
    subscription_id: Optional[str] = None
    resource_group: Optional[str] = None
    name: Optional[str] = None
    transport: Literal["data_plane", "arm"] = "data_plane"  # unused in slice 1a
    source: Literal["explicit", "legacy", "discovered"] = "explicit"


@dataclass(frozen=True)
class TenantResult(Generic[T]):
    """One tenant's (or one workspace's) outcome; a failure here never affects another's."""

    tenant_id: str
    ok: bool
    value: Optional[T] = None
    error: Optional[str] = None
    path: Optional[AccessPath] = None
    workspace_id: Optional[str] = None
    error_class: Optional[str] = None


# ── small helpers ────────────────────────────────────────────────────────────


def _direct(tenant_id: str) -> AccessPath:
    return AccessPath(tenant_id, "direct", tenant_id, None)


def _valid_tenant(value: str) -> bool:
    return bool(_GUID_RE.match(value) or _DOMAIN_RE.match(value))


def is_discovery_tenant(value: str) -> bool:
    """True for a tenant GUID or ``<name>.onmicrosoft.com``: the ONE tenant-id check for SPN discovery
    (automatic path and the spn-tenant-verify CLI)."""
    return bool(_DISCOVERY_GUID.fullmatch(value) or _DISCOVERY_DOMAIN.fullmatch(value))


def _entries(text: Optional[str]) -> list[tuple[int, str]]:
    """``(1-based position, stripped entry)`` for every non-blank ``;`` segment."""
    if not text or not text.strip():
        return []
    return [(i, s.strip()) for i, s in enumerate(text.split(";"), 1) if s.strip()]


def _short(value: str, n: int = 40) -> str:
    return value if len(value) <= n else value[: n - 1] + "…"


# ── tenant list + access ─────────────────────────────────────────────────────


def default_tenant_id(env: Mapping[str, str]) -> str:
    """DEFENDER_TENANT_ID, else AZURE_TENANT_ID, else ``""``."""
    for key in _DEFAULT_TENANT_KEYS:
        v = (env.get(key) or "").strip()
        if v:
            return v
    return ""


def tenant_ids(env: Mapping[str, str]) -> list[str]:
    """The EXPLICIT tenant list: ``AZURE_TENANT_IDS`` then the default tenant keys, deduped
    case-insensitively, order kept. Never a PIM/ARM discovery union."""
    out: list[str] = []
    seen: set[str] = set()
    raw = [t for t in re.split(r"[,;\s]+", env.get("AZURE_TENANT_IDS") or "") if t]
    raw += [(env.get(k) or "").strip() for k in _DEFAULT_TENANT_KEYS]
    for t in raw:
        if t and t.lower() not in seen:
            seen.add(t.lower())
            out.append(t)
    return out


def parse_tenant_access(text: Optional[str]) -> dict[str, AccessPath]:
    """``TENANT_ACCESS`` -> ``{tenant_id.lower(): AccessPath}``. Strict."""
    out: dict[str, AccessPath] = {}
    for idx, entry in _entries(text):
        def bad(msg: str, fix: str = _ACCESS_FIX) -> TenancyConfigError:
            return TenancyConfigError(f"{_ACCESS_KEY}: entry {idx} {msg}. Fix: {fix}")

        if "=" not in entry:
            raise bad("has no '='")
        tenant, _, method = (p.strip() for p in entry.partition("="))
        if not tenant:
            raise bad("has no tenant id")
        if not _valid_tenant(tenant):
            raise bad("has a tenant id that is not a GUID or domain")
        if tenant.lower() in out:
            raise bad("repeats a tenant", "list each tenant once.")
        if method == "direct":
            out[tenant.lower()] = _direct(tenant)
        elif method == "lighthouse" or method.startswith("lighthouse@"):
            _, _, manager = method.partition("@")
            manager = manager.strip()
            if not manager:
                raise bad("lighthouse has no managing tenant")
            if not _valid_tenant(manager):
                raise bad("has a managing tenant that is not a GUID or domain")
            if manager.lower() == tenant.lower():
                raise bad("names the tenant as its own manager", "use tenant=direct.")
            out[tenant.lower()] = AccessPath(tenant, "lighthouse", manager, manager)
        else:
            raise bad("has an unknown access type")      # the text may hold a managing tenant id: never echoed
    return out


def access_path(env: Mapping[str, str], tenant_id: str) -> AccessPath:
    """The configured path to ``tenant_id`` (``direct`` unless ``TENANT_ACCESS`` says otherwise)."""
    return parse_tenant_access(env.get(_ACCESS_KEY)).get(tenant_id.lower()) or _direct(tenant_id)


# ── workspaces ───────────────────────────────────────────────────────────────


def _make_ref(
    tenant: str, ws_id: str, access: AccessPath, *, sub: Optional[str] = None,
    rg: Optional[str] = None, name: Optional[str] = None, source: str = "explicit",
) -> WorkspaceRef:
    resource_id = None
    if sub and rg and name:
        resource_id = (
            f"/subscriptions/{sub}/resourceGroups/{rg}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{name}"
        )
    return WorkspaceRef(
        workspace_id=ws_id, tenant_id=tenant, access=access, resource_id=resource_id,
        subscription_id=sub, resource_group=rg, name=name,
        transport="arm" if access.method == "lighthouse" else "data_plane",
        source=source,  # type: ignore[arg-type]
    )


def parse_sentinel_workspaces(
    text: Optional[str], access_for: Optional[Callable[[str], AccessPath]] = None
) -> list[WorkspaceRef]:
    """``SENTINEL_WORKSPACES`` -> ``WorkspaceRef`` list in written order. Strict; an exact
    duplicate (same tenant + workspace) is dropped, a workspace under two tenants is an error."""
    out: list[WorkspaceRef] = []
    owner: dict[str, str] = {}  # workspace id (lower) -> tenant (lower)
    for idx, entry in _entries(text):
        def bad(msg: str, fix: str = _WS_FIX) -> TenancyConfigError:
            return TenancyConfigError(f"{_WORKSPACES_KEY}: entry {idx} {msg}. Fix: {fix}")

        if "=" not in entry:
            raise bad("has no '='")
        tenant, _, rest = (p.strip() for p in entry.partition("="))
        if not tenant:
            raise bad("has no tenant id")
        fields = [f.strip() for f in rest.split(",")]
        ws_id = fields[0]
        if not ws_id:
            raise bad("has no workspace id")
        if not _valid_tenant(tenant):
            raise bad("has a tenant id that is not a GUID or domain")
        if not _GUID_RE.match(ws_id):
            raise bad("has a workspace id that is not a GUID")
        if len(fields) > 4:
            raise bad("has too many fields", _WS_FIX_FULL)
        sub, rg, name = (fields[1:] + ["", "", ""])[:3]
        if sub and not _GUID_RE.match(sub):
            raise bad("has a subscription id that is not a GUID", _WS_FIX_FULL)
        if rg and not _ARM_NAME_RE.match(rg):
            raise bad(f"resource group {_short(rg)!r} is invalid", _WS_FIX_FULL)
        if name and not _ARM_NAME_RE.match(name):
            raise bad(f"workspace name {_short(name)!r} is invalid", _WS_FIX_FULL)
        prior = owner.get(ws_id.lower())
        if prior is not None:
            if prior == tenant.lower():
                continue  # exact duplicate
            raise bad(
                "lists a workspace for a second tenant",
                "a workspace belongs to one tenant; correct the tenant or the id.",
            )
        owner[ws_id.lower()] = tenant.lower()
        access = access_for(tenant) if access_for else _direct(tenant)
        out.append(_make_ref(tenant, ws_id, access, sub=sub or None, rg=rg or None, name=name or None))
    return out


def resolve_workspaces(env: Mapping[str, str], tenant_id: Optional[str] = None) -> list[WorkspaceRef]:
    """Every configured workspace (explicit entries, then the legacy single id when it is not
    already listed), optionally only those of ``tenant_id``. Raises ``TenancyConfigError``
    for a malformed key or a legacy id that cannot be bound to exactly one tenant."""
    access = parse_tenant_access(env.get(_ACCESS_KEY))

    def access_for(t: str) -> AccessPath:
        return access.get(t.lower()) or _direct(t)

    refs = parse_sentinel_workspaces(env.get(_WORKSPACES_KEY), access_for)
    legacy = (env.get(_LEGACY_KEY) or "").strip()
    if legacy and not any(r.workspace_id.lower() == legacy.lower() for r in refs):
        known = tenant_ids(env)
        bound = default_tenant_id(env) or (known[0] if len(known) == 1 else "")
        if not bound:
            if known:
                raise TenancyConfigError(
                    f"{_LEGACY_KEY}: cannot tell which of {len(known)} tenants owns the workspace. "
                    "Fix: set SENTINEL_WORKSPACES=tenant=workspaceGuid, "
                    "or set DEFENDER_TENANT_ID."
                )
            raise TenancyConfigError(
                f"{_LEGACY_KEY}: no tenant to bind the workspace to. "
                "Fix: set DEFENDER_TENANT_ID or AZURE_TENANT_ID, or use SENTINEL_WORKSPACES."
            )
        refs.append(_make_ref(bound, legacy, access_for(bound), source="legacy"))
    if tenant_id is not None:
        refs = [r for r in refs if r.tenant_id.lower() == tenant_id.lower()]
    return refs


# ── describe ─────────────────────────────────────────────────────────────────

_URL_RE = re.compile(r"https?://([^/\s?#\"'<>]+)[^\s\"'<>]*")
_BEARER_RE = re.compile(r"\bBearer\s+[\w.~+/=-]+", re.I)
_SECRETISH_RE = re.compile(
    r"\b(\w*(?:secret|password|passwd|pwd|token|assertion|api[_-]?key|sig))\s*[=:]\s*[^\s&,;]+", re.I
)


def _host(url: Any) -> str:
    try:
        return urlsplit(str(url)).hostname or "" if url else ""
    except ValueError:
        return ""


def _scrub(text: Any) -> str:
    """One line, URLs reduced to their host, bearer tokens and secret-looking pairs masked."""
    s = _URL_RE.sub(lambda m: m.group(1), str(text))
    s = _BEARER_RE.sub("Bearer ***", s)
    s = _SECRETISH_RE.sub(lambda m: f"{m.group(1)}=***", s)
    return " ".join(s.split())


def _clip(text: str, n: int) -> str:
    """At most ``n`` chars, cut at a word boundary with ``…`` when it must be shortened."""
    if len(text) <= n:
        return text
    cut = text[: n - 1]
    if text[n - 1] != " " and " " in cut:
        cut = cut[: cut.rfind(" ")]
    return cut.rstrip(" ,;:.-") + "…"


def _assemble(what: str, cause: str, fix: str) -> str:
    what = " ".join(what.split())
    cause, fix = cause.strip().rstrip(". "), fix.strip().rstrip(". ")
    tail = ". Fix: "
    # The label gives way first: it is a name, while the cause and the Fix are whole clauses and are cut last.
    over = len(what) + len(" failed: ") + len(cause) + len(tail) + len(fix) - MAX_LINE
    what = _clip(what, min(80, max(24, len(what) - max(over, 0)))) if over > 0 or len(what) > 80 else what
    head = f"{what} failed: "
    fixed = len(head) + len(tail)
    if fixed + len(cause) + len(fix) > MAX_LINE:
        if MAX_LINE - fixed - len(fix) < 40:
            fix = _clip(fix, max(40, MAX_LINE - fixed - 40))
        cause = _clip(cause, MAX_LINE - fixed - len(fix))
    if cause.endswith("…"):  # a clipped cause already ends in punctuation: no period before Fix
        tail = " Fix: "
    return (head + cause + tail + fix)[:MAX_LINE]


_GENERIC_FIX = "see the Activity Log for detail, then retry"

_WORKSPACE_HOSTS = ("api.loganalytics.io", "management.azure.com")
_WORKSPACE_DENIED = (   # observed: the service refused; the role is the fix to try, not a claimed cause
    "access refused",
    "assign Log Analytics Reader or Log Analytics Data Reader on the workspace",
)
_HOST_DENIED = {
    **{h: _WORKSPACE_DENIED for h in _WORKSPACE_HOSTS},
    "graph.microsoft.com": (
        "the app registration lacks a required Graph API permission",
        "grant admin consent for the permission this call needs",
    ),
    "api.security.microsoft.com": (
        "the app registration lacks a Defender API permission",
        "grant the Defender API permission and admin consent",
    ),
}
_NEUTRAL_DENIED = ("access denied", "grant the app registration the required role/permission")


def denied_cause_fix(host: str) -> tuple[str, str]:
    """``(cause, fix)`` for a 403 from ``host``: the wording names the thing that is missing
    on THAT service (a workspace role, a Graph permission, a Defender permission); an unknown
    host gets neutral wording rather than a wrong guess."""
    return _HOST_DENIED.get((host or "").lower(), _NEUTRAL_DENIED)


def _aad_row(cls: Any, tenant: str, code: Optional[str]) -> tuple[str, str]:
    """``(cause, fix)`` for an AAD failure class. ``tenant`` is the tenant's NAME (``""`` when unnamed), never its id."""
    from shared.troubleshooter import ErrorClass, translate_error

    in_t = f" in tenant {tenant}" if tenant else ""
    table = {
        ErrorClass.TENANT_UNREACHABLE: (
            f"the app is not registered in {'tenant ' + tenant if tenant else 'that tenant'}",
            "grant admin consent for the app in that tenant, or check the client id",
        ),
        ErrorClass.MSAL_RESOURCE_NOT_FOUND: (
            f"the resource's service principal is missing{in_t}",
            "request the API's /.default scope, or ask an admin to add the service principal",
        ),
        ErrorClass.MSAL_CONFIG_MISSING: (
            f"the app has no admin consent or is misconfigured{in_t}",
            "grant admin consent for the app in that tenant",
        ),
        ErrorClass.MSAL_STALE_TOKEN: (
            "the sign-in expired or was revoked", "sign in again",
        ),
        ErrorClass.MSAL_TENANT_STALE: (
            f"the cached sign-in{in_t} expired, often a Conditional Access policy",
            "re-authenticate that tenant",
        ),
        ErrorClass.SCOPE_MISSING: (
            "blocked by Conditional Access or a missing permission",
            "complete any extra verification, or ask an admin to grant access",
        ),
        ErrorClass.MSAL_REDIRECT_URI_MISSING: (
            "the app registration has no redirect URI",
            "add http://localhost under Mobile and desktop applications and enable public client flows",
        ),
        ErrorClass.TENANT_MISROUTED: (f"the tenant was not found{in_t}", "check the tenant id"),
    }
    if cls in table:
        cause, fix = table[cls]
    else:  # reuse the troubleshooter copy: first sentence only
        copy = translate_error(cls, tenant_name=tenant or None)
        cause, fix = re.split(r"(?<=[.!?])\s", copy, maxsplit=1)[0], _GENERIC_FIX
    return (f"{cause} ({code})" if code else cause), fix


def describe(
    what: str,
    *,
    status: Optional[int] = None,
    url: Any = None,
    text: Optional[str] = None,
    error: Optional[BaseException] = None,
    msal_result: Optional[dict] = None,
    tenant_id: Optional[str] = None,
    no_workspace: bool = False,
    tenant_name: Optional[str] = None,
) -> str:
    """ONE line ``"<what> failed: <cause>. Fix: <action>"`` (<= 200 chars) for an HTTP
    status (401/403/404/429/5xx...), an AADSTS / MSAL result, a transport exception, or
    ``no_workspace``. URLs are reduced to their host; bearer tokens and secret-looking
    pairs are masked; a ``TenancyError`` message passes through unchanged. ``tenant_id`` only looks the tenant's
    friendly name up (``tenant_name`` wins when given); an id is never printed, an unnamed tenant is left out."""
    if isinstance(error, TenancyError):
        return _clip(str(error), MAX_LINE)
    from shared.troubleshooter import ErrorClass, classify_exception, classify_msal_result, extract_aadsts_code

    tenant = tenant_label(tenant_id, tenant_name) or ""      # the NAME only; "" = unnamed (an id is never shown)
    if no_workspace:
        return _assemble(
            what,
            f"no workspace is configured for {'tenant ' + tenant if tenant else 'this tenant'}",
            "add <tenant id>=<workspaceId> to SENTINEL_WORKSPACES",
        )

    resp = getattr(error, "response", None)  # httpx.HTTPStatusError / StructuredReadError
    if status is None and isinstance(getattr(resp, "status_code", None), int):
        status = resp.status_code
        url = url or getattr(getattr(resp, "request", None), "url", None)
        text = text or (resp.text if isinstance(getattr(resp, "text", None), str) else None)
    host = _host(url)

    haystack = " ".join(
        str(p) for p in (
            text, error, (msal_result or {}).get("error"), (msal_result or {}).get("error_description"),
        ) if p
    )
    code = extract_aadsts_code(haystack)
    cls = classify_msal_result(msal_result) if msal_result else None
    if cls is None and code:
        cls = classify_msal_result({"error": "aadsts", "error_description": haystack})
    if cls is not None:
        cause, fix = _aad_row(cls, tenant, code)
        return _assemble(what, cause, fix)

    if status is not None:
        at = f"HTTP {status}" + (f" from {host}" if host else "")
        in_t = f" in tenant {tenant}" if tenant else ""
        if status == 401:
            cause, fix = "the token was rejected or expired", "sign in again or clear the token cache, then retry"
        elif status == 403:
            cause, fix = denied_cause_fix(host)
        elif status == 404:
            cause, fix = "workspace or resource not found", "check the workspace id and tenant in SENTINEL_WORKSPACES"
        elif status == 429:
            cause, fix = "rate limited", "wait a minute and retry, or lower the concurrency"
        elif status >= 500:
            cause, fix = "upstream service error", "retry later; check Azure service health if it persists"
        else:
            cause, fix = "unexpected response", "check the request and credentials, then retry"
        if status == 403 and in_t:  # keep the tenant only when the line still fits uncut
            full = _assemble(what, f"{at}, {cause}{in_t}", fix)
            if "…" not in full:
                return full
        return _assemble(what, f"{at}, {cause}", fix)

    if error is not None:
        if classify_exception(error) == ErrorClass.NETWORK_BROKEN:
            return _assemble(
                what,
                f"network, TLS or proxy error reaching {host or 'the service'}",
                "check VPN, proxy and CA trust, then retry",
            )
        msg = _scrub(error)
        cause = f"unexpected {type(error).__name__}" + (f": {msg}" if msg else "")
        return _assemble(what, cause, _GENERIC_FIX)
    return _assemble(what, "unexpected error", _GENERIC_FIX)
