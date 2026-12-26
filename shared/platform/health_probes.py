"""Health checks: every unlocked credential, read-only verification only (OD-16 = C, OD-19, OD-22).

ONE registry (CREDENTIALS) and one entry point (run_probes). Called ONLY by api.tools.run_health_check,
which serves the manual buttons and the two one-shot automatic runs (first RO unlock -> RO bundle,
first RW unlock -> RW bundle). Gate: tests/test_health_probes.py. For every credential whose bundle the
caller passes (the caller passes only UNLOCKED bundles) and whose keys are loaded:
- Entra apps: per tenant, one token per audience from an EPHEMERAL app (no persisted cache); the token's
  permission NAMES are compared with the manifest rows for this credential (exact missing names); then
  the credential's documented read(s) from the research doc's "Probe rows". Read-write apps are verified
  with the same reads: no write call, no state change, ever (READ_ONLY_REQUESTS; static and runtime tests).
  Names missing from the token may be held by a sibling app (scope_manifest.satisfiers): its token is read ONLY
  then, once per (app, tenant, scope), through the same slots; an observed 2xx removes the permission its read
  exercises (READ_EXERCISES) from missing.
- CrowdStrike API clients: one documented read (Hosts query, limit 1).
- API keys, interactive (public) apps and packaging apps: no verified read; reported with the reason.
Never signs in for a (client, tenant) pair spn_discovery recorded as absent, never a Lighthouse path
app-only. Results carry status words, one-line details, exact missing names, the impact on FORGE features
and two display names (Enterprise App name, Graph tenant name); never response data, tokens or exception
text, and the names are never logged. Nothing is cached here. Always N tenants.

Exception text is never echoed (only the type name and the AADSTS integer); one
global semaphore bounds every sign-in and read; each operation has its own timeout, which starts only once
the operation holds a slot; one RUN-level budget starts at the run's start, and work it cuts short is
"not run", never a timeout verdict; unknown platforms are one error row each; the Fix text follows the
kind of each missing permission.
"""
from __future__ import annotations

import asyncio
import dataclasses
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Mapping, Optional

import httpx

from shared import auth as _auth
from shared import health_view, msal_outcome, token_claims
from shared.auth import AuthError, acquire_token_async, get_confidential_app_ephemeral
from shared.config import get_falcon_base_url
from shared.http import bearer_headers, make_client
from shared.platform import credentials, scope_manifest, spn_discovery, tenancy, user_probes
from shared.platform.aadsts import AADSTS_CODE
from shared.platform.defender import SCOPE as DEFENDER_SCOPE
from shared.platform.falcon import FalconClient
from shared.platform.graph import SCOPE as GRAPH_SCOPE
from shared.sentinel import LA_BASE, LA_SCOPE

_LOG = logging.getLogger(__name__)

PROBE_TIMEOUT_S = 20.0          # one operation (a sign-in or a read), counted from the moment it holds a slot
PROBE_CONCURRENCY = 4           # the ONE semaphore of a run: every sign-in and every read takes a slot
RUN_BUDGET_S = 120.0            # the whole run, counted from run_probes() entry; work it cuts short is "not run"
ARM_SCOPE = "https://management.azure.com/.default"        # shared/platform/arm.py:16
MONITOR_SCOPE = "https://monitor.azure.com/.default"       # kpi-reporting/netbox-sentinel-push.py:66
LA_PROBE_QUERY = "SecurityAlert | take 1 | count"          # as the old tile: proves table read, returns a 0/1 count
LA_QUERY_URL = LA_BASE + "/workspaces/{workspace_id}/query"
DEFENDER_PROBE_URL = "https://api.security.microsoft.com/api/alerts?$top=1"
READ_NEEDS = {"defender": ("Alert.Read.All", "Alert.ReadWrite.All")}   # HINT for an unnamed 403, never a verdict
GRAPH_PROBE_URL = "https://graph.microsoft.com/v1.0/organization?$select=id,displayName"
APP_NAME_URL = "https://graph.microsoft.com/v1.0/servicePrincipals(appId='{app_id}')?$select=displayName"
GRAPH_BASE = "https://graph.microsoft.com/v1.0"
# The signed-in user's token reads the sign-in app's and the MAIL app's grants. Ids are GUID-checked first.
SP_BY_APPID_URL = GRAPH_BASE + "/servicePrincipals?$filter=appId%20eq%20%27{client_id}%27&$select=id,displayName"
GRANTS_URL = GRAPH_BASE + "/oauth2PermissionGrants?$filter=clientId%20eq%20%27{sp_id}%27"
ROLES_URL = GRAPH_BASE + "/servicePrincipals/{sp_id}/appRoleAssignments?$select=id"
MAX_GRANT_PAGES = 5             # @odata.nextLink pages followed per read; past it the read is "not read"
# Every HTTP request this module can make. Tests fail on any other method or URL: no writes, ever.
READ_ONLY_REQUESTS = (("POST", LA_QUERY_URL), ("GET", DEFENDER_PROBE_URL), ("GET", GRAPH_PROBE_URL),
                      ("GET", APP_NAME_URL), ("GET", SP_BY_APPID_URL), ("GET", GRANTS_URL), ("GET", ROLES_URL))
FALCON_READ = ("Hosts", "query_devices_by_filter")
# worst first. not-checkable (Q5): the token claims could not be read, so the state is unknown, never "missing".
SEVERITY = ("expired", "auth_error", "missing-access", "error", "not-checkable", "transient", "unavailable",
            "skipped", "ok")
_READ_SCOPE = {"sentinel": LA_SCOPE, "defender": DEFENDER_SCOPE, "graph": GRAPH_SCOPE}
_READ_URL = {"defender": DEFENDER_PROBE_URL, "graph": GRAPH_PROBE_URL}
_READ_LABEL = {"sentinel": "Sentinel workspace read", "defender": "Defender alerts read",
               "graph": "Graph organization read"}
# A LABEL of what each platform read tries (decision 7), never a verdict: after a tenant's reads, a read that
# returned 2xx removes these permissions from `missing`; a 403 keeps the row non-ok whatever the claims hold.
READ_EXERCISES: dict[str, tuple[str, ...]] = {"graph": ("Organization.Read.All",)}
# AADSTS codes (from the vendor error-code list) that mean the app lacks access rather than a fault. The permanent
# negatives (700016, 700011) are per tenant and are the codes spn_discovery records (I6).
_MISSING_ACCESS_AADSTS = frozenset({65001, 500011, 53003}) | spn_discovery.PERMANENT_NEGATIVE_CODES
_EXPIRED_SECRET_AADSTS = 7000222   # "The provided client secret keys are expired" (entra-docs)
# M3: a specific cause and fix per known AADSTS code, written here (the shared describe() is not edited).
_AADSTS_CAUSE = {
    7000215: ("client secret is wrong", "re-enter the client secret in the bundle, then retry"),
    7000222: ("client secret has expired", "create a new client secret and update the bundle"),
    700016: ("app is not registered in this tenant", "grant admin consent or check the client id"),
    700011: ("app is not valid in this tenant", "grant admin consent or check the client id"),
    65001: ("admin consent is missing", "grant the application permission and give admin consent"),
    500011: ("the resource is not set up in this tenant", "grant admin consent in this tenant"),
    53003: ("a conditional access policy blocks the app", "review the conditional access policy"),
}
_TENANT_NOT_FOUND_AADSTS = 90002
_PLAIN_KEY = re.compile(r"[A-Z0-9_]{1,40}")


def _tenant_not_found(tid: str) -> tuple:
    """Cause and fix for AADSTS90002, the same copy as tenancy's TENANT_MISROUTED row (tests pin the match):
    describe() cannot classify a bare AADSTS string, so the row is mirrored here."""
    shown = _label_text(tenancy.tenant_label(tid))   # the tenant NAME only (M-1: filtered like a name); an id is never shown
    return (f"the tenant was not found{f' in tenant {shown}' if shown else ''} ({_TENANT_NOT_FOUND_AADSTS})",
            "check the tenant id")


# The Fix action follows the kind of each missing permission (issue 3). rbac names are filled in by _missing_line.
_FIX_BY_KIND = {
    "role": "grant the application permission with admin consent",
    "scp": "grant the delegated permission with admin consent",
    "rbac": "assign {roles} on the workspace",
    "vendor-scope": "add the scope to the CrowdStrike API client",
}
_APP_FLOW = frozenset({"app"})                  # the probe signs in app-only: only roles can be judged from its token
_BOTH_FLOWS = frozenset({"app", "user"})
_FALCON_HTTP = re.compile(r"Falcon \S+ HTTP (\d+)")
_FALCON_HOSTS_ROW = "Hosts: Read (hosts:read)"   # the one manifest row the Hosts query needs (I3)
_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069]")  # fix 2: U+061C added
_NAME_MAX = 120                                     # M1: display names are capped
# The Log Analytics 403 body's error.code is kept ONLY when it is one of these (case-sensitive). Nothing else
# of the body (message, details) is ever read into a line, a field or the log.
LA_ERROR_CODES = ("InsufficientAccessError", "AuthorizationFailedError", "WorkspaceNotFound")
LA_ROLES = (("Log Analytics Reader", "rbac", False), ("Log Analytics Data Reader", "rbac", False))   # alternatives, unverified
UNVERIFIED_PRODUCTS = frozenset({"sentinel"})       # I5: the research Probe row for sentinel is UNVERIFIED
KNOWN_BUNDLES = ("ro", "rw", "packager", user_probes.USER_BUNDLE)


@dataclass(frozen=True)
class CredentialSpec:
    prefix: str        # Entra/Falcon: <prefix>_CLIENT_ID + _CLIENT_SECRET; other kinds: the key name itself
    bundle: str        # "ro" | "rw" | "packager": the template that carries the keys (test-checked)
    kind: str          # "entra" | "falcon" | "apikey" | "public" | "packaging" | "unattempted" (Q6: never attempted)
    access: str        # "read" | "write": what FORGE uses it for (it is only ever READ-verified here)
    product: str       # the platform tile it belongs to
    label: str         # shown when the Enterprise App name cannot be read
    audiences: tuple = ()   # Entra token scopes whose permission names are checked
    reads: tuple = ()       # platform reads run with it: "sentinel" | "defender" | "graph" | "crowdstrike"
    expiry_key: str = ""    # its *_EXPIRES key in credential_expiry.KNOWN_EXPIRY_KEYS, or ""
    reason: str = ""        # one line for kinds that are not tested


# Transcribed from the research doc's "## Credential rows" table (tests/test_health_probes.py fails if they
# differ). Every *_CLIENT_ID / *_API_KEY key in the ro, rw and app-packager templates has a row, except the
# packager's public AZURE_CLIENT_ID, which is out of health scope.
CREDENTIALS: tuple[CredentialSpec, ...] = (
    CredentialSpec("SENTINEL_RO", "ro", "entra", "read", "sentinel", "Sentinel read-only app",
                   (LA_SCOPE,), ("sentinel",), "SENTINEL_RO_EXPIRES"),
    CredentialSpec("DEFENDER_RO", "ro", "entra", "read", "defender", "Defender read-only app",
                   (DEFENDER_SCOPE, GRAPH_SCOPE), ("defender", "graph"), "DEFENDER_RO_EXPIRES"),
    CredentialSpec("GRAPH_RO", "ro", "entra", "read", "graph", "Graph read-only app",
                   (GRAPH_SCOPE,), (), "GRAPH_RO_EXPIRES"),   # Q2: no platform probe (research: reads blank)
    CredentialSpec("MAIL", "ro", "entra", "write", "mail", "Mail sender app", (GRAPH_SCOPE,), (), "MAIL_RO_EXPIRES"),
    CredentialSpec("SENTINEL_INGEST_AUTO_RW", "ro", "unattempted", "write", "sentinel_ingest", "Sentinel ingest app",
                   (MONITOR_SCOPE,), (), "SENTINEL_INGEST_EXPIRES",
                   reason="Sentinel ingest app (SENTINEL_INGEST_AUTO_RW) not attempted: known gap; its role is Azure "
                          "RBAC on the DCR, not token-checkable. Fix: none in this build."),
    CredentialSpec("FALCON_RO", "ro", "falcon", "read", "crowdstrike", "CrowdStrike read-only API client",
                   (), ("crowdstrike",), "FALCON_RO_EXPIRES"),
    CredentialSpec("NETBOX_RO_API_KEY", "ro", "apikey", "read", "netbox", "NetBox read-only token",
                   expiry_key="NETBOX_RO_EXPIRES",
                   reason="NetBox token not tested: no documented read-only check is verified (UNVERIFIED). "
                          "Fix: none needed; NetBox features report their own errors."),
    CredentialSpec("AZURE_CLIENT_ID", "ro", "public", "read", "azure", "Interactive sign-in app",
                   reason="Interactive sign-in app not tested: it needs a signed-in user. "
                          "Fix: none needed; it is checked when you sign in."),
    CredentialSpec("DEFENDER_PUBLIC_CLIENT_ID", "ro", "public", "read", "defender", "Defender interactive app",
                   reason="Defender interactive app not tested: it needs a signed-in user. "
                          "Fix: none needed; it is checked when you sign in."),
    CredentialSpec("DEFENDER_RW", "rw", "entra", "write", "defender", "Defender read-write app",
                   (DEFENDER_SCOPE, ARM_SCOPE), ("defender",), "DEFENDER_RW_EXPIRES"),
    CredentialSpec("GRAPH_RW", "rw", "entra", "write", "graph", "Graph read-write app",
                   (GRAPH_SCOPE,), ("graph",), "GRAPH_RW_EXPIRES"),
    CredentialSpec("SENTINEL_DEST_RW", "rw", "entra", "write", "sentinel_ingest", "Sentinel destination app",
                   (ARM_SCOPE,), (), "SENTINEL_RW_EXPIRES"),
    CredentialSpec("FALCON_RW", "rw", "falcon", "write", "crowdstrike", "CrowdStrike read-write API client",
                   (), ("crowdstrike",), "FALCON_RW_EXPIRES"),
    CredentialSpec("ARM_CLIENT_ID", "packager", "packaging", "read", "arm", "Packaging app",
                   reason="Packaging app (ARM_*) not tested: FORGE does not load it at run time. Fix: none needed."),
)

# Platforms with no credential row yet but a registry entry (shown as unavailable with the reason).
UNAVAILABLE = {
    "sentinel_data_lake": ("Sentinel data lake check unavailable: its token scope is not confirmed in vendor "
                           "docs (UNVERIFIED). Fix: none in this build; see the scope research doc."),
}


def platforms() -> tuple:
    """Every platform name a per-platform test accepts, in display order."""
    return tuple(dict.fromkeys([c.product for c in CREDENTIALS] + [r for c in CREDENTIALS for r in c.reads]
                               + list(UNAVAILABLE)))


@dataclass(frozen=True)
class ProbeResult:
    product: str
    tenant_id: Optional[str]
    workspace_id: Optional[str]
    status: str            # one of SEVERITY
    detail: str            # one line; "read succeeded." when a read is ok
    latency_ms: Optional[int] = None
    required: tuple = ()   # ((name, kind, verified), ...): verified missing names, and unverified ones (never missing)
    tenant_name: Optional[str] = field(default=None, repr=False)   # Graph organization read; never logged
    credential: Optional[str] = None     # CredentialSpec.prefix
    bundle: Optional[str] = None         # "ro" | "rw" | "packager"
    app_name: Optional[str] = field(default=None, repr=False)      # Enterprise App name, else the label; never logged
    app_name_source: Optional[str] = None  # "entra" | "configured label"
    impact: str = ""       # short summary of the FORGE features this result disables
    verified: bool = True  # False when the probe behind this row is UNVERIFIED (sentinel, I5)
    code: str = ""         # Log Analytics 403 error.code, only when it is in LA_ERROR_CODES
    via: tuple = ()        # ((permission, key, audience), ...) each held enforced permission and the credential holding it
    untested: tuple = ()   # ((name, kind), ...) enforced rows this row's token flow could not judge; never missing


class _NotRun(Exception):
    """The run budget expired before this operation could run, or cut it short. Never a timeout verdict."""


@dataclass
class _Run:
    """One run_probes call: the ONE semaphore (I8) and the run-level deadline (issue 2, starts at run start)."""
    sem: asyncio.Semaphore
    deadline: float
    siblings: dict = field(default_factory=dict)    # (prefix, token_tenant, scope) -> Task/Future of its names, or None
    tokens: dict = field(default_factory=dict, repr=False)   # the user's Graph .default token, for the grants reads only


def classify_http(code: int) -> str:
    if 200 <= code < 300:
        return "ok"
    if code == 403:      # a 403 names the permission to grant; a 401 is a rejected token (error, OD-21 restore; P39)
        return "missing-access"
    if code in (408, 429) or code >= 500:
        return "transient"
    return "error"


def worst(statuses) -> str:
    return min(statuses, key=SEVERITY.index)


def _ms(t0: float) -> int:
    return round((time.monotonic() - t0) * 1000)


def _what(spec: CredentialSpec) -> str:
    return f"{spec.label} ({spec.prefix}) check"


def _name(value) -> str:
    """M1: display names and caller-supplied names are untrusted: one line, no control or bidi characters, at most
    120 characters."""
    if not isinstance(value, str):
        return ""
    return " ".join(_CONTROL.sub(" ", value).split())[:_NAME_MAX]


def _label_text(value) -> str:
    """I-3, M-1: a name echoed into a detail line is filtered like _name and capped at 40 characters, so the line
    keeps its Fix (a tenant GUID is 36 characters, so a real id is never cut)."""
    return _name(value)[:40]


def _offending_key(exc: BaseException) -> str:
    """I-3 (P10, fix 2 item 4): the key a TenancyConfigError names (the text before its first colon) is shown only
    when it is a plain key, [A-Z0-9_]{1,40}. Anything else is omitted, and so is every other exception's text."""
    if not isinstance(exc, tenancy.TenancyConfigError):
        return ""
    key = str(exc).partition(":")[0]
    return f" for {key}" if _PLAIN_KEY.fullmatch(key) else ""


def _clip(text: str) -> str:
    return text if len(text) <= tenancy.MAX_LINE else text[: tenancy.MAX_LINE - 1] + "…"


def _line(what: str, cause: str, fix: str) -> str:
    """The one-line standard '<what> failed: <cause>. Fix: <action>', built from our own words only (C1)."""
    return _clip(f"{what} failed: {cause}. Fix: {fix}")


def _not_run_line(what: str) -> str:
    return _line(what, "not run: run budget exhausted", "retry the health check")


def _marked(detail: str, verified: bool) -> str:
    """I5: an UNVERIFIED probe says so in the detail too, when the line still fits."""
    if verified or "probe UNVERIFIED" in detail:
        return detail
    head, sep, fix = detail.partition(" Fix: ")
    if sep and head.endswith("."):
        marked = f"{head[:-1]} (probe UNVERIFIED).{sep}{fix}"
        if len(marked) <= tenancy.MAX_LINE:
            return marked
    return detail


def _row(spec, product, tid, ws, status, detail, ms=None, required=(), tenant_name=None, code="") -> ProbeResult:
    verified = product not in UNVERIFIED_PRODUCTS
    names = [n for (n, _k, v) in required if v]
    ids = scope_manifest.impact_for(spec.prefix, names) if names else ()
    shown = detail if status == "skipped" else _marked(detail, verified)   # a skipped row ran no probe: no marker
    return ProbeResult(product, tid, ws, status, shown, ms, tuple(required),
                       _name(tenant_name) or None, spec.prefix, spec.bundle, spec.label, "configured label",
                       scope_manifest.impact_summary(ids), verified, code=code)


def _not_set(spec: CredentialSpec) -> str:
    keys = f"{spec.prefix}_CLIENT_ID and _CLIENT_SECRET" if spec.kind in ("entra", "falcon") else spec.prefix
    return (f"{spec.label} ({spec.prefix}) not tested: its keys are not loaded. "
            f"Fix: add {keys} to the {spec.bundle.upper()} bundle if FORGE should use it.")


def _merge(a, b) -> tuple:
    return tuple(dict.fromkeys(tuple(a) + tuple(b)))


def _missing_line(spec: CredentialSpec, items: list, suffix: str = "") -> str:
    """The exact missing names, each with the Fix for its kind (issue 3): an Entra role is granted with admin consent,
    an Azure RBAC role is assigned on the workspace, a CrowdStrike scope is added to the API client. Built here
    (scope_manifest.missing_line is not used) so the Fix follows the kind. items = [(name, kind), ...]."""
    names = [n for n, _k in items]
    first = names[0]
    more = f" and {len(names) - 1} more" if len(names) > 1 else ""
    actions: list = []
    for kind in dict.fromkeys(k for _n, k in items):
        if kind == "rbac":
            roles = " and ".join(n for n, k in items if k == "rbac")
            actions.append(_FIX_BY_KIND["rbac"].format(roles=roles))
        else:
            actions.append(_FIX_BY_KIND.get(kind, _FIX_BY_KIND["role"]))
    fix = "; ".join(actions)
    for tail in dict.fromkeys((suffix, "")):                         # the label is the long part: drop it first,
        for label in (f"{spec.label} ({spec.prefix})", spec.prefix):  # then the suffix; the names and the Fix stay
            line = f"{label} permission check failed: missing {first}{more}{tail}. Fix: {fix}."
            if len(line) <= tenancy.MAX_LINE:
                return line
    return _clip(line)


def _auth_status(code: Optional[int]) -> str:
    if code == _EXPIRED_SECRET_AADSTS:
        return "expired"
    return "missing-access" if code in _MISSING_ACCESS_AADSTS else "auth_error"


def _sign_in_failure(what: str, exc: BaseException, tid: str = "") -> tuple:
    """(status, one-line detail, permanent) for a failed sign-in. I1: auth.py wraps a transport error as an
    AuthError whose __cause__ is the original, so the cause decides transient. C1: only the exception TYPE and
    the AADSTS integer reach the detail; the exception text is parsed for the integer and never echoed."""
    cause = exc.__cause__ if isinstance(exc, AuthError) and exc.__cause__ is not None else exc
    if isinstance(cause, (OSError, httpx.TransportError)):
        return ("transient", _line(what, f"network error ({type(cause).__name__})",
                                   "check the network path and proxy, then retry"), False)
    # M-1 (fix 2 item 5): each AADSTS match is checked on its own, so a longer run elsewhere in the text cannot hide
    # the code.
    m = AADSTS_CODE.search(str(exc))
    code = int(m.group(1)) if m else None
    if code in _AADSTS_CAUSE:
        text, fix = _AADSTS_CAUSE[code]
    elif code == _TENANT_NOT_FOUND_AADSTS:
        text, fix = _tenant_not_found(tid)
    elif code:   # P19 (5a-1): the Entra sign-in logs hold this code; the check writes no Activity Log entry for it
        text, fix = f"sign-in failed with AADSTS{code}", f"look up AADSTS{code} in the Microsoft Entra sign-in logs, then retry"
    else:
        text, fix = (f"sign-in failed ({type(cause).__name__})",
                     "retry; if it repeats, check the network path to the sign-in service")
    return (_auth_status(code), _line(what, text, fix), code in spn_discovery.PERMANENT_NEGATIVE_CODES)


def _untested_line(spec: CredentialSpec, untested: tuple, no_roles: bool) -> str:
    """Skipped row for a credential whose app-only token cannot show the delegated alternative of a permission it does
    not hold: what the TOKEN holds (observed), never a guess about the delegated side. The permission named is the
    first manifest row among the untested ones (a group "A | B" is split)."""
    names = {m for (n, _k, _v) in untested for m in n.split(" | ")}
    first = next((r.permission for r in scope_manifest.MANIFEST if r.permission in names), min(names))
    if no_roles:
        text = (f"{spec.label} ({spec.prefix}): no application permission granted (its token has no roles); app-only send "
                f"unavailable. Fix: only if app-only sending is wanted, add application {first} with admin consent")
    else:
        text = (f"{spec.label} ({spec.prefix}): application {first} not granted (its token lacks it); app-only use "
                f"unavailable. Fix: only if app-only use is wanted, add application {first} with admin consent")
    return _clip(text)


def _unchecked(prefix: str, aud: str, names: frozenset) -> tuple:
    """Token rows this credential needs on this audience that scope_manifest does NOT enforce (Defender role rows,
    UNVERIFIED names) and the token does not carry: ((name, kind, False), ...). They are shown as
    unverified, never as missing. The enforced set comes from scope_manifest itself (no duplicated rule)."""
    enforced = {n for (group, _k, _v) in scope_manifest.missing_for(prefix, aud, frozenset(), flows=_BOTH_FLOWS)
                for n in group.split(" | ")}
    # "role"/"scp" = the token kinds and "informational" = the never-enforced group prefix (scope_manifest D4).
    return tuple(sorted({(r.permission, r.kind, False) for r in scope_manifest.MANIFEST
                         if r.kind in ("role", "scp") and not r.group.startswith("informational") and not r.optional
                         and r.audience == aud and prefix in r.credentials
                         and r.permission not in enforced and r.permission not in names}))


def _falcon_hosts_required() -> tuple:
    """I3: the one manifest row the Hosts query needs, for any CrowdStrike credential: ((name, kind, verified),)."""
    return tuple((r.permission, r.kind, r.verified) for r in scope_manifest.MANIFEST
                 if r.product == "crowdstrike" and r.permission == _FALCON_HOSTS_ROW)


def _denied(spec, what: str, req, product=None) -> str:
    """I4: a 401/403 names the exact permission only when a verified name is known. Otherwise it says so."""
    named = [(n, k) for (n, k, v) in req if v]
    if named:
        return _missing_line(spec, named)
    maybe = " or ".join(READ_NEEDS.get(product, ()))
    cause = "access denied; the required permission cannot be named (UNVERIFIED)"
    fix = "grant the app its API permission"
    if maybe and len(f"{what} failed: {cause}, maybe {maybe}. Fix: {fix}") <= tenancy.MAX_LINE:
        return _line(what, f"{cause}, maybe {maybe}", fix)
    if maybe:   # trim order: drop ", maybe ..." first, then shorten `what`; never the Fix, never "(UNVERIFIED)"
        tail = f" failed: {cause}. Fix: {fix}"
        if len(what) + len(tail) > tenancy.MAX_LINE:
            what = what[: max(1, tenancy.MAX_LINE - len(tail) - 1)] + "…"
        return what + tail
    return _line(what, cause, fix + ", then retry")


def _sentinel_denied(spec, what: str, claims, code) -> tuple:
    """A Log Analytics 403 is 'refused': the live query is the arbiter, so no single role is claimed missing.
    Returns (detail, code): the line names BOTH roles and the token's Data.Read (yes/no; unknown when claims is None);
    `code` is the body's error.code kept only when it is in LA_ERROR_CODES, else ''. It goes to the disk log, not the line."""
    dr = "unknown" if claims is None else ("yes" if "Data.Read" in claims else "no")
    code = code if isinstance(code, str) and code in LA_ERROR_CODES else ""
    if code:
        _LOG.info("sentinel 403 error.code=%s", code)
    return (_line(what, f"HTTP 403, refused (Data.Read: {dr}; alone not shown enough)",
                  "assign Log Analytics Reader or Log Analytics Data Reader on the workspace"), code)


def _error_code(r) -> str:
    """The body's error.code when it is a string; anything else (unreadable body, wrong shape) is ''."""
    try:
        code = r.json()["error"]["code"]
    except Exception:  # noqa: BLE001 - an unreadable body has no code
        return ""
    return code if isinstance(code, str) else ""


async def _op(run: _Run, factory):
    """One sign-in or one read. It waits for a slot, then runs under its OWN timeout, so time spent queued is never
    counted (issue 2). The run budget bounds it too: if the budget has expired, or cuts this operation short, the
    operation is not run (_NotRun), which is never reported as a timeout."""
    async with run.sem:
        remaining = run.deadline - time.monotonic()
        if remaining <= 0:
            raise _NotRun()
        budget = min(PROBE_TIMEOUT_S, remaining)
        try:
            return await asyncio.wait_for(factory(), budget)
        except asyncio.TimeoutError:
            if budget < PROBE_TIMEOUT_S:
                raise _NotRun() from None
            raise


async def _app(cfg, tenant: str, pair):
    return await asyncio.get_running_loop().run_in_executor(
        None, lambda: get_confidential_app_ephemeral(tenant, pair.client_id, pair.client_secret, cfg))


def _wanted(prefix: str, aud: str, missing) -> tuple:
    """Satisfier keys (scope_manifest.satisfiers) of the manifest rows behind these missing names, in chain order."""
    names = {n for m in missing for n in m[0].split(" | ")}
    return tuple(dict.fromkeys(k for r in scope_manifest.MANIFEST if r.audience == aud and prefix in r.credentials
                               and r.permission in names for k in scope_manifest.satisfiers(r)))


def _suffix(notes: dict) -> str:
    """` (also checked A, B; C not loaded)` from {satisfier key: names were read}. "" when every satisfier was read."""
    checked, lacking = [k for k, v in notes.items() if v], [k for k, v in notes.items() if not v]
    if not lacking:
        return ""
    return f" (also checked {', '.join(checked)}; {', '.join(lacking)} not loaded)" if checked \
        else f" ({', '.join(lacking)} not loaded)"


async def _sibling_names(run: _Run, env, cfg, token_tenant: str, scope: str, prefixes, own_prefix: str) -> dict:
    """prefix -> permission names that sibling app holds on this scope in this tenant; None when it cannot be known
    (no pair in env, a recorded absent SPN, or a sign-in that failed or was not run). One sign-in per (prefix, tenant,
    scope) per run, shared through run.siblings; every operation goes through _op (shared slot, timeout, budget).
    Never raises for a sibling's failure and never echoes its text."""
    async def one(prefix: str):
        pair = credentials.pair_from_env(env, prefix)
        if pair is None or spn_discovery.is_absent(pair.client_id, token_tenant):
            return None
        try:
            app = await _op(run, lambda: _app(cfg, token_tenant, pair))
            return token_claims.permission_names(await _op(run, lambda: acquire_token_async(app, [scope])))
        except Exception:  # noqa: BLE001 - a sibling that cannot sign in is "not loaded": it never changes the verdict
            return None

    for p in prefixes:
        if p != own_prefix and (p, token_tenant, scope) not in run.siblings:
            run.siblings[(p, token_tenant, scope)] = asyncio.ensure_future(one(p))
    return {p: await asyncio.shield(run.siblings[(p, token_tenant, scope)]) for p in prefixes if p != own_prefix}


async def _send(run: _Run, cfg, method: str, url: str, token: str, body=None):
    took: list = []                          # the request's own elapsed ms, set even when it fails or times out

    async def call():
        async with make_client(cfg) as client:
            headers = bearer_headers(token)
            t = time.monotonic()
            try:
                if method == "POST":
                    resp = await client.post(url, headers=headers, json=body)
                else:
                    resp = await client.get(url, headers=headers)
            finally:
                took.append(_ms(t))
            _stamp(resp, took[0])
            return resp
    try:
        return await _op(run, call)
    except BaseException as exc:
        if took:                             # a prefetched read is awaited long after it ended: carry its time
            _stamp(exc, took[0])
        raise


def _stamp(obj, ms: int) -> None:
    try:
        obj.forge_ms = ms
    except AttributeError:                   # an object that refuses attributes: _http falls back to its own clock
        pass


def _tenant_name(r) -> Optional[str]:
    try:
        return _name((r.json().get("value") or [{}])[0].get("displayName")) or None
    except Exception:  # noqa: BLE001 - the name is optional; never log the body
        return None


async def _http(spec, product, method, url, token, cfg, tid, ws, body, required, run, suffix="",
                fetch=None, claims: Optional[frozenset] = None) -> ProbeResult:
    """One read. required = ((name, kind, verified), ...): only verified=True names can make the read missing-access."""
    what = f"{_READ_LABEL[product]} with {spec.prefix}"
    t0 = time.monotonic()

    def _took(resp=None) -> int:
        own = getattr(resp, "forge_ms", None)
        return own if isinstance(own, int) and fetch is not None else _ms(t0)

    try:
        r = await (fetch if fetch is not None else _send(run, cfg, method, url, token, body))
    except _NotRun:
        return _row(spec, product, tid, ws, "transient", _not_run_line(what), None, required)
    except asyncio.TimeoutError as exc:
        return _row(spec, product, tid, ws, "transient",
                    _line(what, f"no answer within {PROBE_TIMEOUT_S:g} s", "retry the health check later"),
                    _took(exc), required)
    except (OSError, httpx.TransportError) as exc:
        return _row(spec, product, tid, ws, "transient",
                    _line(what, f"network error ({type(exc).__name__})", "check the network path and proxy, then retry"),
                    _took(exc), required)
    status = classify_http(r.status_code)
    if status == "ok":
        name = _tenant_name(r) if product == "graph" else None
        hard = [m for m in required if m[2]]
        if hard:
            return _row(spec, product, tid, ws, "missing-access",
                        _missing_line(spec, [(m[0], m[1]) for m in hard], suffix), _took(r), required, name)
        if product == "sentinel":   # The live read is the proof; say which path the token suggests satisfied it
            dr = "unknown" if claims is None else ("yes" if "Data.Read" in claims else "no")
            via = ", access likely from the Azure RBAC role" if dr == "no" else ""
            return _row(spec, product, tid, ws, "ok",
                        f"read succeeded via the workspace query; token Data.Read: {dr}{via} (probe UNVERIFIED).",
                        _took(r), required, name)
        return _row(spec, product, tid, ws, "ok", "read succeeded.", _took(r), required, name)
    if status == "missing-access" and product == "sentinel":     # the live query refused: never "missing" (decision 7)
        detail, code = _sentinel_denied(spec, f"Sentinel read with {spec.prefix}", claims, _error_code(r))
        return _row(spec, product, tid, ws, "not-checkable", detail, _took(r), LA_ROLES, code=code)
    if status == "missing-access":
        req = _merge(required, scope_manifest.grants_for(spec.prefix, product))
        return _row(spec, product, tid, ws, "missing-access", _denied(spec, what, req, product), _took(r), req)
    host = url.split("/", 3)[2]
    if r.status_code == 401:   # OD-21 restore: a rejected token is an error with the old explanation and Fix (P39)
        return _row(spec, product, tid, ws, "error",
                    _line(what, f"HTTP 401 from {host}, token rejected",
                          "check the app registration tenant, secret and admin consent, then retry"),
                    _took(r), required)
    return _row(spec, product, tid, ws, status,
                tenancy.describe(what, status=r.status_code, url=f"https://{host}", tenant_id=tid),
                _took(r), required)


async def _safe_read(spec, product, method, url, token, cfg, tid, ws, body, required, run, suffix="",
                     fetch=None, claims: Optional[frozenset] = None) -> ProbeResult:
    try:
        return await _http(spec, product, method, url, token, cfg, tid, ws, body, required, run, suffix, fetch, claims)
    except Exception as exc:  # noqa: BLE001 - C1: the type name only; one read never hides the others
        return _row(spec, product, tid, ws, "error",
                    _line(f"{_READ_LABEL[product]} with {spec.prefix}", f"unexpected {type(exc).__name__}",
                          "see the Activity Log for detail, then retry"), None, required)


async def _reads(spec, read, token, refs, cfg, tid, required, run, suffix="", fetch=None, claims=None) -> list:
    if read == "sentinel":
        mine = [w for w in refs if w.tenant_id.lower() == tid.lower()]
        if not mine:
            return [_row(spec, "sentinel", tid, None, "skipped",
                         _line(_READ_LABEL["sentinel"] + f" with {spec.prefix}",
                               "no workspace is configured for this tenant",
                               "add the tenant to SENTINEL_WORKSPACES"), None, required)]
        return list(await asyncio.gather(*(
            _safe_read(spec, "sentinel", "POST", LA_QUERY_URL.format(workspace_id=w.workspace_id), token, cfg, tid,
                       w.workspace_id, {"query": LA_PROBE_QUERY}, required, run, suffix, None, claims) for w in mine)))
    return [await _safe_read(spec, read, "GET", _READ_URL[read], token, cfg, tid, None, None, required, run, suffix,
                             fetch, claims)]


@dataclass
class _Outcome:
    """One tenant of one Entra credential: its rows, and what the app name lookup may reuse."""
    rows: list
    app: object = None                              # the MSAL app, when a sign-in went through
    tokens: dict = field(default_factory=dict)      # scope -> token acquired at sign-in
    permanent: bool = False                         # a recorded permanent negative: never the app-name source (I7)


async def _entra_tenant(spec, pair, env, cfg, tid, reads, refs, run) -> _Outcome:
    shown = reads or (spec.product,)      # a failure before any read is shown on every platform it blocks

    def out(status, detail, ms=None, permanent=False) -> _Outcome:
        return _Outcome(rows=[_row(spec, p, tid, None, status, detail, ms) for p in shown], permanent=permanent)

    path = tenancy.access_path(env, tid)
    if path.method == "lighthouse":
        return out("skipped", _line(_what(spec), "this tenant is reached through Lighthouse, so no app-only sign-in is made",
                                    "none needed; the tenant is checked from its own sign-in"))
    if spn_discovery.is_absent(pair.client_id, path.token_tenant):
        return out("skipped", _line(_what(spec), "a recorded negative: this app is not registered in this tenant",
                                    "an admin resets the SPN state file to retry"), permanent=True)
    t0 = time.monotonic()
    tokens: dict = {}
    missing: list = []
    unchecked: list = []
    untested: list = []                  # enforced rows an app-only token cannot judge (their delegated twin): (name, kind, False)
    notes: dict = {}                     # satisfier key -> True when its names were read, False when not loaded
    checked: list = []                   # (audience, names, missing by the token's own names)
    token_names: dict = {}               # scope -> the token's permission names (the sentinel 403 line reports Data.Read)
    via: list = []                       # (permission, key, audience): held enforced permissions; names only, no token content
    app = None
    try:
        app = await _op(run, lambda: _app(cfg, path.token_tenant, pair))
        for scope in dict.fromkeys((*spec.audiences, *(_READ_SCOPE[r] for r in reads))):
            tokens[scope] = await _op(run, lambda s=scope: acquire_token_async(app, [s]))
            names = token_claims.permission_names(tokens[scope])
            if names is None:   # Unreadable claims are unknown, never "missing"
                return out("not-checkable", _line(_what(spec), "token claims could not be read", "retry the health check"),
                           _ms(t0))
            token_names[scope] = names
            aud = token_claims.audience_of(scope)
            seed = asyncio.get_running_loop().create_future()      # this credential's own names seed the memo
            seed.set_result(names)
            run.siblings.setdefault((spec.prefix, path.token_tenant, scope), seed)
            checked.append((aud, scope, names, scope_manifest.missing_for(spec.prefix, aud, names, flows=_APP_FLOW)))
            untested.extend(scope_manifest.untested_for(spec.prefix, aud, names, flows=_APP_FLOW))
            unchecked.extend(_unchecked(spec.prefix, aud, names))
    except _NotRun:
        return out("transient", _not_run_line(_what(spec)), _ms(t0))
    except asyncio.TimeoutError:
        return out("transient", _line(_what(spec), f"no answer within {PROBE_TIMEOUT_S:g} s",
                                      "retry the health check later"), _ms(t0))
    except (AuthError, OSError, httpx.TransportError) as exc:
        status, detail, permanent = _sign_in_failure(_what(spec), exc, tid)
        return out(status, detail, _ms(t0), permanent)
    cleared: set = set()                 # what an observed 2xx read exercised: never reported missing (decision 7)
    refused: set = set()                 # what an observed 403 read exercised: never reported held (decision 7)
    fetches: dict = {}
    for read in (r for r in reads if r in READ_EXERCISES and r in _READ_URL):
        fetches[read] = asyncio.ensure_future(_send(run, cfg, "GET", _READ_URL[read], tokens[_READ_SCOPE[read]]))
        try:
            seen = classify_http((await fetches[read]).status_code)
            if seen == "ok":
                cleared.update(READ_EXERCISES[read])
            elif seen == "missing-access":
                refused.update(READ_EXERCISES[read])
        except Exception:  # noqa: BLE001 - a read that did not answer clears nothing; _http reports it from the task
            pass
    for aud, scope, names, found in checked:
        found = [m for m in found if m[0] not in cleared]
        others = None                                          # the happy path asks no sibling: held_via sees own names
        wanted = _wanted(spec.prefix, aud, found)             # sibling sign-ins ONLY when something is still missing
        if wanted:
            others = await _sibling_names(run, env, cfg, path.token_tenant, scope, wanted, spec.prefix)
            found = [m for m in scope_manifest.missing_for(spec.prefix, aud, names, others=others, flows=_APP_FLOW)
                     if m[0] not in cleared]
            lacking = scope_manifest.unconsulted_for(spec.prefix, aud, others)
            notes.update({k: k not in lacking for k in _wanted(spec.prefix, aud, found)})
        exercised = frozenset(n for r in fetches if token_claims.audience_of(_READ_SCOPE[r]) == aud
                              for n in READ_EXERCISES[r] if n in cleared)       # an observed 2xx holds it, whatever the claims
        via.extend((p, k, aud) for p, k in scope_manifest.held_via(spec.prefix, aud, names | exercised, others))
        missing.extend(found)
    via = [v for v in via if v[0] not in refused]
    missing_t = tuple(dict.fromkeys(missing))
    required = missing_t + tuple(dict.fromkeys(u for u in (*unchecked, *untested) if u not in missing_t))
    suffix = _suffix(notes) if missing_t else ""
    held = tuple(dict.fromkeys(via))
    not_judged = tuple(dict.fromkeys((n, k) for n, k, _v in untested))
    if not reads:
        if missing_t:
            rows = [_row(spec, spec.product, tid, None, "missing-access",
                         _missing_line(spec, [(m[0], m[1]) for m in missing_t], suffix), _ms(t0), required)]
        elif untested:      # an untested group is one no evidenced member holds: not tested, never missing, never ok
            rows = [_row(spec, spec.product, tid, None, "skipped",
                         _untested_line(spec, tuple(dict.fromkeys(untested)), not any(token_names.values())),
                         _ms(t0), required)]
        else:
            rows = [_row(spec, spec.product, tid, None, "ok", "signed in; permissions match the manifest.",
                         _ms(t0), required)]
        return _Outcome(rows=[dataclasses.replace(r, via=held, untested=not_judged) for r in rows],
                         app=app, tokens=tokens)
    rows: list = []
    for read in reads:
        rows.extend(await _reads(spec, read, tokens[_READ_SCOPE[read]], refs, cfg, tid, required, run, suffix,
                                 fetches.get(read), token_names.get(_READ_SCOPE[read])))
    return _Outcome(rows=[dataclasses.replace(r, via=held, untested=not_judged) for r in rows],
                         app=app, tokens=tokens)


async def _guard_tenant(spec, pair, env, cfg, tid, reads, refs, run) -> _Outcome:
    """I2: one tenant's failure, at any step (access path, recorded-negative check, sign-in, read), is that
    tenant's error row. It never hides another tenant."""
    try:
        return await _entra_tenant(spec, pair, env, cfg, tid, reads, refs, run)
    except Exception as exc:  # noqa: BLE001 - C1: the type name only
        shown = reads or (spec.product,)
        return _Outcome(rows=[_row(spec, p, tid, None, "error",
                                   _line(_what(spec), f"unexpected {type(exc).__name__}",
                                         "see the Activity Log for detail, then retry")) for p in shown])


async def _app_name(spec, pair, cfg, run, outcomes) -> tuple:
    """Enterprise Application display name, read ONCE per credential with a Graph token from a tenant that
    signed in (I7: never a recorded permanent negative). The Graph token acquired at sign-in is reused when there
    is one. Needs Application.Read.All on the app (Graph docs); without it the configured label is
    shown and marked as such. Never logged, never on disk."""
    fallback = (spec.label, "configured label")
    if not _GUID.match(pair.client_id.strip()):
        return fallback
    candidates = [o for o in outcomes if o.app is not None and o.tokens and not o.permanent]
    if not candidates:
        return fallback
    first = min(candidates, key=lambda o: GRAPH_SCOPE not in o.tokens)   # reuse an acquired Graph token first
    try:
        token = first.tokens.get(GRAPH_SCOPE) or await _op(
            run, lambda: acquire_token_async(first.app, [GRAPH_SCOPE]))
        r = await _send(run, cfg, "GET", APP_NAME_URL.format(app_id=pair.client_id.strip()), token)
    except Exception:  # noqa: BLE001 - the name is optional; never log the body or the error text
        return fallback
    if r.status_code == 200:
        try:
            name = _name(r.json().get("displayName"))
        except Exception:  # noqa: BLE001
            name = ""
        if name:
            return name, "entra"
    return fallback


def _credential_wide(spec, rows: list) -> list:
    """I6: the whole credential's capabilities are lost only when EVERY row fails the same way (expired or
    auth_error). A single tenant's failure shows only the verified names it is missing."""
    if rows and {r.status for r in rows} in ({"expired"}, {"auth_error"}):
        text = scope_manifest.impact_summary(scope_manifest.impact_for(spec.prefix, None))
        return [dataclasses.replace(r, impact=text) for r in rows]
    return rows


async def _check_entra(spec, pair, env, cfg, only, run) -> list:
    reads = tuple(r for r in spec.reads if only is None or r in only)
    rows: list = []
    refs: list = []
    if "sentinel" in reads:
        try:
            refs = tenancy.resolve_workspaces(env)
        except Exception as exc:  # noqa: BLE001 - a configuration error is a row, never a crash (C1: type only)
            rows.append(_row(spec, "sentinel", None, None, "error",
                             _line(_READ_LABEL["sentinel"], f"workspace configuration could not be read "
                                                            f"({type(exc).__name__}){_offending_key(exc)}",
                                   "correct SENTINEL_WORKSPACES, then retry")))
            reads = tuple(r for r in reads if r != "sentinel")
    tenants = list(tenancy.tenant_ids(env))
    for t in (w.tenant_id for w in refs):          # a workspace's tenant is never silently dropped
        if t.lower() not in {x.lower() for x in tenants}:
            tenants.append(t)
    if not tenants:
        return rows + [_row(spec, spec.product, None, None, "unavailable",
                            f"{spec.label} ({spec.prefix}) not tested: no tenant is configured. "
                            "Fix: set AZURE_TENANT_IDS in app-packager.env.")]
    outcomes = await asyncio.gather(*(_guard_tenant(spec, pair, env, cfg, t, reads, refs, run) for t in tenants))
    rows.extend(r for o in outcomes for r in o.rows)
    rows = _credential_wide(spec, rows)
    name, source = await _app_name(spec, pair, cfg, run, outcomes)
    return [dataclasses.replace(r, app_name=name, app_name_source=source) for r in rows]


async def _check_falcon(spec, pair, env, cfg, run) -> list:
    what = _what(spec)
    cloud = env.get("FALCON_CLOUD") or get_falcon_base_url()
    options = credentials._falcon_options(pair, cloud)     # I10: exactly the production client options
    if env.get("HUNT_NO_VERIFY_SSL", "").lower() in ("1", "true", "yes"):
        options["ssl_verify"] = False
    proxy = getattr(getattr(cfg, "proxy", None), "https_proxy", "") or env.get("HUNT_PROXY", "")
    if proxy:
        options["proxy"] = {"http": proxy, "https": proxy}
    t0 = time.monotonic()
    try:
        falcon = FalconClient.from_credentials(**options)
        await _op(run, lambda: falcon.call_raw(*FALCON_READ, limit=1))
    except _NotRun:
        return [_row(spec, "crowdstrike", None, None, "transient", _not_run_line(what), _ms(t0))]
    except asyncio.TimeoutError:
        return [_row(spec, "crowdstrike", None, None, "transient",
                     _line(what, f"no answer within {PROBE_TIMEOUT_S:g} s", "retry the health check later"), _ms(t0))]
    except RuntimeError as exc:
        m = _FALCON_HTTP.match(str(exc))              # the status code is the only part of the text used
        if not m:
            return [_row(spec, "crowdstrike", None, None, "error",
                         _line(what, f"unexpected {type(exc).__name__}", "see the Activity Log for detail, then retry"),
                         _ms(t0))]
        code = int(m.group(1))
        if code == 401:      # M4: the client id or secret was rejected: no scope names
            return [_row(spec, "crowdstrike", None, None, "error",
                         _line(what, "credential rejected (HTTP 401)", "check the CrowdStrike client id and secret"),
                         _ms(t0))]
        if code == 403:      # M4/I3: a 403 names the one manifest row this read needs, and nothing else
            req = _falcon_hosts_required()
            return [_row(spec, "crowdstrike", None, None, "missing-access", _denied(spec, what, req), _ms(t0), req)]
        status = classify_http(code)
        fix = "retry the health check later" if status == "transient" else "see the Activity Log for detail, then retry"
        return [_row(spec, "crowdstrike", None, None, status, _line(what, f"HTTP {code}", fix), _ms(t0))]
    except (OSError, httpx.TransportError) as exc:    # I1: requests errors subclass OSError
        return [_row(spec, "crowdstrike", None, None, "transient",
                     _line(what, f"network error ({type(exc).__name__})", "check the network path and proxy, then retry"),
                     _ms(t0))]
    except Exception as exc:  # noqa: BLE001 - C1: the type name only
        return [_row(spec, "crowdstrike", None, None, "error",
                     _line(what, f"unexpected {type(exc).__name__}", "see the Activity Log for detail, then retry"),
                     _ms(t0))]
    return [_row(spec, "crowdstrike", None, None, "ok", "read succeeded.", _ms(t0))]


# ── The signed-in user's cached token, audience by audience: silent only, guarded, read-only ─────────────
_USER_PRODUCT = "signed_in_user"
_USER_STATUS = {"ok": "ok", "not-consented": "missing-access", "sign-in-expired": "auth_error",
                "needs-interactive": "auth_error", "not-tested": "skipped", "unclassified": "error"}
_USER_LABELS = {GRAPH_SCOPE: "Microsoft Graph", DEFENDER_SCOPE: "Microsoft Defender", LA_SCOPE: "Log Analytics",
                ARM_SCOPE: "Azure Resource Manager"}
_O365_LABEL = "Microsoft Graph (O365 delegated scopes)"
_NO_APP_LABEL = "FORGE sign-in app"


async def _in_thread(fn):
    return await asyncio.get_running_loop().run_in_executor(None, fn)


def _user_row(status, detail, tenant, app_label, via=(), required=(), untested=()) -> ProbeResult:
    return ProbeResult(_USER_PRODUCT, tenant or None, None, status, detail, None, tuple(required),
                       credential=user_probes.SIGNED_IN_USER, bundle=user_probes.USER_BUNDLE, app_name=app_label,
                       app_name_source="configured label", verified=True, via=tuple(via), untested=tuple(untested))


async def _silent(run: _Run, app, acct, scope: str, requested: str = ""):
    """ONE silent call (never a login): a UserObservation, or None when the run budget cut it short. A call that
    raises or times out is an unclassified outcome; its text is dropped."""
    def call():
        try:
            return app.acquire_token_silent_with_error([scope], account=acct)
        except Exception:  # noqa: BLE001 - only the outcome kind survives
            return {}
    try:
        result = await _op(run, lambda: _in_thread(call))
    except _NotRun:
        return None
    except asyncio.TimeoutError:
        result = {}
    outcome = msal_outcome.classify_silent_result(result)
    token = result.get("access_token") if outcome.kind == "ok" else None
    names = token_claims.permission_names(token) if isinstance(token, str) else None
    if isinstance(token, str) and scope == GRAPH_SCOPE and not requested:
        run.tokens[scope] = token       # kept for the grants reads (reused, never re-acquired); popped by the caller
    return user_probes.UserObservation(scope, outcome, frozenset(names or ()), requested)


def _held(audience: str, names) -> tuple:
    return tuple((n, user_probes.SIGNED_IN_USER, audience) for n in sorted(names))


async def _user_audience(run, app, acct, scope, tenant, app_label) -> tuple:
    """(the audience row, the O365 names row or None) for one scope."""
    label = _USER_LABELS.get(scope) or _label_text(token_claims.audience_of(scope))
    aud = token_claims.audience_of(scope)
    obs = await _silent(run, app, acct, scope)
    if obs is None:
        return _user_row("transient", _not_run_line(f"{label} signed-in user check"), tenant, app_label), None
    row = _user_row(_USER_STATUS[obs.outcome.kind], _clip(user_probes.outcome_line(obs, label, app_label)), tenant,
                    app_label, via=_held(aud, obs.names) if obs.outcome.kind == "ok" else ())
    names = user_probes.o365_scope_names() if scope == GRAPH_SCOPE else ()
    if not names:
        return row, None
    o365 = await _user_o365(run, app, acct, obs, names, aud, tenant, app_label, row.detail)
    # decision 7: a name FORGE tried is held only if its own call said so; the claims of this .default token never
    # keep a tried name the names row does not hold (a refused or failed one), here or in any summary built from it.
    kept = {v[0] for v in o365.via}
    held = tuple(v for v in row.via if v[0] not in names or v[0] in kept)
    return dataclasses.replace(row, via=held), o365


async def _user_o365(run, app, acct, default_obs, names, aud, tenant, app_label, default_detail) -> ProbeResult:
    """Graph only: one silent call per manifest scp name FORGE mail tries (the names are labels of what to try)."""
    if default_obs.outcome.kind != "ok":
        fix = default_detail.partition(" Fix: ")[2] or "sign in to FORGE again"
        return _user_row("skipped", _clip(f"not tested: {len(names)} O365 delegated scopes need the Graph silent "
                                          f"sign-in first. Fix: {fix}"), tenant, app_label,
                         untested=tuple((n, "scp") for n in names if n not in user_probes.optional_scope_names()))
    results = await asyncio.gather(*(_silent(run, app, acct, n, n) for n in names))
    optional = user_probes.optional_scope_names()     # tried, but never reported when absent (no indicator anywhere)
    held = set(default_obs.names)
    for r in results:
        if r is not None and r.outcome.kind == "ok":
            held |= r.names | {r.requested}
    refused = tuple((r.requested, "scp", True) for r in results if r is not None and r.outcome.kind == "not-consented"
                    and r.requested not in optional)
    failed_all = [r for r in results if r is not None and r.outcome.kind != "ok"]
    failed = [r for r in failed_all if r.requested not in optional]
    held -= {r.requested for r in failed_all}    # decision 7: a name explicitly tried and not granted is never held, whatever the claims say
    via = _held(aud, held)
    if failed:
        first = next((r for r in failed if r.outcome.kind == "not-consented"), failed[0])
        status = min((_USER_STATUS[r.outcome.kind] for r in failed), key=SEVERITY.index)
        detail = user_probes.outcome_line(first, _O365_LABEL, app_label)
    elif any(res is None and n not in optional for n, res in zip(names, results)):
        status, detail = "transient", _not_run_line(f"{_O365_LABEL} signed-in user check")
    else:
        status = "ok"
        detail = user_probes.outcome_line(user_probes.UserObservation(
            GRAPH_SCOPE, msal_outcome.SilentOutcome("ok", None), frozenset(held), ""), _O365_LABEL, app_label)
    return _user_row(status, _clip(detail), tenant, app_label, via=via, required=refused)


async def _get_pages(run: _Run, cfg, url: str, token: str) -> tuple:
    """GET `url`, following @odata.nextLink: (body {"value": all items}, None) or (None, why); why is the HTTP status,
    "notrun", "net" (timeout/network), "body", "link" (foreign next link), "pages" (page limit) or "". A next link must keep the
    first URL's scheme, host and path (the token goes nowhere else); at most MAX_GRANT_PAGES pages. Never raises."""
    items, nxt = [], url
    for _ in range(MAX_GRANT_PAGES):
        try:
            r = await _send(run, cfg, "GET", nxt, token)
        except _NotRun:
            return None, "notrun"
        except (asyncio.TimeoutError, OSError, httpx.TransportError):
            return None, "net"
        except Exception:  # noqa: BLE001 - one read never hides the others; the text is dropped
            return None, ""
        if r.status_code != 200:
            return None, r.status_code
        try:
            body = r.json()
            page, link = body["value"], body.get("@odata.nextLink")
        except Exception:  # noqa: BLE001 - an unreadable body is "not read"
            return None, "body"
        if not isinstance(page, list):
            return None, "body"
        items += page
        if not link:
            return {"value": items}, None
        if not isinstance(link, str) or link.split("?")[0] != url.split("?")[0]:
            return None, "link"
        nxt = link
    return None, "pages"


def _grants_status(why) -> str:
    if why in ("notrun", "net"):
        return "transient"
    return classify_http(why) if isinstance(why, int) and why not in (401, 403) else "skipped"   # 401/403 and unusable: not tested


_CAUSE = {"pages": ("stopped at the page limit", "page limit"), "link": ("had a next link outside its own path", "foreign link"),
          "body": ("returned an unreadable body", "unreadable body")}


def _says(line: str, why, short: bool = False) -> str:
    """Put the real cause where a line says "did not return 200"; short=True gives the few-word form."""
    cause = (f"HTTP {why}" if short else f"returned HTTP {why}") if isinstance(why, int) else _CAUSE.get(why, ("", ""))[short]
    return line.replace("did not return 200", cause, 1) if cause else line


async def _read_app(run: _Run, cfg, token: str, client_id: str, with_roles: bool) -> dict:
    """Three allowed GETs at most for one app: its service principal, its delegated grants, (MAIL) its role count."""
    sp, why_sp = await _get_pages(run, cfg, SP_BY_APPID_URL.format(client_id=client_id), token)
    out = {"sp": sp, "grants": None, "roles": None, "why": {"lookup": why_sp}}
    first = sp["value"][0] if sp and sp["value"] else None
    sp_id = first.get("id") if isinstance(first, dict) else None
    if not user_probes.is_guid(sp_id):      # a response id reaches a path only after it is a GUID (otherwise: not read)
        return out
    wanted = {"grants": GRANTS_URL.format(sp_id=sp_id), **({"roles": ROLES_URL.format(sp_id=sp_id)} if with_roles else {})}
    for key, (body, why) in zip(wanted, await asyncio.gather(*(_get_pages(run, cfg, u, token) for u in wanted.values()))):
        out[key], out["why"][key] = body, why
    return out


async def _grant_row(run: _Run, env, cfg, token: str, tenant: str, kind: str, key: str) -> ProbeResult:
    """One row for the app named by env[key]: its service principal's actual grants and roles."""
    app = "FORGE sign-in app" if kind == "signin" else "MAIL app"
    client_id = (env.get(key) or "").strip()
    sign_in_label = _auth.app_display_label((env.get("AZURE_CLIENT_ID") or "").strip())
    if not client_id:
        return _user_row("skipped", f"not tested: the {app} keys are not loaded. Fix: unlock the bundle that holds {key}",
                         tenant, sign_in_label)
    if not user_probes.is_guid(client_id):
        return _user_row("skipped", f"not tested: the client id is not a GUID. Fix: correct {key} in the bundle",
                         tenant, sign_in_label)
    read = await _read_app(run, cfg, token, client_id, kind == "mail")
    why, sp = read["why"], read["sp"]
    if sp is None:
        return _user_row(_grants_status(why["lookup"]), _says(f"{app} (home tenant): not tested: the app lookup did not "
                         f"return 200. {user_probes._NOT_TESTED_FIX}", why["lookup"]), tenant, sign_in_label)
    if not sp["value"]:      # zero service principals: an observation, not an error
        return _user_row("ok", f"{app}: not found in the home tenant; nothing to read.", tenant, sign_in_label)
    facts = user_probes.parse_app_facts(sp, read["grants"], read["roles"])
    if facts.display_name:
        _auth.record_app_name(client_id, facts.display_name)
    needed = "grants" if kind == "signin" else "roles"
    # a key with no entry was never read (a response id that is not a GUID); None = the read returned 200
    bad = {k: why.get(k, "") for k in (needed, "grants") if why.get(k, "") is not None}
    note = kind == "mail" and "grants" in bad and "roles" not in bad     # roles read, delegated grants not: say so
    label = _auth.app_display_label(client_id, _auth.MAIL_APP_LABEL_FALLBACK if kind == "mail" else _auth.APP_LABEL_FALLBACK)
    if note:        # the longer line must still fit in 200 characters
        facts, label = dataclasses.replace(facts, display_name=facts.display_name[:28]), label[:28]
    line = _says(user_probes.app_facts_line(kind, facts, label), bad.get(needed))
    if note:
        head, _, rest = line.partition('" (home tenant): ')
        rest = rest if "Fix:" in rest else f"{rest} {user_probes._NOT_TESTED_FIX}"
        line = f'{head}" (home tenant): delegated grants not read ({_says("did not return 200", bad["grants"], True)}); {rest}'
    status = min((_grants_status(w) for w in bad.values()), key=SEVERITY.index, default="ok")
    via = tuple((n, "MAIL_CLIENT_ID", token_claims.audience_of(GRAPH_SCOPE)) for n in sorted(facts.delegated or ())) \
        if kind == "mail" else ()
    return _user_row(status, _clip(line), tenant, sign_in_label, via=via,
                     untested=(("Delegated grants", "scp"),) if kind == "mail" and "grants" in bad else ())


async def _observe_app_grants(run: _Run, env, cfg, token: str, tenant: str) -> list:
    """Rows for the sign-in app's and the MAIL app's grants, read with the user's Graph token the audience rows already
    hold (reused, never acquired here). GET only, home tenant only, v1.0. Never raises."""
    async def one(kind: str, key: str) -> ProbeResult:
        try:
            return await _grant_row(run, env, cfg, token, tenant, kind, key)
        except Exception as exc:  # noqa: BLE001 - type only; one app never hides the other
            return _user_row("error", _line("app grants check", f"unexpected {type(exc).__name__}",
                                            "see the Activity Log for detail, then retry"), tenant,
                             _auth.app_display_label((env.get("AZURE_CLIENT_ID") or "").strip()))
    rows = list(await asyncio.gather(one("signin", "AZURE_CLIENT_ID"), one("mail", "MAIL_CLIENT_ID")))
    label = _auth.app_display_label((env.get("AZURE_CLIENT_ID") or "").strip())      # after the names are recorded
    source = "entra" if _auth.has_app_name((env.get("AZURE_CLIENT_ID") or "").strip()) else "configured label"   # the fallback is no Entra name
    return [dataclasses.replace(r, app_name=label, app_name_source=source) for r in rows]


async def _observe_user(run: _Run, env, cfg) -> list:
    """One set of rows for the signed-in user (exactly one sign-in app and tenant, whatever N is). The cache guard
    runs FIRST and alone: with a reason, every audience row is "not tested" with that line VERBATIM and no MSAL app
    is built, no acquire and no network call is made. Silent calls only; never a login, device code or prompt."""
    tenant = _name(user_probes.sign_in_tenant(env))      # the sign-in app api.pim uses: AZURE_CLIENT_ID in AZURE_TENANT_ID
    client_id = (env.get("AZURE_CLIENT_ID") or "").strip()
    app_label = _auth.app_display_label(client_id) if client_id else _NO_APP_LABEL
    audiences = user_probes.user_audiences(CREDENTIALS)
    guard = await _in_thread(lambda: user_probes.user_probe_guard(
        tenant=tenant, client_id=client_id, has_cached_account=_auth.has_cached_account,
        cached_usernames=_auth.cached_usernames, recorded_username=_auth.recorded_forge_username()))

    def each(status, line):
        return [_user_row(status, line, tenant, app_label) for _ in audiences]

    if guard.reason:
        return each("skipped", guard.reason)
    try:
        def pick():
            built = _auth.get_public_app(tenant, client_id, cfg)
            return built, _auth.selected_account(built, guard.username)     # get_accounts may do network discovery
        app, acct = await _op(run, lambda: _in_thread(pick))
    except _NotRun:
        return each("transient", _not_run_line("signed-in user check"))
    except Exception as exc:  # noqa: BLE001 - type only; a sign-in app that cannot start is one error per audience
        return each("error", _line("signed-in user check", f"the sign-in app could not start ({type(exc).__name__})",
                                   "check the network path, then retry the health check"))
    if acct is None:
        return each("skipped", user_probes._NO_CACHED_SIGN_IN)
    per = await asyncio.gather(*(_user_audience(run, app, acct, s, tenant, app_label) for s in audiences))
    rows = [a for a, _o in per] + [o for _a, o in per if o is not None]
    token = run.tokens.pop(GRAPH_SCOPE, None)      # only a Graph .default sign-in that succeeded leaves one
    run.tokens.clear()
    if token:
        rows += await _observe_app_grants(run, env, cfg, token, tenant)
    return rows


async def _observe_user_safely(run: _Run, env, cfg) -> list:
    try:
        return await _observe_user(run, env, cfg)
    except Exception as exc:  # noqa: BLE001 - never raises; type only
        return [ProbeResult(_USER_PRODUCT, None, None, "error", _line(
            "signed-in user check", f"unexpected {type(exc).__name__}", "see the Activity Log for detail, then retry"),
            credential=user_probes.SIGNED_IN_USER, bundle=user_probes.USER_BUNDLE)]


async def _check(spec: CredentialSpec, env: Mapping[str, str], cfg, only, run: _Run) -> list:
    if spec.kind in ("public", "packaging", "unattempted"):
        return [_row(spec, spec.product, None, None, "skipped", spec.reason)]
    if spec.kind == "apikey":
        if not (env.get(spec.prefix) or "").strip():
            return [_row(spec, spec.product, None, None, "unavailable", _not_set(spec))]
        return [_row(spec, spec.product, None, None, "skipped", spec.reason)]
    pair = credentials.pair_from_env(env, spec.prefix)
    if pair is None:
        return [_row(spec, spec.product, None, None, "unavailable", _not_set(spec))]
    if spec.kind == "falcon":
        return await _check_falcon(spec, pair, env, cfg, run)
    return await _check_entra(spec, pair, env, cfg, only, run)


async def run_probes(env: Mapping[str, str], cfg, products: Optional[list] = None,
                     bundles: tuple = ("ro",)) -> list:
    """Check every credential of the given bundles (all platforms when products is None, else only the credentials
    and reads of those platforms). ONE semaphore bounds every sign-in and read of the run (I8). Each operation has
    its own timeout, counted once it holds a slot. The run budget starts here and bounds everything; work it cuts
    short or never starts is "not run", and finished work is kept (issue 2). Unknown names are error rows (I9).
    Never raises."""
    known = platforms()
    errors: list = []
    if products is not None:
        names = list(products)
        if not names:
            return [ProbeResult("", None, None, "error", _line(
                "health check", "no platform selected",
                "pass at least one platform name, or leave products unset for all"))]
        errors += [ProbeResult(_name(p), None, None, "error", _line(
            "health check", f"unknown platform '{_name(p)}'", f"use one of {', '.join(known)}"))
            for p in names if p not in known]
        products = [p for p in names if p in known]
        if not products:
            return errors
    if not bundles:
        return errors + [ProbeResult("", None, None, "error", _line(
            "health check", "no bundle selected", "pass ro, rw, packager or user"))]
    errors += [ProbeResult(_name(b), None, None, "error", _line(
        "health check", f"unknown bundle '{_name(b)}'", "use ro, rw, packager or user"))
        for b in bundles if b not in KNOWN_BUNDLES]
    bundles = tuple(b for b in bundles if b in KNOWN_BUNDLES)
    if not bundles:
        return errors
    only = None if products is None else set(products)
    specs = [c for c in CREDENTIALS if c.bundle in bundles
             and (only is None or c.product in only or bool(only & set(c.reads)))]
    run = _Run(sem=asyncio.Semaphore(PROBE_CONCURRENCY), deadline=time.monotonic() + RUN_BUDGET_S)

    async def one(spec: CredentialSpec) -> list:
        try:
            return await _check(spec, env, cfg, only, run)
        except Exception as exc:  # noqa: BLE001 - one credential's failure never hides another's (C1: type only)
            return [_row(spec, spec.product, None, None, "error",
                         _line(_what(spec), f"unexpected {type(exc).__name__}",
                               "see the Activity Log for detail, then retry"))]

    try:
        rows = [r for batch in await asyncio.gather(*(one(s) for s in specs)) for r in batch]
    finally:    # I-4: a cancelled run (vault lock) also stops the sibling sign-ins it started; sharers keep the shield
        pending = [t for t in run.siblings.values() if not t.done()]
        for t in pending:
            t.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    for name, reason in UNAVAILABLE.items():
        if only is None or name in only:
            rows.append(ProbeResult(name, None, None, "unavailable", reason, verified=False))
    if user_probes.USER_BUNDLE in bundles:
        rows += await _observe_user_safely(run, env, cfg)
    return errors + rows


def credential_summary(rows: list) -> dict:
    """Per credential (rows as dicts): bundle, Enterprise App name, worst status, exact missing names (verified
    only), unverified names (never missing), whether every row's probe is verified, and the impact on FORGE features."""
    out: dict = {}
    rows = health_view.sanitize_rows(rows)
    for prefix in dict.fromkeys(r["credential"] for r in rows if r.get("credential")):
        mine = [r for r in rows if r.get("credential") == prefix]
        status = worst(r["status"] for r in mine)
        req = [tuple(x) for r in mine for x in r.get("required", ())]
        missing = sorted({n for n, _k, v in req if v})
        unverified = sorted({n for n, _k, v in req if not v})
        # The signed-in user's rows are the delegated twin of the MAIL rows: what they lack disables the same sender.
        owner = "MAIL" if prefix == user_probes.SIGNED_IN_USER else prefix
        if {r["status"] for r in mine} in ({"expired"}, {"auth_error"}):     # I6: every tenant fails the same way
            ids = scope_manifest.impact_for(owner, None)
        else:
            ids = scope_manifest.impact_for(owner, missing)
        first = next(r for r in mine if r["status"] == status)
        untested = list(dict.fromkeys(tuple(u) for r in mine if r["status"] == "skipped" for u in r.get("untested", ())))
        via = list(dict.fromkeys(tuple(v) for r in mine for v in r.get("via", ())))
        out[prefix] = {"bundle": first.get("bundle"), "product": first["product"], "app_name": first.get("app_name"),
                       "app_name_source": first.get("app_name_source"), "status": status, "detail": first["detail"],
                       "missing": missing, "unverified": unverified,
                       "verified": all(r.get("verified", True) for r in mine),
                       "via": [{"permission": p, "key": k, "audience": a, "flow": "user" if k == user_probes.SIGNED_IN_USER else next(iter(_APP_FLOW))}
                               for p, k, a in via],      # a credential probe signs in app-only (app-flow); the signed-in user's names are user-flow
                       "untested": [{"permission": n, "kind": k} for n, k in untested],
                       "impact": "" if status == "ok" else scope_manifest.impact_summary(ids)}
    return out
