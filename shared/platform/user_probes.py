"""Signed-in user observation, parts 1-2: types, data-derived audiences, outcome lines and the cache guard. Pure.

No msal or httpx import, no import of the health probe module and no classifier here: the ONE classifier is
shared.msal_outcome.classify_silent_result, whose SilentOutcome an observation carries. Nothing here
performs an outward-facing action. A line holds labels, a count and an AADSTS number, never a token,
error text, trace id, tenant GUID or UPN (the observation does not even carry them).
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Callable, Mapping, Optional, Sequence

from shared.msal_outcome import SilentOutcome
from shared.platform import scope_manifest

SIGNED_IN_USER = "SIGNED_IN_USER"   # CredentialSpec-style prefix of the rows; not a key in any bundle
USER_BUNDLE = "user"                # row.bundle; holds no vault secret, so a locked RO bundle does not drop the rows
_MAX_LINE = 200
_LABEL_MAX = 60                     # two capped labels plus the longest fixed wording stay under _MAX_LINE
_FIX_SIGN_IN = "Fix: sign in to FORGE again"
_NOT_CONFIGURED = "not tested: the FORGE sign-in app is not configured. Fix: set AZURE_CLIENT_ID and AZURE_TENANT_ID"
DEFAULT_SIGN_IN_TENANT = "organizations"   # api/pim._tenant()'s default when AZURE_TENANT_ID is unset (MSAL authority alias)
_NO_CACHED_SIGN_IN = "not tested: no cached sign-in for the signed-in user. Fix: sign in to FORGE"
_AMBIGUOUS_SIGN_IN = "not tested: more than one cached sign-in and none recorded. Fix: sign in to FORGE"


def sign_in_tenant(env: Mapping[str, str]) -> str:
    """The tenant FORGE signs in on: AZURE_TENANT_ID, else "organizations". The ONE definition the health observation
    and the delegated sender use; tests pin it equal to api.pim._tenant (which sign-in itself uses)."""
    return (env.get("AZURE_TENANT_ID") or "").strip() or DEFAULT_SIGN_IN_TENANT


@dataclass(frozen=True)
class UserObservation:
    audience: str          # the scope requested, e.g. "https://graph.microsoft.com/.default" or ".../Mail.Send"
    outcome: SilentOutcome  # produced by classify_silent_result; this module defines NO classifier
    names: frozenset       # permission names decoded LOCALLY from the access token on success, else empty
    requested: str         # the bare scope name that was attempted ("" for .default)


def user_audiences(credentials) -> tuple[str, ...]:
    """Distinct scopes of every CredentialSpec of kind "entra", in first-appearance order (data, not a list)."""
    return tuple(dict.fromkeys(a for c in credentials if c.kind == "entra" for a in c.audiences))


def o365_scope_names(manifest=None) -> tuple[str, ...]:
    """Names of the manifest "scp" rows that list credential MAIL: names to TRY, labels only."""
    rows = scope_manifest.MANIFEST if manifest is None else manifest
    return tuple(dict.fromkeys(r.permission for r in rows if r.kind == "scp" and "MAIL" in r.credentials))


def optional_scope_names(manifest=None) -> frozenset:
    """Names of o365_scope_names whose manifest rows are ALL optional: FORGE still tries them, but a refusal or a
    call that did not run is never reported (no indicator anywhere)."""
    rows = scope_manifest.MANIFEST if manifest is None else manifest
    mine = [r for r in rows if r.kind == "scp" and "MAIL" in r.credentials]
    return frozenset(n for n in {r.permission for r in mine} if all(r.optional for r in mine if r.permission == n))


def _clean(text, limit: int = _LABEL_MAX) -> str:
    one = " ".join(str(text).split())
    return one if len(one) <= limit else one[: limit - 1] + "…"


def outcome_line(obs: UserObservation, audience_label: str, app_label: str) -> str:
    """One line (<= 200 chars) for an observation; failure lines match the health LINE regex."""
    label, app = _clean(audience_label), _clean(app_label)
    kind, code = obs.outcome.kind, obs.outcome.code
    if kind == "ok":
        return (f"{label} via signed-in user ({app}): silent sign-in succeeded; "
                f"{len(obs.names)} permission names in the token.")
    if kind == "not-consented":
        return f"not consented: {_clean(obs.requested) or label} on {app}. Fix: ask an admin to consent it"
    if kind == "sign-in-expired":
        return f"{label} via signed-in user: sign-in expired (Conditional Access sign-in frequency). {_FIX_SIGN_IN}"
    if kind == "needs-interactive":
        return f"{label} via signed-in user: needs interactive sign-in (MFA or Conditional Access). {_FIX_SIGN_IN}"
    if kind == "not-tested":   # the guard reasons are the real wording; this is only a safe fallback
        return f"{label} via signed-in user: not tested. {_FIX_SIGN_IN}"
    shown = f"AADSTS{code}" if code is not None else "no AADSTS code"
    return f"{label} via signed-in user: silent sign-in failed ({shown}). {_FIX_SIGN_IN}, then rerun the check"


@dataclass(frozen=True)
class UserGuard:
    username: Optional[str]   # the cached account to use, or None
    reason: Optional[str]     # set => the rows are "not tested" with this one line and NOTHING else may run


def user_probe_guard(*, tenant: str, client_id: str, has_cached_account: Callable[[], bool],
                     cached_usernames: Callable[[], Sequence[str]], recorded_username: Optional[str]) -> UserGuard:
    """Decide, from the LOCAL cache readers only, which cached account the signed-in user rows may use.

    The caller builds an MSAL app ONLY when ``reason is None`` (msal does tenant discovery over HTTP when an app is
    built). Never unauthenticated and never a position-based pick: a reader that raises, or an empty username, is
    "not tested", not a choice.
    """
    if not tenant or not client_id:
        return UserGuard(None, _NOT_CONFIGURED)
    try:
        if not has_cached_account():
            return UserGuard(None, _NO_CACHED_SIGN_IN)
        names = [n for n in cached_usernames() if isinstance(n, str) and n]
    except Exception:  # noqa: BLE001 - an unreadable cache is "not signed in", never a pick
        return UserGuard(None, _NO_CACHED_SIGN_IN)
    if not names:
        return UserGuard(None, _NO_CACHED_SIGN_IN)
    if not recorded_username:   # nothing recorded: the single cached account is the only unambiguous pick
        return UserGuard(names[0], None) if len(names) == 1 else UserGuard(None, _AMBIGUOUS_SIGN_IN)
    if isinstance(recorded_username, str):   # a recorded name must be cached; never fall back to another account
        wanted = recorded_username.casefold()
        for name in names:
            if name.casefold() == wanted:
                return UserGuard(name, None)
    return UserGuard(None, _AMBIGUOUS_SIGN_IN)


# ---- App-grant facts (pure) ---------------------------------------------------------------------------------

_GUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
_JWT = re.compile(r"eyJ[\w-]*(?:\.[\w-]*){1,2}")
_SCOPE = re.compile(r"[A-Za-z0-9_.\-]{1,80}")
_O365_PREFIXES = ("Mail.", "MailboxSettings.", "Files.", "Sites.", "ChannelMessage.", "ChatMessage.")
_NAME_MAX = 120
_NOT_TESTED_FIX = "Fix: none needed; the sender result still decides"
_APP_ONLY_FIX = "Fix: if wanted, add application Mail.Send"


@dataclass(frozen=True)
class AppFacts:
    display_name: str                # "" when not read; control characters stripped, 120 chars max (tenant-controlled)
    delegated: Optional[frozenset]   # scope names of the app service principal's oauth2PermissionGrants; None = not read
    app_role_count: Optional[int]    # len(appRoleAssignments); None = not read


def is_guid(value) -> bool:
    return isinstance(value, str) and _GUID.fullmatch(value) is not None


def _safe_name(text, limit: int = _NAME_MAX) -> str:
    """Tenant-controlled text to one printable line: no control characters, markup, quotes, ids or token shapes.

    The quote/markup characters go FIRST and the id/token patterns are removed until nothing changes, because
    deleting a character (or a nested id) can re-form the very thing that was just removed.
    """
    if not isinstance(text, str):
        return ""
    text = "".join(" " if ch.isspace() else ch for ch in text if unicodedata.category(ch)[0] != "C" or ch.isspace())
    text = text.translate({ord(c): None for c in "<>\"'`"})
    while True:
        cleaned = _JWT.sub("", _GUID.sub("", text))
        if cleaned == text:
            break
        text = cleaned
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _values(body):
    value = body.get("value") if isinstance(body, dict) else None
    return value if isinstance(value, list) else None


def parse_app_facts(sp_json, grants_json, roles_json) -> AppFacts:
    """Facts from the three Graph GET bodies; None or a malformed body = that read did not return a usable 200."""
    sps = _values(sp_json)
    if sps is not None and not sps:   # the app was not found: nothing was read, so nothing may be asserted
        return AppFacts("", None, None)
    first = sps[0] if sps else None
    name = _safe_name(first.get("displayName")) if isinstance(first, dict) else ""
    grants, roles = _values(grants_json), _values(roles_json)
    delegated = None
    if grants is not None:
        raw = (str(g.get("scope")) for g in grants if isinstance(g, dict) and isinstance(g.get("scope"), str))
        delegated = frozenset(s for part in raw for s in part.split() if _SCOPE.fullmatch(s) and not _GUID.search(s) and not _JWT.search(s))
    return AppFacts(name, delegated, None if roles is None else len(roles))


def _o365(delegated) -> list:
    """Mail/Files/Sites-family scope names on the token (User.Read is not one of them)."""
    return sorted(s for s in delegated if s.startswith(_O365_PREFIXES))


def _fit(head: str, name: str, tail: str, tail_end: str = "") -> str:
    """head + name + tail, the name clipped so the whole line stays within _MAX_LINE."""
    room = max(_MAX_LINE - len(head) - len(tail) - len(tail_end), 0)
    return f"{head}{_safe_name(name, min(room, _LABEL_MAX * 2)) if room else ''}{tail}{tail_end}"


def app_facts_line(kind: str, facts: AppFacts, label: str) -> str:
    """One line (<= 200 chars) from observed reads only: no ids, no tokens; kind is "signin" or "mail"."""
    if kind not in ("signin", "mail"):
        raise ValueError(f"app grant line: unknown kind {kind!r}. Fix: pass 'signin' or 'mail'")
    name = _safe_name(facts.display_name) or _safe_name(label, _LABEL_MAX) or "unknown"
    app = "FORGE sign-in app" if kind == "signin" else "MAIL app"
    head, where = f'{app} "', '" (home tenant): '
    unread = (facts.delegated is None if kind == "signin" else facts.app_role_count is None)
    if unread:
        what = "the delegated grants read" if kind == "signin" else "the application permissions read"
        return _fit(head, name, f"{where}not tested: {what} did not return 200. {_NOT_TESTED_FIX}")
    if kind == "signin":
        names = _o365(facts.delegated)
        text = ", ".join(names) if names else "none"
        tail = f"{where}delegated scopes consented: {len(facts.delegated)}; O365 scopes consented: "
        room = _MAX_LINE - len(head) - len(tail) - 1 - 20   # keep 20 chars for the name
        text = text if len(text) <= room else text[: max(room, 1) - 1] + "…"
        return _fit(head, name, tail + text, ".")
    count, granted = facts.app_role_count, facts.delegated
    if count == 0:
        shown = "delegated grants exist; " if granted else ""
        return _fit(head, name, f"{where}no application permission granted; {shown}app-only send unavailable. {_APP_ONLY_FIX}")
    k = f"; {len(granted)} delegated scopes" if granted is not None else ""
    return _fit(head, name, f"{where}{count} application permissions granted{k}.")
