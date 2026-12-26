"""Mail sender guard rails (recipients, profile, mailbox), checked BEFORE any token request.
Pure and in-process (a child process has an empty RO-injected key list); errors are one line, echoes capped."""
from __future__ import annotations

import os
import re
from typing import Iterable, Mapping, Optional, Protocol

from shared.config import MailConfig, SenderProfile, domain_of, permitted_recipient_domains
from shared.platform.graph import GraphClient
from shared.platform.user_probes import sign_in_tenant
from shared.token_claims import permission_names

_MAX_ECHO = 40
# Conservative: no %, !, /, =, ? (relay source-routing / path tricks) and no quoting.
_LOCAL = re.compile(r"[A-Za-z0-9._+'-]{1,64}")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"{_LABEL}(?:\.{_LABEL})+")


class DelegatedMailSource(Protocol):
    identity: str  # UPN of the signed-in sender
    async def access_token(self, shared: bool = False) -> str: ...


class MailFlowError(RuntimeError): ...  # message is already the one-line standard


class MailGuardError(MailFlowError): ...  # a guard refused the send, before any token was requested


class MailDeniedError(MailFlowError): ...  # Graph answered the APP send with a permission-style 401/403 (observed)


def _cap(value, quote: bool = True) -> str:
    """Bounded single-line echo of a user value (repr escapes control chars; quote=False for validated text)."""
    t = repr(str(value)) if quote else value
    return t if len(t) <= _MAX_ECHO else t[: _MAX_ECHO - 1] + "…"


def _refuse(cause: str, fix: str, prefix: str = "mail recipients refused") -> MailGuardError:
    return MailGuardError(f"{prefix}: {cause}. Fix: {fix}")


def _bare(address) -> Optional[str]:
    """Normalised ``local@domain`` or None: ASCII only, no whitespace/control chars, no display name, one '@'."""
    if not isinstance(address, str) or not address.isascii() or len(address) > 254:
        return None
    if any(c.isspace() or ord(c) < 33 or ord(c) == 127 for c in address):
        return None
    domain = domain_of(address)
    if not domain or len(domain) > 253 or not _DOMAIN.fullmatch(domain):
        return None
    local = address.split("@")[0]
    return f"{local}@{domain}" if _LOCAL.fullmatch(local) else None


def validate_recipients(to, cc, bcc, allowed_domains: frozenset, max_recipients: int, sender_domain: str) -> list[str]:
    """Normalised, de-duplicated to+cc+bcc addresses (SEND these, never the raw input) or MailGuardError.
    Allowed = the sender's own domain plus ``allowed_domains``; exact match only."""
    if sender_domain and not (isinstance(sender_domain, str) and sender_domain.isascii()
                              and len(sender_domain) <= 253 and _DOMAIN.fullmatch(sender_domain.lower())):
        raise _refuse(f"the sender mailbox domain {_cap(sender_domain)} is not a plain domain",
                      "set the sender mailbox to a bare user@domain address", "mail send failed")
    allowed = frozenset(allowed_domains) if isinstance(allowed_domains, (set, frozenset, list, tuple)) else frozenset()
    try:  # no sender domain -> the no-domain line
        permitted = permitted_recipient_domains(f"sender@{sender_domain}", allowed)
    except ValueError as exc:
        raise MailGuardError(str(exc)) from None
    if isinstance(max_recipients, bool) or not isinstance(max_recipients, int) or max_recipients < 1:
        raise _refuse("the recipient limit is not a positive integer", "set max_recipients in [mail] to 1..500")
    seen: dict = {}
    for group, name in ((to, "to"), (cc, "cc"), (bcc, "bcc")):
        if group is not None and (isinstance(group, (str, bytes)) or not isinstance(group, Iterable)):
            raise _refuse(f"{name} is not a list of addresses", "pass a list with one bare address per entry")
        for raw in group or ():
            addr = _bare(raw)
            if addr is None:
                raise _refuse(f"{_cap(raw)} is not a plain user@domain address",
                              "pass bare ASCII addresses: no display name, spaces or several addresses in one entry")
            seen.setdefault(addr.lower(), addr)
    if not seen:
        raise _refuse("no recipients were given", "supply at least one recipient address")
    if len(seen) > max_recipients:
        raise _refuse(f"{len(seen)} recipients exceed the limit of {max_recipients}",
                      "send fewer recipients or raise max_recipients")
    for addr in seen.values():
        domain = domain_of(addr)
        if domain not in permitted:
            raise _refuse(f"{_cap(domain, False)} is not in the allowed list",
                          "ask an admin to add it to the RO bundle MAIL_RO_ALLOWED_DOMAINS")
    return list(seen.values())


def resolve_profile(cfg: MailConfig, name: Optional[str]) -> SenderProfile:
    """The named sender profile, or the default one when *name* is None."""
    wanted = cfg.default_sender if name is None else name
    profile = cfg.senders.get(wanted) if isinstance(wanted, str) else None
    if profile is None:
        raise _refuse(f"sender profile {_cap(wanted)} is not defined",
                      "name a profile under [mail.senders] or omit the name", "mail send failed")
    return profile


def check_mailbox(profile: SenderProfile, mailbox: str) -> None:
    """App mode only: the mailbox must be listed in ``profile.mailboxes``."""
    if profile.mode != "app":
        return
    box = _bare(mailbox)
    if box is None:
        raise _refuse(f"mailbox {_cap(mailbox)} is not a plain user@domain address",
                      "use a bare mailbox address", "mail send failed")
    if box.lower() not in {str(m).strip().lower() for m in profile.mailboxes}:
        raise _refuse(f"mailbox {_cap(box, False)} is not allowed for sender profile {_cap(profile.name)}",
                      "add it to mailboxes of that [mail.senders] profile or use a listed mailbox", "mail send failed")


NO_MAIL_SEND = ("mail send failed: the app holds no application Mail.Send and no cached FORGE user token for delegated "
                "mail exists. Fix: grant application Mail.Send with admin consent, or sign in to FORGE")
NO_MAIL_SEND_NEUTRAL = ("mail send failed: Graph refused the app send and no cached FORGE user token exists. "
                        "Fix: grant application Mail.Send with admin consent, or sign in to FORGE")
NO_MAIL_SEND_APP_PINNED = ("mail send failed: Graph refused the app send; this sender profile never uses the signed-in "
                           "user. Fix: grant application Mail.Send with admin consent, or set the profile mode to auto")
NO_MAIL_SEND_HELD = ("mail send failed: Graph refused the send although the app token holds Mail.Send. "
                     "Fix: check the sender mailbox permissions or the application access policy")
# error.code values of a 401/403 that say "this identity may not do this" (lower-case). UNVERIFIED against vendor docs
# (graph.py found none); any OTHER readable code (throttling, conditional access, ...) is not mapped to the role line.
_DENIAL_CODES = frozenset({"erroraccessdenied", "accessdenied", "authorization_requestdenied", "forbidden",
                           "unauthorized", "invalidauthenticationtoken"})


def app_holds_mail_send(access_token: str) -> Optional[bool]:
    """Does the app token's ``roles``/``scp`` name Mail.Send? None when unreadable. A hint for the FIRST attempt only
    (decision 7): never a verdict, never logged, and the token is read only through shared.token_claims."""
    names = permission_names(access_token)
    return None if names is None else "Mail.Send" in names


async def choose_flow(profile: SenderProfile, app_token: str, delegated: Optional[DelegatedMailSource]) -> str:
    """"app" or "delegated". Claims only choose the first attempt: with no delegated source the app is always attempted."""
    if profile.mode == "app":
        return "app"
    if profile.mode == "user":
        if delegated is None:
            raise _refuse(f"sender profile {_cap(profile.name)} sends as the signed-in user and no cached FORGE user "
                          "token exists", "sign in to FORGE", "mail send failed")
        return "delegated"
    return "delegated" if delegated is not None and app_holds_mail_send(app_token) is False else "app"


def sendmail_path(flow: str, sender_upn: str, mailbox: str = "") -> str:
    """app -> /users/{sender_upn}/sendMail; delegated -> /me/sendMail, or /users/{mailbox}/sendMail (shared mailbox)."""
    if flow == "app":
        return f"/users/{sender_upn}/sendMail"
    if not mailbox:
        return "/me/sendMail"
    box = _bare(mailbox)
    if box is None:
        raise _refuse(f"mailbox {_cap(mailbox)} is not a plain user@domain address", "use a bare mailbox address",
                      "mail send failed")
    return f"/users/{box}/sendMail"


def get_delegated_source(auth_username: str = "", cfg=None) -> Optional[DelegatedMailSource]:
    """The signed-in user's mail source, or None. Local lookups only: no MSAL app, no network until ``access_token()``.
    The user is ``auth_username`` (the profile's) else the recorded FORGE user; never a cached account chosen by position."""
    from shared import auth  # lazy: shared.mail_delegated imports this module
    from shared.mail_delegated import silent_mail_source

    client_id = os.environ.get("AZURE_CLIENT_ID", "").strip()  # the FORGE sign-in app, as api/pim.py resolves it
    tenant_id = sign_in_tenant(os.environ)
    if not client_id or not auth.has_cached_account():
        return None
    username = auth_username or auth.forge_signed_in_username()
    return silent_mail_source(cfg, tenant_id, client_id, username) if username else None


class _DelegatedGraphClient(GraphClient):
    """Graph client whose ONLY token is the delegated source's: no app, no app token, no fail-back, no prompt."""

    def __init__(self, cfg, source: DelegatedMailSource, shared: bool = False) -> None:
        super().__init__(cfg)
        self._source, self._shared = source, shared

    async def _token(self) -> str:
        return await self._source.access_token(self._shared)


def delegated_client(cfg, source: DelegatedMailSource, shared: bool = False) -> GraphClient:
    return _DelegatedGraphClient(cfg, source, shared)


DELEGATED_ATTACHMENT_LIMIT = ("mail send failed: delegated sending of attachments over 3 MiB is not supported yet. "
                              "Fix: use the application permission or attach less data")
_CONSENT_HEAD = "mail send failed: Mail.Send is not consented on "
_CONSENT_TAIL = ". Fix: ask an admin to consent it"
_CONSENT_REFUSED = _CONSENT_HEAD + "{} and the app send was refused. Fix: ask an admin to consent it, or add application Mail.Send to the MAIL app"


def is_not_consented(exc: BaseException) -> bool:
    """The delegated source's own not-consented (AADSTS65001) line; the one failure that still lets the app be tried."""
    return str(exc).startswith(_CONSENT_HEAD)


def consent_and_app_refused(exc: BaseException) -> MailFlowError:
    """The final line when the delegated consent is missing AND the app attempt was refused (<= 200 chars)."""
    label = str(exc)[len(_CONSENT_HEAD):].removesuffix(_CONSENT_TAIL)
    room = 200 - len(_CONSENT_REFUSED.format(""))
    return MailFlowError(_CONSENT_REFUSED.format(label if len(label) <= room else label[:room - 1].rstrip() + "…"))


_APP_REFUSED = "mail send failed: the app send was refused and "
# A delegated failure that is not a MailFlowError (a timeout, a bug): only its CLASS NAME is stated, never its text.
_DELEGATED_UNKNOWN = ("mail send failed: the app send was refused and the delegated send did not complete ({}). "
                      "Fix: retry later or sign in to FORGE again")


def app_then_delegated_failed(delegated_exc: BaseException) -> MailFlowError:
    """The final line when the app send was refused AND the delegated attempt that followed failed (<= 200 chars):
    the delegated line (already ``what failed: cause. Fix: action``) after the observed app refusal. Too long: the
    delegated line alone, which is complete on its own."""
    if not isinstance(delegated_exc, MailFlowError):
        return MailFlowError(_DELEGATED_UNKNOWN.format(re.sub(r"\W", "", type(delegated_exc).__name__)[:40] or "error"))
    if is_not_consented(delegated_exc):
        return consent_and_app_refused(delegated_exc)
    text = str(delegated_exc)
    head = "mail send failed: "
    if text.startswith(head):
        rest = text[len(head):]
    else:  # another guard head ("mail recipients refused: ..."): keep one head, state its cause after it
        rest = re.sub(r"^[^:\n]+: ", "", text, count=1)
    line = _APP_REFUSED + rest
    return MailFlowError(line if len(line) <= 200 else text)


# error.code of a shared-mailbox 403 that means "may not send as that mailbox": the vendor's documented
# example. The only code mapped to a Send As statement; no other code names a cause.
_SEND_AS_CODE = "errorsendasdenied"


def _code_of(resp) -> str:
    try:
        code = resp.json()["error"]["code"]
    except Exception:  # noqa: BLE001 - an unreadable body has no code
        return ""
    return code.lower() if isinstance(code, str) else ""


def delegated_send_error(resp, account: str = "", mailbox: str = "") -> MailFlowError:
    """Why a delegated sendMail was not accepted: one ``what failed: cause. Fix: action`` line that states only what
    was observed (the HTTP status, that the signed-in user's token was used, whether a shared mailbox was addressed).
    Never the body, a username or a mailbox name. ``account`` is accepted for old callers and is not echoed."""
    status, code = resp.status_code, _code_of(resp)
    headers = getattr(resp, "headers", None)
    if status == 429 or (isinstance(headers, Mapping) and any(str(k).lower() == "retry-after" for k in headers)):
        return MailFlowError(f"mail send failed: Graph throttled the delegated send (HTTP {status}). "
                             "Fix: retry in a few minutes")
    if status == 401 or code == "insufficient_claims":
        return MailFlowError(f"mail send failed: Graph rejected the signed-in user's token (HTTP {status}). "
                             "Fix: sign in to FORGE again")
    if status == 403 and mailbox and code == _SEND_AS_CODE:
        return MailFlowError("mail send failed: Graph says the signed-in user lacks Send As on the shared mailbox "
                             "(HTTP 403). Fix: an Exchange admin grants Send As or Send on behalf")
    if status == 403:
        where = "on the shared mailbox " if mailbox else ""
        scope = "Mail.Send.Shared" if mailbox else "Mail.Send"
        return MailFlowError(f"mail send failed: Graph refused the delegated send {where}as the signed-in user (HTTP 403). "
                             f"Fix: ask an admin to check {scope} consent and the mailbox permissions")
    return MailFlowError(f"mail send failed: Graph did not accept the delegated send (HTTP {status}). "
                         "Fix: retry later or ask an admin to check the sender mailbox")


def mail_denial_error(resp, app_holds: Optional[bool] = None) -> Optional[MailFlowError]:
    """The one-line error for a 401/403 whose body says permission (or says nothing); None for anything else
    (throttling, conditional access, 400, 5xx ...), which keeps its own error. Never echoes the body. The text depends
    on whether the app token's claims POSITIVELY showed Mail.Send (the refusal is then about the mailbox/policy)."""
    if resp.status_code not in (401, 403):
        return None
    headers = getattr(resp, "headers", None)
    if isinstance(headers, Mapping) and any(str(k).lower() == "retry-after" for k in headers):
        return None  # throttled, not denied
    try:
        code = resp.json()["error"]["code"]
    except Exception:  # noqa: BLE001 - an unreadable body is a plain denial
        code = ""
    if code != "" and not (isinstance(code, str) and code.lower() in _DENIAL_CODES):
        return None
    return MailDeniedError(NO_MAIL_SEND_HELD if app_holds is True else NO_MAIL_SEND if app_holds is False else NO_MAIL_SEND_NEUTRAL)
