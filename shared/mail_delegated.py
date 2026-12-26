"""shared/mail_delegated.py -- Activity Log issue for an expired delegated (FORGE sign-in) mail token.

One mail-worded ring line (never the ARM sentence, never exception text), shown once, one reminder
at 900 s, then silent until cleared. The ONLY clear points: ``clear_mail_issue`` (called by the first
successful silent acquisition) and ``record_forge_user`` via ``shared.auth.ON_USER_RECORDED``.
"""
from __future__ import annotations

import asyncio
from typing import Optional

from shared import auth as _auth
from shared import probe_gate as _probe_gate
from shared.mail_flow import DelegatedMailSource, MailFlowError
from shared.msal_outcome import classify_silent_result
from shared.pim_engine import log_pim_failure

MAIL_SCOPE_OWN = ("Mail.Send",)  # own mailbox: ONLY this scope (a missing .Shared consent must not break it)
MAIL_SCOPE_SHARED = ("Mail.Send.Shared",)  # shared mailbox: ONLY this scope; Mail.ReadWrite* is never requested

MAIL_ISSUE = "mail-signin-expired"
MAIL_MESSAGE = "The cached FORGE sign-in expired for mail sending. Fix: sign in to FORGE again"


MAIL_ADMIN_MESSAGE = ("The cached FORGE sign-in needs admin or device action for mail sending. "
                      "Fix: ask an admin to review the Conditional Access / device policy, then sign in to FORGE")


def report_mail_signin_expired(exc: "BaseException | str", message: str = MAIL_MESSAGE) -> None:
    """Record that the cached sign-in cannot mint a mail token (cause to the disk log only; same issue id)."""
    log_pim_failure("Mail delegated token", exc, issue=MAIL_ISSUE, message=message,
                    ui_concept=MAIL_ISSUE)


_FAILED_SCOPES: set = set()  # scopes whose failure was reported and not yet followed by a success of that scope


def clear_mail_issue() -> None:
    """Forget the mail issue (sign-in recovered) so a later expiry speaks again. Never raises."""
    _FAILED_SCOPES.clear()
    ring = _probe_gate._ring()
    if ring is not None:
        ring.clear_issue(MAIL_ISSUE)


_NO_USER = "mail send failed: no signed-in FORGE user is cached for this run. Fix: sign in to FORGE"
_EXPIRED = "mail send failed: the cached sign-in expired. Fix: sign in to FORGE again"
_INTERACTIVE = "mail send failed: the cached sign-in needs interactive sign-in. Fix: sign in to FORGE again"
_ADMIN_ACTION_CODES = frozenset({53000, 53001, 53003})  # Entra device/Conditional Access codes: a re-sign-in alone cannot fix them
_MAX_LINE = 200
_CONSENT_FMT = "mail send failed: Mail.Send is not consented on {}. Fix: ask an admin to consent it"


class SilentMailSource(DelegatedMailSource):
    """Delegated Graph token from the FORGE sign-in cache, silently; no prompt is reachable from here."""

    def __init__(self, cfg, tenant_id: str, client_id: str, username: str) -> None:
        self._cfg, self._tenant_id, self._client_id = cfg, tenant_id, client_id
        self.identity = username

    def _acquire(self, scopes: tuple):
        """Runs in an executor thread: build the app (cache read) and ask MSAL for a silent token only."""
        try:
            app = _auth.get_public_app(self._tenant_id, self._client_id, self._cfg)
            account = _auth.selected_account(app, self.identity)
            if account is None:
                return None
            return app.acquire_token_silent_with_error(list(scopes), account=account)
        except Exception as exc:  # noqa: BLE001 - the message can carry PII; only the class name survives
            return {"error": type(exc).__name__}

    async def access_token(self, shared: bool = False) -> str:
        scopes = MAIL_SCOPE_SHARED if shared else MAIL_SCOPE_OWN
        result = await asyncio.get_running_loop().run_in_executor(None, self._acquire, scopes)
        outcome = classify_silent_result(result)
        if outcome.kind == "ok":
            if scopes in _FAILED_SCOPES:  # this scope recovered: the shared issue clears only when no scope still fails
                _FAILED_SCOPES.discard(scopes)
                if not _FAILED_SCOPES:
                    clear_mail_issue()
            return result["access_token"]
        if outcome.kind == "not-tested":
            raise MailFlowError(_NO_USER)
        if outcome.kind == "not-consented":
            label = _auth.app_display_label(self._client_id, _auth.MAIL_APP_LABEL_FALLBACK)
            room = _MAX_LINE - len(_CONSENT_FMT.format(""))
            raise MailFlowError(_CONSENT_FMT.format(label if len(label) <= room else label[:room - 1].rstrip() + "…"))
        if outcome.kind in ("sign-in-expired", "needs-interactive"):
            cause = f"AADSTS{outcome.code}" if outcome.code else outcome.kind
            if outcome.code in _ADMIN_ACTION_CODES:
                report_mail_signin_expired(cause, MAIL_ADMIN_MESSAGE)
                line = (f"mail send failed: the cached sign-in needs admin or device action ({cause}). Fix: ask an admin "
                        "to review the Conditional Access / device policy, then sign in to FORGE")
            else:
                report_mail_signin_expired(cause)
                line = _EXPIRED if outcome.kind == "sign-in-expired" else _INTERACTIVE
            _FAILED_SCOPES.add(scopes)
            raise MailFlowError(line)
        code = f"AADSTS{outcome.code}" if outcome.code else "no AADSTS code"
        raise MailFlowError(f"mail send failed: silent sign-in failed ({code}). Fix: sign in to FORGE again")


def silent_mail_source(cfg, tenant_id: str, client_id: str, username: str) -> Optional[SilentMailSource]:
    """A source for ``username`` when that user is cached (local lookups only: no app, no network), else None."""
    wanted = username.lower() if isinstance(username, str) else ""
    for name in _auth.cached_usernames():
        if wanted and name.lower() == wanted:
            return SilentMailSource(cfg, tenant_id, client_id, name)
    return None


if clear_mail_issue not in _auth.ON_USER_RECORDED:
    _auth.ON_USER_RECORDED.append(clear_mail_issue)
