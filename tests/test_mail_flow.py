"""Sender guard rails run before any token request (synthetic example.test names, fake clients only)."""
from __future__ import annotations

import asyncio
import base64
import json
import re
import socket
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import msal
import pytest

from shared import auth, config as cfg
from shared import secrets as S
from shared.config import MailConfig, SenderProfile, effective_allowed_domains, load_mail_config
from shared.mail_flow import (
    MailFlowError, MailGuardError, app_holds_mail_send, check_mailbox, choose_flow, get_delegated_source,
    resolve_profile, sendmail_path, validate_recipients,
)
from utilities import emailer

LINE = re.compile(r"^[^\n]+: [^\n]+(\.|…) Fix: [^\n]+$")
KEY = "MAIL_RO_ALLOWED_DOMAINS"
OWN = "example.test"
SENDER = "soc@example.test"
NOT_ALLOWED = "mail recipients refused: {d} is not in the allowed list. Fix: ask an admin to add it to the RO bundle MAIL_RO_ALLOWED_DOMAINS"


@pytest.fixture(autouse=True)
def _no_ro_allowlist(monkeypatch, tmp_path):
    monkeypatch.delenv(KEY, raising=False)
    (tmp_path / "cfgroot").mkdir()
    default = cfg.load_mail_config_from_files  # the conftest wrapper: opt in to a tmp root explicitly
    monkeypatch.setattr(cfg, "load_mail_config_from_files", lambda root=None: default(tmp_path / "cfgroot"))
    monkeypatch.setattr(S, "_RO_INJECTED_KEYS", [])


def _vr(to, cc=None, bcc=None, allowed=frozenset(), mx=25, own=OWN):
    return validate_recipients(to, cc, bcc, allowed, mx, own)


def _refused(*a, **kw) -> str:
    with pytest.raises(MailGuardError) as ei:
        _vr(*a, **kw)
    return str(ei.value)


class _Fake:
    """Counts every token request and every Graph call (a real GraphClient.post fetches a token first)."""

    def __init__(self):
        self.token_requests, self.posts = 0, []

    async def _token(self):
        self.token_requests += 1
        return "tok"

    async def post(self, url, json=None, **kw):
        self.token_requests += 1
        self.posts.append((url, json))
        return MagicMock(status_code=202)


def _csv(tmp_path):
    (tmp_path / "r.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    return tmp_path / "r.csv"


def _send(tmp_path, fake, to, sender=SENDER, **kw):
    return asyncio.run(emailer._send(graph_client=fake, sender_upn=sender, to_addresses=to, subject="s",
                                     body_text="b", csv_path=_csv(tmp_path), **kw))


def test_recipient_outside_the_allowlist_is_refused_before_any_token_request(tmp_path):
    fake = _Fake()
    with pytest.raises(MailGuardError) as ei:
        _send(tmp_path, fake, ["ok@example.test", "x@evil.test"])
    assert str(ei.value) == NOT_ALLOWED.format(d="evil.test")
    assert fake.token_requests == 0 and fake.posts == []
    with patch.object(emailer, "get_confidential_app") as app, patch.object(emailer.GraphClient, "from_app") as fa:
        with pytest.raises(MailGuardError):  # self-built client path: no MSAL app and no client either
            asyncio.run(emailer._send(sender_upn=SENDER, to_addresses=["x@evil.test"], subject="s", body_text="b",
                                      csv_path=_csv(tmp_path)))
        assert not app.called and not fa.called
    with pytest.raises(MailGuardError):  # the large-file path guards too (its first call fetches a token)
        asyncio.run(emailer._send_large(graph_client=fake, sender_upn=SENDER, to_addresses=["x@evil.test"],
                                        subject="s", body_text="b", csv_path=Path("big.csv"), csv_bytes=b"x"))
    assert fake.token_requests == 0 and fake.posts == []


def test_empty_allowlist_denies_external_recipients_but_allows_the_senders_own_domain(tmp_path, monkeypatch):
    assert _vr(["a@example.test", "B@Example.TEST"]) == ["a@example.test", "B@example.test"]
    assert _refused(["a@partner.test"]) == NOT_ALLOWED.format(d="partner.test")
    assert _vr(["a@partner.test", "b@example.test"], allowed=frozenset({"partner.test"})) == [
        "a@partner.test", "b@example.test"]
    fake = _Fake()  # through the emailer: refused, then allowed once the RO unlock list names the key
    with pytest.raises(MailGuardError):
        _send(tmp_path, fake, ["a@partner.test"])
    assert fake.posts == []
    monkeypatch.setenv(KEY, "Partner.TEST")
    S._RO_INJECTED_KEYS[:] = [KEY]
    _send(tmp_path, fake, ["a@partner.test"])
    assert [u for u, _ in fake.posts] == ["/users/soc@example.test/sendMail"]


def test_max_recipients_enforced_across_to_cc_bcc():
    exp = "mail recipients refused: {n} recipients exceed the limit of {m}. Fix: send fewer recipients or raise max_recipients"

    mk = lambda p, n: [f"{p}{i}@example.test" for i in range(n)]  # noqa: E731
    assert len(_vr(mk("t", 2), mk("c", 1), mk("b", 1), mx=4)) == 4
    assert _refused(mk("t", 2), mk("c", 1), mk("b", 1), mx=3) == exp.format(n=4, m=3)
    assert _refused(mk("t", 1), None, mk("b", 5), mx=5) == exp.format(n=6, m=5)  # bcc cannot hide extras
    assert _refused(mk("t", 501)) == exp.format(n=501, m=25)
    assert _refused(mk("t", 501), mx=500) == exp.format(n=501, m=500)
    assert _vr(["a@example.test", "A@EXAMPLE.test", "a@example.test"], mx=1) == ["a@example.test"]  # duplicates collapse


def test_app_mode_mailbox_not_in_profile_is_refused_before_any_token(tmp_path):
    raw = {"senders": {"ops": {"mode": "app", "mailboxes": ["Soc@Example.test", "ir@example.test"]}},
           "default_sender": "ops"}
    mc = load_mail_config(raw)
    prof = resolve_profile(mc, None)
    assert prof.name == "ops"
    check_mailbox(prof, "soc@example.test")  # case-insensitive membership
    check_mailbox(SenderProfile(name="u", mode="user"), "anyone@example.test")  # only app mode is restricted
    with pytest.raises(MailGuardError, match="ceo@example.test.*ops"):
        check_mailbox(prof, "ceo@example.test")
    with pytest.raises(MailGuardError):
        check_mailbox(SenderProfile(name="e", mode="app"), SENDER)  # no mailboxes listed: fail closed
    fake = _Fake()
    with pytest.raises(MailGuardError):
        _send(tmp_path, fake, ["a@example.test"], sender="ceo@example.test", mail_cfg=mc)
    assert fake.token_requests == 0 and fake.posts == []
    _send(tmp_path, fake, ["a@example.test"], sender="soc@example.test", mail_cfg=mc)
    assert len(fake.posts) == 1
    with pytest.raises(MailFlowError, match="'nope' is not defined"):
        resolve_profile(mc, "nope")


def test_error_lines_match_LINE_and_are_at_most_200_chars():
    ok = ["a@example.test"]
    lines = [
        _refused(["x@evil.test"]), _refused([f"x@{'a' * 250}.test"]), _refused([]), _refused(None), _refused("a@example.test"),
        _refused([f"{'u' * 300}@example.test\n"]), _refused([f"{'evil' * 100}<x>@example.test"]), _refused([None]),
        _refused(ok + [f"y{i}@example.test" for i in range(30)]), _refused(ok, mx=0),
        _refused(ok, own=""), _refused(ok, own="example.test>"), _refused(ok, own="x" * 300),
    ]
    p = load_mail_config({"senders": {"p": {"mode": "app"}}, "default_sender": "p"}).senders["p"]
    for call in (lambda: resolve_profile(MailConfig(senders={"p": p}), "n" * 300), lambda: check_mailbox(p, "m" * 300 + "@x.test"),
                 lambda: check_mailbox(p, "Name <m@example.test>")):
        with pytest.raises(MailGuardError) as ei:
            call()
        lines.append(str(ei.value))
    for ln in lines:
        assert LINE.match(ln) and len(ln) <= 200, (len(ln), ln)
        assert not any(c * 41 in ln for c in "uam") and "evil" * 11 not in ln


def test_existing_emailer_tests_unchanged(tmp_path):
    """The earlier call shape (no mail_cfg, same-domain recipient) still sends; tests/test_emailer.py is unedited."""
    _send(tmp_path, fake := _Fake(), ["to@example.test"])
    assert fake.posts[0][0] == "/users/soc@example.test/sendMail"


def test_s5_csv_email_path_still_sends_to_an_internal_recipient(tmp_path):
    fake = _Fake()
    ctx = MagicMock(client=lambda name, write=False: fake)
    out = asyncio.run(emailer.run(ctx, sender_upn=SENDER, to_addresses=["Analyst@Example.TEST"], subject="s",
                                  body_text="b", csv_path=_csv(tmp_path)))
    assert out[0]["status"] == "ok"
    assert fake.posts[0][1]["message"]["toRecipients"] == [{"emailAddress": {"address": "Analyst@example.test"}}]  # normalised
    with pytest.raises(MailGuardError):
        asyncio.run(emailer.run(ctx, sender_upn=SENDER, to_addresses=["a@evil.test"], subject="s",
                                body_text="b", csv_path=_csv(tmp_path)))
    assert len(fake.posts) == 1

@pytest.mark.parametrize("bad", [
    "Bob <b@example.test>", '"Bob" <b@example.test>', "<b@example.test>", "b@example.test (Bob)", "b@example.test>",
    "b@example.test,c@evil.test", "b@example.test;c@evil.test", "b@example.test c@evil.test", "b@exam\tple.test",
    " b@example.test", "b@example.test ", "b@example.test\n", "\nb@example.test", "\xa0b@example.test", "b@example.test\xa0",
    "b@example.test\r\nBcc: x@evil.test", "b\x00@example.test", "b@example.test\x7f", "b@example.test\u200b",
    "b@\u212amart.test", "b@ex\u0430mple.test", "b@\uff45xample.test", "\u00fc@example.test", "b@xn--e1afmkfd.test",
    "b@example.test.", "b@.example.test", "b@example..test", "b@@example.test", "b@evil.test@example.test", "b", "",
    "@example.test", "b@", "b@example", "b@[example.test]", "b@1.2.3.4", "b%40evil.test@example.test", "b\\@example.test",
    "@evil.test:b@example.test",
])
def test_malformed_or_confusable_recipients_are_refused(bad):
    assert _refused([bad]).startswith("mail recipients refused: ")


@pytest.mark.parametrize("domain", ["sub.example.test", "evil-example.test", "example.test.evil.test", "examp1e.test",
                                    "example.testx", "xexample.test", "example.test.", "partner.test.evil.test"])
def test_domain_confusion_and_subdomains_are_refused_even_with_an_allowlist(domain):
    with pytest.raises(MailGuardError):
        _vr([f"u@{domain}"], allowed=frozenset({"partner.test"}))


def test_good_forms_are_accepted_and_normalised():
    assert _vr(["Plus+tag@Example.Test", "first.last@example.test", "o'brien@example.test"]) == [
        "Plus+tag@example.test", "first.last@example.test", "o'brien@example.test"]
    assert _vr(["evil.test@example.test"]) == ["evil.test@example.test"]
    assert "evil.test" in _refused(["example.test@evil.test"])


def test_cc_and_bcc_cannot_bypass_the_domain_check_or_the_shape_check():
    assert "evil.test" in _refused(["a@example.test"], ["b@evil.test"])
    assert "evil.test" in _refused(["a@example.test"], None, ["b@evil.test"])
    assert "not a plain" in _refused(["a@example.test"], ["Bob <b@example.test>"])
    assert _vr([], ["a@example.test"]) == ["a@example.test"] and "no recipients" in _refused([], [], [])
    assert "not a list" in _refused("a@example.test,b@evil.test")


def test_bad_allowlist_argument_types_grant_nothing():
    for bad in ("example.test", "evil.test", None, b"evil.test", frozenset({"@evil.test", "*.evil.test", "Evil.Test "})):
        assert _refused(["x@evil.test"], allowed=bad) == NOT_ALLOWED.format(d="evil.test")


def test_sender_domain_must_be_a_plain_domain(tmp_path):
    assert all("sender" in _refused(["a@example.test"], own=o) for o in ("example.test>", "a@example.test"))
    assert _refused(["a@example.test"], own="") == (
        "mail send failed: no sender mailbox is configured. Fix: set MAIL_SENDER_UPN")
    fake = _Fake()
    with pytest.raises(MailGuardError, match="sender") as ei:
        _send(tmp_path, fake, ["a@example.test"], sender="SOC <soc@example.test>")
    assert LINE.match(str(ei.value)) and fake.token_requests == 0


def test_validation_runs_in_process_and_never_imports_a_network_client():
    src = (Path(__file__).resolve().parent.parent / "shared" / "mail_flow.py").read_text(encoding="utf-8")
    assert not any(b in src for b in ("subprocess", "httpx", "msal", "Authorization", "requests"))


class _Ctx:
    """Records every ctx.client() call (a real one builds the MSAL app / GraphClient)."""

    def __init__(self, fake, env=None):
        self.fake, self.calls, self.env = fake, [], env or {"MAIL_SENDER_UPN": SENDER}

    def client(self, name, write=False):
        self.calls.append(name)
        return self.fake


def _toml(tmp_path, text):
    (tmp_path / "cfgroot" / "config.local.toml").write_text(text, encoding="utf-8")


def _run(tmp_path, ctx, to, sender=SENDER):
    return asyncio.run(emailer.run(ctx, sender_upn=sender, to_addresses=to, subject="s", body_text="b", csv_path=_csv(tmp_path)))


def test_run_and_addon_refuse_before_the_client_is_built(tmp_path):
    from utilities import emailer_addon

    ctx = _Ctx(fake := _Fake())
    with pytest.raises(MailGuardError):
        _run(tmp_path, ctx, ["a@evil.test"])
    with pytest.raises(MailGuardError):
        asyncio.run(emailer_addon.run(ctx, to="a@example.test, b@evil.test", csv_content="a\n1\n"))
    assert ctx.calls == [] and fake.token_requests == 0 and fake.posts == []
    assert _run(tmp_path, ctx, ["Ok@Example.test"])[0]["status"] == "ok"  # S5 intact: the client is built, one send
    assert ctx.calls == ["mail"] and len(fake.posts) == 1


def test_mail_table_from_config_local_toml_limits_recipients_and_mailboxes(tmp_path):
    assert (m := emailer._mail_cfg()).max_recipients == 25 and m.senders["default"].mode == "auto"  # absent table
    _toml(tmp_path, "[mail]\nmax_recipients = 2\n")
    ctx = _Ctx(fake := _Fake())
    with pytest.raises(MailGuardError, match="3 recipients exceed the limit of 2"):
        _run(tmp_path, ctx, [f"u{i}@example.test" for i in range(3)])
    assert ctx.calls == [] and _run(tmp_path, ctx, ["u0@example.test", "u1@example.test"])
    _toml(tmp_path, '[mail]\ndefault_sender = "ops"\n[mail.senders.ops]\nmode = "app"\nmailboxes = ["soc@example.test"]\n')
    ctx2 = _Ctx(fake2 := _Fake())
    with pytest.raises(MailGuardError, match="ceo@example.test"):
        _run(tmp_path, ctx2, ["a@example.test"], sender="ceo@example.test")
    assert ctx2.calls == [] and fake2.token_requests == 0
    assert _run(tmp_path, ctx2, ["a@example.test"], sender="SOC@example.test")


@pytest.mark.parametrize("text", ["[mail]\nbogus = 1\n", "[mail]\nmax_recipients = 'x'\n", "[mail\nbroken ="])
def test_a_malformed_mail_table_is_one_line_through_the_emailer(tmp_path, text):
    _toml(tmp_path, text)
    ctx = _Ctx(_Fake())
    with pytest.raises(MailGuardError) as ei:
        _run(tmp_path, ctx, ["a@example.test"])
    assert LINE.match(str(ei.value)) and len(str(ei.value)) <= 200 and ei.value.__cause__ is None and ctx.calls == []


# ---- Flow selection and one-line errors ----

ROLE_LINE = ("mail send failed: the app holds no application Mail.Send and no cached FORGE user token for delegated "
             "mail exists. Fix: grant application Mail.Send with admin consent, or sign in to FORGE")


NEUTRAL_APP = ("mail send failed: Graph refused the app send and no cached FORGE user token exists. "
               "Fix: grant application Mail.Send with admin consent, or sign in to FORGE")


def _jwt(**claims) -> str:  # a synthetic unsigned JWT: only the payload segment is ever read
    seg = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    return f"{seg({'alg': 'none'})}.{seg(claims)}.sig"


HELD_LINE = ("mail send failed: Graph refused the send although the app token holds Mail.Send. "
             "Fix: check the sender mailbox permissions or the application access policy")


def _resp(status, code=None, headers=None, body=None):
    def data():
        if body is None and code is None:
            raise ValueError("no json")
        return body if body is not None else {"error": {"code": code}}
    return SimpleNamespace(status_code=status, text=f"status={status}", json=data, headers=headers or {})


class _Graph(_Fake):
    def __init__(self, token, *replies):
        super().__init__()
        self.token, self.replies, self.urls, self._client = token, list(replies), [], None

    async def _token(self):
        self.token_requests += 1
        return self.token

    async def post(self, url, json=None, **kw):
        self.urls.append(url)
        return self.replies.pop(0)


def test_app_with_mail_send_sends_via_users_path_unchanged(tmp_path):
    tok = _jwt(roles=["Mail.Send"], idtyp="app")
    assert app_holds_mail_send(tok) is True and sendmail_path("app", SENDER) == f"/users/{SENDER}/sendMail"
    assert asyncio.run(choose_flow(SenderProfile("d", "auto"), tok, None)) == "app"
    g = _Graph(tok, _resp(202))
    _send(tmp_path, g, ["a@example.test"])
    assert g.urls == [f"/users/{SENDER}/sendMail"]


@pytest.mark.parametrize("tok", ["opaque-token", "a.b", _jwt(roles="Mail.Send"), 12345, None])
def test_unreadable_claims_still_use_the_app_path(tmp_path, tok):
    assert app_holds_mail_send(tok) is None
    g = _Graph(tok, _resp(202))
    _send(tmp_path, g, ["a@example.test"])
    assert g.urls == [f"/users/{SENDER}/sendMail"]


def test_no_role_no_source_attempts_app_and_maps_403_to_the_one_line_error(tmp_path):
    g = _Graph(_jwt(roles=["Mail.Read"]), _resp(403, "ErrorAccessDenied"))  # no AZURE_CLIENT_ID/cached account in tests
    assert app_holds_mail_send(g.token) is False and get_delegated_source() is None
    with pytest.raises(MailFlowError) as ei:
        _send(tmp_path, g, ["a@example.test"])
    assert g.urls == [f"/users/{SENDER}/sendMail"]  # the app WAS attempted: nothing pre-blocked it
    assert str(ei.value) == ROLE_LINE and LINE.match(ROLE_LINE) and len(ROLE_LINE) <= 200 and ei.value.__cause__ is None


@pytest.mark.parametrize("replies", [
    [_resp(403, "ErrorAccessDenied")],                                                          # draft refused
    [_resp(201, body={"id": "m1"}), _resp(401, "InvalidAuthenticationToken")],                  # upload session refused
    [_resp(201, body={"id": "m1"}), _resp(200, body={"uploadUrl": "https://u.test/x"}), _resp(403)]])  # final send
@pytest.mark.parametrize("tok,line", [(_jwt(roles=["Mail.Read"]), ROLE_LINE), ("garbage", NEUTRAL_APP),
                                      (_jwt(roles=["Mail.Send"]), HELD_LINE)])
def test_send_large_403_maps_to_the_same_line(tmp_path, monkeypatch, replies, tok, line):
    monkeypatch.setattr(emailer, "_MAX_ATTACHMENT_BYTES", 1)  # the 8-byte csv takes the upload-session path
    g = _Graph(tok, *replies)
    with patch.object(emailer, "retry_send", AsyncMock(return_value=_resp(200))), pytest.raises(MailFlowError) as ei:
        _send(tmp_path, g, ["a@example.test"])
    assert str(ei.value) == line and LINE.match(line) and len(line) <= 200 and g.replies == []  # stopped at the refused call


@pytest.mark.parametrize("claims,status,ok", [
    (_jwt(roles=["Mail.Read"]), 202, True), ("garbage", 202, True), (_jwt(roles=["Mail.Send"]), 202, True),
    (_jwt(roles=["Mail.Read"]), 403, False), ("garbage", 401, NEUTRAL_APP), (_jwt(roles=["Mail.Send"]), 403, HELD_LINE),
    (_jwt(scp="Mail.Send"), 401, HELD_LINE)])
def test_claims_only_choose_the_first_attempt_an_observed_send_result_decides(tmp_path, claims, status, ok):
    g = _Graph(claims, _resp(status, None if status == 202 else "ErrorAccessDenied"))
    if ok is True:
        _send(tmp_path, g, ["a@example.test"])
    else:
        with pytest.raises(MailFlowError) as ei:  # role held in the claims -> the mailbox/policy line, else the role line
            _send(tmp_path, g, ["a@example.test"])
        assert str(ei.value) == (ok or ROLE_LINE) and LINE.match(str(ei.value)) and ei.value.__cause__ is None
    assert len(g.urls) == 1


@pytest.mark.parametrize("resp", [
    _resp(403, "TooManyRequests"), _resp(403, "ApplicationThrottled"), _resp(401, "insufficient_claims"),
    _resp(403, "SomethingElse"), _resp(403, headers={"Retry-After": "30"}), _resp(400, "ErrorInvalidRecipients"),
    _resp(429, "TooManyRequests"), _resp(500, "generalException"), _resp(503)])
@pytest.mark.parametrize("tok", [_jwt(roles=["Mail.Read"]), _jwt(roles=["Mail.Send"]), "garbage"])
def test_a_non_permission_failure_is_never_mapped_to_the_role_line(tmp_path, resp, tok):
    g = _Graph(tok, resp)  # whatever the claims say: held, absent or unreadable
    with pytest.raises(RuntimeError) as ei:
        _send(tmp_path, g, ["a@example.test"])
    assert not isinstance(ei.value, MailFlowError) and "Mail.Send" not in str(ei.value)
    assert str(ei.value).startswith("sendMail failed: HTTP")


def test_choose_flow_by_profile():
    src, none_role = SimpleNamespace(identity="u@example.test"), _jwt(roles=[])
    pick = lambda mode, tok, s: asyncio.run(choose_flow(SenderProfile("p", mode), tok, s))  # noqa: E731
    assert pick("app", none_role, src) == "app" and pick("user", _jwt(roles=["Mail.Send"]), src) == "delegated"
    assert pick("auto", _jwt(roles=["Mail.Send"]), src) == "app" and pick("auto", "garbage", src) == "app"
    assert pick("auto", none_role, src) == "delegated" and pick("auto", none_role, None) == "app"
    with pytest.raises(MailFlowError, match="sign in to FORGE"):
        pick("user", none_role, None)


# ---- The delegated source is wired into the sender (fakes only: no real cache, token, network) ----

USER, OTHER, SHARED = "alice@example.test", "bob@example.test", "Shared@example.test"
CLIENT, TENANT = "1a2b3c4d-1111-2222-3333-444455556666", "99999999-aaaa-bbbb-cccc-000000000000"
LABEL = "MAIL application"       # the MAIL app until Graph names it; never its client id
CONSENT_LINE = f"mail send failed: Mail.Send is not consented on {LABEL}. Fix: ask an admin to consent it"
BOTH_LINE = (f"mail send failed: Mail.Send is not consented on {LABEL} and the app send was refused. "
             "Fix: ask an admin to consent it, or add application Mail.Send to the MAIL app")
SEND_AS = ("mail send failed: Graph says the signed-in user lacks Send As on the shared mailbox (HTTP 403). "
           "Fix: an Exchange admin grants Send As or Send on behalf")
USER_PROFILE = '[mail]\ndefault_sender = "me"\n[mail.senders.me]\nmode = "user"\n'
SHARED_PROFILE = USER_PROFILE + f'mailbox = "{SHARED}"\n'


class _Wire:
    """Fake FORGE sign-in cache + MSAL app + Graph transport; counts everything that must stay at zero."""

    def __init__(self):
        self.apps, self.silent, self.sends, self.app_tokens, self.clients, self.hits = 0, [], [], 0, 0, []
        self.result, self.replies = {"access_token": "deleg-tok"}, [_resp(202)]


@pytest.fixture()
def wire(monkeypatch):
    w = _Wire()
    monkeypatch.setenv("AZURE_CLIENT_ID", CLIENT)
    monkeypatch.setenv("AZURE_TENANT_ID", TENANT)
    monkeypatch.setattr(auth, "cached_usernames", lambda: [OTHER, USER])
    monkeypatch.setattr(auth, "has_cached_account", lambda: True)
    monkeypatch.setattr(auth, "_FORGE_USER", USER)  # reset by the conftest hook
    monkeypatch.setattr(emailer, "load_config", lambda: SimpleNamespace())

    def hit(*_a, **_k):
        w.hits.append(1)
        raise AssertionError("a prompt, a plain silent call or an app token was reached")

    class App:  # accounts[0] is the OTHER user on purpose
        def get_accounts(self):
            return [{"username": OTHER}, {"username": USER}]

        def acquire_token_silent_with_error(self, scopes, account=None, **kw):
            w.silent.append((list(scopes), account["username"]))
            return w.result
        acquire_token_silent = acquire_token_interactive = initiate_device_flow = acquire_token_by_device_code = hit

    def get_app(tenant, client, cfg_):
        w.apps += 1
        return App()

    async def send(client, method, url, headers=None, **kw):
        w.sends.append((method, url, headers["Authorization"], kw.get("json")))
        return w.replies.pop(0)

    def count_client(*_a, **_k):
        w.clients += 1
        raise AssertionError("an app client was built")

    async def app_token(*_a, **_k):
        w.app_tokens += 1
        raise AssertionError("an app token was requested")

    monkeypatch.setattr(auth, "get_public_app", get_app)
    monkeypatch.setattr("shared.platform.base.retry_send", send)
    monkeypatch.setattr("shared.platform.base.make_client", lambda c: SimpleNamespace(aclose=AsyncMock()))
    monkeypatch.setattr("shared.platform.graph.acquire_token_async", app_token)
    monkeypatch.setattr(emailer, "get_confidential_app", count_client)
    monkeypatch.setattr(emailer.GraphClient, "from_app", count_client)
    for name in ("acquire_token_interactive", "acquire_token_silent"):
        monkeypatch.setattr(msal.PublicClientApplication, name, hit, raising=False)
    yield w
    assert w.hits == []


def _go(tmp_path, g=None, to=("a@example.test",), **kw):
    return _send(tmp_path, g, list(to), **kw)


def _fails(tmp_path, g=None, **kw) -> str:
    with pytest.raises(MailFlowError) as ei:
        _go(tmp_path, g, **kw)
    text = str(ei.value)
    assert LINE.match(text) and len(text) <= 200 and ei.value.__cause__ is None
    return text


def test_delegated_branch_is_reachable_when_a_cached_account_exists(tmp_path, wire):
    src = get_delegated_source()
    assert src is not None and src.identity == USER and wire.apps == 0  # the recorded user, never accounts[0] (OTHER)
    assert get_delegated_source("BOB@example.test").identity == OTHER  # a profile's auth_username, case-insensitive
    assert get_delegated_source("nobody@example.test") is None  # not cached: no fallback to someone else
    _toml(tmp_path, USER_PROFILE)
    _go(tmp_path)
    assert wire.sends == [("post", "https://graph.microsoft.com/v1.0/me/sendMail", "Bearer deleg-tok", wire.sends[0][3])]
    assert wire.silent == [(["Mail.Send"], USER)] and wire.app_tokens == wire.clients == 0


def test_app_without_the_role_and_a_cached_account_uses_me_sendmail(tmp_path, wire):
    g = _Graph(_jwt(roles=["Mail.Read"]), _resp(202))  # auto profile: claims say no Mail.Send -> delegated first
    _go(tmp_path, g)
    assert g.urls == [] and [x[1] for x in wire.sends] == ["https://graph.microsoft.com/v1.0/me/sendMail"]
    assert wire.sends[0][2] == "Bearer deleg-tok"


def test_shared_mailbox_profile_uses_users_mailbox_path(tmp_path, wire):
    _toml(tmp_path, SHARED_PROFILE)
    _go(tmp_path)
    assert [x[1] for x in wire.sends] == [f"https://graph.microsoft.com/v1.0/users/{SHARED}/sendMail"]
    assert wire.silent == [(["Mail.Send.Shared"], USER)]  # only the shared scope for a shared mailbox


def test_profile_user_forces_delegated(tmp_path, wire):
    _toml(tmp_path, USER_PROFILE)
    g = _Graph(_jwt(roles=["Mail.Send"], idtyp="app"), _resp(202))  # the app could send; the profile says no
    _go(tmp_path, g)
    assert g.token_requests == 0 and g.urls == [] and len(wire.sends) == 1


def test_profile_app_never_uses_delegated(tmp_path, wire):
    _toml(tmp_path, '[mail]\ndefault_sender = "a"\n[mail.senders.a]\nmode = "app"\nmailboxes = ["soc@example.test"]\n')
    g = _Graph(_jwt(roles=["Mail.Read"]), _resp(202))
    _go(tmp_path, g)
    assert g.urls == [f"/users/{SENDER}/sendMail"] and wire.silent == [] and wire.sends == [] and wire.apps == 0


def test_unattended_run_with_no_cached_account_gives_the_one_line_error_not_a_skip_and_no_prompt(tmp_path, wire, monkeypatch):
    monkeypatch.setattr(auth, "has_cached_account", lambda: False)
    monkeypatch.setattr(auth, "cached_usernames", lambda: [])
    _toml(tmp_path, USER_PROFILE)
    ctx = _Ctx(fake := _Fake())
    with pytest.raises(MailFlowError, match="sign in to FORGE") as ei:
        _run(tmp_path, ctx, ["a@example.test"])  # emailer.run: refused before ctx.client() is called
    assert LINE.match(str(ei.value)) and len(str(ei.value)) <= 200
    assert ctx.calls == [] and fake.token_requests == 0 and wire.sends == [] and wire.apps == 0 and wire.silent == []


def test_user_profile_without_a_source_is_refused_before_any_client_or_app_token(tmp_path, wire, monkeypatch):
    monkeypatch.setattr(auth, "has_cached_account", lambda: False)
    _toml(tmp_path, USER_PROFILE)
    with pytest.raises(MailFlowError, match="sign in to FORGE"):  # graph_client=None: today's call shape builds the app client
        asyncio.run(emailer._send(tenant_id="t", client_id="c", client_secret="s", sender_upn=SENDER,
                                  to_addresses=["a@example.test"], subject="s", body_text="b", csv_path=_csv(tmp_path)))
    assert wire.clients == 0 and wire.app_tokens == 0 and wire.apps == 0 and wire.sends == []


def test_delegated_attachment_over_3_mib_is_a_clear_error(tmp_path, wire):
    exact = ("mail send failed: delegated sending of attachments over 3 MiB is not supported yet. "
             "Fix: use the application permission or attach less data")
    _toml(tmp_path, USER_PROFILE)
    big = tmp_path / "big.csv"
    big.write_bytes(b"x" * (3 * 1024 * 1024 + 1))
    with pytest.raises(MailFlowError) as ei:
        asyncio.run(emailer._send(graph_client=None, sender_upn=SENDER, to_addresses=["a@example.test"], subject="s",
                                  body_text="b", csv_path=big))
    assert str(ei.value) == exact and wire.silent == [] and wire.sends == []  # before any token
    big.write_bytes(b"x" * (3 * 1024 * 1024))  # exactly the inline ceiling still sends
    asyncio.run(emailer._send(graph_client=None, sender_upn=SENDER, to_addresses=["a@example.test"], subject="s",
                              body_text="b", csv_path=big))
    assert len(wire.sends) == 1


def test_delegated_client_never_requests_an_app_token(tmp_path, wire):
    from shared.mail_flow import delegated_client
    _toml(tmp_path, USER_PROFILE)
    _go(tmp_path)
    client = delegated_client(SimpleNamespace(), get_delegated_source())
    assert client._app is None and client._failbacks == []
    wire.result = {"error": "invalid_grant", "error_description": "AADSTS65001: not consented"}
    _fails(tmp_path)  # a failing delegated token is an error, never an app-token fallback
    assert wire.app_tokens == 0 and wire.clients == 0


def test_get_delegated_source_with_no_cached_account_builds_no_msal_app_and_makes_no_network_call(wire, monkeypatch):
    def boom(*_a, **_k):
        raise AssertionError("an MSAL app or the network was reached")
    monkeypatch.setattr(auth, "has_cached_account", lambda: False)
    monkeypatch.setattr(auth, "get_public_app", boom)
    monkeypatch.setattr(msal, "PublicClientApplication", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    assert get_delegated_source() is None and get_delegated_source(USER) is None
    monkeypatch.delenv("AZURE_CLIENT_ID")  # no FORGE sign-in client id: nothing to resolve
    monkeypatch.setattr(auth, "has_cached_account", lambda: True)
    assert get_delegated_source() is None


def test_get_delegated_source_with_a_cached_account_still_builds_no_app_until_the_token_is_requested(wire, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network")))
    src = get_delegated_source()
    assert src is not None and wire.apps == 0 and wire.silent == []
    assert asyncio.run(src.access_token()) == "deleg-tok"
    assert wire.apps == 1 and wire.silent == [(["Mail.Send"], USER)]


def test_two_cached_accounts_and_no_recorded_user_select_nobody(wire, monkeypatch):
    monkeypatch.setattr(auth, "_FORGE_USER", None)
    assert get_delegated_source() is None  # never accounts[0]
    monkeypatch.setattr(auth, "cached_usernames", lambda: [USER])
    assert get_delegated_source().identity == USER  # exactly one cached account is the signed-in user
    monkeypatch.setattr(auth, "_FORGE_USER", OTHER)  # recorded but not cached: not trusted
    monkeypatch.setattr(auth, "cached_usernames", lambda: [USER, "carol@example.test"])
    assert get_delegated_source() is None
    monkeypatch.setattr(auth, "cached_usernames", lambda: [USER])  # recorded OTHER, only USER cached: never substituted
    assert get_delegated_source() is None


def test_send_as_403_maps_to_the_one_line_error(tmp_path, wire):
    """Only the vendor-cited ErrorSendAsDenied is a Send As statement; every other delegated failure is a
    one-line error that states the HTTP status and the flow, never a cause nobody observed, never a username."""
    _toml(tmp_path, SHARED_PROFILE)
    wire.replies = [_resp(403, "ErrorSendAsDenied")]
    assert _fails(tmp_path) == SEND_AS
    for reply in (_resp(403, "ErrorAccessDenied"), _resp(403, "Authorization_RequestDenied"), _resp(403, "SomethingElse"),
                  _resp(403, "TooManyRequests"), _resp(403, headers={"Retry-After": "5"}), _resp(429, headers={"Retry-After": "5"}),
                  _resp(403, "insufficient_claims"), _resp(401, "InvalidAuthenticationToken"),
                  _resp(400, "ErrorInvalidRecipients"), _resp(500)):
        wire.replies = [reply]  # not a Send As gap: never mapped
        text = _fails(tmp_path)
        assert "Send As" not in text and f"HTTP {reply.status_code}" in text and USER not in text and SHARED not in text
    _toml(tmp_path, USER_PROFILE)  # a 403 on /me is not a Send As statement either, but it is a one-line error
    for code in ("ErrorAccessDenied", "ErrorSendAsDenied"):
        wire.replies = [_resp(403, code)]
        text = _fails(tmp_path)
        assert "Send As" not in text and "HTTP 403" in text and "Fix: " in text and USER not in text


def test_recipient_guard_runs_before_the_delegated_token(tmp_path, wire):
    _toml(tmp_path, USER_PROFILE)
    with pytest.raises(MailGuardError):
        _go(tmp_path, to=("a@evil.test",))
    assert wire.apps == 0 and wire.silent == [] and wire.sends == []


@pytest.mark.parametrize("box", ["a/b@example.test", "../x@example.test", "x@example.test?a=1", "x@example.test#f",
                                 "x%2f@example.test", "x y@example.test", "é@example.test", "x@exämple.test",
                                 "x@example.test/../me", "x@example.test\n", "me", "a@b@example.test"])
def test_a_hostile_shared_mailbox_never_reaches_the_path_or_the_token(tmp_path, wire, box):
    _toml(tmp_path, USER_PROFILE + f"mailbox = {json.dumps(box)}\n")
    with pytest.raises(MailGuardError):
        _go(tmp_path)
    with pytest.raises(MailGuardError):
        sendmail_path("delegated", SENDER, box)
    assert wire.apps == 0 and wire.silent == [] and wire.sends == []


def test_aadsts65001_silent_failure_is_the_normal_not_consented_one_line_error(tmp_path, wire):
    _toml(tmp_path, USER_PROFILE)
    wire.result = {"error": "invalid_grant", "error_description": "AADSTS65001: The user or administrator has not consented"}
    assert _fails(tmp_path) == CONSENT_LINE
    assert wire.sends == [] and wire.silent == [(["Mail.Send"], USER)]


def test_claims_without_mail_send_and_delegated_not_consented_still_attempts_the_app_path_once(tmp_path, wire):
    wire.result = {"error": "invalid_grant", "error_description": "AADSTS65001: not consented"}
    g = _Graph(_jwt(roles=["Mail.Read"]), _resp(403, "ErrorAccessDenied"))
    assert _fails(tmp_path, g) == BOTH_LINE and len(BOTH_LINE) <= 200
    assert g.urls == [f"/users/{SENDER}/sendMail"] and wire.sends == []  # the app was tried exactly once
    auth.record_app_name(CLIENT, "Long Name " * 12)  # a 120-char tenant-controlled display name still fits one line
    g = _Graph(_jwt(roles=["Mail.Read"]), _resp(403, "ErrorAccessDenied"))
    long_line = _fails(tmp_path, g)
    assert len(long_line) <= 200 and long_line.endswith("add application Mail.Send to the MAIL app") and "…" in long_line


def test_app_path_success_after_a_delegated_65001_is_reported_sent_not_failed(tmp_path, wire):
    wire.result = {"error": "invalid_grant", "error_description": "AADSTS65001: not consented"}
    g = _Graph(_jwt(roles=["Mail.Read"]), _resp(202))
    _go(tmp_path, g)  # no exception
    assert g.urls == [f"/users/{SENDER}/sendMail"] and wire.sends == []
    wire.result = {"error": "invalid_grant", "error_description": "AADSTS70043: expired"}  # any OTHER delegated failure
    g = _Graph(_jwt(roles=["Mail.Read"]), _resp(202))
    assert "sign-in expired" in _fails(tmp_path, g) and g.urls == []  # is final: the app is not tried


def test_default_path_never_reaches_the_real_token_cache(monkeypatch, tmp_path):
    """Guard for tests/conftest.py _no_real_token_cache_via_sender: a leaked sign-in id + no opt-in = no real cache read."""
    def real_path(*_a, **_k):
        raise AssertionError("the real token-cache path was resolved")
    monkeypatch.setattr(auth, "_cache_path", real_path)
    monkeypatch.setenv("AZURE_CLIENT_ID", CLIENT)  # as if leaked by an earlier test
    assert getattr(auth._get_token_cache(), "forge_test_isolated", False)  # the conftest in-memory cache, not the real one
    assert auth.cached_usernames() == [] and auth.has_cached_account() is False and auth.forge_signed_in_username() is None
    assert get_delegated_source() is None
    g = _Graph(_jwt(roles=["Mail.Read"]), _resp(403, "ErrorAccessDenied"))
    with pytest.raises(MailFlowError):  # auto profile: the app is attempted, no delegated source exists
        _send(tmp_path, g, ["a@example.test"])
    assert g.urls == [f"/users/{SENDER}/sendMail"]


# ---- The UI addon never builds the MAIL app for a signed-in-user profile ----

def _addon(tmp_path, ctx, monkeypatch):
    from utilities import emailer_addon
    monkeypatch.setattr(emailer_addon._module, "load_config", lambda: SimpleNamespace())  # the addon execs its own emailer copy
    return asyncio.run(emailer_addon.run(ctx, to="a@example.test", subject="s", body="b", csv_content="a,b\n1,2\n"))


def test_addon_user_profile_without_a_cached_user_is_refused_before_any_client_or_token(tmp_path, wire, monkeypatch):
    monkeypatch.setattr(auth, "has_cached_account", lambda: False)
    _toml(tmp_path, USER_PROFILE)
    ctx = _Ctx(fake := _Fake())
    with pytest.raises(MailFlowError, match="sign in to FORGE") as ei:
        _addon(tmp_path, ctx, monkeypatch)
    assert LINE.match(str(ei.value)) and len(str(ei.value)) <= 200
    assert ctx.calls == [] and fake.token_requests == 0 and wire.apps == 0 and wire.silent == [] and wire.sends == []


def test_addon_user_profile_with_a_cached_user_sends_delegated_with_no_mail_credentials(tmp_path, wire, monkeypatch):
    _toml(tmp_path, USER_PROFILE)
    ctx = _Ctx(fake := _Fake(), env={"MAIL_SENDER_UPN": SENDER})  # no MAIL_CLIENT_ID/SECRET: a real ctx.client("mail") would raise
    assert _addon(tmp_path, ctx, monkeypatch)[0]["status"] == "ok"
    assert [x[1] for x in wire.sends] == ["https://graph.microsoft.com/v1.0/me/sendMail"] and wire.sends[0][2] == "Bearer deleg-tok"
    assert ctx.calls == [] and fake.token_requests == 0 and wire.app_tokens == wire.clients == 0


@pytest.mark.parametrize("toml", ["", '[mail]\ndefault_sender = "a"\n[mail.senders.a]\nmode = "app"\nmailboxes = ["soc@example.test"]\n'])
def test_addon_auto_and_app_profiles_still_build_the_app_client_after_the_guards(tmp_path, wire, monkeypatch, toml):
    _toml(tmp_path, toml)
    ctx = _Ctx(g := _Graph(_jwt(roles=["Mail.Send"]), _resp(202)))
    assert _addon(tmp_path, ctx, monkeypatch)[0]["status"] == "ok"
    assert set(ctx.calls) == {"mail"} and g.urls == [f"/users/{SENDER}/sendMail"] and wire.sends == []  # addon + run each ask
    ctx = _Ctx(_Fake())
    with pytest.raises(MailGuardError):  # the guard still runs before the client
        asyncio.run(__import__("utilities.emailer_addon", fromlist=["run"]).run(ctx, to="a@evil.test", csv_content="a\n1\n"))
    assert ctx.calls == []


# ---- an app refusal tries a present delegated token; the error states only what was observed ----

_APP_DENIED = lambda: _resp(403, "ErrorAccessDenied")  # noqa: E731


@pytest.mark.parametrize("claims", ["garbage", _jwt(roles=["Mail.Send"]), _jwt(roles=["Mail.Read"])],
                         ids=["unreadable", "claims-hold-it", "claims-lack-it"])
def test_app_403_with_a_cached_user_tries_the_delegated_token_whatever_the_claims(tmp_path, wire, claims):
    g = _Graph(claims, _APP_DENIED())
    wire.result = {"access_token": "deleg-tok"}
    if claims != _jwt(roles=["Mail.Read"]):  # claims lacking it already choose delegated first: the app is not tried
        _go(tmp_path, g)
        assert g.urls == [f"/users/{SENDER}/sendMail"]
    else:
        _go(tmp_path, g)
        assert g.urls == []
    assert [x[1] for x in wire.sends] == ["https://graph.microsoft.com/v1.0/me/sendMail"] and len(wire.silent) == 1


def test_app_403_then_a_failing_delegated_send_is_one_line_naming_both_outcomes(tmp_path, wire):
    g = _Graph("garbage", _APP_DENIED())
    wire.result = {"error": "invalid_grant", "error_description": "AADSTS70043: expired"}
    line = _fails(tmp_path, g)
    assert line.startswith("mail send failed: the app send was refused and ") and "holds no application" not in line
    assert "sign in to FORGE" in line and len(wire.silent) == 1 and g.urls == [f"/users/{SENDER}/sendMail"]


def test_app_403_then_an_unconsented_delegated_scope_is_the_both_refused_line(tmp_path, wire):
    g = _Graph(_jwt(roles=["Mail.Send"]), _APP_DENIED())
    wire.result = {"error": "invalid_grant", "error_description": "AADSTS65001: consent required"}
    assert _fails(tmp_path, g) == BOTH_LINE


def test_app_403_then_a_delegated_403_names_both_refusals_without_ids_or_usernames(tmp_path, wire):
    g = _Graph("garbage", _APP_DENIED())
    wire.replies = [_resp(403, "ErrorAccessDenied")]
    line = _fails(tmp_path, g)
    assert line.startswith("mail send failed: the app send was refused and ") and "HTTP 403" in line
    assert USER not in line and "holds no application" not in line


def test_a_profile_pinned_to_app_never_tries_the_delegated_token(tmp_path, wire):
    _toml(tmp_path, '[mail]\ndefault_sender = "a"\n[mail.senders.a]\nmode = "app"\nmailboxes = ["soc@example.test"]\n')
    g = _Graph("garbage", _APP_DENIED())
    with pytest.raises(MailFlowError):
        _go(tmp_path, g)
    assert wire.silent == [] and wire.sends == []


@pytest.mark.parametrize("reply", [_resp(500), _resp(400, "ErrorInvalidRecipients"), _resp(403, "TooManyRequests")])
def test_a_non_permission_app_failure_does_not_try_the_delegated_token(tmp_path, wire, reply):
    g = _Graph("garbage", reply)
    with pytest.raises(RuntimeError):
        _go(tmp_path, g)
    assert wire.silent == [] and wire.sends == []


@pytest.mark.parametrize("claims,line", [("garbage", NEUTRAL_APP), (_jwt(roles=["Mail.Read"]), ROLE_LINE)])
def test_no_cached_user_the_app_refusal_claims_only_what_was_seen(tmp_path, claims, line):
    g = _Graph(claims, _APP_DENIED())
    with pytest.raises(MailFlowError) as ei:
        _send(tmp_path, g, ["a@example.test"])
    assert str(ei.value) == line and LINE.match(line) and len(line) <= 200


# ---- T45e2 (R-02, R-08): a non-MailFlowError delegated failure is a fixed class-only line; mode app states what is true ----

_RAW_SECRET = "line1\nBearer eyJhbGciOi.secret-looking-token https://graph.example.test/v1.0/me/sendMail " + "z" * 300


@pytest.mark.parametrize("exc", [
    pytest.param(__import__("httpx").ReadTimeout(""), id="ReadTimeout"),
    pytest.param(__import__("httpx").ConnectTimeout(""), id="ConnectTimeout"),
    pytest.param(KeyError("x"), id="KeyError"),
    pytest.param(RuntimeError(_RAW_SECRET), id="RuntimeError-multiline-secret"),
    pytest.param(ValueError(_RAW_SECRET), id="ValueError-multiline-secret"),
    pytest.param(type("X" * 300, (Exception,), {})(_RAW_SECRET), id="huge-class-name"),
], )
def test_a_non_mailflow_delegated_failure_after_an_app_403_is_a_fixed_class_only_line(tmp_path, wire, monkeypatch, exc):
    async def boom(client, method, url, headers=None, **kw):
        raise exc
    monkeypatch.setattr("shared.platform.base.retry_send", boom)
    g = _Graph("garbage", _APP_DENIED())
    with pytest.raises(MailFlowError) as ei:
        _go(tmp_path, g)
    text = str(ei.value)
    assert LINE.match(text) and len(text) <= 200 and "\n" not in text and "Fix:" in text
    assert "secret-looking" not in text and "Bearer" not in text and "graph.example.test" not in text
    assert "line1" not in text and "zzzz" not in text and ei.value.__cause__ is None
    assert text.startswith("mail send failed: the app send was refused and ")
    assert f"({type(exc).__name__[:40]})." in text


@pytest.mark.parametrize("claims", ["garbage", _jwt(roles=["Mail.Read"])], ids=["unreadable", "claims-lack-it"])
def test_a_profile_pinned_to_app_with_a_cached_user_does_not_say_no_user_token_exists(tmp_path, wire, claims):
    _toml(tmp_path, '[mail]\ndefault_sender = "a"\n[mail.senders.a]\nmode = "app"\nmailboxes = ["soc@example.test"]\n')
    assert auth.has_cached_account() is True
    line = _fails(tmp_path, _Graph(claims, _APP_DENIED()))
    assert "no cached" not in line and "never uses the signed-in user" in line and "Graph refused the app send" in line
    assert "set the profile mode to auto" in line and wire.silent == [] and wire.sends == []


def test_a_profile_pinned_to_app_whose_token_holds_mail_send_keeps_the_held_line(tmp_path, wire):
    _toml(tmp_path, '[mail]\ndefault_sender = "a"\n[mail.senders.a]\nmode = "app"\nmailboxes = ["soc@example.test"]\n')
    from shared.mail_flow import NO_MAIL_SEND_HELD
    assert _fails(tmp_path, _Graph(_jwt(roles=["Mail.Send"]), _APP_DENIED())) == NO_MAIL_SEND_HELD


# ---- T3 (I-02, I-03): one head on the combined line; one fixed log line when the delegated retry rescues an app 403 ----

_RESCUE_LOG = "sent via the signed-in user after the application was refused"
AUTO_BAD_BOX = '[mail]\ndefault_sender = "me"\n[mail.senders.me]\nmode = "auto"\nmailbox = "a/b@example.test"\n'


def test_a_mailguarderror_from_sendmail_path_after_an_app_403_keeps_one_head(tmp_path, wire):
    _toml(tmp_path, AUTO_BAD_BOX)
    g = _Graph("garbage", _APP_DENIED())
    with pytest.raises(MailFlowError) as ei:
        _go(tmp_path, g)
    text = str(ei.value)
    assert isinstance(ei.value.__cause__, type(None)) and LINE.match(text) and len(text) <= 200
    assert len(re.findall(r"mail [a-z ]+: ", text)) == 1, text  # exactly one "mail ...:" head
    assert text.startswith("mail send failed: ") and "Fix: " in text
    assert "app send was refused" in text and wire.sends == []


@pytest.mark.parametrize("prefix", ["mail recipients refused", "mail send failed", "mail sender refused"])
def test_the_combined_line_has_one_head_whatever_the_guard_prefix(prefix):
    from shared.mail_flow import _refuse, app_then_delegated_failed
    line = str(app_then_delegated_failed(_refuse("no recipients were given", "supply one", prefix)))
    assert LINE.match(line) and len(line) <= 200 and line.startswith("mail send failed: ")
    assert len(re.findall(r"mail [a-z ]+: ", line)) == 1, line
    assert "no recipients were given" in line and line.endswith("Fix: supply one")


def _rescue_records(caplog):
    return [r for r in caplog.records if r.getMessage() == _RESCUE_LOG]


def test_a_delegated_retry_that_succeeds_after_an_app_403_logs_one_fixed_line(tmp_path, wire, caplog):
    import logging
    wire.result = {"access_token": "deleg-tok"}
    g = _Graph("garbage", _APP_DENIED())
    with caplog.at_level(logging.DEBUG):
        _go(tmp_path, g)
    recs = _rescue_records(caplog)
    assert len(recs) == 1 and recs[0].args in ((), None) and recs[0].exc_info is None
    text = " ".join(r.getMessage() for r in caplog.records)
    assert "a@example.test" not in text and USER not in text and SENDER not in text and TENANT not in text and CLIENT not in text


def test_the_rescue_line_is_absent_when_nothing_was_rescued(tmp_path, wire, caplog):
    import logging
    with caplog.at_level(logging.DEBUG):
        _go(tmp_path, _Graph("garbage", _resp(202)))  # app send accepted
        _toml(tmp_path, USER_PROFILE)
        _go(tmp_path)  # delegated first, no app attempt
        _toml(tmp_path, "")
        g = _Graph("garbage", _APP_DENIED())
        wire.replies = [_resp(403, "ErrorAccessDenied")]
        with pytest.raises(MailFlowError):
            _go(tmp_path, g)  # app 403 then delegated 403
    assert _rescue_records(caplog) == []
