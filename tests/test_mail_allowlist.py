"""MAIL_RO_ALLOWED_DOMAINS counts only when the RO unlock injected it; fail closed for external recipients.

Synthetic example.test domains and fake clients only: no real addresses, tenants or secrets.
"""
from __future__ import annotations

import asyncio
import os
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from shared import config as cfg
from shared import secrets as S
from shared.config import (
    NON_CREDENTIAL_RO_KEYS,
    effective_allowed_domains,
    permitted_recipient_domains,
    recipient_permitted,
)

KEY = "MAIL_RO_ALLOWED_DOMAINS"
ROOT = Path(__file__).resolve().parent.parent
NO_MAILBOX = "mail send failed: no sender mailbox is configured. Fix: set MAIL_SENDER_UPN"


def test_empty_allowlist_allows_only_the_senders_own_domain_case_insensitively():
    permitted = permitted_recipient_domains("Analyst@Example.TEST", effective_allowed_domains({}, []))
    assert permitted == frozenset({"example.test"})
    assert recipient_permitted("SOC@EXAMPLE.test", permitted)
    assert recipient_permitted("  soc@example.test ", permitted)
    # subdomain / prefix / suffix / homoglyph confusion all fail closed
    for bad in ("x@other.test", "x@evil-example.test", "x@sub.example.test", "x@example.test.evil.test",
                "x@examp1e.test", "x@exаmple.test", "x@example.test.", "x@@example.test",
                "x@evil.test@example.test", "example.test", "", "x@"):
        assert not recipient_permitted(bad, permitted), bad


def test_non_empty_allowlist_adds_domains_to_the_own_domain():
    allowed = effective_allowed_domains({KEY: "partner.test"}, [KEY])
    permitted = permitted_recipient_domains("a@example.test", allowed)
    assert permitted == frozenset({"example.test", "partner.test"})
    assert recipient_permitted("b@Partner.TEST", permitted)
    assert not recipient_permitted("b@sub.partner.test", permitted)
    assert not recipient_permitted("b@evil-partner.test", permitted)


@pytest.mark.parametrize("sender", ["", "   ", None, "no-at-sign", "a@", "@example.test", "a@@example.test"])
def test_no_sender_mailbox_refuses_every_recipient_with_the_one_line_error(sender):
    with pytest.raises(ValueError) as ei:
        permitted_recipient_domains(sender, frozenset({"partner.test"}))
    assert str(ei.value) == NO_MAILBOX


def test_s5_csv_email_to_an_internal_recipient_works_with_no_allowlist_key(tmp_path, monkeypatch):
    from utilities import emailer

    monkeypatch.delenv(KEY, raising=False)
    csv = tmp_path / "r.csv"
    csv.write_text("a,b\n1,2\n", encoding="utf-8")
    sent: list[dict] = []

    class _Resp:
        status_code = 202
        text = ""

    class _Graph:
        async def post(self, url, json=None, **kw):
            sent.append({"url": url, "json": json})
            return _Resp()

    ctx = SimpleNamespace(client=lambda name, write=False: _Graph())
    sender, to = "soc@example.test", ["analyst@Example.TEST"]
    permitted = permitted_recipient_domains(sender, effective_allowed_domains(os.environ, S.ro_injected_keys()))
    assert all(recipient_permitted(a, permitted) for a in to)
    out = asyncio.run(emailer.run(ctx, sender_upn=sender, to_addresses=to, subject="s", body_text="b", csv_path=csv))
    assert out[0]["status"] == "ok"
    assert sent and sent[0]["url"] == "/users/soc@example.test/sendMail"


def test_value_planted_in_config_toml_config_local_env_and_shell_is_ignored_when_the_bundle_lacks_the_key(
        tmp_path, monkeypatch):
    planted = f"{KEY.lower()} = \"evil.test\""
    (tmp_path / "config.toml").write_text(f"[mail]\n{planted}\n", encoding="utf-8")
    (tmp_path / "config.local.toml").write_text(f"[mail]\n{planted}\n", encoding="utf-8")
    (tmp_path / ".env").write_text(f"{KEY}=evil.test\n", encoding="utf-8")
    monkeypatch.setenv(KEY, "evil.test")  # shell
    try:
        cfg.load(tmp_path)
    except Exception:
        pass  # a loader that rejects the planted table is also fine; the allowlist must still be empty
    # RO unlocked, but the bundle lacks the key: the injected list names other keys only
    assert effective_allowed_domains(os.environ, ["SENTINEL_RO_CLIENT_ID"]) == frozenset()
    assert effective_allowed_domains(os.environ, []) == frozenset()
    assert effective_allowed_domains(os.environ, [KEY.lower(), "MAIL_ALLOWED_DOMAINS"]) == frozenset()


def test_value_from_the_ro_bundle_is_used(monkeypatch):
    monkeypatch.setenv(KEY, "planted.test")  # makes monkeypatch restore the env after the injection
    monkeypatch.setattr(S, "_RO_INJECTED_KEYS", [])
    injected = S._inject_ro_env({KEY: "Partner.test"})
    monkeypatch.setattr(S, "_RO_INJECTED_KEYS", injected)
    assert KEY in S.ro_injected_keys()
    assert effective_allowed_domains(os.environ, S.ro_injected_keys()) == frozenset({"partner.test"})


def test_ro_locked_gives_an_empty_allowlist(monkeypatch):
    monkeypatch.setenv(KEY, "planted.test")
    monkeypatch.setattr(S, "_RO_INJECTED_KEYS", [])
    monkeypatch.setattr(S, "_RO_INJECTED_KEYS", S._inject_ro_env({KEY: "partner.test"}))
    assert effective_allowed_domains(os.environ, S.ro_injected_keys()) == frozenset({"partner.test"})
    S.lock_ro()
    assert S.ro_injected_keys() == []
    assert effective_allowed_domains(os.environ, S.ro_injected_keys()) == frozenset()
    # even a value left behind in the environment is not trusted once the unlock list no longer names it
    monkeypatch.setenv(KEY, "leftover.test")
    assert effective_allowed_domains(os.environ, S.ro_injected_keys()) == frozenset()


def test_key_is_excluded_from_the_unlock_short_circuit(monkeypatch, tmp_path):
    assert KEY in NON_CREDENTIAL_RO_KEYS and cfg._is_ro_shaped_key(KEY)
    (tmp_path / S.RO_KEY_ARTIFACT).write_text('{"version": 2}', encoding="utf-8")
    (tmp_path / S.RO_BUNDLE).write_bytes(b"dummy-bundle")
    import keyring
    monkeypatch.setattr(keyring, "get_password", lambda svc, key: None)
    monkeypatch.setattr(cfg, "_repo_root", lambda: tmp_path)
    monkeypatch.setattr(S, "_repo_root", lambda: tmp_path)
    for k in list(os.environ):
        if cfg._is_ro_shaped_key(k):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv(KEY, "planted.test")  # the ONLY RO-shaped key present
    calls = {"n": 0}

    async def _fake_unlock(root, cfg_obj, on_message=None) -> None:
        calls["n"] += 1

    monkeypatch.setattr(S, "unlock_ro_via_web", _fake_unlock)
    cfg._ensure_secrets_loaded_sync()
    assert calls["n"] == 1, "a planted allowlist key must not stand in for a live RO unlock"


def test_domains_are_normalised_lowercase_and_deduped():
    raw = " Example.TEST , example.test,, B.test ,\tb.TEST, "
    assert effective_allowed_domains({KEY: raw}, [KEY]) == frozenset({"example.test", "b.test"})
    assert effective_allowed_domains({KEY: ""}, [KEY]) == frozenset()
    assert effective_allowed_domains({KEY: " , ,"}, [KEY]) == frozenset()
    assert effective_allowed_domains({}, [KEY]) == frozenset()


def test_template_key_present_and_registry_template_keys_updated():
    from shared.platform import registry

    lines = (ROOT / "ro-template.env").read_text(encoding="utf-8").splitlines()
    assert lines.count(f"{KEY}=") == 1, "names-only: exactly one empty MAIL_RO_ALLOWED_DOMAINS= line"
    assert not any(re.match(rf"^{KEY}=.+", ln) for ln in lines)
    assert KEY in registry.get("mail").template_keys


def test_injected_key_list_membership_is_a_set_test_and_junk_grants_nothing():
    env = {KEY: "partner.test"}
    assert effective_allowed_domains(env, (KEY,)) == frozenset({"partner.test"})
    for junk in (KEY, "X" + KEY + "X", KEY.encode(), None, 5):  # a str is a substring test; None raises
        assert effective_allowed_domains(env, junk) == frozenset(), junk


def test_domain_of_is_public_and_a_non_ascii_domain_never_folds_to_ascii():
    from shared.config import domain_of

    assert domain_of(" A@Example.TEST ") == "example.test"
    assert "\u212a".lower() == "k" and domain_of("x@\u212amart.test") == ""  # the Kelvin sign trap
    assert not recipient_permitted("x@\u212amart.test", frozenset({"kmart.test"}))
