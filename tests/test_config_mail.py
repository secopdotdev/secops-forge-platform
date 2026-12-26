"""[mail] config table and sender profiles: fail-loud validation."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from shared.config import MailConfig, SenderProfile, load_mail_config

LINE = re.compile(r"^[^\n]+: [^\n]+(\.|…) Fix: [^\n]+$")
ROOT = Path(__file__).resolve().parent.parent


def _err(raw) -> str:
    with pytest.raises(ValueError) as ei:
        load_mail_config(raw)
    return str(ei.value)


def test_absent_table_gives_the_default_auto_profile_from_mail_sender_upn(monkeypatch):
    monkeypatch.setenv("MAIL_SENDER_UPN", "soc@example.test")
    cfg = load_mail_config(None)
    assert isinstance(cfg, MailConfig)
    assert cfg.default_sender == "default"
    assert cfg.max_recipients == 25
    p = cfg.senders["default"]
    assert isinstance(p, SenderProfile)
    assert (p.name, p.mode, p.mailbox) == ("default", "auto", "soc@example.test")
    monkeypatch.delenv("MAIL_SENDER_UPN")
    assert load_mail_config({}).senders["default"].mailbox == ""


def test_unknown_key_fails_loud_one_line():
    for raw in ({"bogus": 1}, {"senders": {"a": {"mode": "app", "bogus": 1}}}):
        msg = _err(raw)
        assert "bogus" in msg and msg.startswith("mail config invalid: ")
        assert "\n" not in msg


def test_unknown_mode_fails_loud():
    msg = _err({"senders": {"a": {"mode": "carrier-pigeon"}}})
    assert "carrier-pigeon" in msg and "Fix: " in msg


def test_service_account_mode_is_refused_with_the_fix():
    assert _err({"senders": {"a": {"mode": "service_account"}}}) == (
        "mail config invalid: mode service_account is not supported (the sender is the "
        "signed-in user). Fix: use mode user, app or auto"
    )


def test_max_recipients_bounds():
    assert load_mail_config({"max_recipients": 1}).max_recipients == 1
    assert load_mail_config({"max_recipients": 500}).max_recipients == 500
    for bad in (0, 501, -3, "9", True):
        assert "max_recipients" in _err({"max_recipients": bad})


def test_app_mode_mailboxes_parsed():
    cfg = load_mail_config({
        "default_sender": "ops",
        "senders": {"ops": {"mode": "app", "mailboxes": ["a@example.test", "b@example.test"],
                            "auth_username": "svc@example.test"}},
    })
    p = cfg.senders["ops"]
    assert p.mode == "app" and p.mailboxes == ("a@example.test", "b@example.test")
    assert p.auth_username == "svc@example.test" and cfg.default_sender == "ops"
    assert "default_sender" in _err({"default_sender": "nope", "senders": {"ops": {}}})


def test_config_toml_schema_has_no_addresses():
    text = (ROOT / "config.toml").read_text(encoding="utf-8")
    assert "@" not in text
    assert "[mail]" in text


def test_error_lines_match_LINE_and_are_at_most_200_chars():
    bad = [
        {"bogus": 1}, {"max_recipients": 0}, {"default_sender": "nope", "senders": {"a": {}}},
        {"senders": {"a": {"mode": "x"}}}, {"senders": {"a": {"mode": "service_account"}}},
        {"senders": {"a": {"bogus": 1}}}, {"senders": {"a": {"mailboxes": "x@example.test"}}, "default_sender": "a"},
        {"senders": []}, {"senders": {"a": 5}},
    ]
    for raw in bad:
        msg = _err(raw)
        assert LINE.match(msg) and len(msg) <= 200, msg


def test_mailboxes_as_str_fails_on_its_own_check():
    msg = _err({"default_sender": "a", "senders": {"a": {"mailboxes": "x@example.test"}}})
    assert "mailboxes is not a list" in msg and LINE.match(msg)


def test_profile_without_mode_defaults_to_auto():
    assert load_mail_config({"default_sender": "a", "senders": {"a": {}}}).senders["a"].mode == "auto"


def test_echoed_values_are_truncated_to_40_chars():
    long = "k" * 300
    cases = [
        {long: 1},
        {"senders": {long: {"mode": "app", "bogus": 1}}},
        {"senders": {"a": {long: 1}}},
        {"senders": {long: 5}},
        {"senders": {"a": {"mode": long}}},
        {"default_sender": long, "senders": {"a": {}}},
    ]
    for raw in cases:
        msg = _err(raw)
        assert long[:41] not in msg and len(msg) <= 200 and LINE.match(msg), msg
    assert "k" * 38 + "…" in _err({"senders": {"a": {"mode": long}}})


def test_unhashable_default_sender_is_a_value_error_line():
    for bad in ({"x": 1}, ["a"]):
        msg = _err({"default_sender": bad, "senders": {"a": {}}})
        assert LINE.match(msg) and "default_sender" in msg
