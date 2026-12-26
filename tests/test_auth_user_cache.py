"""Signed-in user and app-name helpers in shared.auth (local reads only; synthetic example.test users)."""
from __future__ import annotations

import ast
import re
from pathlib import Path

import msal
import msal_extensions
import pytest

import shared.auth as auth

_ACC = msal.TokenCache.CredentialType.ACCOUNT


def _acct(name: str) -> dict:
    return {"home_account_id": f"{name}.t", "environment": "login.microsoftonline.com", "realm": "t",
            "local_account_id": name, "username": name, "authority_type": "MSSTS"}


def _cache(*names):
    cache = msal.SerializableTokenCache()
    for n in names:
        cache.modify(_ACC, _acct(n), _acct(n))
    return cache


class _FakeApp:
    def __init__(self, *names):
        self._accounts = [_acct(n) for n in names]

    def get_accounts(self):
        return list(self._accounts)


@pytest.fixture
def cached(monkeypatch):
    def _set(*names):
        monkeypatch.setattr(auth, "_token_cache", _cache(*names))
    return _set


def test_account_selected_by_username_never_positional():
    app = _FakeApp("first@example.test", "second@example.test")
    assert auth.selected_account(app, "second@example.test")["username"] == "second@example.test"
    assert auth.selected_account(app, "other@example.test") is None  # no match is None, never accounts[0]
    assert auth.selected_account(app, None) is None


def test_username_match_is_case_insensitive():
    app = _FakeApp("first@example.test", "Second@Example.Test")
    assert auth.selected_account(app, "SECOND@example.TEST")["username"] == "Second@Example.Test"


def test_two_cached_accounts_and_no_recorded_user_gives_none(cached):
    cached("a@example.test", "b@example.test")
    assert sorted(auth.cached_usernames()) == ["a@example.test", "b@example.test"]
    assert auth.forge_signed_in_username() is None
    auth.record_forge_user("B@example.test")
    assert auth.forge_signed_in_username() == "B@example.test"
    auth.record_forge_user("gone@example.test")  # recorded but not cached: not trusted with two cached
    assert auth.forge_signed_in_username() is None


def test_one_cached_account_is_used_when_no_sign_in_was_recorded_this_process(cached):
    cached("only@example.test")
    assert auth.forge_signed_in_username() == "only@example.test"


def test_a_recorded_user_who_is_not_cached_is_never_replaced_by_the_one_other_cached_account(cached):
    cached("other@example.test")
    auth.record_forge_user("gone@example.test")
    assert auth.forge_signed_in_username() is None  # recorded this process: no substitution
    auth.record_forge_user("OTHER@example.test")
    assert auth.forge_signed_in_username() == "OTHER@example.test"  # recorded and cached (case-insensitive): that account
    auth.record_forge_user("")  # nothing recorded (post-restart shape): exactly one cached account is the user
    assert auth.forge_signed_in_username() == "other@example.test"
    cached("a@example.test", "b@example.test")
    assert auth.forge_signed_in_username() is None  # nothing recorded + two cached


def test_no_cached_account_gives_none(cached):
    cached()
    assert auth.cached_usernames() == [] and auth.forge_signed_in_username() is None
    auth.record_forge_user("u@example.test")
    assert auth.forge_signed_in_username() is None


@pytest.mark.parametrize("names", [(), ("u@example.test",)])
def test_cached_usernames_builds_no_msal_app_and_makes_no_network_call(monkeypatch, cached, names):
    built: list = []  # a counting fake: the property must not depend on an exception surviving a try/except

    def spy(*a, **k):
        built.append((a, k))
    for owner, attr in ((auth, "get_public_app"), (auth, "get_confidential_app"), (auth, "get_confidential_app_ephemeral"),
                        (msal, "PublicClientApplication"), (msal, "ConfidentialClientApplication")):
        monkeypatch.setattr(owner, attr, spy)
    cached(*names)
    assert auth.cached_usernames() == list(names)
    assert auth.forge_signed_in_username() == (names[0] if names else None)
    assert built == []


def test_unreadable_or_corrupt_cache_gives_empty_never_raises(monkeypatch, tmp_path, caplog):
    path = tmp_path / "token_cache.bin"
    path.write_bytes(b"\x00\xffnot json at all")
    monkeypatch.setattr(auth, "_token_cache", msal_extensions.PersistedTokenCache(msal_extensions.FilePersistence(str(path))))
    assert auth.cached_usernames() == [] and auth.forge_signed_in_username() is None

    class _Boom:
        def search(self, *_a, **_k):
            raise OSError("secret-looking-detail")
    monkeypatch.setattr(auth, "_token_cache", _Boom())
    assert auth.cached_usernames() == []
    assert "secret-looking-detail" not in caplog.text


def test_app_display_label_uses_a_recorded_name_else_a_fixed_neutral_label_and_never_shows_the_client_id():
    cid = "1a2b3c4d-0000-0000-0000-000000000000"
    assert auth.app_display_label(cid) == "FORGE sign-in app" and not auth.has_app_name(cid)
    auth.record_app_name(cid, "Cybersec - Azure PIM Role Resource API")
    assert auth.app_display_label(cid) == "Cybersec - Azure PIM Role Resource API" and auth.has_app_name(cid)
    assert auth.app_display_label(cid.upper()) == "Cybersec - Azure PIM Role Resource API" and auth.has_app_name(cid.upper())
    other = "ffffffff-1111-1111-1111-111111111111"
    assert auth.app_display_label(other) == "FORGE sign-in app"
    auth.record_app_name(other, "   ")  # nothing usable: no name is invented or recorded
    assert auth.app_display_label(other) == "FORGE sign-in app" and not auth.has_app_name(other)
    assert auth.app_display_label(other, "MAIL application") == "MAIL application"     # the caller picks the neutral wording


_U = chr  # tenant-controlled names carry bidi/format/separator characters; built with chr() so the source stays ASCII

@pytest.mark.parametrize("raw", [
    "App" + _U(0x1b) + "[31mRED" + _U(0x1b) + "[0m", "line1" + _U(10) + "line2" + _U(13) + _U(10) + "line3",
    "evil" + _U(0x202e) + "gnp.exe", "nul" + _U(0) + "byte", "a" + _U(0x2028) + "b" + _U(0x2029) + "c",
    "zero" + _U(0x200b) + "width" + _U(0x2066) + "iso" + _U(0x2069), "tab" + _U(9) + "here", "A" * 10_000,
], ids=["ansi", "newlines", "rtl-override", "nul", "line-para-sep", "zero-width-isolates", "tab", "10kb"])
def test_record_app_name_strips_control_and_bidi_characters_and_caps_length(raw):
    import unicodedata
    auth.record_app_name("c1", raw)
    label = auth.app_display_label("c1")
    assert len(label) <= 120
    assert not any(unicodedata.category(ch)[0] == "C" or unicodedata.category(ch) in ("Zl", "Zp") for ch in label)
    assert label != "FORGE sign-in app" or not label.strip()  # a usable name was recorded


def test_record_app_name_non_string_is_ignored():
    auth.record_app_name("c2", None)  # type: ignore[arg-type]
    assert auth.app_display_label("c2").startswith("FORGE sign-in app")


def test_record_forge_user_runs_the_registered_callbacks(monkeypatch, caplog):
    calls: list[str] = []

    def bad():
        raise RuntimeError("pii u@example.test")
    monkeypatch.setattr(auth, "ON_USER_RECORDED", [lambda: calls.append("a"), bad, lambda: calls.append("c")])
    with caplog.at_level("DEBUG"):
        auth.record_forge_user("u@example.test")  # a failing callback neither raises nor stops the later one
    assert calls == ["a", "c"]
    assert "RuntimeError" in caplog.text and "u@example.test" not in caplog.text


def test_conftest_resets_forge_user_and_app_names_between_tests(request):
    from tests.conftest import reset_quiet_probes_state
    assert "_reset_quiet_probes_state" in request.fixturenames      # the reset is autouse, not opt-in
    auth.record_forge_user("leak@example.test")
    auth.record_app_name("1a2b3c4d-0000-0000-0000-000000000000", "Leaky App")
    assert auth._FORGE_USER and auth._APP_NAMES  # state is set; now the real reset path (the fixture's) must clear it
    reset_quiet_probes_state()
    assert auth._FORGE_USER is None and auth._APP_NAMES == {}


def test_app_display_label_with_a_non_string_client_id_gives_the_fallback_without_raising():
    for bad in (None, 5, b"x", ["a"]):
        assert auth.app_display_label(bad).startswith("FORGE sign-in app")  # type: ignore[arg-type]


def test_same_username_in_two_tenants_is_one_cached_user(cached):
    other_tenant = dict(_acct("Dup@Example.Test"), home_account_id="dup.t2", realm="t2")
    cache = _cache("dup@example.test")
    cache.modify(_ACC, other_tenant, other_tenant)
    auth._token_cache = cache  # restored by the `cached` fixture's monkeypatch
    assert len(auth.cached_usernames()) == 1
    assert auth.forge_signed_in_username() is not None


def test_record_forge_user_strips_whitespace_and_empty_clears_a_stale_user(monkeypatch):
    calls: list = []
    monkeypatch.setattr(auth, "ON_USER_RECORDED", [lambda: calls.append(1)])
    auth.record_forge_user("  u@example.test \t")
    assert auth._FORGE_USER == "u@example.test"
    for empty in ("", "   ", None):
        auth.record_forge_user("stale@example.test")
        auth.record_forge_user(empty)  # type: ignore[arg-type]
        assert auth._FORGE_USER is None
    assert len(calls) == 7  # callbacks run after every sign-in, recorded or cleared


def test_new_auth_code_never_selects_an_account_positionally():
    src = Path(auth.__file__).read_text(encoding="utf-8")
    tree = ast.parse(src)
    fns = {n.name: ast.get_source_segment(src, n) for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    for name in ("cached_usernames", "forge_signed_in_username", "selected_account", "record_forge_user"):
        assert not re.search(r"(accounts|get_accounts\(\))\s*\[\s*0\s*\]|\bnext\(\s*iter\(", fns[name]), name


def _login_app(*names, silent_ok=True, interactive_user=None):
    from unittest.mock import MagicMock
    app = MagicMock()
    app.get_accounts.return_value = [{"username": n} for n in names]
    app.acquire_token_silent.return_value = {"access_token": "t"} if silent_ok else None
    app.acquire_token_interactive.return_value = {
        "access_token": "t", "id_token_claims": {"preferred_username": interactive_user} if interactive_user else {}}
    return app


async def _login(monkeypatch, app):
    from unittest.mock import AsyncMock
    import api.pim as pim
    monkeypatch.setenv("AZURE_CLIENT_ID", "cid-1")
    monkeypatch.setattr(pim, "_build_app", lambda: app)
    monkeypatch.setattr(pim, "_ensure_arm_token", lambda _a: True)
    monkeypatch.setattr(pim, "schedule_warm", lambda reason: None)
    monkeypatch.setattr(pim, "_activator", AsyncMock(side_effect=RuntimeError("no network in test")))
    monkeypatch.setattr(pim, "log_pim_failure", lambda *a, **k: True)
    await pim.auth_login()


async def test_auth_login_one_cached_account_is_recorded(monkeypatch):
    await _login(monkeypatch, _login_app("Signed.In@example.test"))
    assert auth._FORGE_USER == "Signed.In@example.test"


async def test_auth_login_two_cached_accounts_through_the_cached_branch_records_nothing(monkeypatch):
    auth.record_forge_user("stale@example.test")
    await _login(monkeypatch, _login_app("first@example.test", "second@example.test"))
    assert auth._FORGE_USER is None  # which account is the FORGE user is unknown: never the first one


async def test_auth_login_explicit_interactive_identity_is_recorded_even_with_two_cached(monkeypatch):
    app = _login_app("first@example.test", "second@example.test", silent_ok=False, interactive_user="second@example.test")
    await _login(monkeypatch, app)
    assert auth._FORGE_USER == "second@example.test"


async def test_auth_login_without_a_username_clears_a_stale_recorded_user(monkeypatch):
    auth.record_forge_user("stale@example.test")
    await _login(monkeypatch, _login_app(silent_ok=False))
    assert auth._FORGE_USER is None


def test_recorded_forge_username_is_the_raw_record_even_when_not_cached(cached, monkeypatch):
    monkeypatch.setattr(auth, "_FORGE_USER", None)
    cached("only@example.test")
    assert auth.recorded_forge_username() is None
    auth.record_forge_user("gone@example.test")
    assert auth.recorded_forge_username() == "gone@example.test" and auth.forge_signed_in_username() is None
    auth.record_forge_user("")
    assert auth.recorded_forge_username() is None
