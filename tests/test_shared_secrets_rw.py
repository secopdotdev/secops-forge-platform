import base64
import io
import json
import os
import pytest
import py7zr
from pathlib import Path
from unittest import mock
from shared import secrets as S
from shared.auth import AuthError


def _make_rw_bundle(root: Path, password: str) -> None:
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as a:
        a.set_encrypted_header(True)
        a.writestr("FALCON_RW_CLIENT_ID=rw-id\nFALCON_RW_CLIENT_SECRET=rw-sec\n", ".env")
    (root / S.RW_BUNDLE).write_bytes(buf.getvalue())


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    S._RW_LOADED = False
    S._RW_INJECTED_KEYS = []
    for k in (
        "FALCON_RW_CLIENT_ID", "FALCON_RW_CLIENT_SECRET",
        "RW_VAR_A", "RW_VAR_B", "RW_VAR_C", "RW_VAR_X", "RW_VAR_Y",
        "RW_VAR_KEEP", "RW_VAR_SECRETY",
        "RW_GROUP_VAR", "RW_GROUP_KEEP",
    ):
        monkeypatch.delenv(k, raising=False)


async def test_unlock_rw_injects_and_is_idempotent(tmp_path, monkeypatch):
    _make_rw_bundle(tmp_path, "rwpw")
    calls = {"n": 0}
    def fake_getpass(prompt=""):
        calls["n"] += 1
        return "rwpw"
    monkeypatch.setattr(S, "_interactive", lambda: True)
    monkeypatch.setattr("getpass.getpass", fake_getpass)
    sets = []
    monkeypatch.setattr("keyring.set_password", lambda *a, **k: sets.append(a))
    await S.unlock_rw(tmp_path)
    await S.unlock_rw(tmp_path)              # idempotent
    assert os.environ["FALCON_RW_CLIENT_ID"] == "rw-id"
    assert calls["n"] == 1                    # prompted exactly once
    assert sets == []                         # NEVER touches keyring


async def test_unlock_rw_noninteractive_fails_safe(tmp_path, monkeypatch):
    _make_rw_bundle(tmp_path, "rwpw")
    monkeypatch.setattr(S, "_interactive", lambda: False)
    with pytest.raises(RuntimeError, match="interactive"):
        await S.unlock_rw(tmp_path)
    assert "FALCON_RW_CLIENT_ID" not in os.environ


async def test_unlock_rw_getpass_timeout_fails_clean_not_hang(tmp_path, monkeypatch):
    """boost-003: _interactive() gating getpass can itself false-positive; the
    getpass call must have its own hard timeout so a false-positive interactive
    session degrades to a clean error instead of hanging forever with nobody to
    answer stdin."""
    import time
    _make_rw_bundle(tmp_path, "rwpw")
    monkeypatch.setattr(S, "_interactive", lambda: True)
    monkeypatch.setattr(S, "GETPASS_TIMEOUT_SECONDS", 0.2)

    def hanging_getpass(prompt=""):
        time.sleep(5)          # would hang the real gap-013/boost-003 scenario
        return "rwpw"
    monkeypatch.setattr("getpass.getpass", hanging_getpass)

    with pytest.raises(RuntimeError, match="timed out"):
        await S.unlock_rw(tmp_path)
    assert "FALCON_RW_CLIENT_ID" not in os.environ


async def test_unlock_rw_wrong_passphrase_raises_clean(tmp_path, monkeypatch):
    _make_rw_bundle(tmp_path, "rwpw")
    monkeypatch.setattr(S, "_interactive", lambda: True)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "WRONG")
    with pytest.raises(RuntimeError, match="passphrase"):    # CLEAN error, not raw TypeError
        await S.unlock_rw(tmp_path)
    assert "FALCON_RW_CLIENT_ID" not in os.environ


async def test_unlock_rw_bundle_absent_falls_back_to_env(tmp_path, monkeypatch):
    """Migration/legacy state: no secrets-rw.7z, but RW creds already in env
    (routed to the keyring by a legacy .env.7z). unlock_rw must NOT raise and must
    NOT prompt — the existing creds satisfy the downstream getenv_required. This is
    the live-system state today; a hard FileNotFoundError here crashed all 6 wired
    write scripts (regression fixed)."""
    # tmp_path has NO secrets-rw.7z.
    monkeypatch.setenv("FALCON_RW_CLIENT_ID", "from-legacy-keyring")
    monkeypatch.setattr("getpass.getpass",
                        lambda *a, **k: pytest.fail("no bundle => must not prompt"))
    sets = []
    monkeypatch.setattr("keyring.set_password", lambda *a, **k: sets.append(a))

    await S.unlock_rw(tmp_path)               # must not raise

    assert os.environ["FALCON_RW_CLIENT_ID"] == "from-legacy-keyring"  # preserved
    assert sets == []                                                   # keyring untouched
    assert S._RW_LOADED is True                                        # decision cached


async def test_unlock_rw_bundle_absent_no_creds_does_not_raise(tmp_path, monkeypatch):
    """Bundle absent AND cred missing: unlock_rw still returns (defers the failure
    to getenv_required, which reports the missing var clearly) rather than masking
    it with a bundle-not-found error."""
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: pytest.fail("must not prompt"))
    await S.unlock_rw(tmp_path)               # no raise; nothing injected
    assert "FALCON_RW_CLIENT_ID" not in os.environ


# ---------------------------------------------------------------------------
# fix-084 — lock-before-inject key-set diffing on the web RW-unlock path
# (unlock_rw_via_web / lock_rw). Mirrors the RO regression guards in
# tests/test_shared_secrets_ro.py -- the same bug (the tracking list overwritten
# instead of diffed on a bundle rotation) lived at this one RW site too.
# ---------------------------------------------------------------------------

def _rw_bundle_root(tmp_path: Path, content: bytes = b"not-a-real-7z") -> Path:
    (tmp_path / S.RW_BUNDLE).write_bytes(content)
    return tmp_path


async def test_unlock_rw_via_web_shrinking_rotation_lock_removes_all_original_keys(tmp_path, monkeypatch):
    """A re-unlock exposing FEWER keys than the prior unlock must not strand the
    dropped key in os.environ after lock_rw()."""
    root = _rw_bundle_root(tmp_path)

    with mock.patch.object(S, "decrypt_7z_bytes", return_value="RW_VAR_A=one\nRW_VAR_B=two\nRW_VAR_C=three\n"):
        await S.unlock_rw_via_web("pw", root=root)
    assert set(S.rw_injected_keys()) == {"RW_VAR_A", "RW_VAR_B", "RW_VAR_C"}

    with mock.patch.object(S, "decrypt_7z_bytes", return_value="RW_VAR_A=one\nRW_VAR_B=two\n"):
        await S.unlock_rw_via_web("pw", root=root)
    assert set(S.rw_injected_keys()) == {"RW_VAR_A", "RW_VAR_B"}
    # Already gone -- the second unlock's own lock-first call popped it before
    # injecting the shrunk set, not just at the explicit lock_rw() below.
    assert "RW_VAR_C" not in os.environ

    S.lock_rw()
    assert "RW_VAR_A" not in os.environ
    assert "RW_VAR_B" not in os.environ
    assert "RW_VAR_C" not in os.environ
    assert S.rw_injected_keys() == []


async def test_unlock_rw_via_web_growing_rotation_tracks_and_removes_all(tmp_path, monkeypatch):
    """Mirror case: a re-unlock exposing MORE keys than the prior unlock must
    track and remove ALL of them on lock."""
    root = _rw_bundle_root(tmp_path)

    with mock.patch.object(S, "decrypt_7z_bytes", return_value="RW_VAR_X=one\n"):
        await S.unlock_rw_via_web("pw", root=root)
    assert set(S.rw_injected_keys()) == {"RW_VAR_X"}

    with mock.patch.object(S, "decrypt_7z_bytes", return_value="RW_VAR_X=one\nRW_VAR_Y=two\n"):
        await S.unlock_rw_via_web("pw", root=root)
    assert set(S.rw_injected_keys()) == {"RW_VAR_X", "RW_VAR_Y"}

    S.lock_rw()
    assert "RW_VAR_X" not in os.environ
    assert "RW_VAR_Y" not in os.environ
    assert S.rw_injected_keys() == []


async def test_unlock_rw_via_web_failed_reunlock_preserves_prior_session(tmp_path, monkeypatch):
    """fix-084's placement invariant: lock-first sits AFTER the decrypt (the only
    step here that can raise), never before it -- a FAILED re-unlock must not
    clear a working prior session."""
    root = _rw_bundle_root(tmp_path)

    with mock.patch.object(S, "decrypt_7z_bytes", return_value="RW_VAR_KEEP=still_here\n"):
        await S.unlock_rw_via_web("pw", root=root)
    assert os.environ.get("RW_VAR_KEEP") == "still_here"
    assert set(S.rw_injected_keys()) == {"RW_VAR_KEEP"}

    with mock.patch.object(S, "decrypt_7z_bytes", side_effect=Exception("py7zr parse error")):
        with pytest.raises(RuntimeError, match="incorrect"):
            await S.unlock_rw_via_web("wrong", root=root)

    # Prior working session survives untouched.
    assert os.environ.get("RW_VAR_KEEP") == "still_here"
    assert set(S.rw_injected_keys()) == {"RW_VAR_KEEP"}

    S.lock_rw()
    assert "RW_VAR_KEEP" not in os.environ


def test_lock_rw_idempotent_when_never_unlocked():
    S.lock_rw()
    S.lock_rw()
    assert S.rw_injected_keys() == []


async def test_unlock_rw_via_web_no_credential_value_in_log_records(tmp_path, monkeypatch, caplog):
    root = _rw_bundle_root(tmp_path)
    passphrase = "SUPER-SECRET-RW-PASSPHRASE"

    with caplog.at_level("DEBUG"):
        with mock.patch.object(S, "decrypt_7z_bytes", return_value="RW_VAR_SECRETY=super-secret-rw-value\n"):
            await S.unlock_rw_via_web(passphrase, root=root)
        S.lock_rw()

    text = "\n".join(r.getMessage() for r in caplog.records)
    assert passphrase not in text
    assert "super-secret-rw-value" not in text


# ---------------------------------------------------------------------------
# RW group mechanism (config.secrets-rw.local.json, mechanism:"group").
# Mirrors tests/test_shared_secrets_ro.py's unlock_ro_group_bound() coverage,
# adapted for RW's driveId-addressed fetch (vs. RO's groupId-addressed one).
# ---------------------------------------------------------------------------

_RW_GROUP_TENANT_ID = "22222222-2222-2222-2222-222222222222"
_RW_GROUP_DRIVE_ID = "b!rw-group-drive-id"
_RW_GROUP_DRIVE_ITEM_PATH = "content-key.txt"
_RW_GROUP_CONTENT_KEY = b"0123456789abcdef0123456789abcdef"


def _write_rw_group_artifact(root: Path, *, client_id: str | None = "arm-app-client-id") -> None:
    data: dict = {
        "version": 2,
        "mechanism": "group",
        "tenant_id": _RW_GROUP_TENANT_ID,
        "drive_id": _RW_GROUP_DRIVE_ID,
        "drive_item_path": _RW_GROUP_DRIVE_ITEM_PATH,
    }
    if client_id is not None:
        data["client_id"] = client_id
    (root / S.RW_KEY_ARTIFACT).write_text(json.dumps(data), encoding="utf-8")


def _make_rw_group_bundle(root: Path, content_key: bytes, env_body: str = "RW_GROUP_VAR=hello\n") -> None:
    """Encrypt env_body as secrets-rw.7z using the v2-derived password from content_key."""
    password = S._derive_v2_password(content_key)
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)
        arc.writestr(env_body.encode("utf-8"), ".env")
    (root / S.RW_BUNDLE).write_bytes(buf.getvalue())


def _fake_rw_msal_result(token: str = "fake-access-token") -> dict:
    return {"access_token": token}


class _FakeGraphResponse:
    def __init__(self, status_code: int, content: bytes = b"", text: str = ""):
        self.status_code = status_code
        self.content = content
        self.text = text


class _FakeAsyncClient:
    """Duck-typed async-context-manager mimicking httpx.AsyncClient for a single GET."""

    def __init__(self, response: _FakeGraphResponse):
        self._response = response
        self.requested_urls: list[str] = []
        self.follow_redirects_seen: list[bool] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False

    async def get(self, url: str, headers: dict | None = None, follow_redirects: bool = False):
        self.requested_urls.append(url)
        self.follow_redirects_seen.append(follow_redirects)
        return self._response


def _fake_make_client_factory(response: _FakeGraphResponse):
    client = _FakeAsyncClient(response)

    def _make_client(cfg, timeout=None):  # noqa: ARG001
        return client

    return _make_client, client


def _mock_msal_app(silent_result: dict):
    mock_app = mock.MagicMock()
    mock_app.get_accounts.return_value = [mock.MagicMock()]
    mock_app.acquire_token_silent.return_value = silent_result
    return mock_app


# ---------------------------------------------------------------------------
# TTY unlock_rw() dispatches on mechanism without weakening the
# non-interactive refusal.
# ---------------------------------------------------------------------------

async def test_unlock_rw_tty_group_mechanism_never_prompts(tmp_path, monkeypatch):
    _write_rw_group_artifact(tmp_path)
    _make_rw_group_bundle(tmp_path, _RW_GROUP_CONTENT_KEY, "RW_GROUP_VAR=member_ok\n")
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("RW_GROUP_VAR", raising=False)
    monkeypatch.setattr(S, "_interactive", lambda: True)
    monkeypatch.setattr(
        "getpass.getpass",
        lambda *a, **k: pytest.fail("group mechanism must never prompt for a passphrase"),
    )

    encoded_key = base64.b64encode(_RW_GROUP_CONTENT_KEY)
    response = _FakeGraphResponse(200, content=encoded_key)
    fake_make_client, fake_client = _fake_make_client_factory(response)

    with mock.patch("shared.auth.get_public_app", return_value=_mock_msal_app(_fake_rw_msal_result())), \
         mock.patch("shared.http.make_client", fake_make_client):
        await S.unlock_rw(tmp_path)

    assert os.environ.get("RW_GROUP_VAR") == "member_ok"
    assert S._RW_LOADED is True
    assert fake_client.requested_urls == [
        f"https://graph.microsoft.com/v1.0/drives/{_RW_GROUP_DRIVE_ID}/root:/{_RW_GROUP_DRIVE_ITEM_PATH}:/content"
    ]
    monkeypatch.delenv("RW_GROUP_VAR", raising=False)


async def test_unlock_rw_tty_group_mechanism_refuses_non_interactive(tmp_path, monkeypatch):
    _write_rw_group_artifact(tmp_path)
    _make_rw_group_bundle(tmp_path, _RW_GROUP_CONTENT_KEY)
    monkeypatch.setattr(S, "_interactive", lambda: False)

    def _boom_make_client(cfg, timeout=None):
        pytest.fail("must not construct a Graph client when non-interactive")

    def _boom_get_public_app(*a, **k):
        pytest.fail("must not acquire a token when non-interactive")

    with mock.patch("shared.http.make_client", _boom_make_client), \
         mock.patch("shared.auth.get_public_app", _boom_get_public_app):
        with pytest.raises(RuntimeError, match="background or concurrent"):
            await S.unlock_rw(tmp_path)

    assert S._RW_LOADED is False
    assert "RW_GROUP_VAR" not in os.environ


async def test_unlock_rw_tty_group_mechanism_idempotent(tmp_path, monkeypatch):
    _write_rw_group_artifact(tmp_path)
    _make_rw_group_bundle(tmp_path, _RW_GROUP_CONTENT_KEY, "RW_GROUP_VAR=member_ok\n")
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("RW_GROUP_VAR", raising=False)
    monkeypatch.setattr(S, "_interactive", lambda: True)

    encoded_key = base64.b64encode(_RW_GROUP_CONTENT_KEY)
    response = _FakeGraphResponse(200, content=encoded_key)
    fake_make_client, fake_client = _fake_make_client_factory(response)

    with mock.patch("shared.auth.get_public_app", return_value=_mock_msal_app(_fake_rw_msal_result())), \
         mock.patch("shared.http.make_client", fake_make_client):
        await S.unlock_rw(tmp_path)
        await S.unlock_rw(tmp_path)  # idempotent -- must not fetch again

    assert len(fake_client.requested_urls) == 1
    assert os.environ.get("RW_GROUP_VAR") == "member_ok"
    monkeypatch.delenv("RW_GROUP_VAR", raising=False)


async def test_unlock_rw_tty_no_artifact_unchanged_password_path(tmp_path, monkeypatch):
    """No RW artifact on disk -- unlock_rw() must take the existing password
    TTY path byte-for-byte (legacy bundle-absent WARNING branch intact)."""
    # No config.secrets-rw.local.json AND no secrets-rw.7z -- legacy WARNING branch.
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: pytest.fail("no bundle => must not prompt"))
    await S.unlock_rw(tmp_path)  # must not raise
    assert S._RW_LOADED is True
    assert "FALCON_RW_CLIENT_ID" not in os.environ


# ---------------------------------------------------------------------------
# Fail-closed and no-partial-inject edge coverage for the group path.
# ---------------------------------------------------------------------------

async def test_unlock_rw_group_bound_403_raises_no_partial_inject(tmp_path, monkeypatch):
    _write_rw_group_artifact(tmp_path)
    _make_rw_group_bundle(tmp_path, _RW_GROUP_CONTENT_KEY, "RW_GROUP_VAR=should_never_land\n")
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("RW_GROUP_VAR", raising=False)

    from shared.config import AppConfig

    response = _FakeGraphResponse(403)
    fake_make_client, _fake_client = _fake_make_client_factory(response)

    with mock.patch("shared.auth.get_public_app", return_value=_mock_msal_app(_fake_rw_msal_result())), \
         mock.patch("shared.http.make_client", fake_make_client):
        with pytest.raises(AuthError, match="not a member of the RW decrypt admin group"):
            await S.unlock_rw_group_bound(tmp_path, AppConfig())

    assert os.environ.get("RW_GROUP_VAR") is None
    assert len(S.rw_injected_keys()) == 0


async def test_unlock_rw_group_bound_404_treated_as_not_a_member(tmp_path, monkeypatch):
    """SharePoint may 404 (not just 403) to avoid confirming an item's
    existence to non-members -- both must map to the SAME AuthError copy."""
    _write_rw_group_artifact(tmp_path)
    _make_rw_group_bundle(tmp_path, _RW_GROUP_CONTENT_KEY, "RW_GROUP_VAR=should_never_land\n")
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("RW_GROUP_VAR", raising=False)

    from shared.config import AppConfig

    response = _FakeGraphResponse(404)
    fake_make_client, _fake_client = _fake_make_client_factory(response)

    with mock.patch("shared.auth.get_public_app", return_value=_mock_msal_app(_fake_rw_msal_result())), \
         mock.patch("shared.http.make_client", fake_make_client):
        with pytest.raises(AuthError, match="not a member of the RW decrypt admin group"):
            await S.unlock_rw_group_bound(tmp_path, AppConfig())

    assert os.environ.get("RW_GROUP_VAR") is None
    assert len(S.rw_injected_keys()) == 0


async def test_unlock_rw_group_bound_500_raises_runtimeerror(tmp_path, monkeypatch):
    _write_rw_group_artifact(tmp_path)
    _make_rw_group_bundle(tmp_path, _RW_GROUP_CONTENT_KEY)
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")

    from shared.config import AppConfig

    response = _FakeGraphResponse(500, text="Internal Server Error")
    fake_make_client, _fake_client = _fake_make_client_factory(response)

    with mock.patch("shared.auth.get_public_app", return_value=_mock_msal_app(_fake_rw_msal_result())), \
         mock.patch("shared.http.make_client", fake_make_client):
        with pytest.raises(RuntimeError, match="HTTP 500"):
            await S.unlock_rw_group_bound(tmp_path, AppConfig())

    assert len(S.rw_injected_keys()) == 0


async def test_unlock_rw_group_bound_missing_bundle_fails_closed(tmp_path, monkeypatch):
    _write_rw_group_artifact(tmp_path)
    # No secrets-rw.7z written -- must fail closed, never the legacy
    # warn-and-continue branch _unlock_rw_sync() uses.
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")

    from shared.config import AppConfig

    encoded_key = base64.b64encode(_RW_GROUP_CONTENT_KEY)
    response = _FakeGraphResponse(200, content=encoded_key)
    fake_make_client, _fake_client = _fake_make_client_factory(response)

    with mock.patch("shared.auth.get_public_app", return_value=_mock_msal_app(_fake_rw_msal_result())), \
         mock.patch("shared.http.make_client", fake_make_client):
        with pytest.raises(RuntimeError, match="arm-rw-bundle-group.py"):
            await S.unlock_rw_group_bound(tmp_path, AppConfig())

    assert len(S.rw_injected_keys()) == 0


async def test_unlock_rw_via_web_artifact_absent_uses_password_path(tmp_path, monkeypatch):
    """No config.secrets-rw.local.json -- unlock_rw_via_web() takes the
    password path unchanged (byte-for-byte), never attempting a Graph fetch."""
    _make_rw_bundle(tmp_path, "rwpw")

    def _boom_make_client(cfg, timeout=None):
        pytest.fail("password-mechanism dispatch must never construct a Graph client")

    with mock.patch("shared.http.make_client", _boom_make_client):
        names = await S.unlock_rw_via_web("rwpw", root=tmp_path)

    assert set(names) == {"FALCON_RW_CLIENT_ID", "FALCON_RW_CLIENT_SECRET"}


async def test_unlock_rw_group_bound_silent_token_attempted_first(tmp_path, monkeypatch):
    _write_rw_group_artifact(tmp_path)
    _make_rw_group_bundle(tmp_path, _RW_GROUP_CONTENT_KEY, "RW_GROUP_VAR=member_ok\n")
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("RW_GROUP_VAR", raising=False)

    from shared.config import AppConfig

    encoded_key = base64.b64encode(_RW_GROUP_CONTENT_KEY)
    response = _FakeGraphResponse(200, content=encoded_key)
    fake_make_client, _fake_client = _fake_make_client_factory(response)

    mock_app = _mock_msal_app(_fake_rw_msal_result())
    mock_app.initiate_device_flow.side_effect = AssertionError(
        "silent acquisition succeeded -- device flow must not be attempted"
    )

    with mock.patch("shared.auth.get_public_app", return_value=mock_app), \
         mock.patch("shared.http.make_client", fake_make_client):
        await S.unlock_rw_group_bound(tmp_path, AppConfig())

    mock_app.acquire_token_silent.assert_called_once()
    mock_app.initiate_device_flow.assert_not_called()
    monkeypatch.delenv("RW_GROUP_VAR", raising=False)


async def test_unlock_rw_group_failed_reunlock_preserves_prior_session(tmp_path, monkeypatch):
    """fix-084's placement invariant: lock-first sits AFTER the Graph fetch +
    decrypt (the steps that can raise), never before it -- a FAILED re-unlock
    must not clear a working prior session."""
    _write_rw_group_artifact(tmp_path)
    _make_rw_group_bundle(tmp_path, _RW_GROUP_CONTENT_KEY, "RW_GROUP_KEEP=still_here\n")
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("RW_GROUP_KEEP", raising=False)

    from shared.config import AppConfig

    encoded_key = base64.b64encode(_RW_GROUP_CONTENT_KEY)
    ok_response = _FakeGraphResponse(200, content=encoded_key)
    fake_make_client_ok, _client_ok = _fake_make_client_factory(ok_response)

    with mock.patch("shared.auth.get_public_app", return_value=_mock_msal_app(_fake_rw_msal_result())), \
         mock.patch("shared.http.make_client", fake_make_client_ok):
        await S.unlock_rw_group_bound(tmp_path, AppConfig())

    assert os.environ.get("RW_GROUP_KEEP") == "still_here"
    assert set(S.rw_injected_keys()) == {"RW_GROUP_KEEP"}

    forbidden_response = _FakeGraphResponse(403)
    fake_make_client_fail, _client_fail = _fake_make_client_factory(forbidden_response)

    with mock.patch("shared.auth.get_public_app", return_value=_mock_msal_app(_fake_rw_msal_result())), \
         mock.patch("shared.http.make_client", fake_make_client_fail):
        with pytest.raises(AuthError):
            await S.unlock_rw_group_bound(tmp_path, AppConfig())

    # Prior working session survives untouched.
    assert os.environ.get("RW_GROUP_KEEP") == "still_here"
    assert set(S.rw_injected_keys()) == {"RW_GROUP_KEEP"}

    S.lock_rw()
    assert "RW_GROUP_KEEP" not in os.environ
