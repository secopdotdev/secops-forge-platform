"""Tests for shared.secrets RO tier — v2-only, memory-only web-unlock (v1 retired).

Covers:
  Key Vault mechanism (now memory-only):
    - unlock_ro_tenant_bound() never calls keyring.set_password.
    - os.environ receives the decrypted keys; lock_ro() removes exactly those keys.
    - on_message callback receives the device-code message when provided; the
      stderr print still fires when on_message=None (CLI path unchanged).
    - v1 (derive_ro_key / telemetry_seed) is gone entirely.
  Entra-group mechanism (new):
    - is_primed() defaults mechanism to "keyvault" and rejects a hybrid artifact
      carrying both keyvault_uri and group_id.
    - unlock_ro_group_bound(): Graph 200 -> decrypts + loads env; Graph 403 ->
      clean AuthError, os.environ untouched (all-or-nothing).
    - unlock_ro_via_web() dispatches to the correct mechanism function.

All tests are hermetic: MSAL (shared.auth.get_public_app), azure-keyvault-secrets,
the Graph HTTP call (shared.http.make_client), and keyring are mocked. No network,
no DPAPI writes.
"""
from __future__ import annotations

import asyncio
import base64
import io
import json
import logging
import os
from pathlib import Path
from unittest.mock import ANY, MagicMock, patch

import py7zr
import pytest

from shared import secrets as S
from shared.auth import AuthError
from utilities import _arm_ro_common

_TENANT_ID = "11111111-2222-3333-4444-555555555555"
_KEYVAULT_URI = "https://secops-vault.vault.azure.net/"
_SECRET_NAME = "edr-siem-tools-ro-content-key"
_GROUP_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
_DRIVE_ITEM_PATH = "SecOpsRO/content_key.b64"
_CONTENT_KEY = b"\x42" * 32  # 32 deterministic bytes for tests


@pytest.fixture(autouse=True)
def _reset_ro_state():
    """Reset the module-level RO web-unlock state between tests (mirrors RW's reset)."""
    S._RO_LOADED = False
    S._RO_INJECTED_KEYS = []
    yield
    S._RO_LOADED = False
    S._RO_INJECTED_KEYS = []


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write_keyvault_artifact(root: Path, *, mechanism: str | None = "keyvault") -> None:
    data = {
        "version": 2,
        "tenant_id": _TENANT_ID,
        "keyvault_uri": _KEYVAULT_URI,
        "secret_name": _SECRET_NAME,
    }
    if mechanism is not None:
        data["mechanism"] = mechanism
    (root / S.RO_KEY_ARTIFACT).write_text(json.dumps(data), encoding="utf-8")


def _write_group_artifact(root: Path) -> None:
    (root / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({
            "version": 2,
            "mechanism": "group",
            "tenant_id": _TENANT_ID,
            "group_id": _GROUP_ID,
            "drive_item_path": _DRIVE_ITEM_PATH,
        }),
        encoding="utf-8",
    )


def _write_hybrid_artifact(root: Path) -> None:
    (root / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({
            "version": 2,
            "tenant_id": _TENANT_ID,
            "keyvault_uri": _KEYVAULT_URI,
            "secret_name": _SECRET_NAME,
            "group_id": _GROUP_ID,
        }),
        encoding="utf-8",
    )


def _make_ro_bundle(root: Path, content_key: bytes, env_body: str = "RO_VAR=hello\n") -> Path:
    """Encrypt env_body as secrets-ro.7z using the v2-derived password from content_key."""
    password = S._derive_v2_password(content_key)
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)
        arc.writestr(env_body.encode("utf-8"), ".env")
    p = root / S.RO_BUNDLE
    p.write_bytes(buf.getvalue())
    return p


def _make_id_token(tenant_id: str) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
    payload_bytes = json.dumps({"tid": tenant_id, "sub": "user1"}).encode()
    payload = base64.urlsafe_b64encode(payload_bytes).rstrip(b"=").decode()
    return f"{header}.{payload}.sig"


def _fake_msal_result(tenant_id: str, token: str = "fake-access-token") -> dict:
    return {"access_token": token, "id_token": _make_id_token(tenant_id)}


def _fake_secret_client(content_key: bytes):
    secret_mock = MagicMock()
    secret_mock.value = base64.b64encode(content_key).decode("ascii")
    client_mock = MagicMock()
    client_mock.get_secret.return_value = secret_mock
    return client_mock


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

    async def get(
        self, url: str, headers: dict | None = None, follow_redirects: bool = False
    ):
        self.requested_urls.append(url)
        self.follow_redirects_seen.append(follow_redirects)
        return self._response


def _fake_make_client_factory(response: _FakeGraphResponse):
    client = _FakeAsyncClient(response)

    def _make_client(cfg, timeout=None):  # noqa: ARG001
        return client

    return _make_client, client


# ---------------------------------------------------------------------------
# decrypt_7z_bytes — generic utility, unrelated to any RO model (kept from before)
# ---------------------------------------------------------------------------

def test_decrypt_7z_roundtrip(tmp_path: Path):
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password="pw") as a:
        a.set_encrypted_header(True)
        a.writestr("RO=1\n", ".env")
    assert S.decrypt_7z_bytes(buf.getvalue(), "pw") == "RO=1\n"
    with pytest.raises(TypeError, match="Unknown field"):
        S.decrypt_7z_bytes(buf.getvalue(), "wrong")


# ---------------------------------------------------------------------------
# v1 retirement — the obfuscation model no longer exists at all
# ---------------------------------------------------------------------------

def test_v1_obfuscation_functions_are_gone():
    """derive_ro_key / _load_ro_key_part / v1 constants must not exist on the module."""
    for name in ("derive_ro_key", "_load_ro_key_part", "_RO_CODE_SALT", "_RO_KDF_SALT", "_RO_KDF_ITERATIONS"):
        assert not hasattr(S, name), f"{name} must be removed (v1 obfuscation retired)"


# ---------------------------------------------------------------------------
# is_primed() — mechanism defaulting + hybrid rejection (new schema)
# ---------------------------------------------------------------------------

def test_is_primed_keyvault_mechanism_explicit(tmp_path: Path):
    _write_keyvault_artifact(tmp_path, mechanism="keyvault")
    assert S.is_primed(tmp_path) is True


def test_is_primed_keyvault_mechanism_defaults_when_absent(tmp_path: Path):
    """A pre-mechanism-field v2 artifact (keyvault_uri only) is still primed."""
    _write_keyvault_artifact(tmp_path, mechanism=None)
    assert S.is_primed(tmp_path) is True
    data = S._load_ro_artifact(tmp_path)
    assert S._artifact_mechanism(data) == "keyvault"


def test_is_primed_group_mechanism(tmp_path: Path):
    _write_group_artifact(tmp_path)
    assert S.is_primed(tmp_path) is True
    data = S._load_ro_artifact(tmp_path)
    assert S._artifact_mechanism(data) == "group"


def test_is_primed_password_mechanism(tmp_path: Path):
    """A password-mechanism artifact has no keyvault_uri/group_id -- is_primed()
    must still recognize it as valid (regression: run.py's CLI bootstrap gated on
    is_primed() and hard-failed for every password-armed host until this was
    fixed)."""
    _write_password_artifact(tmp_path)
    assert S.is_primed(tmp_path) is True
    data = S._load_ro_artifact(tmp_path)
    assert S._artifact_mechanism(data) == "password"


def test_is_primed_absent_artifact_returns_false(tmp_path: Path):
    assert S.is_primed(tmp_path) is False


def test_is_primed_hybrid_group_and_keyvault_raises(tmp_path: Path):
    _write_hybrid_artifact(tmp_path)
    with pytest.raises(RuntimeError, match="HYBRID"):
        S.is_primed(tmp_path)


# ---------------------------------------------------------------------------
# unlock_ro_tenant_bound() — Key Vault mechanism, now memory-only
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_unlock_ro_tenant_bound_never_calls_keyring_set_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_keyvault_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_VAR=correct_value\n")
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("RO_VAR", raising=False)

    from shared.config import AppConfig

    keyring_spy = MagicMock()

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.auth.verify_token_tid"), \
         patch.dict("sys.modules", {"azure.keyvault.secrets": MagicMock(
             SecretClient=MagicMock(return_value=_fake_secret_client(_CONTENT_KEY))
         ), "azure.core.credentials": MagicMock(
             AccessToken=MagicMock(side_effect=lambda t, e: (t, e))
         )}), \
         patch("keyring.set_password", keyring_spy):

        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = _fake_msal_result(_TENANT_ID)
        mock_get_app.return_value = mock_app

        await S.unlock_ro_tenant_bound(tmp_path, AppConfig())

    keyring_spy.assert_not_called()
    assert os.environ.get("RO_VAR") == "correct_value"
    monkeypatch.delenv("RO_VAR", raising=False)


@pytest.mark.asyncio
async def test_unlock_ro_tenant_bound_lock_ro_removes_exactly_injected_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_keyvault_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_VAR_A=one\nRO_VAR_B=two\n")
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("RO_VAR_A", raising=False)
    monkeypatch.delenv("RO_VAR_B", raising=False)
    # A pre-existing, unrelated env var must survive lock_ro() untouched.
    monkeypatch.setenv("UNRELATED_VAR", "still-here")

    from shared.config import AppConfig

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.auth.verify_token_tid"), \
         patch.dict("sys.modules", {"azure.keyvault.secrets": MagicMock(
             SecretClient=MagicMock(return_value=_fake_secret_client(_CONTENT_KEY))
         ), "azure.core.credentials": MagicMock(
             AccessToken=MagicMock(side_effect=lambda t, e: (t, e))
         )}):

        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = _fake_msal_result(_TENANT_ID)
        mock_get_app.return_value = mock_app

        await S.unlock_ro_tenant_bound(tmp_path, AppConfig())

    assert os.environ.get("RO_VAR_A") == "one"
    assert os.environ.get("RO_VAR_B") == "two"
    assert set(S.ro_injected_keys()) == {"RO_VAR_A", "RO_VAR_B"}

    S.lock_ro()

    assert os.environ.get("RO_VAR_A") is None
    assert os.environ.get("RO_VAR_B") is None
    assert S.ro_injected_keys() == []
    assert os.environ.get("UNRELATED_VAR") == "still-here"


@pytest.mark.asyncio
async def test_unlock_ro_tenant_bound_on_message_callback_receives_device_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_keyvault_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY)
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")

    from shared.config import AppConfig

    messages: list[str] = []

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.auth.verify_token_tid"), \
         patch.dict("sys.modules", {"azure.keyvault.secrets": MagicMock(
             SecretClient=MagicMock(return_value=_fake_secret_client(_CONTENT_KEY))
         ), "azure.core.credentials": MagicMock(
             AccessToken=MagicMock(side_effect=lambda t, e: (t, e))
         )}):

        mock_app = MagicMock()
        mock_app.get_accounts.return_value = []  # no cached accounts -> device-code path
        mock_app.initiate_device_flow.return_value = {
            "message": "To sign in, use a web browser to open the page https://microsoft.com/devicelogin",
        }
        mock_app.acquire_token_by_device_flow.return_value = _fake_msal_result(_TENANT_ID)
        mock_get_app.return_value = mock_app

        await S.unlock_ro_tenant_bound(tmp_path, AppConfig(), on_message=messages.append)

    assert len(messages) == 1
    assert "devicelogin" in messages[0]


@pytest.mark.asyncio
async def test_unlock_ro_tenant_bound_falls_back_to_stderr_when_no_on_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """Simulates a real CLI operator at a terminal (on_message=None, but a genuine
    TTY present) -- distinct from an unattended/scheduled caller, which the
    not-interactive-and-no-on_message guard (tested separately below) must instead
    fail fast rather than block on. pytest's own process has no real TTY, so
    _interactive() is patched True here to represent "a human is watching stderr"."""
    _write_keyvault_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY)
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.setattr(S, "_interactive", lambda: True)

    from shared.config import AppConfig

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.auth.verify_token_tid"), \
         patch.dict("sys.modules", {"azure.keyvault.secrets": MagicMock(
             SecretClient=MagicMock(return_value=_fake_secret_client(_CONTENT_KEY))
         ), "azure.core.credentials": MagicMock(
             AccessToken=MagicMock(side_effect=lambda t, e: (t, e))
         )}):

        mock_app = MagicMock()
        mock_app.get_accounts.return_value = []
        mock_app.initiate_device_flow.return_value = {
            "message": "DEVICE-CODE-FALLBACK-MARKER",
        }
        mock_app.acquire_token_by_device_flow.return_value = _fake_msal_result(_TENANT_ID)
        mock_get_app.return_value = mock_app

        await S.unlock_ro_tenant_bound(tmp_path, AppConfig(), on_message=None)

    captured = capsys.readouterr()
    assert "DEVICE-CODE-FALLBACK-MARKER" in captured.err


@pytest.mark.asyncio
async def test_unlock_ro_tenant_bound_unattended_caller_fails_fast_not_hangs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A genuinely unattended caller (no on_message, no TTY/Jupyter -- e.g. a cron
    job or scheduled task with a cold MSAL cache) must raise a clear AuthError
    immediately instead of blocking on initiate_device_flow() for the full
    device-code timeout (a known gotcha for background/interactive-auth
    mixes)."""
    _write_keyvault_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY)
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.setattr(S, "_interactive", lambda: False)

    from shared.config import AppConfig

    with patch("shared.auth.get_public_app") as mock_get_app:
        mock_app = MagicMock()
        mock_app.get_accounts.return_value = []  # cold MSAL cache
        mock_get_app.return_value = mock_app

        with pytest.raises(AuthError, match="interactive session"):
            await S.unlock_ro_tenant_bound(tmp_path, AppConfig(), on_message=None)

    # The whole point: initiate_device_flow() (which would block waiting for a
    # human) must never be reached for an unattended caller.
    mock_app.initiate_device_flow.assert_not_called()


# ---------------------------------------------------------------------------
# unlock_ro_group_bound() — Entra-group mechanism (new)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_unlock_ro_group_bound_happy_path_member(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """200 (member) -> content_key fetched, bundle decrypted, vars land in os.environ only."""
    _write_group_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_GROUP_VAR=member_ok\n")
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("RO_GROUP_VAR", raising=False)

    from shared.config import AppConfig

    encoded_key = base64.b64encode(_CONTENT_KEY)
    response = _FakeGraphResponse(200, content=encoded_key)
    fake_make_client, fake_client = _fake_make_client_factory(response)

    keyring_spy = MagicMock()

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.http.make_client", fake_make_client), \
         patch("keyring.set_password", keyring_spy):

        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = _fake_msal_result(_TENANT_ID)
        mock_get_app.return_value = mock_app

        await S.unlock_ro_group_bound(tmp_path, AppConfig())

    assert os.environ.get("RO_GROUP_VAR") == "member_ok"
    assert set(S.ro_injected_keys()) == {"RO_GROUP_VAR"}
    keyring_spy.assert_not_called()
    assert fake_client.requested_urls == [
        f"https://graph.microsoft.com/v1.0/groups/{_GROUP_ID}/drive/root:/{_DRIVE_ITEM_PATH}:/content"
    ]
    # Graph's :/content endpoint always 302s to a pre-authenticated downloadUrl —
    # regression guard for fix-044 (redirect not followed -> RuntimeError "HTTP 302").
    assert fake_client.follow_redirects_seen == [True]
    monkeypatch.delenv("RO_GROUP_VAR", raising=False)


@pytest.mark.asyncio
async def test_unlock_ro_group_bound_403_raises_clean_autherror_and_is_all_or_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """403 (not a member) -> clean AuthError, os.environ / injected keys untouched."""
    _write_group_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_GROUP_VAR=should_never_land\n")
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("RO_GROUP_VAR", raising=False)

    from shared.config import AppConfig

    response = _FakeGraphResponse(403)
    fake_make_client, _fake_client = _fake_make_client_factory(response)

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.http.make_client", fake_make_client):

        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = _fake_msal_result(_TENANT_ID)
        mock_get_app.return_value = mock_app

        with pytest.raises(AuthError, match="not a member"):
            await S.unlock_ro_group_bound(tmp_path, AppConfig())

    assert os.environ.get("RO_GROUP_VAR") is None
    assert S.ro_injected_keys() == []


@pytest.mark.asyncio
async def test_unlock_ro_group_bound_non_403_non_200_raises_runtime_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_group_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY)
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")

    from shared.config import AppConfig

    response = _FakeGraphResponse(500, text="Internal Server Error")
    fake_make_client, _fake_client = _fake_make_client_factory(response)

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.http.make_client", fake_make_client):

        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = _fake_msal_result(_TENANT_ID)
        mock_get_app.return_value = mock_app

        with pytest.raises(RuntimeError, match="HTTP 500"):
            await S.unlock_ro_group_bound(tmp_path, AppConfig())

    assert S.ro_injected_keys() == []


@pytest.mark.asyncio
async def test_unlock_ro_group_bound_fails_without_client_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_group_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY)
    monkeypatch.delenv("AZURE_CLIENT_ID", raising=False)

    from shared.config import AppConfig

    with pytest.raises(RuntimeError, match="AZURE_CLIENT_ID"):
        await S.unlock_ro_group_bound(tmp_path, AppConfig())


# ---------------------------------------------------------------------------
# unlock_ro_via_web() — single dispatch entry point
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_unlock_ro_via_web_dispatches_to_tenant_bound_for_keyvault_mechanism(
    tmp_path: Path,
) -> None:
    _write_keyvault_artifact(tmp_path, mechanism="keyvault")

    calls: list[str] = []

    async def _fake_tenant_bound(root, cfg, on_message=None):
        calls.append("tenant_bound")

    async def _fake_group_bound(root, cfg, on_message=None):
        calls.append("group_bound")

    with patch("shared.secrets.unlock_ro_tenant_bound", _fake_tenant_bound), \
         patch("shared.secrets.unlock_ro_group_bound", _fake_group_bound):
        await S.unlock_ro_via_web(tmp_path)

    assert calls == ["tenant_bound"]


@pytest.mark.asyncio
async def test_unlock_ro_via_web_dispatches_to_tenant_bound_when_mechanism_absent(
    tmp_path: Path,
) -> None:
    """Back-compat: a pre-mechanism-field v2 artifact still routes to Key Vault."""
    _write_keyvault_artifact(tmp_path, mechanism=None)

    calls: list[str] = []

    async def _fake_tenant_bound(root, cfg, on_message=None):
        calls.append("tenant_bound")

    async def _fake_group_bound(root, cfg, on_message=None):
        calls.append("group_bound")

    with patch("shared.secrets.unlock_ro_tenant_bound", _fake_tenant_bound), \
         patch("shared.secrets.unlock_ro_group_bound", _fake_group_bound):
        await S.unlock_ro_via_web(tmp_path)

    assert calls == ["tenant_bound"]


@pytest.mark.asyncio
async def test_unlock_ro_via_web_dispatches_to_group_bound(tmp_path: Path) -> None:
    _write_group_artifact(tmp_path)

    calls: list[str] = []

    async def _fake_tenant_bound(root, cfg, on_message=None):
        calls.append("tenant_bound")

    async def _fake_group_bound(root, cfg, on_message=None):
        calls.append("group_bound")

    with patch("shared.secrets.unlock_ro_tenant_bound", _fake_tenant_bound), \
         patch("shared.secrets.unlock_ro_group_bound", _fake_group_bound):
        await S.unlock_ro_via_web(tmp_path)

    assert calls == ["group_bound"]


@pytest.mark.asyncio
async def test_unlock_ro_via_web_rejects_hybrid_artifact(tmp_path: Path) -> None:
    _write_hybrid_artifact(tmp_path)
    with pytest.raises(RuntimeError, match="HYBRID"):
        await S.unlock_ro_via_web(tmp_path)


# ---------------------------------------------------------------------------
# Password-based RO unlock mechanism
# ---------------------------------------------------------------------------

def _write_password_artifact(root: Path) -> None:
    """Write a password-based RO artifact (no tenant/keyvault/group fields)."""
    (root / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({"version": 2, "mechanism": "password"}),
        encoding="utf-8",
    )


@pytest.mark.asyncio
async def test_unlock_ro_password_correct_passphrase_injects_and_is_all_or_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Correct passphrase → vars land in os.environ only; wrong passphrase → clean RuntimeError, env untouched."""
    _write_password_artifact(tmp_path)
    password = "my-secret-password"
    _make_ro_bundle(tmp_path, b"ignored-content-key", "RO_PASSWORD_VAR=unlocked_ok\n")
    # Re-encrypt the bundle with the test passphrase (not the derived v2 password)
    env_content = "RO_PASSWORD_VAR=unlocked_ok\n"
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)
        arc.writestr(env_content.encode("utf-8"), ".env")
    (tmp_path / S.RO_BUNDLE).write_bytes(buf.getvalue())
    monkeypatch.delenv("RO_PASSWORD_VAR", raising=False)

    # Successful unlock
    injected = await S.unlock_ro_password(password, tmp_path)
    assert injected == ["RO_PASSWORD_VAR"]
    assert os.environ.get("RO_PASSWORD_VAR") == "unlocked_ok"
    assert set(S.ro_injected_keys()) == {"RO_PASSWORD_VAR"}
    monkeypatch.delenv("RO_PASSWORD_VAR", raising=False)


@pytest.mark.asyncio
async def test_unlock_ro_password_wrong_passphrase_raises_clean_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Wrong passphrase raises a clean RuntimeError, not a raw py7zr exception."""
    _write_password_artifact(tmp_path)
    password = "correct-password"
    # Create bundle with the correct password
    env_content = "RO_PASSWORD_VAR=value\n"
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)
        arc.writestr(env_content.encode("utf-8"), ".env")
    (tmp_path / S.RO_BUNDLE).write_bytes(buf.getvalue())
    monkeypatch.delenv("RO_PASSWORD_VAR", raising=False)

    # Wrong passphrase
    with pytest.raises(RuntimeError, match="passphrase incorrect"):
        await S.unlock_ro_password("WRONG-PASSWORD", tmp_path)
    assert "RO_PASSWORD_VAR" not in os.environ


@pytest.mark.asyncio
async def test_unlock_ro_password_empty_passphrase_raises_value_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Empty passphrase raises a clear ValueError."""
    _write_password_artifact(tmp_path)
    with pytest.raises(ValueError, match="empty"):
        await S.unlock_ro_password("", tmp_path)


@pytest.mark.asyncio
async def test_unlock_ro_password_bundle_absent_raises_runtime_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing bundle raises a clear RuntimeError."""
    _write_password_artifact(tmp_path)
    # tmp_path has no secrets-ro.7z
    with pytest.raises(RuntimeError, match="not found"):
        await S.unlock_ro_password("any-password", tmp_path)


@pytest.mark.asyncio
async def test_unlock_ro_via_web_with_password_mechanism_requires_passphrase(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When mechanism is 'password', no passphrase is supplied, and no interactive
    session is available (a genuinely unattended/scheduled caller), unlock_ro_via_web
    raises a clear ValueError rather than prompting or hanging. _interactive() is
    explicitly mocked False here -- it reads process-global state (sys.modules'
    IPython/ipykernel membership), which other tests in the same suite run can
    mutate, so relying on the ambient default made this test order-dependent."""
    _write_password_artifact(tmp_path)
    monkeypatch.setattr(S, "_interactive", lambda: False)
    with pytest.raises(ValueError, match="no passphrase was supplied"):
        await S.unlock_ro_via_web(tmp_path, passphrase=None)


@pytest.mark.asyncio
async def test_unlock_ro_via_web_with_password_mechanism_prompts_when_interactive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When mechanism is 'password', no passphrase is supplied, but an interactive
    session IS available, unlock_ro_via_web prompts via getpass (mirroring
    unlock_rw()'s TTY path) rather than raising -- this is what makes run.py's CLI
    bootstrap and ensure_secrets_loaded() work for the password mechanism without
    either of them needing to special-case it."""
    _write_password_artifact(tmp_path)
    password = "correct-password"
    env_content = "RO_PW_VAR2=prompted\n"
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)
        arc.writestr(env_content.encode("utf-8"), ".env")
    (tmp_path / S.RO_BUNDLE).write_bytes(buf.getvalue())
    monkeypatch.delenv("RO_PW_VAR2", raising=False)
    monkeypatch.setattr(S, "_interactive", lambda: True)

    with patch("getpass.getpass", return_value=password) as mock_getpass:
        await S.unlock_ro_via_web(tmp_path, passphrase=None)

    mock_getpass.assert_called_once()
    assert os.environ.get("RO_PW_VAR2") == "prompted"


# ---------------------------------------------------------------------------
# fix-084 — lock-before-inject key-set diffing on every RO unlock path. lock_ro()
# only pops what's CURRENTLY tracked; without an unconditional lock immediately
# before each unlock's own injection, a bundle rotation exposing FEWER keys than
# the prior unlock would strand the dropped key(s) resident in os.environ even
# after an explicit Lock -- the audit trail (and the operator) would believe the
# credential is gone when it is not.
# ---------------------------------------------------------------------------

def _write_ro_password_bundle(root: Path, password: str, env_body: str) -> None:
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)
        arc.writestr(env_body.encode("utf-8"), ".env")
    (root / S.RO_BUNDLE).write_bytes(buf.getvalue())


@pytest.mark.asyncio
async def test_unlock_ro_password_shrinking_rotation_lock_removes_all_original_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A re-unlock exposing FEWER keys than the prior unlock must not strand the
    dropped key in os.environ after lock_ro() -- the critical regression guard."""
    _write_password_artifact(tmp_path)
    password = "rotation-pw"
    for name in ("RO_VAR_A", "RO_VAR_B", "RO_VAR_C"):
        monkeypatch.delenv(name, raising=False)

    _write_ro_password_bundle(tmp_path, password, "RO_VAR_A=one\nRO_VAR_B=two\nRO_VAR_C=three\n")
    await S.unlock_ro_password(password, tmp_path)
    assert set(S.ro_injected_keys()) == {"RO_VAR_A", "RO_VAR_B", "RO_VAR_C"}

    # Rotated bundle: RO_VAR_C dropped.
    _write_ro_password_bundle(tmp_path, password, "RO_VAR_A=one\nRO_VAR_B=two\n")
    await S.unlock_ro_password(password, tmp_path)
    assert set(S.ro_injected_keys()) == {"RO_VAR_A", "RO_VAR_B"}
    # Already gone -- the second unlock's own lock-first call popped it before
    # injecting the shrunk set, not just at the explicit lock_ro() below.
    assert "RO_VAR_C" not in os.environ

    S.lock_ro()
    assert "RO_VAR_A" not in os.environ
    assert "RO_VAR_B" not in os.environ
    assert "RO_VAR_C" not in os.environ
    assert S.ro_injected_keys() == []


@pytest.mark.asyncio
async def test_unlock_ro_tenant_bound_shrinking_rotation_lock_removes_all_original_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same regression guard, exercised at the tenant-bound (Key Vault) call site
    specifically -- a fix applied to only one of the four RO assignment sites
    would pass the password-mechanism test above but fail here."""
    _write_keyvault_artifact(tmp_path)
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    for name in ("RO_VAR_A", "RO_VAR_B", "RO_VAR_C"):
        monkeypatch.delenv(name, raising=False)

    from shared.config import AppConfig

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.auth.verify_token_tid"), \
         patch.dict("sys.modules", {"azure.keyvault.secrets": MagicMock(
             SecretClient=MagicMock(return_value=_fake_secret_client(_CONTENT_KEY))
         ), "azure.core.credentials": MagicMock(
             AccessToken=MagicMock(side_effect=lambda t, e: (t, e))
         )}):

        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = _fake_msal_result(_TENANT_ID)
        mock_get_app.return_value = mock_app

        _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_VAR_A=one\nRO_VAR_B=two\nRO_VAR_C=three\n")
        await S.unlock_ro_tenant_bound(tmp_path, AppConfig())
        assert set(S.ro_injected_keys()) == {"RO_VAR_A", "RO_VAR_B", "RO_VAR_C"}

        _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_VAR_A=one\nRO_VAR_B=two\n")
        await S.unlock_ro_tenant_bound(tmp_path, AppConfig())

    assert set(S.ro_injected_keys()) == {"RO_VAR_A", "RO_VAR_B"}
    assert "RO_VAR_C" not in os.environ

    S.lock_ro()
    assert "RO_VAR_A" not in os.environ
    assert "RO_VAR_B" not in os.environ
    assert "RO_VAR_C" not in os.environ


@pytest.mark.asyncio
async def test_unlock_ro_group_bound_shrinking_rotation_lock_removes_all_original_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same regression guard, at the group-bound (Entra group) call site."""
    _write_group_artifact(tmp_path)
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    for name in ("RO_GRP_A", "RO_GRP_B"):
        monkeypatch.delenv(name, raising=False)

    from shared.config import AppConfig

    encoded_key = base64.b64encode(_CONTENT_KEY)
    response = _FakeGraphResponse(200, content=encoded_key)
    fake_make_client, _fake_client = _fake_make_client_factory(response)

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.http.make_client", fake_make_client):
        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = _fake_msal_result(_TENANT_ID)
        mock_get_app.return_value = mock_app

        _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_GRP_A=one\nRO_GRP_B=two\n")
        await S.unlock_ro_group_bound(tmp_path, AppConfig())
        assert set(S.ro_injected_keys()) == {"RO_GRP_A", "RO_GRP_B"}

        _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_GRP_A=one\n")
        await S.unlock_ro_group_bound(tmp_path, AppConfig())

    assert set(S.ro_injected_keys()) == {"RO_GRP_A"}
    assert "RO_GRP_B" not in os.environ

    S.lock_ro()
    assert "RO_GRP_A" not in os.environ


@pytest.mark.asyncio
async def test_unlock_ro_password_growing_rotation_tracks_and_removes_all(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mirror case: a re-unlock exposing MORE keys than the prior unlock must track
    and remove ALL of them on lock."""
    _write_password_artifact(tmp_path)
    password = "growth-pw"
    for name in ("RO_VAR_X", "RO_VAR_Y"):
        monkeypatch.delenv(name, raising=False)

    _write_ro_password_bundle(tmp_path, password, "RO_VAR_X=one\n")
    await S.unlock_ro_password(password, tmp_path)
    assert set(S.ro_injected_keys()) == {"RO_VAR_X"}

    _write_ro_password_bundle(tmp_path, password, "RO_VAR_X=one\nRO_VAR_Y=two\n")
    await S.unlock_ro_password(password, tmp_path)
    assert set(S.ro_injected_keys()) == {"RO_VAR_X", "RO_VAR_Y"}

    S.lock_ro()
    assert "RO_VAR_X" not in os.environ
    assert "RO_VAR_Y" not in os.environ
    assert S.ro_injected_keys() == []


@pytest.mark.asyncio
async def test_unlock_ro_password_identical_rotation_behaves_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Re-unlocking with an IDENTICAL key set is unobservably different from the
    operator's perspective -- the value is correct and the key set is exactly the
    same after the second unlock (the whole unlock is awaited before returning, so
    no caller ever observes the key transiently absent mid-unlock)."""
    _write_password_artifact(tmp_path)
    password = "same-pw"
    monkeypatch.delenv("RO_VAR_SAME", raising=False)

    _write_ro_password_bundle(tmp_path, password, "RO_VAR_SAME=v1\n")
    await S.unlock_ro_password(password, tmp_path)
    _write_ro_password_bundle(tmp_path, password, "RO_VAR_SAME=v1\n")
    await S.unlock_ro_password(password, tmp_path)

    assert os.environ.get("RO_VAR_SAME") == "v1"
    assert set(S.ro_injected_keys()) == {"RO_VAR_SAME"}
    S.lock_ro()
    assert "RO_VAR_SAME" not in os.environ


@pytest.mark.asyncio
async def test_unlock_ro_password_failed_reunlock_preserves_prior_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """fix-084's placement invariant: lock-first sits AFTER every step that can
    raise, never before it. A FAILED re-unlock (wrong passphrase against a rotated
    bundle) must not clear a working prior session -- if lock_ro() were hoisted to
    the top of the function, this test would fail."""
    _write_password_artifact(tmp_path)
    password = "good-pw"
    monkeypatch.delenv("RO_VAR_KEEP", raising=False)
    monkeypatch.delenv("RO_VAR_NEW", raising=False)

    _write_ro_password_bundle(tmp_path, password, "RO_VAR_KEEP=still_here\n")
    await S.unlock_ro_password(password, tmp_path)
    assert os.environ.get("RO_VAR_KEEP") == "still_here"
    assert set(S.ro_injected_keys()) == {"RO_VAR_KEEP"}

    # Bundle re-armed with a NEW password (rotation); attempt unlock with the OLD
    # (now wrong) passphrase.
    _write_ro_password_bundle(tmp_path, "new-pw", "RO_VAR_KEEP=rotated\nRO_VAR_NEW=x\n")

    with pytest.raises(RuntimeError, match="passphrase incorrect"):
        await S.unlock_ro_password(password, tmp_path)

    # Prior working session survives untouched.
    assert os.environ.get("RO_VAR_KEEP") == "still_here"
    assert set(S.ro_injected_keys()) == {"RO_VAR_KEEP"}
    assert "RO_VAR_NEW" not in os.environ

    S.lock_ro()
    assert "RO_VAR_KEEP" not in os.environ


def test_lock_ro_idempotent_when_never_unlocked() -> None:
    S.lock_ro()
    S.lock_ro()
    assert S.ro_injected_keys() == []


@pytest.mark.asyncio
async def test_lock_ro_idempotent_after_unlock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_password_artifact(tmp_path)
    password = "idem-pw"
    monkeypatch.delenv("RO_VAR_IDEM", raising=False)
    _write_ro_password_bundle(tmp_path, password, "RO_VAR_IDEM=x\n")

    await S.unlock_ro_password(password, tmp_path)
    S.lock_ro()
    S.lock_ro()  # second call is a no-op, not an error
    assert "RO_VAR_IDEM" not in os.environ
    assert S.ro_injected_keys() == []


@pytest.mark.asyncio
async def test_unlock_ro_password_no_credential_value_in_log_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    _write_password_artifact(tmp_path)
    password = "SUPER-SECRET-PW-VALUE"
    monkeypatch.delenv("RO_VAR_SECRETY", raising=False)
    _write_ro_password_bundle(tmp_path, password, "RO_VAR_SECRETY=super-secret-value\n")

    with caplog.at_level("DEBUG"):
        await S.unlock_ro_password(password, tmp_path)
        S.lock_ro()

    text = "\n".join(r.getMessage() for r in caplog.records)
    assert password not in text
    assert "super-secret-value" not in text
    monkeypatch.delenv("RO_VAR_SECRETY", raising=False)


# ---------------------------------------------------------------------------
# fix-083 — classifier-driven RO unlock failure messages (both mechanisms).
# Both unlock_ro_tenant_bound and unlock_ro_group_bound's "error" in result
# branch is exercised via the device-code path (no cached account -> the flow
# reaches acquire_token_by_device_flow, whose return value we control).
# ---------------------------------------------------------------------------

def _msal_error(error: str, error_description: str) -> dict:
    return {"error": error, "error_description": error_description}


_UNCLASSIFIED_NO_CODE = _msal_error(
    "server_error",
    "Something went wrong processing the request. Trace ID: abc-123-def "
    "Correlation ID: def-456-ghi Timestamp: 2026-08-08T00:00:00Z",
)

_UNCLASSIFIED_WITH_CODE = _msal_error(
    "server_error",
    "AADSTS999999: An unrecognized internal error occurred. Trace ID: abc-123-def "
    "Correlation ID: def-456-ghi Timestamp: 2026-08-08T00:00:00Z",
)


async def _drive_device_code_error(tmp_path, error_result, unlock_fn, write_artifact_fn, monkeypatch):
    """Force *unlock_fn* down its device-code path and have
    acquire_token_by_device_flow return *error_result* -- exercises the
    ``if "error" in result:`` branch under test, no real bundle/decrypt needed
    beyond a placeholder RO bundle (never reached)."""
    write_artifact_fn(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY)
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")

    from shared.config import AppConfig

    with patch("shared.auth.get_public_app") as mock_get_app:
        mock_app = MagicMock()
        mock_app.get_accounts.return_value = []
        mock_app.initiate_device_flow.return_value = {
            "message": "device code message",
            "verification_uri": "https://microsoft.com/devicelogin",
            "user_code": "ABC-123",
        }
        mock_app.acquire_token_by_device_flow.return_value = error_result
        mock_get_app.return_value = mock_app

        # on_message must be non-None here -- with it None, _acquire_sync's
        # unattended-caller fast-fail guard (no TTY in pytest's own process)
        # raises BEFORE initiate_device_flow ever runs, short-circuiting the
        # branch this helper exists to exercise.
        with pytest.raises(AuthError) as ei:
            await unlock_fn(tmp_path, AppConfig(), on_message=lambda msg: None)
    return str(ei.value)


@pytest.mark.asyncio
async def test_unlock_ro_tenant_bound_auth_failure_message_is_short_and_scrubbed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    message = await _drive_device_code_error(
        tmp_path, _UNCLASSIFIED_NO_CODE, S.unlock_ro_tenant_bound, _write_keyvault_artifact, monkeypatch,
    )
    assert len(message) < 250
    assert "Trace ID" not in message
    assert "Correlation ID" not in message
    # Existing Key Vault remediation guidance is retained.
    assert "Key Vault Secrets User" in message
    assert _TENANT_ID in message
    assert _KEYVAULT_URI in message


@pytest.mark.asyncio
async def test_unlock_ro_group_bound_auth_failure_message_is_short_and_scrubbed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    message = await _drive_device_code_error(
        tmp_path, _UNCLASSIFIED_NO_CODE, S.unlock_ro_group_bound, _write_group_artifact, monkeypatch,
    )
    assert len(message) < 250
    assert "Trace ID" not in message
    assert "Correlation ID" not in message
    # Existing single-tenant-app remediation guidance is retained.
    assert "single-tenant app" in message
    assert _TENANT_ID in message


@pytest.mark.asyncio
async def test_unlock_ro_tenant_bound_and_group_bound_produce_distinguishable_messages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same underlying (unclassified) error dict, two different mechanisms --
    the messages must read differently (see RO_MECHANISM_FAILED)."""
    tenant_root = tmp_path / "tenant"
    group_root = tmp_path / "group"
    tenant_root.mkdir()
    group_root.mkdir()

    tenant_message = await _drive_device_code_error(
        tenant_root, _UNCLASSIFIED_NO_CODE, S.unlock_ro_tenant_bound, _write_keyvault_artifact, monkeypatch,
    )
    group_message = await _drive_device_code_error(
        group_root, _UNCLASSIFIED_NO_CODE, S.unlock_ro_group_bound, _write_group_artifact, monkeypatch,
    )
    assert tenant_message != group_message
    assert "Key Vault access denied" in tenant_message
    assert "not a member of the required Entra group" in group_message


@pytest.mark.asyncio
async def test_unlock_ro_tenant_bound_aadsts_code_appended_when_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    message = await _drive_device_code_error(
        tmp_path, _UNCLASSIFIED_WITH_CODE, S.unlock_ro_tenant_bound, _write_keyvault_artifact, monkeypatch,
    )
    assert "AADSTS999999" in message


@pytest.mark.asyncio
async def test_unlock_ro_tenant_bound_no_aadsts_code_fragment_when_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    message = await _drive_device_code_error(
        tmp_path, _UNCLASSIFIED_NO_CODE, S.unlock_ro_tenant_bound, _write_keyvault_artifact, monkeypatch,
    )
    assert "AADSTS" not in message


@pytest.mark.asyncio
async def test_unlock_ro_tenant_bound_ring_buffer_gets_translated_transcript_gets_raw(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    """The untranslated MSAL error reaches the server transcript (caplog); ONLY
    the translated, classified string reaches the ring buffer's admitted feed --
    mirrors the 10-01 tracer's proof, at this plan's own call site."""
    from shared.log_ring import RingBufferHandler

    _write_keyvault_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY)
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")

    from shared.config import AppConfig

    ring = RingBufferHandler()
    secrets_logger = logging.getLogger("shared.secrets")
    secrets_logger.addHandler(ring)
    prev_level = secrets_logger.level
    secrets_logger.setLevel(logging.INFO)
    try:
        with caplog.at_level(logging.ERROR, logger="shared.secrets"):
            with patch("shared.auth.get_public_app") as mock_get_app:
                mock_app = MagicMock()
                mock_app.get_accounts.return_value = []
                mock_app.initiate_device_flow.return_value = {
                    "message": "device code message",
                    "verification_uri": "https://microsoft.com/devicelogin",
                    "user_code": "ABC-123",
                }
                mock_app.acquire_token_by_device_flow.return_value = _UNCLASSIFIED_WITH_CODE
                mock_get_app.return_value = mock_app

                with pytest.raises(AuthError):
                    await S.unlock_ro_tenant_bound(
                        tmp_path, AppConfig(), on_message=lambda msg: None
                    )
    finally:
        secrets_logger.removeHandler(ring)
        secrets_logger.setLevel(prev_level)

    raw_messages = [rec.getMessage() for rec in caplog.records]
    assert any("Trace ID" in m for m in raw_messages), (
        "raw STS text must still be logged server-side for support escalation"
    )

    concept_records = [rec for rec in caplog.records if getattr(rec, "ui_concept", None)]
    assert concept_records, "expected a log record carrying ui_concept"
    assert str(getattr(concept_records[0], "ui_concept")).startswith("msal-")
    assert getattr(concept_records[0], "ui_status") in {"pass", "fail", "warn"}

    buffered = ring.since(0)
    assert any(len(e["message"]) < 250 and "Trace ID" not in e["message"] for e in buffered)
    assert not any("Trace ID" in e["message"] for e in buffered)


def test_interactive_false_for_headless_ipykernel_import(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A headless papermill/nbconvert run imports ipykernel but has no TTY and no
    human present -- it must NOT be treated as interactive (that causes a hang on
    getpass/device-code that nobody can complete)."""
    import sys as _sys
    import types

    monkeypatch.setitem(_sys.modules, "ipykernel", types.ModuleType("ipykernel"))
    monkeypatch.setattr(_sys.stdin, "isatty", lambda: False, raising=False)
    assert S._interactive() is False


@pytest.mark.asyncio
async def test_unlock_ro_via_web_with_password_mechanism_dispatches_correctly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When mechanism is 'password', unlock_ro_via_web dispatches to unlock_ro_password."""
    _write_password_artifact(tmp_path)
    password = "correct-password"
    env_content = "RO_PW_VAR=success\n"
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)
        arc.writestr(env_content.encode("utf-8"), ".env")
    (tmp_path / S.RO_BUNDLE).write_bytes(buf.getvalue())
    monkeypatch.delenv("RO_PW_VAR", raising=False)

    await S.unlock_ro_via_web(tmp_path, passphrase=password)

    assert os.environ.get("RO_PW_VAR") == "success"
    monkeypatch.delenv("RO_PW_VAR", raising=False)


# ---------------------------------------------------------------------------
# version:3 multi-recipient artifact — password + group
# recipients simultaneously armed on ONE bundle, no re-arming required.
# ---------------------------------------------------------------------------

_V3_PASSWORD_PASSPHRASE = "correct-horse-battery-staple"


def _write_v3_artifact(root: Path, *, password_passphrase: str = _V3_PASSWORD_PASSPHRASE) -> None:
    """Write a v3 multi-recipient artifact carrying BOTH a group and a password
    recipient, both resolving to the SAME _CONTENT_KEY."""
    password_recipient = S._wrap_content_key_for_password(_CONTENT_KEY, password_passphrase)
    data = {
        "version": 3,
        "recipients": [
            {
                "type": "group",
                "tenant_id": _TENANT_ID,
                "group_id": _GROUP_ID,
                "drive_item_path": _DRIVE_ITEM_PATH,
            },
            password_recipient,
        ],
    }
    (root / S.RO_KEY_ARTIFACT).write_text(json.dumps(data), encoding="utf-8")


def test_is_primed_v3_multi_mechanism_artifact(tmp_path: Path) -> None:
    _write_v3_artifact(tmp_path)
    assert S.is_primed(tmp_path) is True


def test_v3_password_kek_domain_separated_from_v2_password_derivation() -> None:
    """The password-recipient KEK derivation must be domain-separated from
    _derive_v2_password's 7z-password derivation, and unwrap must round-trip."""
    assert S._RO_V3_KEK_DOMAIN != S._RO_V2_KDF_SALT
    recipient = S._wrap_content_key_for_password(_CONTENT_KEY, "some-passphrase")
    recovered = S._unwrap_content_key_from_password(recipient, "some-passphrase")
    assert recovered == _CONTENT_KEY


@pytest.mark.asyncio
async def test_v3_multi_mechanism_password_and_group_unlock_same_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A v3 bundle carrying BOTH a group and a password recipient unlocks via
    EITHER mechanism without re-arming, and both yield the identical content."""
    _write_v3_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_MULTI_VAR=shared_value\n")
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("RO_MULTI_VAR", raising=False)

    # --- Unlock via the password recipient ---
    await S.unlock_ro_via_web(tmp_path, passphrase=_V3_PASSWORD_PASSPHRASE)
    assert os.environ.get("RO_MULTI_VAR") == "shared_value"
    assert set(S.ro_injected_keys()) == {"RO_MULTI_VAR"}
    S.lock_ro()
    monkeypatch.delenv("RO_MULTI_VAR", raising=False)

    # --- Unlock via the group recipient (mocked Graph 200) -- SAME bundle, no re-arm ---
    from shared.config import AppConfig

    encoded_key = base64.b64encode(_CONTENT_KEY)
    response = _FakeGraphResponse(200, content=encoded_key)
    fake_make_client, fake_client = _fake_make_client_factory(response)

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.http.make_client", fake_make_client):
        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = _fake_msal_result(_TENANT_ID)
        mock_get_app.return_value = mock_app

        await S.unlock_ro_group_bound(tmp_path, AppConfig())

    assert os.environ.get("RO_MULTI_VAR") == "shared_value"
    assert set(S.ro_injected_keys()) == {"RO_MULTI_VAR"}
    monkeypatch.delenv("RO_MULTI_VAR", raising=False)


@pytest.mark.asyncio
async def test_v3_multi_mechanism_unlock_via_web_group_path_no_passphrase(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """unlock_ro_via_web() with no passphrase on a v3 bundle dispatches to the
    group recipient (device-code/silent MSAL) via the single dispatch entry
    point -- not a second, parallel dispatch path."""
    _write_v3_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_MULTI_VAR2=via_web_group\n")
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("RO_MULTI_VAR2", raising=False)

    encoded_key = base64.b64encode(_CONTENT_KEY)
    response = _FakeGraphResponse(200, content=encoded_key)
    fake_make_client, fake_client = _fake_make_client_factory(response)

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.http.make_client", fake_make_client):
        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = _fake_msal_result(_TENANT_ID)
        mock_get_app.return_value = mock_app

        await S.unlock_ro_via_web(tmp_path)

    assert os.environ.get("RO_MULTI_VAR2") == "via_web_group"
    monkeypatch.delenv("RO_MULTI_VAR2", raising=False)


@pytest.mark.asyncio
async def test_v3_multi_mechanism_wrong_passphrase_raises_and_injects_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A wrong passphrase against the password recipient raises a clean ValueError
    and leaves os.environ / _RO_INJECTED_KEYS untouched (all-or-nothing)."""
    _write_v3_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_MULTI_VAR3=should_never_land\n")
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("RO_MULTI_VAR3", raising=False)

    with pytest.raises(ValueError, match="incorrect"):
        await S.unlock_ro_via_web(tmp_path, passphrase="totally-wrong-passphrase")

    assert os.environ.get("RO_MULTI_VAR3") is None
    assert S.ro_injected_keys() == []


@pytest.mark.asyncio
async def test_v3_password_only_no_group_recipient_still_dispatches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A v3 artifact with only a password recipient (no group) still unlocks via
    the explicit-passphrase path."""
    password_recipient = S._wrap_content_key_for_password(_CONTENT_KEY, "solo-pw")
    (tmp_path / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({"version": 3, "recipients": [password_recipient]}),
        encoding="utf-8",
    )
    _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_V3_SOLO=ok\n")
    monkeypatch.delenv("RO_V3_SOLO", raising=False)

    await S.unlock_ro_via_web(tmp_path, passphrase="solo-pw")
    assert os.environ.get("RO_V3_SOLO") == "ok"
    monkeypatch.delenv("RO_V3_SOLO", raising=False)


def test_v3_malformed_artifact_missing_recipient_fields_fails_closed(tmp_path: Path) -> None:
    """A v3 recipient missing required fields is rejected fail-closed, matching
    is_primed()'s existing hybrid-guard error class."""
    (tmp_path / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({
            "version": 3,
            "recipients": [{"type": "password"}],  # missing kdf/nonce/wrapped_content_key
        }),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="MALFORMED"):
        S.is_primed(tmp_path)


def test_v3_unknown_recipient_type_fails_closed(tmp_path: Path) -> None:
    (tmp_path / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({"version": 3, "recipients": [{"type": "smartcard"}]}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="MALFORMED"):
        S.is_primed(tmp_path)


def test_v3_empty_recipients_fails_closed(tmp_path: Path) -> None:
    (tmp_path / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({"version": 3, "recipients": []}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="MALFORMED"):
        S.is_primed(tmp_path)


def test_v3_duplicate_recipient_type_fails_closed(tmp_path: Path) -> None:
    password_recipient = S._wrap_content_key_for_password(_CONTENT_KEY, "dup-pw")
    another = S._wrap_content_key_for_password(_CONTENT_KEY, "dup-pw-2")
    (tmp_path / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({"version": 3, "recipients": [password_recipient, another]}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="MALFORMED"):
        S.is_primed(tmp_path)


# ---------------------------------------------------------------------------
# v2 backward compatibility -- a pre-existing single-mechanism
# v2 artifact must keep working entirely unchanged; no forced re-arm to v3.
# ---------------------------------------------------------------------------

def test_v2_backward_compat_single_mechanism_artifact_still_valid(tmp_path: Path) -> None:
    _write_group_artifact(tmp_path)
    assert S.is_primed(tmp_path) is True
    data = S._load_ro_artifact(tmp_path)
    assert S._artifact_version(data) == 2
    tenant_id, group_id, drive_item_path, client_id = S._resolve_group_fields(data)
    assert (tenant_id, group_id, drive_item_path) == (_TENANT_ID, _GROUP_ID, _DRIVE_ITEM_PATH)
    assert client_id == ""  # not present in this pre-existing v2 artifact fixture


@pytest.mark.asyncio
async def test_v2_backward_compat_group_unlock_still_works(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A v2 group artifact still unlocks correctly through the SAME
    unlock_ro_group_bound() function now shared with v3 (regression guard for
    the _resolve_group_fields() refactor)."""
    _write_group_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_V2_STILL_WORKS=yes\n")
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("RO_V2_STILL_WORKS", raising=False)

    from shared.config import AppConfig

    encoded_key = base64.b64encode(_CONTENT_KEY)
    response = _FakeGraphResponse(200, content=encoded_key)
    fake_make_client, fake_client = _fake_make_client_factory(response)

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.http.make_client", fake_make_client):
        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = _fake_msal_result(_TENANT_ID)
        mock_get_app.return_value = mock_app

        await S.unlock_ro_group_bound(tmp_path, AppConfig())

    assert os.environ.get("RO_V2_STILL_WORKS") == "yes"
    monkeypatch.delenv("RO_V2_STILL_WORKS", raising=False)


@pytest.mark.asyncio
async def test_unlock_uses_artifact_client_id_not_env_client_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The artifact's own client_id (whichever app armed the bundle) must win over
    AZURE_CLIENT_ID at unlock time -- arm and unlock must never silently drift onto
    different apps just because env state changed between arming and unlocking."""
    artifact_path = tmp_path / S.RO_KEY_ARTIFACT
    artifact_path.write_text(json.dumps({
        "version": 2,
        "mechanism": "group",
        "tenant_id": _TENANT_ID,
        "group_id": _GROUP_ID,
        "drive_item_path": _DRIVE_ITEM_PATH,
        "client_id": "arm-app-client-id",
    }), encoding="utf-8")
    _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_ARTIFACT_CLIENT_WINS=yes\n")
    monkeypatch.setenv("AZURE_CLIENT_ID", "wrong-env-client-id")
    monkeypatch.delenv("RO_ARTIFACT_CLIENT_WINS", raising=False)

    from shared.config import AppConfig

    encoded_key = base64.b64encode(_CONTENT_KEY)
    response = _FakeGraphResponse(200, content=encoded_key)
    fake_make_client, fake_client = _fake_make_client_factory(response)

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.http.make_client", fake_make_client):
        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = _fake_msal_result(_TENANT_ID)
        mock_get_app.return_value = mock_app

        await S.unlock_ro_group_bound(tmp_path, AppConfig())

    mock_get_app.assert_called_once_with(_TENANT_ID, "arm-app-client-id", ANY)
    assert os.environ.get("RO_ARTIFACT_CLIENT_WINS") == "yes"
    monkeypatch.delenv("RO_ARTIFACT_CLIENT_WINS", raising=False)


def test_v2_backward_compat_keyvault_artifact_still_valid(tmp_path: Path) -> None:
    _write_keyvault_artifact(tmp_path, mechanism="keyvault")
    assert S.is_primed(tmp_path) is True
    data = S._load_ro_artifact(tmp_path)
    assert S._artifact_version(data) == 2
    assert S._artifact_mechanism(data) == "keyvault"


def test_v2_backward_compat_password_artifact_still_valid(tmp_path: Path) -> None:
    _write_password_artifact(tmp_path)
    assert S.is_primed(tmp_path) is True
    data = S._load_ro_artifact(tmp_path)
    assert S._artifact_version(data) == 2
    assert S._artifact_mechanism(data) == "password"


# ---------------------------------------------------------------------------
# arm-ro-bundle-group.py --add-password-recipient
#
# STAGE -> PAUSE -> SUBMIT, atomic v3 write, leak-free --dry-run, idempotent
# replace-not-append. Hermetic: no network, no MSAL, no real Graph calls.
# ---------------------------------------------------------------------------

def _load_arm_group_module_task2():
    """Load utilities/arm-ro-bundle-group.py via importlib (hyphenated names
    can't be imported) -- a distinct module name from test_arm_ro_bundle_group.py's
    own loader so both test files can import it independently within one run."""
    import importlib.util
    arm_path = Path(__file__).resolve().parent.parent / "utilities" / "arm-ro-bundle-group.py"
    spec = importlib.util.spec_from_file_location("arm_ro_bundle_group_task2", arm_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def test_arm_add_recipient_dry_run_previews_no_leak_no_side_effects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """--dry-run previews the v3 artifact shape and NEVER prints content_key/
    passphrase, and performs no Graph fetch and no disk write."""
    arm = _load_arm_group_module_task2()
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    monkeypatch.setattr(arm, "_REPO_ROOT", tmp_path)

    arm._write_artifact_atomic(tmp_path, _TENANT_ID, _GROUP_ID, _DRIVE_ITEM_PATH, "test-client-id")

    from unittest.mock import AsyncMock
    fetch_mock = AsyncMock()
    monkeypatch.setattr(arm, "_fetch_group_content_key", fetch_mock)

    args = arm.argparse.Namespace(add_password_recipient=True, dry_run=True, device_code=False)
    rc = asyncio.run(arm._run_add_password_recipient(args))
    assert rc == 0

    fetch_mock.assert_not_called()
    out = capsys.readouterr().out
    assert base64.b64encode(_CONTENT_KEY).decode() not in out
    assert "<redacted-in-preview>" in out

    data = json.loads((tmp_path / S.RO_KEY_ARTIFACT).read_text())
    assert data["version"] == 2, "dry-run must not modify the artifact on disk"


def test_arm_add_recipient_pause_declined_aborts_no_fetch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    arm = _load_arm_group_module_task2()
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    monkeypatch.setattr(arm, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(arm, "_confirm_with_timeout", lambda *a, **kw: False)
    arm._write_artifact_atomic(tmp_path, _TENANT_ID, _GROUP_ID, _DRIVE_ITEM_PATH, "test-client-id")

    from unittest.mock import AsyncMock
    fetch_mock = AsyncMock()
    monkeypatch.setattr(arm, "_fetch_group_content_key", fetch_mock)

    args = arm.argparse.Namespace(add_password_recipient=True, dry_run=False, device_code=False)
    rc = asyncio.run(arm._run_add_password_recipient(args))
    assert rc == 1
    fetch_mock.assert_not_called()


def test_arm_add_recipient_no_existing_artifact_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    arm = _load_arm_group_module_task2()
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    monkeypatch.setattr(arm, "_REPO_ROOT", tmp_path)
    args = arm.argparse.Namespace(add_password_recipient=True, dry_run=False, device_code=False)
    rc = asyncio.run(arm._run_add_password_recipient(args))
    assert rc == 1


def test_arm_add_recipient_submit_writes_v3_decryptable_by_task1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """SUBMIT wraps the group's real content_key under the operator passphrase and
    writes a v3 artifact that unlock_ro_via_web(passphrase=...) can decrypt."""
    arm = _load_arm_group_module_task2()
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    monkeypatch.setattr(arm, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(arm, "_confirm_with_timeout", lambda *a, **kw: True)

    arm._write_artifact_atomic(tmp_path, _TENANT_ID, _GROUP_ID, _DRIVE_ITEM_PATH, "test-client-id")
    _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_ARM_ADD_VAR=arm_ok\n")

    from unittest.mock import AsyncMock
    fetch_mock = AsyncMock(return_value=_CONTENT_KEY)
    monkeypatch.setattr(arm, "_fetch_group_content_key", fetch_mock)

    passphrase = "operator-new-passphrase"
    calls = iter([passphrase, passphrase])
    monkeypatch.setattr(arm.getpass, "getpass", lambda *a, **kw: next(calls))
    monkeypatch.setattr(arm, "_interactive", lambda: True)

    with patch.object(_arm_ro_common, "get_public_app") as mock_get_app, \
         patch.object(arm, "verify_token_tid"):
        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = _fake_msal_result(_TENANT_ID)
        mock_get_app.return_value = mock_app

        args = arm.argparse.Namespace(add_password_recipient=True, dry_run=False, device_code=False)
        rc = asyncio.run(arm._run_add_password_recipient(args))

    assert rc == 0
    data = json.loads((tmp_path / S.RO_KEY_ARTIFACT).read_text())
    assert data["version"] == 3
    types = {r["type"] for r in data["recipients"]}
    assert types == {"group", "password"}

    out = capsys.readouterr().out
    assert passphrase not in out
    assert base64.b64encode(_CONTENT_KEY).decode() not in out

    # The v3 artifact this SUBMIT wrote is decryptable via the web dispatch.
    monkeypatch.delenv("RO_ARM_ADD_VAR", raising=False)
    asyncio.run(S.unlock_ro_via_web(tmp_path, passphrase=passphrase))
    assert os.environ.get("RO_ARM_ADD_VAR") == "arm_ok"
    monkeypatch.delenv("RO_ARM_ADD_VAR", raising=False)


def test_arm_add_recipient_passphrase_mismatch_aborts_no_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    arm = _load_arm_group_module_task2()
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    monkeypatch.setattr(arm, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(arm, "_confirm_with_timeout", lambda *a, **kw: True)
    arm._write_artifact_atomic(tmp_path, _TENANT_ID, _GROUP_ID, _DRIVE_ITEM_PATH, "test-client-id")

    from unittest.mock import AsyncMock
    fetch_mock = AsyncMock(return_value=_CONTENT_KEY)
    monkeypatch.setattr(arm, "_fetch_group_content_key", fetch_mock)

    calls = iter(["one-passphrase", "different-passphrase"])
    monkeypatch.setattr(arm.getpass, "getpass", lambda *a, **kw: next(calls))
    monkeypatch.setattr(arm, "_interactive", lambda: True)

    with patch.object(_arm_ro_common, "get_public_app") as mock_get_app, \
         patch.object(arm, "verify_token_tid"):
        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = _fake_msal_result(_TENANT_ID)
        mock_get_app.return_value = mock_app

        args = arm.argparse.Namespace(add_password_recipient=True, dry_run=False, device_code=False)
        rc = asyncio.run(arm._run_add_password_recipient(args))

    assert rc == 1
    data = json.loads((tmp_path / S.RO_KEY_ARTIFACT).read_text())
    assert data["version"] == 2, "artifact must remain unchanged on passphrase mismatch"


def test_arm_add_recipient_idempotent_replaces_not_duplicates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Re-running --add-password-recipient REPLACES the prior password recipient
    rather than appending a duplicate."""
    arm = _load_arm_group_module_task2()
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    monkeypatch.setattr(arm, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(arm, "_confirm_with_timeout", lambda *a, **kw: True)
    arm._write_artifact_atomic(tmp_path, _TENANT_ID, _GROUP_ID, _DRIVE_ITEM_PATH, "test-client-id")

    from unittest.mock import AsyncMock
    fetch_mock = AsyncMock(return_value=_CONTENT_KEY)
    monkeypatch.setattr(arm, "_fetch_group_content_key", fetch_mock)

    def _run_once(passphrase: str) -> int:
        calls = iter([passphrase, passphrase])
        monkeypatch.setattr(arm.getpass, "getpass", lambda *a, **kw: next(calls))
        monkeypatch.setattr(arm, "_interactive", lambda: True)
        with patch.object(_arm_ro_common, "get_public_app") as mock_get_app, \
             patch.object(arm, "verify_token_tid"):
            mock_app = MagicMock()
            mock_app.get_accounts.return_value = [MagicMock()]
            mock_app.acquire_token_silent.return_value = _fake_msal_result(_TENANT_ID)
            mock_get_app.return_value = mock_app
            args = arm.argparse.Namespace(add_password_recipient=True, dry_run=False, device_code=False)
            return asyncio.run(arm._run_add_password_recipient(args))

    assert _run_once("first-passphrase") == 0
    assert _run_once("second-passphrase") == 0

    data = json.loads((tmp_path / S.RO_KEY_ARTIFACT).read_text())
    password_recipients = [r for r in data["recipients"] if r["type"] == "password"]
    assert len(password_recipients) == 1, "must replace, not append, the password recipient"
    group_recipients = [r for r in data["recipients"] if r["type"] == "group"]
    assert len(group_recipients) == 1


def test_arm_add_recipient_main_cli_does_not_require_tenant_group_source_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--add-password-recipient must not require --tenant-id/--group-id/--source-env
    (those are resolved from the existing artifact, not the CLI args)."""
    arm = _load_arm_group_module_task2()
    monkeypatch.setattr(arm, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(
        arm.sys, "argv", ["arm-ro-bundle-group.py", "--add-password-recipient", "--dry-run"]
    )
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    arm._write_artifact_atomic(tmp_path, _TENANT_ID, _GROUP_ID, _DRIVE_ITEM_PATH, "test-client-id")

    with pytest.raises(SystemExit) as exc_info:
        arm.main()
    assert exc_info.value.code == 0


# ── SEC-03: _inject_ro_env() honors the structural keyring deny-list ─────────

def test_inject_ro_env_never_persists_vault_password_to_keyring(monkeypatch):
    """VAULT_PASSWORD must never reach keyring.set_password() via _inject_ro_env(),
    even mixed in alongside a real AUTO_RW key in the same decrypted var set."""
    calls: list = []
    import keyring
    monkeypatch.setattr(keyring, "set_password", lambda svc, k, v: calls.append((k, v)))
    monkeypatch.setattr(keyring, "get_password", lambda svc, k: "")

    injected = S._inject_ro_env({
        "VAULT_PASSWORD": "hunter2",
        "SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET": "auto-rw-value",
        "DEFENDER_RO_CLIENT_ID": "plain-value",
    })

    assert "VAULT_PASSWORD" not in injected
    assert all(k != "VAULT_PASSWORD" for k, _ in calls), "VAULT_PASSWORD must never be handed to keyring.set_password"
    assert ("SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET", "auto-rw-value") in calls
    assert "DEFENDER_RO_CLIENT_ID" in injected


# ---------------------------------------------------------------------------
# fix-058 Layer 1 — _getpass_sync_with_timeout() must not deadlock on its own
# timeout path. The old `with ThreadPoolExecutor(...) as pool:` form let
# __exit__'s shutdown(wait=True) join the wedged getpass worker BEFORE the
# RuntimeError could propagate, hanging forever under a headless launch
# context (no console/stdin to answer the prompt). See docs/project-tracker.md
# fix-058 for the live-tenant incident this reproduces.
# ---------------------------------------------------------------------------

def _blocking_getpass_forever(prompt: str) -> str:
    """Simulates a getpass() call that never returns (no operator to answer
    stdin) -- blocks on an Event that this test process never sets."""
    threading = __import__("threading")
    never_set = threading.Event()
    never_set.wait()  # blocks until the test process itself exits
    return "unreachable"  # pragma: no cover


def test_getpass_sync_with_timeout_raises_within_bounded_time_when_wedged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The function itself must return/raise within bounded wall-clock time even
    when the underlying getpass.getpass() call never returns -- proving the
    monkeypatched GETPASS_TIMEOUT_SECONDS actually bounds the call instead of
    being silently defeated by a blocking __exit__/shutdown(wait=True) join."""
    monkeypatch.setattr("getpass.getpass", _blocking_getpass_forever)

    import concurrent.futures

    # Run the call itself in a worker thread with its OWN bounded wait from the
    # TEST side -- this is what actually proves boundedness: if the function
    # under test hung past its internal timeout, this outer wait() would time
    # out and the assertion below would fail, rather than the test process
    # itself hanging (which is what the OLD code did in production).
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as outer_pool:
        outer_future = outer_pool.submit(S._getpass_sync_with_timeout, "prompt: ", 0.2)
        done, not_done = concurrent.futures.wait([outer_future], timeout=5.0)

    assert not not_done, (
        "_getpass_sync_with_timeout() did not return within 5s wall-clock time "
        "even though its own timeout was 0.2s -- this is the deadlock: the "
        "RuntimeError is constructed but __exit__/shutdown(wait=True) blocks "
        "before it can propagate."
    )
    with pytest.raises(RuntimeError, match="timed out after"):
        outer_future.result(timeout=0)


@pytest.mark.asyncio
async def test_getpass_sync_with_timeout_releases_executor_slot_after_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The starvation-relevant property: after a run_in_executor(None, ...) call
    to _getpass_sync_with_timeout times out, the asyncio DEFAULT executor slot
    it occupied must be released -- a second run_in_executor(None, ...) call
    issued immediately after must itself complete promptly. A test that only
    checks 'the function raises' does not prove the pool recovers; the live
    symptom was the WHOLE process (including zero-I/O routes) appearing to
    hang, which only a starved default-executor pool (or worse) explains."""
    monkeypatch.setattr("getpass.getpass", _blocking_getpass_forever)

    loop = asyncio.get_running_loop()

    with pytest.raises(RuntimeError, match="timed out after"):
        await asyncio.wait_for(
            loop.run_in_executor(None, S._getpass_sync_with_timeout, "prompt: ", 0.2),
            timeout=5.0,
        )

    # A second, unrelated default-executor call issued right after must complete
    # promptly -- proving the first call's slot was released, not leaked.
    result = await asyncio.wait_for(
        loop.run_in_executor(None, lambda: "pool-not-starved"),
        timeout=2.0,
    )
    assert result == "pool-not-starved"


def test_getpass_sync_with_timeout_process_exits_cleanly_despite_leaked_thread() -> None:
    """The pytest PROCESS (and, by the same mechanism, a live FORGE process) must
    exit cleanly even though the leaked getpass worker thread never completes.
    ThreadPoolExecutor workers are non-daemon and CPython's atexit hook
    (concurrent.futures.thread._python_exit) JOINS every worker thread ever
    registered in its internal registry at interpreter shutdown -- regardless
    of whether .shutdown() was ever called on their pool. A bare (non-context-
    managed) ThreadPoolExecutor is therefore NOT a safe vehicle either; only a
    threading.Thread(daemon=True) is exempt from this join. Run as a real
    subprocess so the assertion is about actual process-exit behavior, not
    merely that this one test function returns."""
    import subprocess
    import sys as _sys
    import textwrap

    script = textwrap.dedent(
        """
        import sys
        sys.path.insert(0, %r)
        import threading
        from shared import secrets as S

        def _wedged_getpass(prompt):
            threading.Event().wait()

        import getpass
        getpass.getpass = _wedged_getpass

        try:
            S._getpass_sync_with_timeout("prompt: ", 0.2)
        except RuntimeError:
            pass
        else:
            raise SystemExit("expected RuntimeError, got none")
        # If the process reaches here and exits promptly, no atexit join hung it.
        """
    ) % (str(Path(__file__).resolve().parents[1]),)

    result = subprocess.run(
        [_sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, (
        f"subprocess did not exit cleanly (or exited non-zero): "
        f"returncode={result.returncode} stdout={result.stdout!r} stderr={result.stderr!r}"
    )


# ---------------------------------------------------------------------------
# fix-058 Layer 2 — fail fast on a web-originated unlock with no passphrase,
# defense in depth on top of Layer 1's bounded timeout. The investigation
# found TWO independent reachable paths where a server-process caller reaches
# the password branch with passphrase=None and _interactive() can genuinely
# return True (a hidden/no-window console still allocates a real, but
# unattended, stdin handle -- see _getpass_sync_with_timeout's docstring):
#   1. api/secrets.py's /unlock-ro SSE endpoint -> unlock_ro_via_web() (v2).
#   2. shared/config.py's _ensure_secrets_loaded_sync() -> unlock_ro_via_web()
#      (v2), reachable from inside the live FORGE server process via any
#      api/hunt.py route that calls ensure_secrets_loaded() before an
#      operator has ever unlocked RO (the env-inheritance short-circuit only
#      helps once RO-shaped keys already sit in os.environ).
# A per-call kwarg on unlock_ro_via_web() would only cover path 1 -- both
# api/hunt.py and shared/config.py are outside this fix's allowed-files
# scope, and re-deriving "am I a web caller" independently at each call site
# would leave path 2 uncovered. A single process-level marker, set once by
# server.py's _lifespan() at FastAPI startup and checked inside
# unlock_ro_via_web()/_unlock_ro_v3_via_web() themselves, covers every
# caller uniformly without touching _interactive()'s own body/contract or
# any file outside shared/secrets.py + server.py.
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _reset_headless_server_mode():
    """Reset the module-level headless-server-mode marker between tests --
    mirrors the RO-state autouse fixture above so this new global doesn't
    leak across tests either."""
    S._HEADLESS_SERVER_MODE = False
    yield
    S._HEADLESS_SERVER_MODE = False


@pytest.mark.asyncio
async def test_unlock_ro_via_web_fails_fast_in_headless_server_mode_even_if_interactive_true(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The actual reachable trigger: a server-process caller (api/secrets.py's
    /unlock-ro SSE endpoint) calls unlock_ro_via_web() with no passphrase kwarg
    at all -- exactly mirroring _stream()'s `await
    _secrets.unlock_ro_via_web(on_message=_on_message)` call shape. Even when
    _interactive() would (incorrectly, per the earlier finding) return
    True under the hidden-console launch context, the headless-server-mode
    marker must make this fail FAST -- sub-second, never reaching
    getpass.getpass()/_getpass_sync_with_timeout at all -- rather than hanging
    out GETPASS_TIMEOUT_SECONDS (60s) even with Layer 1's bounded-timeout fix
    in place."""
    import time as _time

    _write_password_artifact(tmp_path)
    S.mark_headless_server_mode()
    # Simulate the false-positive: a hidden console reports isatty() True.
    monkeypatch.setattr(S, "_interactive", lambda: True)

    with patch("getpass.getpass") as mock_getpass:
        start = _time.monotonic()
        with pytest.raises(ValueError, match="no passphrase was supplied"):
            await S.unlock_ro_via_web(tmp_path, on_message=None)
        elapsed = _time.monotonic() - start

    mock_getpass.assert_not_called()
    assert elapsed < 1.0, f"fail-fast path took {elapsed:.2f}s -- did not fail fast"


@pytest.mark.asyncio
async def test_unlock_ro_v3_via_web_fails_fast_in_headless_server_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Same fail-fast guarantee for the v3 multi-recipient dispatch's
    password-only-recipient branch (no group recipient armed, no passphrase
    supplied) -- the OTHER call site that reaches _getpass_sync_with_timeout."""
    import time as _time

    _write_v3_artifact(tmp_path)
    # Rewrite as password-only (no group recipient) so the v3 dispatch reaches
    # the password branch instead of the group branch.
    data = json.loads((tmp_path / S.RO_KEY_ARTIFACT).read_text(encoding="utf-8"))
    data["recipients"] = [r for r in data["recipients"] if r.get("type") == "password"]
    (tmp_path / S.RO_KEY_ARTIFACT).write_text(json.dumps(data), encoding="utf-8")

    S.mark_headless_server_mode()
    monkeypatch.setattr(S, "_interactive", lambda: True)

    with patch("getpass.getpass") as mock_getpass:
        start = _time.monotonic()
        with pytest.raises(ValueError, match="no passphrase was supplied"):
            await S.unlock_ro_via_web(tmp_path, on_message=None)
        elapsed = _time.monotonic() - start

    mock_getpass.assert_not_called()
    assert elapsed < 1.0, f"fail-fast path took {elapsed:.2f}s -- did not fail fast"


def test_interactive_body_unchanged_by_headless_server_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_interactive()'s own body/contract must be completely untouched by the
    Layer 2 fix -- re-running the original headless-ipykernel regression test
    unmodified proves this (the marker lives and is checked entirely outside
    _interactive() itself)."""
    import sys as _sys
    import types

    monkeypatch.setitem(_sys.modules, "ipykernel", types.ModuleType("ipykernel"))
    monkeypatch.setattr(_sys.stdin, "isatty", lambda: False, raising=False)
    S.mark_headless_server_mode()  # even with the marker set...
    assert S._interactive() is False  # ...this call's own return value is unaffected


@pytest.mark.asyncio
async def test_unlock_ro_via_web_still_prompts_when_not_headless_server_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CLI/ensure_secrets_loaded() callers running OUTSIDE the FORGE server
    process (headless-server-mode marker never set) must keep prompting
    interactively exactly as before -- re-run of the existing
    test_unlock_ro_via_web_with_password_mechanism_prompts_when_interactive
    scenario, confirming Layer 2 does not regress the CLI bootstrap path."""
    _write_password_artifact(tmp_path)
    password = "correct-password"
    env_content = "RO_PW_VAR3=prompted\n"
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)
        arc.writestr(env_content.encode("utf-8"), ".env")
    (tmp_path / S.RO_BUNDLE).write_bytes(buf.getvalue())
    monkeypatch.delenv("RO_PW_VAR3", raising=False)
    monkeypatch.setattr(S, "_interactive", lambda: True)
    # S._HEADLESS_SERVER_MODE is False by default (autouse fixture resets it).

    with patch("getpass.getpass", return_value=password) as mock_getpass:
        await S.unlock_ro_via_web(tmp_path, passphrase=None)

    mock_getpass.assert_called_once()
    assert os.environ.get("RO_PW_VAR3") == "prompted"
