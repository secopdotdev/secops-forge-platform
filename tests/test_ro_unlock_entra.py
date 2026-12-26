"""Tests for shared.secrets.unlock_ro_tenant_bound() — v2 Key Vault path.

All tests are hermetic: MSAL, azure-keyvault-secrets, keyring, and file I/O
are mocked. No network calls, no DPAPI writes, no Key Vault.

Trust model validated:
  - G1 (AADSTS50020) is server-side; we test the client-side verify_token_tid
    defense-in-depth layer by asserting it raises AuthError on mismatch.
  - G2 (Key Vault RBAC) is server-side; we test that a 403-style error from
    the SecretClient propagates as RuntimeError with operator guidance.
  - Correct tenant → decrypts bundle, loads vars into os.environ ONLY — NEVER
    the keyring (memory-only, matching the RW unlock methodology).
  - No key material is ever logged, returned, or persisted.
"""
from __future__ import annotations

import asyncio
import base64
import io
import json
import os
from pathlib import Path
from unittest.mock import MagicMock, AsyncMock, patch, call

import py7zr
import pytest

from shared import secrets as S
from shared.auth import AuthError


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_TENANT_ID = "11111111-2222-3333-4444-555555555555"
_KEYVAULT_URI = "https://secops-vault.vault.azure.net/"
_SECRET_NAME = "edr-siem-tools-ro-content-key"
_CONTENT_KEY = b"\x42" * 32  # 32 deterministic bytes for tests


def _write_v2_artifact(root: Path) -> None:
    (root / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({
            "version": 2,
            "tenant_id": _TENANT_ID,
            "keyvault_uri": _KEYVAULT_URI,
            "secret_name": _SECRET_NAME,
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
    """Craft a minimal id_token JWT with a tid claim (unsigned — test only)."""
    header = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
    payload_bytes = json.dumps({"tid": tenant_id, "sub": "user1"}).encode()
    payload = base64.urlsafe_b64encode(payload_bytes).rstrip(b"=").decode()
    return f"{header}.{payload}.sig"


def _fake_msal_result(tenant_id: str, token: str = "fake-access-token") -> dict:
    """Return a minimal MSAL-style result dict with id_token for verify_token_tid."""
    return {
        "access_token": token,
        "id_token": _make_id_token(tenant_id),
    }


def _fake_secret_client(content_key: bytes):
    """Return a mock SecretClient.get_secret() that returns the encoded content_key."""
    secret_mock = MagicMock()
    secret_mock.value = base64.b64encode(content_key).decode("ascii")
    client_mock = MagicMock()
    client_mock.get_secret.return_value = secret_mock
    return client_mock


# ---------------------------------------------------------------------------
# Happy path — correct tenant, valid content_key, bundle decrypts
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_unlock_ro_tenant_bound_happy_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Correct tenant + valid Key Vault secret → vars loaded into os.environ ONLY.

    Memory-only invariant: unlock_ro_tenant_bound() must NEVER call
    keyring.set_password — asserted via a mock spy that raises if invoked.
    """
    _write_v2_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_VAR=correct_value\n")

    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("RO_VAR", raising=False)
    S.lock_ro()  # ensure clean module state before/after this test

    secret_client_mock = _fake_secret_client(_CONTENT_KEY)
    msal_result = _fake_msal_result(_TENANT_ID)

    def _keyring_set_password_must_not_be_called(*args, **kwargs):  # noqa: ANN001, ANN002, ANN003
        raise AssertionError("unlock_ro_tenant_bound must never call keyring.set_password")

    from shared.config import AppConfig

    # get_public_app and verify_token_tid are imported inside the function body
    # via `from shared.auth import ...`, so patch them at their definition site.
    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.auth.verify_token_tid") as mock_verify, \
         patch.dict("sys.modules", {"azure.keyvault.secrets": MagicMock(
             SecretClient=MagicMock(return_value=secret_client_mock)
         ), "azure.core.credentials": MagicMock(
             AccessToken=MagicMock(side_effect=lambda t, e: (t, e))
         )}), \
         patch("keyring.set_password", side_effect=_keyring_set_password_must_not_be_called):

        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = msal_result
        mock_get_app.return_value = mock_app

        try:
            await S.unlock_ro_tenant_bound(tmp_path, AppConfig())

            assert os.environ.get("RO_VAR") == "correct_value"
            mock_verify.assert_called_once_with(msal_result, _TENANT_ID)
            assert S.ro_injected_keys() == ["RO_VAR"]
        finally:
            S.lock_ro()

    # lock_ro() removes exactly the keys this call injected, and no others.
    assert os.environ.get("RO_VAR") is None
    assert S.ro_injected_keys() == []


@pytest.mark.asyncio
async def test_unlock_ro_tenant_bound_streams_device_code_to_on_message(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When on_message is given, the device-code message is pushed to it, not stderr."""
    _write_v2_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY, "RO_VAR=correct_value\n")

    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("RO_VAR", raising=False)

    secret_client_mock = _fake_secret_client(_CONTENT_KEY)
    msal_result = _fake_msal_result(_TENANT_ID)
    messages: list[str] = []

    from shared.config import AppConfig

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.auth.verify_token_tid"), \
         patch.dict("sys.modules", {"azure.keyvault.secrets": MagicMock(
             SecretClient=MagicMock(return_value=secret_client_mock)
         ), "azure.core.credentials": MagicMock(
             AccessToken=MagicMock(side_effect=lambda t, e: (t, e))
         )}):

        mock_app = MagicMock()
        mock_app.get_accounts.return_value = []  # force device-code path
        mock_app.initiate_device_flow.return_value = {
            "message": "To sign in, use a web browser to open the page and enter the code.",
            "verification_uri": "https://microsoft.com/devicelogin",
            "user_code": "ABC123",
        }
        mock_app.acquire_token_by_device_flow.return_value = msal_result
        mock_get_app.return_value = mock_app

        try:
            await S.unlock_ro_tenant_bound(
                tmp_path, AppConfig(), on_message=messages.append
            )
        finally:
            S.lock_ro()

    # on_message now receives a JSON string carrying message/verification_uri/
    # user_code separately (so a web consumer can render independent copy-
    # buttons) instead of the flattened MSAL text blob.
    assert len(messages) == 1
    payload = json.loads(messages[0])
    assert payload == {
        "message": "To sign in, use a web browser to open the page and enter the code.",
        "verification_uri": "https://microsoft.com/devicelogin",
        "user_code": "ABC123",
    }


# ---------------------------------------------------------------------------
# verify_token_tid defense-in-depth
# ---------------------------------------------------------------------------

def test_verify_token_tid_correct_tenant_passes_raw_jwt() -> None:
    """verify_token_tid works via the raw id_token fallback path."""
    from shared.auth import verify_token_tid
    result = _fake_msal_result(_TENANT_ID)  # has id_token, no id_token_claims
    verify_token_tid(result, _TENANT_ID)  # must not raise


def test_verify_token_tid_correct_tenant_passes_claims_dict() -> None:
    """verify_token_tid prefers id_token_claims (pre-decoded dict) over raw id_token."""
    from shared.auth import verify_token_tid
    # Only id_token_claims — no raw id_token at all.
    result = {"access_token": "tok", "id_token_claims": {"tid": _TENANT_ID, "sub": "u"}}
    verify_token_tid(result, _TENANT_ID)  # must not raise


def test_verify_token_tid_wrong_tenant_raises() -> None:
    from shared.auth import verify_token_tid
    result = _fake_msal_result("wrong-tenant-id")
    with pytest.raises(AuthError, match="mismatch"):
        verify_token_tid(result, _TENANT_ID)


def test_verify_token_tid_wrong_tenant_via_claims_dict_raises() -> None:
    from shared.auth import verify_token_tid
    result = {"access_token": "tok", "id_token_claims": {"tid": "wrong-tenant", "sub": "u"}}
    with pytest.raises(AuthError, match="mismatch"):
        verify_token_tid(result, _TENANT_ID)


def test_verify_token_tid_missing_id_token_raises() -> None:
    from shared.auth import verify_token_tid
    with pytest.raises(AuthError, match="id_token"):
        verify_token_tid({"access_token": "tok"}, _TENANT_ID)


def test_verify_token_tid_malformed_id_token_raises() -> None:
    from shared.auth import verify_token_tid
    result = {"access_token": "tok", "id_token": "not.a.jwt"}
    with pytest.raises(AuthError):
        verify_token_tid(result, _TENANT_ID)


def test_verify_token_tid_is_case_insensitive() -> None:
    from shared.auth import verify_token_tid
    result = _fake_msal_result(_TENANT_ID.upper())
    verify_token_tid(result, _TENANT_ID.lower())  # must not raise


def test_verify_token_tid_claims_dict_missing_tid_falls_back_to_jwt() -> None:
    """id_token_claims present but no tid key → falls back to raw id_token decode."""
    from shared.auth import verify_token_tid
    result = {
        "access_token": "tok",
        "id_token_claims": {"sub": "user1"},  # no 'tid' key
        "id_token": _make_id_token(_TENANT_ID),
    }
    verify_token_tid(result, _TENANT_ID)  # must not raise (JWT fallback succeeds)


# ---------------------------------------------------------------------------
# Key Vault 403 / failure propagates with operator guidance
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_unlock_fails_on_keyvault_403(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A Key Vault permission error (403) must raise RuntimeError with guidance."""
    _write_v2_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY)
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")

    from shared.config import AppConfig
    from azure.core.exceptions import HttpResponseError  # type: ignore[import]

    failing_client = MagicMock()
    failing_client.get_secret.side_effect = HttpResponseError(message="403 Forbidden")

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.auth.verify_token_tid"), \
         patch.dict("sys.modules", {"azure.keyvault.secrets": MagicMock(
             SecretClient=MagicMock(return_value=failing_client)
         ), "azure.core.credentials": MagicMock(
             AccessToken=MagicMock(side_effect=lambda t, e: (t, e))
         )}):

        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = _fake_msal_result(_TENANT_ID)
        mock_get_app.return_value = mock_app

        with pytest.raises(RuntimeError, match="Key Vault"):
            await S.unlock_ro_tenant_bound(tmp_path, AppConfig())


# ---------------------------------------------------------------------------
# MSAL auth failure
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_unlock_fails_on_msal_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An MSAL error result (e.g. AADSTS50020) raises AuthError."""
    _write_v2_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY)
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")

    from shared.config import AppConfig

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.secrets._interactive", return_value=True), \
         patch.dict("sys.modules", {"azure.keyvault.secrets": MagicMock(),
                                    "azure.core.credentials": MagicMock()}):

        mock_app = MagicMock()
        mock_app.get_accounts.return_value = []  # no cached accounts → device-code path
        mock_app.initiate_device_flow.return_value = {"error": "AADSTS50020", "error_description": "Foreign tenant."}
        mock_get_app.return_value = mock_app

        with pytest.raises(AuthError, match="AADSTS50020|Device-code|failed"):
            await S.unlock_ro_tenant_bound(tmp_path, AppConfig())


# ---------------------------------------------------------------------------
# Missing AZURE_CLIENT_ID
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_unlock_fails_without_client_id(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_v2_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY)
    monkeypatch.delenv("AZURE_CLIENT_ID", raising=False)

    from shared.config import AppConfig
    with pytest.raises(RuntimeError, match="AZURE_CLIENT_ID"):
        await S.unlock_ro_tenant_bound(tmp_path, AppConfig())


# ---------------------------------------------------------------------------
# Missing bundle
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_unlock_fails_when_bundle_absent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """secrets-ro.7z absent → RuntimeError; bundle is not auto-created."""
    _write_v2_artifact(tmp_path)
    # Do NOT create the bundle.
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")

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

        with pytest.raises(RuntimeError, match=S.RO_BUNDLE):
            await S.unlock_ro_tenant_bound(tmp_path, AppConfig())


# ---------------------------------------------------------------------------
# is_primed() routing in _ensure_secrets_loaded_sync
# ---------------------------------------------------------------------------

def test_config_routes_to_unlock_ro_via_web(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When the env file resolves to the RO bundle, config dispatches through
    unlock_ro_via_web() — the single entry point — not unlock_ro_tenant_bound
    directly (that branching decision belongs to unlock_ro_via_web alone, per
    the v2 design: no caller-side branching on 'mechanism')."""
    _write_v2_artifact(tmp_path)
    _make_ro_bundle(tmp_path, _CONTENT_KEY)

    store: dict = {}
    unlock_called: list[tuple] = []

    async def _fake_unlock_via_web(root, cfg, on_message=None) -> None:
        unlock_called.append((root, cfg))

    # Patch at module level — _ensure_secrets_loaded_sync does
    # `from shared import secrets as _secrets` inside the function, so we patch
    # the attributes on the actual shared.secrets module.
    monkeypatch.setattr("shared.config._repo_root", lambda: tmp_path)
    monkeypatch.setattr("shared.config._find_env_file", lambda: tmp_path / S.RO_BUNDLE)
    monkeypatch.setattr("shared.secrets.unlock_ro_via_web", _fake_unlock_via_web)
    monkeypatch.setattr("keyring.get_password", lambda svc, k: store.get(k))

    from shared.config import _ensure_secrets_loaded_sync
    _ensure_secrets_loaded_sync()

    assert unlock_called, "unlock_ro_via_web must be called when the env file is the RO bundle"
