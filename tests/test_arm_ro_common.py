"""Tests for utilities/_arm_ro_common.py — the shared RO-bundle arming helpers (TD-5).

Covers the four functions extracted out of the byte-for-byte (or near-identical)
duplication between arm-ro-bundle.py and arm-ro-bundle-group.py:
  - encrypt_bundle / sha256_hex round-trip via py7zr
  - confirm_with_timeout: y/N parsing, default-N on non-'y' input
  - acquire_public_client_token: silent-cache hit, device-code fallback, interactive
    browser fallback (default) — parameterized by scope, unlike the two CLIs' original
    scope-hardcoded _acquire_kv_token/_acquire_graph_token

All hermetic — MSAL app is a MagicMock, no network, no real py7zr password needed
beyond round-tripping a small in-memory archive.
"""
from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from shared.auth import AuthError
from shared.secrets import decrypt_7z_bytes
from utilities import _arm_ro_common as arc


# ---------------------------------------------------------------------------
# encrypt_bundle / sha256_hex
# ---------------------------------------------------------------------------

def test_encrypt_bundle_round_trips_via_py7zr(tmp_path: Path):
    source = tmp_path / "source.env"
    source.write_text("FOO=bar\nBAZ=qux\n", encoding="utf-8")
    output = tmp_path / "bundle.7z"

    arc.encrypt_bundle(source, "correct-password", output)

    assert output.exists()
    content = decrypt_7z_bytes(output.read_bytes(), "correct-password", label="test-bundle")
    assert content == "FOO=bar\nBAZ=qux\n"


def test_encrypt_bundle_wrong_password_fails_to_decrypt(tmp_path: Path):
    source = tmp_path / "source.env"
    source.write_text("FOO=bar\n", encoding="utf-8")
    output = tmp_path / "bundle.7z"
    arc.encrypt_bundle(source, "right-password", output)

    with pytest.raises(Exception):
        decrypt_7z_bytes(output.read_bytes(), "wrong-password", label="test-bundle")


def test_sha256_hex_matches_known_digest(tmp_path: Path):
    p = tmp_path / "f.bin"
    p.write_bytes(b"hello world")
    import hashlib
    assert arc.sha256_hex(p) == hashlib.sha256(b"hello world").hexdigest()


# ---------------------------------------------------------------------------
# confirm_with_timeout
# ---------------------------------------------------------------------------

def test_confirm_with_timeout_yes(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    assert arc.confirm_with_timeout("continue? ", timeout_seconds=5) is True


def test_confirm_with_timeout_no(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    assert arc.confirm_with_timeout("continue? ", timeout_seconds=5) is False


def test_confirm_with_timeout_defaults_to_no_on_garbage_input(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("builtins.input", lambda prompt: "definitely not yes")
    assert arc.confirm_with_timeout("continue? ", timeout_seconds=5) is False


def test_confirm_with_timeout_defaults_to_no_on_eof(monkeypatch: pytest.MonkeyPatch):
    def _boom(prompt):
        raise EOFError()
    monkeypatch.setattr("builtins.input", _boom)
    assert arc.confirm_with_timeout("continue? ", timeout_seconds=5) is False


# ---------------------------------------------------------------------------
# acquire_public_client_token
# ---------------------------------------------------------------------------

def _fake_msal_result() -> dict:
    return {
        "access_token": "tok",
        "token_type": "Bearer",
        "id_token_claims": {"tid": "tenant1"},
    }


def test_acquire_public_client_token_silent_cache_hit():
    with patch.object(arc, "get_public_app") as mock_get_app:
        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = _fake_msal_result()
        mock_get_app.return_value = mock_app

        result = arc.acquire_public_client_token(
            "tenant1", "client1", MagicMock(), "https://vault.azure.net/.default", device_code=False,
        )

    assert result == _fake_msal_result()
    mock_app.acquire_token_silent.assert_called_once_with(
        ["https://vault.azure.net/.default"], account=mock_app.get_accounts.return_value[0],
    )
    mock_app.acquire_token_interactive.assert_not_called()


def test_acquire_public_client_token_silent_hit_missing_id_token_claims_falls_back():
    # A .default-scope silent refresh can return an access_token with no id_token_claims
    # (confirmed MSAL Python behavior, AzureAD/microsoft-authentication-library-for-python
    # #139) -- that result must not be accepted, since it would later fail the caller's
    # verify_token_tid() defense-in-depth check with no recovery. Must fall through to a
    # fresh interactive/device-code sign-in instead.
    with patch.object(arc, "get_public_app") as mock_get_app:
        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = {"access_token": "stale-tok", "token_type": "Bearer"}
        mock_app.acquire_token_interactive.return_value = _fake_msal_result()
        mock_get_app.return_value = mock_app

        result = arc.acquire_public_client_token(
            "tenant1", "client1", MagicMock(), "https://graph.microsoft.com/.default", device_code=False,
        )

    assert result == _fake_msal_result()
    mock_app.acquire_token_interactive.assert_called_once_with(
        scopes=["https://graph.microsoft.com/.default"],
    )


def test_acquire_public_client_token_no_cache_falls_back_to_interactive_browser():
    with patch.object(arc, "get_public_app") as mock_get_app:
        mock_app = MagicMock()
        mock_app.get_accounts.return_value = []
        mock_app.acquire_token_interactive.return_value = _fake_msal_result()
        mock_get_app.return_value = mock_app

        result = arc.acquire_public_client_token(
            "tenant1", "client1", MagicMock(), "https://graph.microsoft.com/.default", device_code=False,
        )

    assert result == _fake_msal_result()
    mock_app.acquire_token_interactive.assert_called_once_with(
        scopes=["https://graph.microsoft.com/.default"],
    )


def test_acquire_public_client_token_device_code_path():
    with patch.object(arc, "get_public_app") as mock_get_app:
        mock_app = MagicMock()
        mock_app.get_accounts.return_value = []
        mock_app.initiate_device_flow.return_value = {"message": "go to https://microsoft.com/devicelogin"}
        mock_app.acquire_token_by_device_flow.return_value = _fake_msal_result()
        mock_get_app.return_value = mock_app

        result = arc.acquire_public_client_token(
            "tenant1", "client1", MagicMock(), "https://vault.azure.net/.default", device_code=True,
        )

    assert result == _fake_msal_result()
    mock_app.acquire_token_interactive.assert_not_called()
    mock_app.acquire_token_by_device_flow.assert_called_once()


def test_acquire_public_client_token_device_flow_error_raises_autherror():
    with patch.object(arc, "get_public_app") as mock_get_app:
        mock_app = MagicMock()
        mock_app.get_accounts.return_value = []
        mock_app.initiate_device_flow.return_value = {
            "error": "invalid_client", "error_description": "bad app",
        }
        mock_get_app.return_value = mock_app

        with pytest.raises(AuthError):
            arc.acquire_public_client_token(
                "tenant1", "client1", MagicMock(), "https://vault.azure.net/.default", device_code=True,
            )
