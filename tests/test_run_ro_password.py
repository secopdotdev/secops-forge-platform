"""Tests for run.py --ro-password flag and password-based RO bundle encryption."""
from __future__ import annotations

import importlib.util
import io
import json
import sys as _sys
from pathlib import Path

import py7zr
import pytest

_SCRIPT = Path(__file__).parent.parent / "run.py"
_spec = importlib.util.spec_from_file_location("run", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
_sys.modules.setdefault("run", _mod)
_spec.loader.exec_module(_mod)

_encrypt_secrets = _mod._encrypt_secrets
RO_BUNDLE_NAME = _mod.RO_BUNDLE_NAME
REPO_ROOT = _mod.REPO_ROOT


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    """Clean VAULT_PASSWORD from env before each test (run.ps1 clears it after use)."""
    monkeypatch.delenv("VAULT_PASSWORD", raising=False)
    yield
    monkeypatch.delenv("VAULT_PASSWORD", raising=False)


def test_encrypt_secrets_refuses_ro_bundle_without_ro_password_flag(tmp_path: Path, monkeypatch):
    """Plain -p -o secrets-ro.7z without --ro-password must refuse."""
    monkeypatch.setenv("VAULT_PASSWORD", "test-password")
    plaintext = tmp_path / "test.env"
    plaintext.write_text("TEST_VAR=value\n", encoding="utf-8")

    # Simulate argparse setting ro_password=False (the default)
    result = _encrypt_secrets(
        plaintext,
        tmp_path / "secrets-ro.7z",
        password_mode=True,
        force=False,
        ro_password=False,  # no --ro-password flag
    )

    assert result == 1  # refusal
    assert not (tmp_path / "secrets-ro.7z").exists()


def test_encrypt_secrets_permits_ro_bundle_with_ro_password_flag(tmp_path: Path, monkeypatch):
    """With --ro-password, -p -o secrets-ro.7z must succeed."""
    monkeypatch.setenv("VAULT_PASSWORD", "test-password")
    monkeypatch.setattr(_mod, "REPO_ROOT", tmp_path)
    plaintext = tmp_path / "test.env"
    plaintext.write_text("TEST_VAR=value\n", encoding="utf-8")

    result = _encrypt_secrets(
        plaintext,
        tmp_path / "secrets-ro.7z",
        password_mode=True,
        force=False,
        ro_password=True,  # --ro-password flag provided
    )

    assert result == 0  # success
    assert (tmp_path / "secrets-ro.7z").exists()


def test_encrypt_secrets_writes_password_artifact_after_archive(tmp_path: Path, monkeypatch):
    """With --ro-password, config.secrets-ro.local.json must be written with mechanism:"password"."""
    from shared.secrets import RO_KEY_ARTIFACT

    monkeypatch.setenv("VAULT_PASSWORD", "test-password")
    plaintext = tmp_path / "test.env"
    plaintext.write_text("TEST_VAR=value\n", encoding="utf-8")

    # Temporarily change REPO_ROOT to tmp_path for this test
    monkeypatch.setattr(_mod, "REPO_ROOT", tmp_path)

    result = _encrypt_secrets(
        plaintext,
        tmp_path / "secrets-ro.7z",
        password_mode=True,
        force=False,
        ro_password=True,
    )

    assert result == 0
    artifact_path = tmp_path / RO_KEY_ARTIFACT
    assert artifact_path.exists(), f"{RO_KEY_ARTIFACT} not written"
    artifact_data = json.loads(artifact_path.read_text(encoding="utf-8"))
    assert artifact_data["version"] == 2
    assert artifact_data["mechanism"] == "password"


def test_encrypt_secrets_ro_bundle_still_refuses_rw_keys(tmp_path: Path, monkeypatch):
    """RW-classified keys must be refused in the RO bundle even with --ro-password."""
    monkeypatch.setenv("VAULT_PASSWORD", "test-password")
    monkeypatch.setattr(_mod, "REPO_ROOT", tmp_path)
    plaintext = tmp_path / "test.env"
    # Include an RW-classified key
    plaintext.write_text(
        "RO_VAR=value\nFALCON_RW_CLIENT_ID=rw-id\n",
        encoding="utf-8"
    )

    result = _encrypt_secrets(
        plaintext,
        tmp_path / "secrets-ro.7z",
        password_mode=True,
        force=False,
        ro_password=True,
    )

    # Should still succeed, but the RW key should be filtered out
    # (The function warns and continues)
    assert result == 0
    assert (tmp_path / "secrets-ro.7z").exists()

    # Verify the bundle does NOT contain the RW key
    with py7zr.SevenZipFile(tmp_path / "secrets-ro.7z", mode="r", password="test-password") as arc:
        names = arc.namelist()
        assert len(names) == 1
        arc.extractall(path=tmp_path / "extracted")
    content = (tmp_path / "extracted" / ".env").read_text(encoding="utf-8")
    assert "FALCON_RW_CLIENT_ID" not in content
    assert "RO_VAR=value" in content


def test_encrypt_secrets_other_bundles_unaffected_by_ro_password_flag(tmp_path: Path, monkeypatch):
    """--ro-password only affects -o secrets-ro.7z; other bundles work unchanged."""
    monkeypatch.setenv("VAULT_PASSWORD", "test-password")
    plaintext = tmp_path / "test.env"
    plaintext.write_text("TEST_VAR=value\n", encoding="utf-8")

    # RW bundle should work regardless of ro_password value
    result = _encrypt_secrets(
        plaintext,
        tmp_path / "secrets-rw.7z",
        password_mode=True,
        force=False,
        ro_password=False,  # doesn't matter for RW bundle
    )

    assert result == 0
    assert (tmp_path / "secrets-rw.7z").exists()


def test_encrypt_secrets_partial_failure_aborts_with_warning(tmp_path: Path, monkeypatch):
    """If artifact write fails after archive write, the operation aborts with a warning.

    This verifies that artifact write failures are caught and reported, preventing
    a mismatch between archive and metadata.
    """
    monkeypatch.setenv("VAULT_PASSWORD", "test-password")
    plaintext = tmp_path / "test.env"
    plaintext.write_text("TEST_VAR=value\n", encoding="utf-8")
    monkeypatch.setattr(_mod, "REPO_ROOT", tmp_path)

    # Mock the artifact write to raise an exception
    original_replace = __import__("os").replace
    write_count = {"count": 0}

    def mock_replace(src, dst):
        write_count["count"] += 1
        if "config.secrets-ro.local.json" in str(dst):
            raise OSError("Simulated artifact write failure")
        return original_replace(src, dst)

    monkeypatch.setattr("os.replace", mock_replace)

    result = _encrypt_secrets(
        plaintext,
        tmp_path / "secrets-ro.7z",
        password_mode=True,
        force=False,
        ro_password=True,
    )

    # The operation should fail (return 1) because artifact write failed
    assert result == 1
    # The archive write was attempted (os.replace called at least once for the archive)
    # but artifact write failed, so we catch and report it
    assert write_count["count"] >= 1  # archive write + attempted artifact write
