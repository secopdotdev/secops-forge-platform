"""Tests for the v2 (tenant-bound, Key Vault) RO arming helpers.

v1 (embedded zero-touch obfuscation) has been retired entirely.
The artifact is v2-only now, discriminated by an optional ``mechanism`` field
("keyvault" default, or "group"); a hybrid artifact is one with BOTH
``keyvault_uri`` and ``group_id`` present (not the old telemetry_seed+keyvault_uri
combination).

Covers:
  - is_primed() correctly identifies v2/absent/hybrid artifacts
  - _derive_v2_password() is deterministic
  - arm-ro-bundle.py STAGE logic: generates correct artifact schema, rejects hybrid
  - arm-ro-bundle.py STAGE/SUBMIT writes artifact atomically and backs up prior
  - No key material is ever written to the v2 artifact
  - Dry-run does not write to disk

All tests are hermetic — no network, no Key Vault, no MSAL.
"""
from __future__ import annotations

import base64
import io
import json
import os
from pathlib import Path
from unittest.mock import MagicMock, patch, AsyncMock

import py7zr
import pytest

from shared import secrets as S


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _write_v2_artifact(
    root: Path,
    tenant_id: str = "aaaa-bbbb-cccc",
    keyvault_uri: str = "https://myvault.vault.azure.net/",
    secret_name: str = "edr-siem-tools-ro-content-key",
) -> None:
    (root / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({
            "version": 2,
            "tenant_id": tenant_id,
            "keyvault_uri": keyvault_uri,
            "secret_name": secret_name,
        }),
        encoding="utf-8",
    )


def _write_hybrid_artifact(root: Path) -> None:
    """Both keyvault_uri and group_id present — ambiguous mechanism, must be rejected."""
    (root / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({
            "version": 2,
            "keyvault_uri": "https://vault.vault.azure.net/",
            "secret_name": "my-secret",
            "group_id": "some-group-guid",
        }),
        encoding="utf-8",
    )


def _make_ro_bundle(root: Path, password: str, body: str = "KEY=val\n") -> Path:
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)
        arc.writestr(body, ".env")
    p = root / S.RO_BUNDLE
    p.write_bytes(buf.getvalue())
    return p


# ---------------------------------------------------------------------------
# is_primed()
# ---------------------------------------------------------------------------

def test_is_primed_absent_artifact_returns_false(tmp_path: Path) -> None:
    assert S.is_primed(tmp_path) is False


def test_is_primed_missing_version_returns_false(tmp_path: Path) -> None:
    """An artifact without version==2 (e.g. a stale/hand-edited file) is not primed."""
    (tmp_path / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({"keyvault_uri": "https://vault.vault.azure.net/", "secret_name": "s"}),
        encoding="utf-8",
    )
    assert S.is_primed(tmp_path) is False


def test_is_primed_v2_artifact_returns_true(tmp_path: Path) -> None:
    _write_v2_artifact(tmp_path)
    assert S.is_primed(tmp_path) is True


def test_is_primed_hybrid_artifact_raises(tmp_path: Path) -> None:
    _write_hybrid_artifact(tmp_path)
    with pytest.raises(RuntimeError, match="HYBRID"):
        S.is_primed(tmp_path)


def test_is_primed_v2_no_keyvault_uri_returns_false(tmp_path: Path) -> None:
    (tmp_path / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({"version": 2, "tenant_id": "x", "secret_name": "s"}),
        encoding="utf-8",
    )
    assert S.is_primed(tmp_path) is False


# ---------------------------------------------------------------------------
# _derive_v2_password()
# ---------------------------------------------------------------------------

def test_derive_v2_password_is_deterministic() -> None:
    key = b"\x01" * 32
    p1 = S._derive_v2_password(key)
    p2 = S._derive_v2_password(key)
    assert p1 == p2
    assert isinstance(p1, str) and len(p1) == 44  # base64url of 32 bytes


def test_derive_v2_password_different_keys_differ() -> None:
    assert S._derive_v2_password(b"\x01" * 32) != S._derive_v2_password(b"\x02" * 32)


# ---------------------------------------------------------------------------
# arm-ro-bundle.py arming helper logic (unit-level, no network)
# ---------------------------------------------------------------------------

def _load_arm_module():
    """Load utilities/arm-ro-bundle.py via importlib (hyphenated names can't be imported)."""
    import importlib.util
    arm_path = Path(__file__).resolve().parent.parent / "utilities" / "arm-ro-bundle.py"
    spec = importlib.util.spec_from_file_location("arm_ro_bundle", arm_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def test_arming_v2_artifact_has_no_key_material(tmp_path: Path) -> None:
    """The v2 artifact written by arm-ro-bundle._write_artifact_atomic must never
    contain telemetry_seed or any key material."""
    arm = _load_arm_module()

    arm._write_artifact_atomic(
        tmp_path,
        tenant_id="aaaa-1111",
        keyvault_uri="https://vault.vault.azure.net/",
        secret_name="my-secret",
    )
    data = json.loads((tmp_path / S.RO_KEY_ARTIFACT).read_text())
    assert data["version"] == 2
    assert "telemetry_seed" not in data, "v2 artifact must not contain telemetry_seed"
    assert "keyvault_uri" in data
    assert "tenant_id" in data
    assert "secret_name" in data
    # No key material of any kind.
    for key in ("content_key", "password", "key", "secret_value"):
        assert key not in data, f"v2 artifact must not contain {key!r}"


def test_arming_backs_up_prior_artifact(tmp_path: Path) -> None:
    """Re-arming creates a .bak.{ts} copy of the prior artifact."""
    arm = _load_arm_module()

    # First arming.
    arm._write_artifact_atomic(tmp_path, "tid1", "https://v1.vault.azure.net/", "s1")
    first = json.loads((tmp_path / S.RO_KEY_ARTIFACT).read_text())
    assert first["version"] == 2

    # Second arming — should back up the first.
    arm._write_artifact_atomic(tmp_path, "tid2", "https://v2.vault.azure.net/", "s2")
    second = json.loads((tmp_path / S.RO_KEY_ARTIFACT).read_text())
    assert second["tenant_id"] == "tid2"

    bak_files = list(tmp_path.glob("*.bak.*"))
    assert len(bak_files) == 1, f"Expected 1 backup, found: {bak_files}"
    bak_data = json.loads(bak_files[0].read_text())
    assert bak_data["tenant_id"] == "tid1"


def test_bundle_encrypt_decrypt_roundtrip(tmp_path: Path) -> None:
    """Encrypting a source env file and decrypting it yields the original content."""
    arm = _load_arm_module()

    content_key = b"\xDE\xAD" * 16
    password = arm._derive_v2_password(content_key)

    source = tmp_path / "ro.env"
    source.write_text("MY_SECRET=hunter2\nFOO=bar\n", encoding="utf-8")
    bundle = tmp_path / "test.7z"
    arm._encrypt_bundle(source, password, bundle)

    decrypted = S.decrypt_7z_bytes(bundle.read_bytes(), password, label="test.7z")
    assert "MY_SECRET=hunter2" in decrypted
    assert "FOO=bar" in decrypted


def test_dry_run_does_not_write_to_disk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """--dry-run must not create secrets-ro.7z or config.secrets-ro.local.json."""
    source = tmp_path / "ro.env"
    source.write_text("DRY_KEY=val\n", encoding="utf-8")

    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    arm = _load_arm_module()
    monkeypatch.setattr(arm, "_REPO_ROOT", tmp_path)

    args = arm.argparse.Namespace(
        tenant_id="test-tenant",
        keyvault_uri="https://test.vault.azure.net/",
        secret_name="my-key",
        source_env=str(source),
        dry_run=True,
        device_code=False,
    )

    import asyncio
    rc = asyncio.run(arm._run(args))
    assert rc == 0
    assert not (tmp_path / S.RO_BUNDLE).exists(), "Dry-run must not write secrets-ro.7z"
    assert not (tmp_path / S.RO_KEY_ARTIFACT).exists(), "Dry-run must not write artifact"
