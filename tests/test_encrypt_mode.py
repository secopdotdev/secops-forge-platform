"""Hermetic tests for run.py's `--encrypt` admin mode (`_encrypt_secrets`).

v1 (embedded zero-touch derived-key RO encryption) has been retired entirely —
`_encrypt_secrets` now supports only the password-protected tier
(``password_mode=True``); the RO tier (``secrets-ro.7z``) is ALWAYS refused
here regardless of ``password_mode``, because RO bundles are armed exclusively
by ``utilities/arm-ro-bundle.py`` / ``arm-ro-bundle-group.py`` against a live
Microsoft-enforced trust anchor. Covers the password tier round-trip, the
unconditional RO refusal, the RO-bundle-name guard even under password mode,
and the overwrite guard for the password tier.
"""
from __future__ import annotations

import importlib.util
import pathlib
import sys as _sys

import pytest

_SCRIPT = pathlib.Path(__file__).parent.parent / "run.py"
_spec = importlib.util.spec_from_file_location("run", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
_sys.modules.setdefault("run", _mod)
_spec.loader.exec_module(_mod)


def test_encrypt_password_roundtrip(tmp_path, monkeypatch):
    plaintext = tmp_path / "rw-secrets.env"
    plaintext.write_text("FALCON_RW_CLIENT_SECRET=xyz\n", encoding="utf-8")
    out = tmp_path / "secrets-rw.7z"
    monkeypatch.setenv("VAULT_PASSWORD", "s3cret-pass")

    rc = _mod._encrypt_secrets(plaintext, out, password_mode=True, force=False)

    assert rc == 0
    assert out.exists()
    assert _mod._decrypt_7z_bytes(out.read_bytes(), "s3cret-pass", label=out.name) == \
        "FALCON_RW_CLIENT_SECRET=xyz\n"


def test_ro_tier_always_refused_regardless_of_state(tmp_path):
    """RO tier has no local encryption path at all now — always refused up front."""
    plaintext = tmp_path / "secrets.env"
    plaintext.write_text("SENTINEL_WORKSPACE_ID=abc\nFALCON_CLOUD=us-1\n", encoding="utf-8")
    out = tmp_path / "secrets-ro.7z"

    rc = _mod._encrypt_secrets(plaintext, out, password_mode=False, force=False)

    assert rc == 1
    assert not out.exists()  # nothing written on refusal


def test_overwrite_requires_force(tmp_path, monkeypatch):
    plaintext = tmp_path / "secrets.env"
    plaintext.write_text("FALCON_CLOUD=us-1\n", encoding="utf-8")
    out = tmp_path / "secrets-rw.7z"
    out.write_bytes(b"existing")
    monkeypatch.setenv("VAULT_PASSWORD", "pw")

    assert _mod._encrypt_secrets(plaintext, out, password_mode=True, force=False) == 1
    assert out.read_bytes() == b"existing"  # untouched without --force

    # _encrypt_secrets pops VAULT_PASSWORD from os.environ (single-use), so it
    # must be re-set before the second call.
    monkeypatch.setenv("VAULT_PASSWORD", "pw")
    assert _mod._encrypt_secrets(plaintext, out, password_mode=True, force=True) == 0
    assert out.read_bytes() != b"existing"  # overwritten with --force


def test_password_mode_rejects_ro_bundle_name(tmp_path, monkeypatch):
    """secrets-ro.7z must stay v2 web-unlock only — refuse -p targeting that name."""
    plaintext = tmp_path / "secrets.env"
    plaintext.write_text("FALCON_CLOUD=us-1\n", encoding="utf-8")
    out = tmp_path / "secrets-ro.7z"
    monkeypatch.setenv("VAULT_PASSWORD", "pw")

    assert _mod._encrypt_secrets(plaintext, out, password_mode=True, force=False) == 1
    assert not out.exists()


def test_empty_plaintext_errors(tmp_path, monkeypatch):
    plaintext = tmp_path / "secrets.env"
    plaintext.write_text("# only a comment\n", encoding="utf-8")
    out = tmp_path / "secrets-rw.7z"
    monkeypatch.setenv("VAULT_PASSWORD", "pw")

    assert _mod._encrypt_secrets(plaintext, out, password_mode=True, force=False) == 1
    assert not out.exists()
