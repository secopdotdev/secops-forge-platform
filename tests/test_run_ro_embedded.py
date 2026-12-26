"""Tests for run.py RO bundle import and the _find_env_file/_drop_rw_keys helpers.

v1 (embedded zero-touch derived-key decryption) has been retired entirely.
secrets-ro.7z is now decrypted exclusively via the v2 web-unlock dispatch
(shared.secrets.unlock_ro_via_web(), Key Vault or Entra-group mechanism),
which loads vars into process env directly (memory-only) — `_decrypt_ro_bundle`
always returns None for the RO bundle, so `import_env_vars` never reaches the
text-parse/keyring-reconciliation branch for it.

Acceptance criteria:
  1. Legacy .env.7z path still works (back-compat) when secrets-ro.7z is absent.
  2. _find_env_file prefers secrets-ro.7z over .env.7z.
  3. _drop_rw_keys (unit-level): *_RW_* keys are filtered out with a _warn.
  4. import_env_vars auto-detecting secrets-ro.7z (v2 path) never attempts re-encryption.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Dict

import pytest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _load_run():
    """Load run.py as a module (handles the hyphenated-path restriction)."""
    spec = importlib.util.spec_from_file_location("run", Path("run.py").resolve())
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


# ---------------------------------------------------------------------------
# Test 1 — _drop_rw_keys helper: isolates RW filtering logic
# ---------------------------------------------------------------------------

def test_drop_rw_keys_filters_rw_and_warns(monkeypatch):
    """_drop_rw_keys must remove *_RW_* keys from all_vars/env_keys and warn once per key."""
    run = _load_run()

    all_vars: Dict[str, str] = {
        "SENTINEL_RO_CLIENT_ID": "ro-id",
        "DEFENDER_RW_CLIENT_SECRET": "rw-secret",   # must be dropped
        "FALCON_RW_API_KEY": "rw-key",               # must be dropped
        "AZURE_TENANT_ID": "tenant-abc",
    }
    env_keys = set(all_vars.keys())

    warned: list[str] = []
    monkeypatch.setattr(run, "_warn", lambda msg: warned.append(msg))

    filtered_vars, filtered_keys = run._drop_rw_keys(all_vars, env_keys)

    # RW keys must be absent from the returned dicts
    assert "DEFENDER_RW_CLIENT_SECRET" not in filtered_vars
    assert "FALCON_RW_API_KEY" not in filtered_vars
    assert "DEFENDER_RW_CLIENT_SECRET" not in filtered_keys
    assert "FALCON_RW_API_KEY" not in filtered_keys

    # Non-RW keys must survive untouched
    assert filtered_vars["SENTINEL_RO_CLIENT_ID"] == "ro-id"
    assert filtered_vars["AZURE_TENANT_ID"] == "tenant-abc"
    assert "SENTINEL_RO_CLIENT_ID" in filtered_keys
    assert "AZURE_TENANT_ID" in filtered_keys

    # One warning per dropped key
    assert len(warned) == 2
    assert any("DEFENDER_RW_CLIENT_SECRET" in w for w in warned)
    assert any("FALCON_RW_API_KEY" in w for w in warned)


def test_drop_rw_keys_no_rw_keys_no_warnings(monkeypatch):
    """_drop_rw_keys must be a no-op (no warnings, same content) when no *_RW_* keys present."""
    run = _load_run()

    all_vars: Dict[str, str] = {"SENTINEL_RO_CLIENT_ID": "ro-id", "AZURE_TENANT_ID": "t"}
    env_keys = set(all_vars.keys())

    warned: list[str] = []
    monkeypatch.setattr(run, "_warn", lambda msg: warned.append(msg))

    filtered_vars, filtered_keys = run._drop_rw_keys(all_vars, env_keys)

    assert filtered_vars == all_vars
    assert filtered_keys == env_keys
    assert warned == []


# ---------------------------------------------------------------------------
# Test 2 — _find_env_file: prefers secrets-ro.7z over .env.7z
# ---------------------------------------------------------------------------

def test_find_env_file_prefers_ro_bundle(tmp_path, monkeypatch):
    """When both secrets-ro.7z and .env.7z exist, _find_env_file returns secrets-ro.7z."""
    run = _load_run()
    monkeypatch.setattr(run, "REPO_ROOT", tmp_path, raising=False)

    (tmp_path / "secrets-ro.7z").write_bytes(b"fake")
    (tmp_path / ".env.7z").write_bytes(b"fake")

    result = run._find_env_file()
    assert result is not None
    assert result.name == "secrets-ro.7z"


def test_find_env_file_falls_back_to_legacy(tmp_path, monkeypatch):
    """When secrets-ro.7z is absent, _find_env_file falls back to .env.7z."""
    run = _load_run()
    monkeypatch.setattr(run, "REPO_ROOT", tmp_path, raising=False)

    (tmp_path / ".env.7z").write_bytes(b"fake")

    result = run._find_env_file()
    assert result is not None
    assert result.name == ".env.7z"


def test_find_env_file_returns_none_when_absent(tmp_path, monkeypatch):
    """When neither file exists, _find_env_file returns None."""
    run = _load_run()
    monkeypatch.setattr(run, "REPO_ROOT", tmp_path, raising=False)

    result = run._find_env_file()
    assert result is None


# ---------------------------------------------------------------------------
# Test 3 — import_env_vars with auto-detected RO bundle: v2 web-unlock dispatch,
# never re-encrypts, never reaches the text-parse/keyring branch.
# ---------------------------------------------------------------------------

async def test_import_env_vars_ro_bundle_auto_detect_no_reencrypt(tmp_path, monkeypatch):
    """import_env_vars with auto-detected secrets-ro.7z dispatches via the v2
    web-unlock path (_decrypt_ro_bundle returns None) and must NOT attempt
    re-encryption or reach _keyring_set for individual vars."""
    (tmp_path / "secrets-ro.7z").write_bytes(b"dummy-bundle")

    run = _load_run()
    monkeypatch.setattr(run, "REPO_ROOT", tmp_path, raising=False)

    # Simulate a successful v2 web-unlock: _decrypt_ro_bundle always returns None.
    async def _fake_decrypt_ro_bundle(path):
        return None
    monkeypatch.setattr(run, "_decrypt_ro_bundle", _fake_decrypt_ro_bundle)
    monkeypatch.setattr("shared.secrets.ro_injected_keys", lambda: ["SENTINEL_RO_CLIENT_ID"])

    encrypt_calls: list[str] = []

    def _fake_encrypt(content, dest, password):
        encrypt_calls.append(dest.name)

    keyring_set_calls: list[tuple[str, str]] = []
    monkeypatch.setattr(run, "_encrypt_env_7z", _fake_encrypt)
    monkeypatch.setattr(run, "_keyring_set", lambda k, v: (keyring_set_calls.append((k, v)), True)[1])
    monkeypatch.setattr(run, "_keyring_get", lambda k: None)
    monkeypatch.setattr(run, "_keyring_keys", lambda: [])
    monkeypatch.setattr(run, "_keyring_delete", lambda k: True)
    monkeypatch.setattr(run, "_purge_registry_keys", lambda keys: 0)
    monkeypatch.setattr(run, "_purge_keyring_vault_password", lambda: False)
    monkeypatch.setattr(run, "_purge_keyring_tunables", lambda root: 0)
    monkeypatch.setattr(run, "_ensure_tunables_env", lambda root: False)

    result = await run.import_env_vars(None)  # auto-detect → finds secrets-ro.7z

    assert result is True
    assert encrypt_calls == [], "RO bundle must not be re-encrypted"
    assert keyring_set_calls == [], "v2 web-unlock path must never write individual vars to keyring"
