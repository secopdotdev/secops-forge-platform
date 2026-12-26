"""Tests for run.py v2 (tenant-bound Key Vault / Entra-group) RO bootstrap path.

v1 (embedded zero-touch obfuscation) has been retired entirely.
There is no fallback decryption path left in run.py; a missing/invalid v2
artifact is now a hard failure, not a silent v1 fallback.

Acceptance criteria:
  1. _decrypt_ro_bundle: when is_primed() is True, dispatches through
     unlock_ro_via_web() (the single entry point — not unlock_ro_tenant_bound
     directly) and returns None.
  2. _decrypt_ro_bundle: when unlock_ro_via_web() raises, _decrypt_ro_bundle
     calls _fail and sys.exit(1).
  3. _decrypt_ro_bundle: when is_primed() is False, hard-fails (no v1 fallback).
  4. import_env_vars: when _decrypt_ro_bundle() returns None (v2), runs registry purge and returns True
     without calling _parse_env_text / _reconcile_keyring.
  5. _encrypt_secrets (--encrypt-ro): the RO tier is ALWAYS refused (password_mode=False),
     regardless of is_primed() state — no local RO encryption path at all.

No network, no real MSAL, no real keyring — everything is monkeypatched.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _load_run():
    spec = importlib.util.spec_from_file_location("run", Path("run.py").resolve())
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _write_v2_artifact(root: Path) -> None:
    """Write a v2 (Key Vault) artifact — no key material on disk."""
    (root / "config.secrets-ro.local.json").write_text(
        json.dumps({
            "version": 2,
            "tenant_id": "test-tenant-id",
            "keyvault_uri": "https://test-vault.vault.azure.net/",
            "secret_name": "ro-content-key",
        }),
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# Test 1 — _decrypt_ro_bundle: v2 dispatches via unlock_ro_via_web, returns None
# ---------------------------------------------------------------------------

async def test_decrypt_ro_bundle_v2_calls_unlock_via_web_and_returns_none(tmp_path, monkeypatch):
    """When is_primed() is True, _decrypt_ro_bundle calls unlock_ro_via_web and returns None."""
    _write_v2_artifact(tmp_path)
    (tmp_path / "secrets-ro.7z").write_bytes(b"dummy-bundle")

    run = _load_run()
    monkeypatch.setattr(run, "REPO_ROOT", tmp_path, raising=False)
    # _resolve_secrets_dir()'s tier-3 fallback is shared.secrets._repo_root() --
    # a module-level Path(__file__)-anchored function, NOT run.REPO_ROOT. Without
    # patching it too, is_primed()/unlock dispatch resolve against the REAL repo
    # root (which may carry a genuinely-armed RO artifact on a dev machine),
    # not the isolated tmp_path this test constructs.
    monkeypatch.setattr("shared.secrets._repo_root", lambda: tmp_path)

    unlock_called = []

    async def _fake_unlock_via_web(root, cfg, on_message=None):
        unlock_called.append((root, cfg))

    monkeypatch.setattr("shared.secrets.unlock_ro_via_web", _fake_unlock_via_web)

    result = await run._decrypt_ro_bundle(tmp_path / "secrets-ro.7z")

    assert result is None, "_decrypt_ro_bundle must return None for v2 (env handled inside unlock)"
    assert len(unlock_called) == 1, "unlock_ro_via_web must be called exactly once"
    assert unlock_called[0][0] == tmp_path


async def test_decrypt_ro_bundle_v2_propagates_unlock_failure(tmp_path, monkeypatch):
    """When unlock_ro_via_web raises, _decrypt_ro_bundle calls _fail and sys.exit(1)."""
    _write_v2_artifact(tmp_path)
    (tmp_path / "secrets-ro.7z").write_bytes(b"dummy-bundle")

    run = _load_run()
    monkeypatch.setattr(run, "REPO_ROOT", tmp_path, raising=False)
    monkeypatch.setattr("shared.secrets._repo_root", lambda: tmp_path)

    async def _failing_unlock(*_, **__):
        raise RuntimeError("simulated KV failure")

    monkeypatch.setattr("shared.secrets.unlock_ro_via_web", _failing_unlock)

    fail_messages: list[str] = []
    monkeypatch.setattr(run, "_fail", lambda msg: fail_messages.append(msg))

    with pytest.raises(SystemExit) as exc_info:
        await run._decrypt_ro_bundle(tmp_path / "secrets-ro.7z")

    assert exc_info.value.code == 1
    assert any("simulated" in m or "RO unlock failed" in m for m in fail_messages)


# ---------------------------------------------------------------------------
# Test 2 — _decrypt_ro_bundle: no v2 artifact → hard fail (no v1 fallback left)
# ---------------------------------------------------------------------------

async def test_decrypt_ro_bundle_unprimed_hard_fails(tmp_path, monkeypatch):
    """When is_primed() returns False (no valid v2 artifact), _decrypt_ro_bundle
    hard-fails — there is no v1 fallback decryption path anymore."""
    (tmp_path / "secrets-ro.7z").write_bytes(b"dummy-bundle")
    # Deliberately do NOT write config.secrets-ro.local.json.

    run = _load_run()
    monkeypatch.setattr(run, "REPO_ROOT", tmp_path, raising=False)
    # Without patching shared.secrets._repo_root too, _resolve_secrets_dir()'s
    # tier-3 fallback resolves to the REAL repo root, which may already carry
    # a valid armed RO artifact -- is_primed() would then (incorrectly) return
    # True against production secrets instead of the empty tmp_path this test
    # is asserting "unprimed" against.
    monkeypatch.setattr("shared.secrets._repo_root", lambda: tmp_path)

    unlock_called = []
    monkeypatch.setattr(
        "shared.secrets.unlock_ro_via_web",
        lambda *a, **k: unlock_called.append(True),
    )

    fail_messages: list[str] = []
    monkeypatch.setattr(run, "_fail", lambda msg: fail_messages.append(msg))

    with pytest.raises(SystemExit) as exc_info:
        await run._decrypt_ro_bundle(tmp_path / "secrets-ro.7z")

    assert exc_info.value.code == 1
    assert unlock_called == [], "unlock_ro_via_web must NOT be called when unprimed"
    assert any("arm-ro-bundle" in m for m in fail_messages), \
        "error message must direct operator to re-arm"


# ---------------------------------------------------------------------------
# Test 3 — import_env_vars: v2 path skips text-parse, runs registry purge
# ---------------------------------------------------------------------------

async def test_import_env_vars_v2_skips_text_parse_and_purges_registry(tmp_path, monkeypatch):
    """When _decrypt_ro_bundle returns None (v2), import_env_vars purges HKCU and returns True
    without calling _parse_env_text or _reconcile_keyring."""
    _write_v2_artifact(tmp_path)
    (tmp_path / "secrets-ro.7z").write_bytes(b"dummy-bundle")

    run = _load_run()
    monkeypatch.setattr(run, "REPO_ROOT", tmp_path, raising=False)

    # Inject v2 path: _decrypt_ro_bundle returns None
    async def _fake_decrypt_ro_bundle(path):
        return None
    monkeypatch.setattr(run, "_decrypt_ro_bundle", _fake_decrypt_ro_bundle)

    purge_calls: list[list[str]] = []
    monkeypatch.setattr(run, "_purge_registry_keys", lambda keys: (purge_calls.append(keys), 0)[1])
    monkeypatch.setattr(run, "_purge_keyring_vault_password", lambda: False)
    monkeypatch.setattr(run, "_keyring_keys", lambda: ["SENTINEL_RO_CLIENT_ID", "AZURE_TENANT_ID"])

    # These must NOT be called in the v2 path
    parse_calls: list[str] = []
    monkeypatch.setattr(run, "_parse_env_text", lambda t: (parse_calls.append(t), {})[1])
    reconcile_calls: list[object] = []
    monkeypatch.setattr(run, "_reconcile_keyring", lambda *a: (reconcile_calls.append(a), (0, 0, 0, 0, 0, 0))[1])

    result = await run.import_env_vars(tmp_path / "secrets-ro.7z")

    assert result is True
    assert parse_calls == [], "_parse_env_text must NOT be called in v2 path"
    assert reconcile_calls == [], "_reconcile_keyring must NOT be called in v2 path"
    assert len(purge_calls) >= 1, "_purge_registry_keys must be called for HKCU cleanup"


# ---------------------------------------------------------------------------
# Test 4 — _encrypt_secrets: RO tier always refused, regardless of is_primed()
# ---------------------------------------------------------------------------

def test_encrypt_secrets_refuses_ro_tier_unconditionally(tmp_path, monkeypatch):
    """_encrypt_secrets must fail fast with a clear message for the RO tier —
    unconditionally, whether or not a v2 artifact is present."""
    _write_v2_artifact(tmp_path)

    # Write a valid plaintext source file (content doesn't matter for this test)
    plaintext = tmp_path / ".env.ro.fill"
    plaintext.write_text("SENTINEL_RO_CLIENT_ID=ro\n", encoding="utf-8")

    run = _load_run()
    monkeypatch.setattr(run, "REPO_ROOT", tmp_path, raising=False)

    fail_messages: list[str] = []
    monkeypatch.setattr(run, "_fail", lambda msg: fail_messages.append(msg))

    # _encrypt_env_7z must NOT be called
    encrypt_calls: list[object] = []
    monkeypatch.setattr(run, "_encrypt_env_7z", lambda *a, **k: encrypt_calls.append(a))

    rc = run._encrypt_secrets(plaintext, None, password_mode=False, force=True)

    assert rc == 1, "_encrypt_secrets must return exit code 1 for the RO tier"
    assert any("arm-ro-bundle" in m for m in fail_messages), \
        "error message must direct operator to arm-ro-bundle.py"
    assert encrypt_calls == [], "_encrypt_env_7z must NOT be called for the RO tier"
