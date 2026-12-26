"""shared/config.py runtime RO dispatch — cold-keyring bootstrap.

v1 (embedded zero-touch derived-key decryption) has been retired entirely.
Cold keyring + secrets-ro.7z present -> ensure_secrets_loaded() dispatches
through shared.secrets.unlock_ro_via_web() (Key Vault or Entra-group
mechanism), which authenticates via MSAL and loads vars into os.environ
ONLY — memory-only, NEVER the keyring, NEVER prompting getpass. Warm keyring
path unchanged; legacy .env.7z still handled when the RO bundle is absent.
"""
import json
import os
from pathlib import Path

import pytest

from shared import config as cfg
from shared import secrets as S


def _write_v2_artifact(root: Path) -> None:
    (root / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({
            "version": 2,
            "tenant_id": "test-tenant-id",
            "keyvault_uri": "https://test-vault.vault.azure.net/",
            "secret_name": "ro-content-key",
        }),
        encoding="utf-8",
    )


def _fake_keyring(monkeypatch, store):
    import keyring
    monkeypatch.setattr(keyring, "get_password", lambda svc, key: store.get(key))
    monkeypatch.setattr(keyring, "set_password",
                        lambda svc, key, val: store.__setitem__(key, val))


def test_cold_ro_bundle_dispatches_via_unlock_ro_via_web_no_prompt(monkeypatch, tmp_path):
    """Cold keyring + v2 RO bundle -> dispatches through unlock_ro_via_web(), which
    loads vars into os.environ ONLY (never the keyring), no getpass prompt."""
    _write_v2_artifact(tmp_path)
    (tmp_path / S.RO_BUNDLE).write_bytes(b"dummy-bundle")

    store: dict = {}
    _fake_keyring(monkeypatch, store)
    # _repo_root drives both _find_env_file and unlock_ro_via_web's artifact lookup.
    monkeypatch.setattr(cfg, "_repo_root", lambda: tmp_path)
    monkeypatch.setattr(S, "_repo_root", lambda: tmp_path)
    monkeypatch.setattr("getpass.getpass",
                        lambda *a, **k: pytest.fail("RO bundle must not prompt"))
    monkeypatch.delenv("SENTINEL_RO_CLIENT_ID", raising=False)

    async def _fake_unlock_via_web(root, cfg_obj, on_message=None) -> None:
        # monkeypatch.setenv (not a raw os.environ[...] = assignment) so this value is
        # reverted at test teardown -- a raw assignment here would leak SENTINEL_RO_
        # CLIENT_ID into later tests and false-positive CRIT-01's new short-circuit.
        monkeypatch.setenv("SENTINEL_RO_CLIENT_ID", "ro-id")

    monkeypatch.setattr(S, "unlock_ro_via_web", _fake_unlock_via_web)

    cfg._ensure_secrets_loaded_sync()

    assert os.environ["SENTINEL_RO_CLIENT_ID"] == "ro-id"
    assert "SENTINEL_RO_CLIENT_ID" not in store, \
        "v2 web-unlock is memory-only — must never write to the keyring"


def test_warm_keyring_path_unchanged(monkeypatch, tmp_path):
    """Warm keyring (sentinel present), no RO bundle -> loads from keyring, no decrypt.

    An RO bundle takes priority over the keyring warm path unconditionally (checked
    FIRST, before the sentinel) so stale RO keyring residue can never bypass a live
    re-authentication — _find_env_file() IS always called; when it finds no RO bundle
    (returns None here), the warm-keyring path still applies unchanged.
    """
    store = {cfg.KEYRING_KEYS_SENTINEL: "DEFENDER_TENANT_ID",
             "DEFENDER_TENANT_ID": "warm-tenant"}
    _fake_keyring(monkeypatch, store)
    monkeypatch.setattr(cfg, "_find_env_file", lambda: None)
    monkeypatch.setenv("DEFENDER_TENANT_ID", "stale")

    cfg._ensure_secrets_loaded_sync()

    assert os.environ["DEFENDER_TENANT_ID"] == "warm-tenant"


def test_legacy_env7z_still_handled_when_ro_absent(monkeypatch, tmp_path):
    """No RO bundle -> legacy .env.7z path via _decrypt_env (operator passphrase)."""
    store: dict = {}
    _fake_keyring(monkeypatch, store)
    legacy = tmp_path / ".env.7z"
    legacy.write_bytes(b"x")
    monkeypatch.setattr(cfg, "_repo_root", lambda: tmp_path)
    # _find_env_file's RO-pair lookup now resolves through
    # _resolve_secrets_dir() (shared.secrets), which falls back to its OWN
    # module's _repo_root() -- patch it too, or the resolver's tier-3 default
    # would resolve to the real repo root instead of this test's tmp_path.
    monkeypatch.setattr(S, "_repo_root", lambda: tmp_path)
    # No secrets-ro.7z in tmp_path => _find_env_file falls back to .env.7z.
    monkeypatch.setattr(cfg, "_decrypt_env", lambda p: "DEFENDER_TENANT_ID=legacy-t\n")
    monkeypatch.setenv("DEFENDER_TENANT_ID", "x")

    cfg._ensure_secrets_loaded_sync()

    assert os.environ["DEFENDER_TENANT_ID"] == "legacy-t"
    assert store["DEFENDER_TENANT_ID"] == "legacy-t"


def test_already_unlocked_env_skips_reauth(monkeypatch, tmp_path):
    """CRIT-01: a subprocess spawned by the FORGE server inherits the parent's
    os.environ in full (api/actions.py:_run() passes no env= override). If the
    parent has already unlocked RO -- RO-shaped keys are already non-empty in
    os.environ -- _ensure_secrets_loaded_sync() must return WITHOUT calling
    unlock_ro_via_web() again (that call would otherwise block on getpass() reading
    the child's inherited, unattended console stdin -- the 240s Action-Registry
    hang this fix closes)."""
    _write_v2_artifact(tmp_path)
    (tmp_path / S.RO_BUNDLE).write_bytes(b"dummy-bundle")

    store: dict = {}
    _fake_keyring(monkeypatch, store)
    monkeypatch.setattr(cfg, "_repo_root", lambda: tmp_path)
    monkeypatch.setattr(S, "_repo_root", lambda: tmp_path)
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "already-set-from-parent")

    call_count = {"n": 0}

    async def _fake_unlock_via_web(root, cfg_obj, on_message=None) -> None:
        call_count["n"] += 1

    monkeypatch.setattr(S, "unlock_ro_via_web", _fake_unlock_via_web)

    cfg._ensure_secrets_loaded_sync()

    assert call_count["n"] == 0, \
        "unlock_ro_via_web must not be called when RO-shaped keys are already present"
    assert os.environ["FALCON_RO_CLIENT_ID"] == "already-set-from-parent"


def test_no_ro_keys_present_still_triggers_unlock(monkeypatch, tmp_path):
    """Negative case for the CRIT-01 short-circuit: with NO RO-shaped keys present in
    os.environ, _ensure_secrets_loaded_sync() still takes the existing unlock path --
    the short-circuit must only fire when credentials are genuinely already present."""
    _write_v2_artifact(tmp_path)
    (tmp_path / S.RO_BUNDLE).write_bytes(b"dummy-bundle")

    store: dict = {}
    _fake_keyring(monkeypatch, store)
    monkeypatch.setattr(cfg, "_repo_root", lambda: tmp_path)
    monkeypatch.setattr(S, "_repo_root", lambda: tmp_path)
    # Ensure hermeticity regardless of the ambient shell (e.g. an operator's real
    # RO-unlocked FORGE session) -- strip every RO-shaped key before asserting.
    for k in list(os.environ):
        if cfg._is_ro_shaped_key(k):
            monkeypatch.delenv(k, raising=False)

    call_count = {"n": 0}

    async def _fake_unlock_via_web(root, cfg_obj, on_message=None) -> None:
        call_count["n"] += 1
        # monkeypatch.setenv, not a raw os.environ[...] assignment -- a raw write here
        # would leak FALCON_RO_CLIENT_ID into every later test in the module and
        # false-positive CRIT-01's short-circuit for them.
        monkeypatch.setenv("FALCON_RO_CLIENT_ID", "from-fresh-unlock")

    monkeypatch.setattr(S, "unlock_ro_via_web", _fake_unlock_via_web)

    cfg._ensure_secrets_loaded_sync()

    assert call_count["n"] == 1, \
        "unlock_ro_via_web must still be called when no RO-shaped keys are present"
    assert os.environ["FALCON_RO_CLIENT_ID"] == "from-fresh-unlock"


def test_ro_bundle_preferred_over_legacy(monkeypatch, tmp_path):
    """When both exist, the RO bundle wins (v2 web-unlock) over legacy .env.7z."""
    _write_v2_artifact(tmp_path)
    (tmp_path / S.RO_BUNDLE).write_bytes(b"dummy-bundle")
    (tmp_path / ".env.7z").write_bytes(b"x")

    store: dict = {}
    _fake_keyring(monkeypatch, store)
    monkeypatch.setattr(cfg, "_repo_root", lambda: tmp_path)
    monkeypatch.setattr(S, "_repo_root", lambda: tmp_path)
    # Legacy decrypt must never run when the RO bundle is present.
    monkeypatch.setattr(cfg, "_decrypt_env",
                        lambda p: pytest.fail("legacy decrypt must not run"))
    # CRIT-01's short-circuit must not fire here from residue -- this test wants the
    # (mocked) unlock_ro_via_web() to actually run and set the value below.
    monkeypatch.delenv("SENTINEL_RO_CLIENT_ID", raising=False)

    async def _fake_unlock_via_web(root, cfg_obj, on_message=None) -> None:
        # monkeypatch.setenv, not a raw os.environ[...] assignment -- see the same
        # note in test_cold_ro_bundle_dispatches_via_unlock_ro_via_web_no_prompt.
        monkeypatch.setenv("SENTINEL_RO_CLIENT_ID", "from-ro")

    monkeypatch.setattr(S, "unlock_ro_via_web", _fake_unlock_via_web)

    cfg._ensure_secrets_loaded_sync()

    assert os.environ["SENTINEL_RO_CLIENT_ID"] == "from-ro"
