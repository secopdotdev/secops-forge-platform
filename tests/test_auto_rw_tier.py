"""Tests for the AUTO_RW credential tier (ADR: 2026-06-10-auto-rw-automated-write-tier.md).

Covers the four design-critical invariants:
1. Classification predicates (is_auto_rw / is_interactive_rw).
2. _drop_rw_keys: rejects interactive RW, allows AUTO_RW through.
3. _purge_keyring_rw: no-op when secrets-rw.7z absent; purges interactive RW
   but never AUTO_RW when bundle present; idempotent.
4. config warm-load excludes AUTO_RW; load_auto_rw injects it on-demand.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
from typing import Dict

import pytest

from shared import secrets as S

REPO = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _load_run():
    spec = importlib.util.spec_from_file_location(
        "run", REPO / "run.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_set_host():
    spec = importlib.util.spec_from_file_location(
        "set_host", REPO / "set-host.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# 1 — Classification predicates
# ---------------------------------------------------------------------------

class TestPredicates:
    """is_interactive_rw / is_auto_rw must implement the load-bearing rule."""

    # Interactive RW — _RW_ present, _AUTO_RW_ absent
    def test_interactive_rw_is_interactive(self):
        assert S.is_interactive_rw("FALCON_RW_CLIENT_SECRET") is True

    def test_interactive_rw_not_auto(self):
        assert S.is_auto_rw("FALCON_RW_CLIENT_SECRET") is False

    # AUTO_RW — _AUTO_RW_ present (also contains _RW_)
    def test_auto_rw_is_auto(self):
        assert S.is_auto_rw("SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET") is True

    def test_auto_rw_not_interactive(self):
        assert S.is_interactive_rw("SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET") is False

    # Plain RO / config — neither
    def test_ro_key_not_interactive(self):
        assert S.is_interactive_rw("SENTINEL_RO_CLIENT_SECRET") is False

    def test_ro_key_not_auto(self):
        assert S.is_auto_rw("SENTINEL_RO_CLIENT_SECRET") is False

    def test_plain_config_not_interactive(self):
        assert S.is_interactive_rw("AZURE_TENANT_ID") is False

    def test_plain_config_not_auto(self):
        assert S.is_auto_rw("AZURE_TENANT_ID") is False

    # Case-insensitivity
    def test_case_insensitive_interactive(self):
        assert S.is_interactive_rw("falcon_rw_client_secret") is True

    def test_case_insensitive_auto(self):
        assert S.is_auto_rw("sentinel_ingest_auto_rw_client_secret") is True


# ---------------------------------------------------------------------------
# 2 — _drop_rw_keys: interactive RW rejected, AUTO_RW allowed
# ---------------------------------------------------------------------------

class TestDropRwKeys:
    """run.py._drop_rw_keys must reject interactive RW and allow AUTO_RW."""

    def test_interactive_rw_rejected(self, monkeypatch):
        run = _load_run()
        warned: list[str] = []
        monkeypatch.setattr(run, "_warn", lambda msg: warned.append(msg))

        all_vars: Dict[str, str] = {
            "FALCON_RW_CLIENT_SECRET": "rw-val",
            "SENTINEL_RO_CLIENT_ID": "ro-val",
        }
        env_keys = set(all_vars)
        fv, fk = run._drop_rw_keys(all_vars, env_keys)

        assert "FALCON_RW_CLIENT_SECRET" not in fv
        assert "FALCON_RW_CLIENT_SECRET" not in fk
        assert "SENTINEL_RO_CLIENT_ID" in fv
        assert len(warned) == 1
        assert "FALCON_RW_CLIENT_SECRET" in warned[0]

    def test_auto_rw_kept(self, monkeypatch):
        """AUTO_RW must pass through _drop_rw_keys unchanged — it rides the RO bundle."""
        run = _load_run()
        warned: list[str] = []
        monkeypatch.setattr(run, "_warn", lambda msg: warned.append(msg))

        all_vars: Dict[str, str] = {
            "SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET": "auto-val",
            "SENTINEL_RO_CLIENT_ID": "ro-val",
        }
        env_keys = set(all_vars)
        fv, fk = run._drop_rw_keys(all_vars, env_keys)

        assert "SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET" in fv
        assert fv["SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET"] == "auto-val"
        assert "SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET" in fk
        assert warned == []  # no warning for AUTO_RW

    def test_mixed_interactive_and_auto_rw(self, monkeypatch):
        """Interactive RW filtered out, AUTO_RW survives, RO survives."""
        run = _load_run()
        warned: list[str] = []
        monkeypatch.setattr(run, "_warn", lambda msg: warned.append(msg))

        all_vars: Dict[str, str] = {
            "DEFENDER_RW_CLIENT_SECRET": "irw-val",          # drop
            "NETBOX_AUTO_RW_API_KEY": "auto-val",            # keep
            "SENTINEL_RO_CLIENT_ID": "ro-val",               # keep
        }
        env_keys = set(all_vars)
        fv, fk = run._drop_rw_keys(all_vars, env_keys)

        assert "DEFENDER_RW_CLIENT_SECRET" not in fv
        assert "NETBOX_AUTO_RW_API_KEY" in fv
        assert "SENTINEL_RO_CLIENT_ID" in fv
        assert len(warned) == 1
        assert "DEFENDER_RW_CLIENT_SECRET" in warned[0]


# ---------------------------------------------------------------------------
# 3 — _purge_keyring_rw
# ---------------------------------------------------------------------------

class TestPurgeKeyringRw:
    """_purge_keyring_rw is gated on secrets-rw.7z and never touches AUTO_RW."""

    def test_no_op_when_bundle_absent(self, tmp_path: Path, monkeypatch):
        """No secrets-rw.7z in tmp_path → returns 0, nothing deleted."""
        run = _load_run()
        deleted: list[str] = []
        monkeypatch.setattr(run, "_keyring_delete", lambda k: deleted.append(k) or True)
        monkeypatch.setattr(run, "_keyring_keys", lambda: ["FALCON_RW_CLIENT_SECRET"])

        result = run._purge_keyring_rw(tmp_path)

        assert result == 0
        assert deleted == []  # no deletions performed

    def test_purges_interactive_rw_when_bundle_present(self, tmp_path: Path, monkeypatch):
        """secrets-rw.7z present → interactive RW keys are purged; sentinel rewritten to survivors."""
        (tmp_path / "secrets-rw.7z").write_bytes(b"fake-bundle")
        run = _load_run()

        keyring_store: dict[str, str] = {
            "FALCON_RW_CLIENT_SECRET": "rw-val",
            "SENTINEL_RO_CLIENT_SECRET": "ro-val",
        }
        sentinel_written: list[str] = []

        monkeypatch.setattr(run, "_keyring_keys",
                            lambda: list(keyring_store.keys()))
        monkeypatch.setattr(run, "_keyring_delete",
                            lambda k: keyring_store.pop(k, None) is not None or True)
        monkeypatch.setattr(run, "_keyring_set",
                            lambda k, v: sentinel_written.append(v) or True)
        monkeypatch.setattr(run, "_keyring_get",
                            lambda k: keyring_store.get(k))

        result = run._purge_keyring_rw(tmp_path)

        assert result == 1
        assert "FALCON_RW_CLIENT_SECRET" not in keyring_store
        assert "SENTINEL_RO_CLIENT_SECRET" in keyring_store
        # Sentinel must be rewritten to reflect survivors only
        assert sentinel_written, "sentinel must be rewritten after purge"
        final_sentinel = sentinel_written[-1]
        assert "SENTINEL_RO_CLIENT_SECRET" in final_sentinel
        assert "FALCON_RW_CLIENT_SECRET" not in final_sentinel

    def test_never_purges_auto_rw(self, tmp_path: Path, monkeypatch):
        """AUTO_RW keys are never touched even when secrets-rw.7z is present."""
        (tmp_path / "secrets-rw.7z").write_bytes(b"fake-bundle")
        run = _load_run()

        keyring_store: dict[str, str] = {
            "FALCON_RW_CLIENT_SECRET": "rw-val",
            "NETBOX_AUTO_RW_API_KEY": "auto-val",
        }
        deleted: list[str] = []

        monkeypatch.setattr(run, "_keyring_keys",
                            lambda: list(keyring_store.keys()))
        monkeypatch.setattr(run, "_keyring_delete",
                            lambda k: deleted.append(k) or True)
        monkeypatch.setattr(run, "_keyring_set", lambda k, v: True)
        monkeypatch.setattr(run, "_keyring_get",
                            lambda k: keyring_store.get(k))

        run._purge_keyring_rw(tmp_path)

        assert "NETBOX_AUTO_RW_API_KEY" not in deleted
        assert "FALCON_RW_CLIENT_SECRET" in deleted

    def test_idempotent_clean_state(self, tmp_path: Path, monkeypatch):
        """No interactive RW in keyring when bundle present → no-op (returns 0)."""
        (tmp_path / "secrets-rw.7z").write_bytes(b"fake-bundle")
        run = _load_run()

        # Keyring has only RO and AUTO_RW — no interactive RW to purge.
        monkeypatch.setattr(run, "_keyring_keys",
                            lambda: ["SENTINEL_RO_CLIENT_SECRET", "NETBOX_AUTO_RW_API_KEY"])
        deleted: list[str] = []
        monkeypatch.setattr(run, "_keyring_delete",
                            lambda k: deleted.append(k) or True)
        monkeypatch.setattr(run, "_keyring_set", lambda k, v: True)
        monkeypatch.setattr(run, "_keyring_get", lambda k: "dummy")

        result = run._purge_keyring_rw(tmp_path)

        assert result == 0
        assert deleted == []


# ---------------------------------------------------------------------------
# 4a — config warm-load excludes AUTO_RW
# ---------------------------------------------------------------------------

class TestWarmLoadExcludesAutoRw:
    """ensure_secrets_loaded (warm path) must NOT inject AUTO_RW into os.environ."""

    def test_ro_key_warm_loaded_auto_rw_excluded(self, tmp_path: Path, monkeypatch):
        from shared import config as cfg
        from shared import secrets as _secrets

        store = {
            cfg.KEYRING_KEYS_SENTINEL: "SENTINEL_RO_CLIENT_SECRET,NETBOX_AUTO_RW_API_KEY",
            "SENTINEL_RO_CLIENT_SECRET": "ro-val",
            "NETBOX_AUTO_RW_API_KEY": "auto-val",
        }

        import keyring
        monkeypatch.setattr(keyring, "get_password", lambda svc, k: store.get(k))
        monkeypatch.setattr(keyring, "set_password",
                            lambda svc, k, v: store.__setitem__(k, v))

        # An RO bundle takes priority over the keyring warm path unconditionally
        # (see shared/config.py's _ensure_secrets_loaded_sync) — force the "no RO
        # bundle" branch so this test isolates the warm-keyring AUTO_RW exclusion.
        monkeypatch.setattr(cfg, "_find_env_file", lambda: None)

        # Make the test hermetic by stubbing _repo_root to return tmp_path,
        # and create the RO bundle file there so the .exists() check passes.
        monkeypatch.setattr(cfg, "_repo_root", lambda: tmp_path)
        (tmp_path / _secrets.RO_BUNDLE).touch()

        monkeypatch.delenv("SENTINEL_RO_CLIENT_SECRET", raising=False)
        monkeypatch.delenv("NETBOX_AUTO_RW_API_KEY", raising=False)

        cfg._ensure_secrets_loaded_sync()

        assert os.environ.get("SENTINEL_RO_CLIENT_SECRET") == "ro-val"
        assert "NETBOX_AUTO_RW_API_KEY" not in os.environ

        # Cleanup
        monkeypatch.delenv("SENTINEL_RO_CLIENT_SECRET", raising=False)


# ---------------------------------------------------------------------------
# 4b — load_auto_rw injects AUTO_RW on demand
# ---------------------------------------------------------------------------

class TestLoadAutoRw:
    """load_auto_rw() injects AUTO_RW keys into os.environ; idempotent."""

    @pytest.mark.asyncio
    async def test_load_auto_rw_injects_key(self, monkeypatch):
        monkeypatch.delenv("NETBOX_AUTO_RW_API_KEY", raising=False)

        from shared import config as cfg
        store = {
            cfg.KEYRING_KEYS_SENTINEL: "SENTINEL_RO_CLIENT_SECRET,NETBOX_AUTO_RW_API_KEY",
            "NETBOX_AUTO_RW_API_KEY": "auto-secret",
            "SENTINEL_RO_CLIENT_SECRET": "ro-val",
        }

        import keyring
        monkeypatch.setattr(keyring, "get_password", lambda svc, k: store.get(k))

        await S.load_auto_rw()

        assert os.environ.get("NETBOX_AUTO_RW_API_KEY") == "auto-secret"

        # Cleanup
        monkeypatch.delenv("NETBOX_AUTO_RW_API_KEY", raising=False)

    @pytest.mark.asyncio
    async def test_load_auto_rw_idempotent(self, monkeypatch):
        """Second call is a no-op — keyring is not consulted again."""
        monkeypatch.delenv("NETBOX_AUTO_RW_API_KEY", raising=False)

        from shared import config as cfg
        call_count: list[int] = [0]
        store = {
            cfg.KEYRING_KEYS_SENTINEL: "NETBOX_AUTO_RW_API_KEY",
            "NETBOX_AUTO_RW_API_KEY": "auto-secret",
        }

        import keyring

        def _counting_get(svc: str, k: str):
            call_count[0] += 1
            return store.get(k)

        monkeypatch.setattr(keyring, "get_password", _counting_get)

        await S.load_auto_rw()
        calls_after_first = call_count[0]
        await S.load_auto_rw()  # should short-circuit

        assert call_count[0] == calls_after_first  # keyring not consulted again

        # Cleanup
        monkeypatch.delenv("NETBOX_AUTO_RW_API_KEY", raising=False)

    @pytest.mark.asyncio
    async def test_load_auto_rw_no_auto_keys_noop(self, monkeypatch):
        """Keyring with no AUTO_RW keys → load_auto_rw is a quiet no-op."""

        from shared import config as cfg
        store = {
            cfg.KEYRING_KEYS_SENTINEL: "SENTINEL_RO_CLIENT_SECRET",
            "SENTINEL_RO_CLIENT_SECRET": "ro-val",
        }

        import keyring
        monkeypatch.setattr(keyring, "get_password", lambda svc, k: store.get(k))
        monkeypatch.delenv("NETBOX_AUTO_RW_API_KEY", raising=False)

        await S.load_auto_rw()  # must not raise

    @pytest.mark.asyncio
    async def test_load_auto_rw_concurrent_calls_sync_once(self, monkeypatch):
        """Two concurrent load_auto_rw() calls must invoke _load_auto_rw_sync exactly once.

        Verifies the asyncio.Lock double-checked locking: only the first caller through
        the lock executes the sync helper; the second caller sees _AUTO_RW_LOADED=True
        inside the lock and short-circuits.
        """
        import asyncio

        sync_call_count: list[int] = [0]

        def _fake_sync() -> None:
            sync_call_count[0] += 1

        monkeypatch.setattr(S, "_load_auto_rw_sync", _fake_sync)

        # Run two concurrent coroutines — both should race to the lock, but only
        # one should execute _load_auto_rw_sync.
        await asyncio.gather(S.load_auto_rw(), S.load_auto_rw())

        assert sync_call_count[0] == 1, (
            f"_load_auto_rw_sync called {sync_call_count[0]} times; expected exactly 1 "
            "(double-checked locking must prevent the second concurrent caller from re-executing)"
        )


# ---------------------------------------------------------------------------
# 4c — the SECOND keyring->env path: `. _activate.ps1` must also exclude AUTO_RW
# (regression for the CRITICAL review finding: set-host.py _activate_output)
# ---------------------------------------------------------------------------

class TestActivateOutputExcludesAutoRw:
    """set-host.py _activate_output() generates the shell exports sourced by
    `. _activate.ps1`. It is a second keyring->env path and MUST exclude AUTO_RW,
    or every operator shell carries write creds ambiently (defeating the tier)."""

    @pytest.mark.parametrize("shell", ["ps", "bash"])
    def test_auto_rw_not_emitted(self, shell, monkeypatch):
        sh = _load_set_host()
        store = {
            "SENTINEL_RO_CLIENT_SECRET": "ro-val",
            "FALCON_RW_CLIENT_SECRET": "irw-val",        # legacy interactive RW (keyring fallback)
            "NETBOX_AUTO_RW_API_KEY": "auto-val",        # must NOT be exported ambiently
        }
        monkeypatch.setattr(sh, "_get_stored_keys", lambda: list(store.keys()))
        import keyring
        monkeypatch.setattr(keyring, "get_password", lambda svc, k: store.get(k))

        out = sh._activate_output(shell)

        assert "NETBOX_AUTO_RW_API_KEY" not in out, "AUTO_RW leaked into the activation script"
        assert "auto-val" not in out
        # RO (and the legacy keyring-RW fallback) still flow to the operator shell.
        assert "SENTINEL_RO_CLIENT_SECRET" in out
        assert "FALCON_RW_CLIENT_SECRET" in out


# ---------------------------------------------------------------------------
# Legacy alias tests — SENTINEL_INGEST_RW → AUTO_RW migration
# ---------------------------------------------------------------------------

class TestLegacyAliasMigration:
    """Verify that legacy SENTINEL_INGEST_RW_* names are properly migrated to AUTO_RW.

    The only real code path for LEGACY_KEY_ALIASES is run._reconcile_keyring, which
    deletes stale legacy keys from the keyring when the canonical equivalent is present
    in .env.  Dict-membership assertions are not included here — the behavioral tests
    below exercise the actual cleanup path.
    """

    def test_legacy_key_cleaned_when_canonical_present(self, monkeypatch):
        """When .env has canonical SENTINEL_INGEST_AUTO_RW_CLIENT_ID, legacy key is removed from keyring."""
        run = _load_run()

        keyring_store: dict[str, str] = {
            "SENTINEL_INGEST_RW_CLIENT_ID": "old-secret",
            "SENTINEL_INGEST_AUTO_RW_CLIENT_ID": "new-secret",
        }
        deleted: list[str] = []

        monkeypatch.setattr(run, "_keyring_keys",
                            lambda: list(keyring_store.keys()))
        monkeypatch.setattr(run, "_keyring_get",
                            lambda k: keyring_store.get(k))
        monkeypatch.setattr(run, "_keyring_delete",
                            lambda k: deleted.append(k) or True)
        monkeypatch.setattr(run, "_keyring_set", lambda k, v: True)

        # Simulate .env containing both old and new keys
        all_vars: Dict[str, str] = {
            "SENTINEL_INGEST_RW_CLIENT_ID": "old-secret",
            "SENTINEL_INGEST_AUTO_RW_CLIENT_ID": "new-secret",
        }
        env_keys = set(all_vars)

        run._reconcile_keyring(all_vars, env_keys)

        # Legacy key should be deleted when canonical is present
        assert "SENTINEL_INGEST_RW_CLIENT_ID" in deleted

    def test_both_legacy_aliases_cleaned_together(self, monkeypatch):
        """Both SENTINEL_INGEST_RW_CLIENT_ID and CLIENT_SECRET are cleaned when canonical pair present."""
        run = _load_run()

        keyring_store: dict[str, str] = {
            "SENTINEL_INGEST_RW_CLIENT_ID": "old-id",
            "SENTINEL_INGEST_RW_CLIENT_SECRET": "old-secret",
            "SENTINEL_INGEST_AUTO_RW_CLIENT_ID": "new-id",
            "SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET": "new-secret",
        }
        deleted: list[str] = []

        monkeypatch.setattr(run, "_keyring_keys",
                            lambda: list(keyring_store.keys()))
        monkeypatch.setattr(run, "_keyring_get",
                            lambda k: keyring_store.get(k))
        monkeypatch.setattr(run, "_keyring_delete",
                            lambda k: deleted.append(k) or True)
        monkeypatch.setattr(run, "_keyring_set", lambda k, v: True)

        # Simulate .env with both canonical keys
        all_vars: Dict[str, str] = {
            "SENTINEL_INGEST_AUTO_RW_CLIENT_ID": "new-id",
            "SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET": "new-secret",
        }
        env_keys = set(all_vars)

        run._reconcile_keyring(all_vars, env_keys)

        # Both legacy keys should be deleted
        assert "SENTINEL_INGEST_RW_CLIENT_ID" in deleted
        assert "SENTINEL_INGEST_RW_CLIENT_SECRET" in deleted
