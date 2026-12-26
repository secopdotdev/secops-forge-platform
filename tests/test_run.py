"""Unit tests for helper functions in run.py."""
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

_is_protected = _mod._is_protected


@pytest.mark.parametrize("key,expected", [
    # _is_secret delegation paths
    ("FOO_CLIENT_SECRET", True),
    ("FALCON_API_KEY", True),
    ("VAULT_PASSWORD", True),
    # _is_protected direct conditions
    ("AZURE_CLIENT_ID", True),
    ("AZURE_TENANT_ID", True),
    ("SENTINEL_WORKSPACE_ID", True),
    # negative case — plain config key
    ("AZURE_SUBSCRIPTION_ID", False),
    # case-insensitive
    ("foo_client_secret", True),
    ("azure_client_id", True),
    ("azure_tenant_id", True),
])
def test_is_protected(key: str, expected: bool) -> None:
    assert _is_protected(key) == expected


# ── SEC-03: structural deny-list at the _keyring_set() write chokepoint ───────

def test_keyring_set_refuses_vault_password_even_handed_directly(monkeypatch):
    """_keyring_set() must refuse VAULT_PASSWORD when called directly -- i.e. even
    when NO caller-side filter (e.g. _reconcile_keyring's dict comprehension) ran
    first. Proves the guard is structural (at the write chokepoint), not merely a
    property of every current call site.
    """
    import run
    calls: list = []
    import keyring
    monkeypatch.setattr(keyring, "set_password", lambda svc, k, v: calls.append((k, v)))
    result = run._keyring_set("VAULT_PASSWORD", "hunter2")
    assert result is False
    assert calls == [], "the real keyring.set_password must never be invoked for VAULT_PASSWORD"


def test_keyring_set_allows_a_real_secret(monkeypatch):
    """Sanity check: the SEC-03 guard does not over-block legitimate keys."""
    import run
    calls: list = []
    import keyring
    monkeypatch.setattr(keyring, "set_password", lambda svc, k, v: calls.append((k, v)))
    result = run._keyring_set("DEFENDER_RO_CLIENT_SECRET", "s3cr3t")
    assert result is True
    assert calls == [("DEFENDER_RO_CLIENT_SECRET", "s3cr3t")]


# ── Tests: keyring-only vault routing + registry purge ─────────

def test_store_vars_excludes_vault_password(monkeypatch):
    """VAULT_PASSWORD must never be written to the keyring or the sentinel list."""
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location(
        "set_host", Path(__file__).resolve().parent.parent / "set-host.py")
    assert spec is not None and spec.loader is not None
    sh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sh)
    store: dict = {}
    import keyring
    monkeypatch.setattr(keyring, "set_password", lambda svc, k, v: store.__setitem__(k, v))
    sh._store_vars({"VAULT_PASSWORD": "hunter2", "DEFENDER_RO_CLIENT_SECRET": "s"})
    assert "VAULT_PASSWORD" not in store
    assert "VAULT_PASSWORD" not in store.get(sh._KEYS_SENTINEL, "")
    assert "DEFENDER_RO_CLIENT_SECRET" in store.get(sh._KEYS_SENTINEL, "")


def test_purge_registry_keys_deletes_each(monkeypatch):
    """Keys present in the registry should be deleted once."""
    import run
    deleted: list = []
    monkeypatch.setattr(run, "_get_setx_value", lambda k: "x")
    monkeypatch.setattr(run, "_delete_setx_value", lambda k: deleted.append(k) or True)
    run._purge_registry_keys(["DEFENDER_TENANT_ID", "SENTINEL_WORKSPACE_ID"])
    assert set(deleted) == {"DEFENDER_TENANT_ID", "SENTINEL_WORKSPACE_ID"}


def test_purge_registry_keys_idempotent_when_absent(monkeypatch):
    """Keys already absent from the registry must not trigger _delete_setx_value."""
    import run
    monkeypatch.setattr(run, "_get_setx_value", lambda k: None)
    called: list = []
    monkeypatch.setattr(run, "_delete_setx_value", lambda k: called.append(k) or True)
    run._purge_registry_keys(["DEFENDER_TENANT_ID"])
    assert called == []


def test_purge_registry_tunables_evicts_stale_tunable(monkeypatch, tmp_path):
    """fix-014: a tunable left in HKCU\\Environment is tier-1 (os.environ) and beats
    the .env value it is supposed to own. The bootstrap must evict it, exactly as
    _purge_keyring_tunables does for the keyring.

    The failure guarded against: `.env` has `AZURE_PIM_REQUEST_DELAY=` (blank) while
    the registry holds a stale `5`, silently pacing PIM at one request/5s.
    """
    import run
    (tmp_path / "env-template.env").write_text(
        "# tunables\nAZURE_PIM_REQUEST_DELAY=\nSERVER_PORT=8765\n", encoding="utf-8"
    )
    present = {"AZURE_PIM_REQUEST_DELAY": "5"}
    deleted: list = []
    monkeypatch.setattr(run, "_get_setx_value", lambda k: present.get(k))
    monkeypatch.setattr(run, "_delete_setx_value", lambda k: deleted.append(k) or True)

    removed = run._purge_registry_tunables(tmp_path)

    assert deleted == ["AZURE_PIM_REQUEST_DELAY"]
    assert removed == 1


def test_purge_registry_tunables_ignores_non_tunables(monkeypatch, tmp_path):
    """Only names declared in env-template.env are tunables. A registry key that is not
    a tunable (e.g. a customer/config value) must never be touched here."""
    import run
    (tmp_path / "env-template.env").write_text("AZURE_PIM_REQUEST_DELAY=\n", encoding="utf-8")
    deleted: list = []
    # Every key "exists" in the registry; only the tunable may be deleted.
    monkeypatch.setattr(run, "_get_setx_value", lambda k: "x")
    monkeypatch.setattr(run, "_delete_setx_value", lambda k: deleted.append(k) or True)

    run._purge_registry_tunables(tmp_path)

    assert deleted == ["AZURE_PIM_REQUEST_DELAY"]
    assert "DEFENDER_TENANT_ID" not in deleted


def test_purge_registry_tunables_idempotent_when_absent(monkeypatch, tmp_path):
    """A clean host is a no-op — no delete call for an already-absent tunable."""
    import run
    (tmp_path / "env-template.env").write_text("AZURE_PIM_REQUEST_DELAY=\n", encoding="utf-8")
    called: list = []
    monkeypatch.setattr(run, "_get_setx_value", lambda k: None)
    monkeypatch.setattr(run, "_delete_setx_value", lambda k: called.append(k) or True)

    assert run._purge_registry_tunables(tmp_path) == 0
    assert called == []


def test_purge_registry_tunables_no_template_is_noop(monkeypatch, tmp_path):
    """Missing env-template.env → best-effort no-op, never a blind registry wipe."""
    import run
    called: list = []
    monkeypatch.setattr(run, "_get_setx_value", lambda k: "x")
    monkeypatch.setattr(run, "_delete_setx_value", lambda k: called.append(k) or True)

    assert run._purge_registry_tunables(tmp_path) == 0
    assert called == []


def test_ensure_tunables_env_generates_only_when_absent(tmp_path):
    """_ensure_tunables_env creates .env from env-template.env only when .env is absent."""
    import run
    (tmp_path / "env-template.env").write_text("HUNT_ROW_LIMIT=200\n", encoding="utf-8")
    assert run._ensure_tunables_env(tmp_path) is True
    assert (tmp_path / ".env").read_text(encoding="utf-8") == "HUNT_ROW_LIMIT=200\n"
    # Second call: .env now exists — must not overwrite and must return False.
    (tmp_path / ".env").write_text("HUNT_ROW_LIMIT=999\n", encoding="utf-8")
    assert run._ensure_tunables_env(tmp_path) is False
    assert (tmp_path / ".env").read_text(encoding="utf-8") == "HUNT_ROW_LIMIT=999\n"


async def test_import_env_purges_stale_vault_password_from_keyring(monkeypatch, tmp_path):
    """import_env_vars must purge a stale VAULT_PASSWORD from the keyring sentinel."""
    import run

    # Seed the in-memory keyring with a stale VAULT_PASSWORD alongside a real key.
    store: dict = {
        run.KEYRING_KEYS_SENTINEL: "VAULT_PASSWORD,DEFENDER_TENANT_ID",
        "VAULT_PASSWORD": "stale",
        "DEFENDER_TENANT_ID": "t",
    }

    monkeypatch.setattr(run, "_keyring_get", lambda k: store.get(k))
    monkeypatch.setattr(
        run, "_keyring_set",
        lambda k, v: store.__setitem__(k, v) or True,
    )
    monkeypatch.setattr(run, "_keyring_delete", lambda k: store.pop(k, None) is not None)
    # Registry is empty — no real registry interaction needed.
    monkeypatch.setattr(run, "_get_setx_value", lambda k: None)
    monkeypatch.setattr(run, "_delete_setx_value", lambda k: True)

    # Provide a .7z-suffixed archive at an explicit (non-auto-detected) path so
    # import_env_vars does not delete the file after import (auto_detected=False).
    archive = tmp_path / ".env.7z"
    archive.write_bytes(b"x")
    monkeypatch.setattr(run, "_decrypt_env_7z", lambda p: ("DEFENDER_TENANT_ID=t\n", "pw"))

    await run.import_env_vars(archive)

    assert "VAULT_PASSWORD" not in store, "VAULT_PASSWORD must be removed from the keyring store"
    sentinel = store.get(run.KEYRING_KEYS_SENTINEL, "")
    assert "VAULT_PASSWORD" not in sentinel, (
        "VAULT_PASSWORD must be absent from the keyring sentinel list"
    )


# ── Regression: stale TUNABLE eviction from the keyring (2026-06-09 bug) ───────

def test_purge_keyring_tunables_evicts_stale_tunables(monkeypatch):
    """A tunable left in the keyring by an old import must be evicted; vault keys stay.

    Root cause this guards: ensure_secrets_loaded() loads every keyring sentinel key
    into os.environ as authoritative (tier 1, override), while load_tunables() is
    only-if-blank (tier 2). A tunable stale in the keyring therefore BEATS the
    plaintext .env it is supposed to own — the exact least-authority inversion the
    config split exists to prevent. The tunable set is parsed from the real
    env-template.env (single source of truth), so we seed a key that actually appears
    there (HUNT_ROW_LIMIT) — a synthetic name would not be in the set and the purge
    would not fire (false green). FALCON_CLOUD is a [required] VAULT key and must
    survive; a secret must survive.
    """
    import run

    store: dict = {
        run.KEYRING_KEYS_SENTINEL: "HUNT_ROW_LIMIT,FALCON_CLOUD,DEFENDER_RO_CLIENT_SECRET",
        "HUNT_ROW_LIMIT": "999",
        "FALCON_CLOUD": "us-2",
        "DEFENDER_RO_CLIENT_SECRET": "s",
    }
    monkeypatch.setattr(run, "_keyring_get", lambda k: store.get(k))
    monkeypatch.setattr(run, "_keyring_set", lambda k, v: store.__setitem__(k, v) or True)
    monkeypatch.setattr(run, "_keyring_delete", lambda k: store.pop(k, None) is not None)

    removed = run._purge_keyring_tunables(run.REPO_ROOT)

    assert removed >= 1, "at least the seeded HUNT_ROW_LIMIT tunable must be evicted"
    assert "HUNT_ROW_LIMIT" not in store, "stale tunable must be deleted from the keyring"
    assert "FALCON_CLOUD" in store, "vault key (region) must be preserved"
    assert "DEFENDER_RO_CLIENT_SECRET" in store, "secret must be preserved"

    sentinel = store.get(run.KEYRING_KEYS_SENTINEL, "")
    assert "HUNT_ROW_LIMIT" not in sentinel, "evicted tunable must leave the sentinel list"
    assert "FALCON_CLOUD" in sentinel, "vault key must remain in the sentinel list"
    assert "DEFENDER_RO_CLIENT_SECRET" in sentinel, "secret must remain in the sentinel list"


def test_purge_keyring_tunables_noop_when_keyring_clean(monkeypatch):
    """When no tunable is present in the keyring, nothing is deleted and the
    sentinel is left untouched (idempotent re-run on an already-clean host)."""
    import run

    store: dict = {
        run.KEYRING_KEYS_SENTINEL: "FALCON_CLOUD,DEFENDER_RO_CLIENT_SECRET",
        "FALCON_CLOUD": "us-1",
        "DEFENDER_RO_CLIENT_SECRET": "s",
    }
    monkeypatch.setattr(run, "_keyring_get", lambda k: store.get(k))
    deleted: list = []
    monkeypatch.setattr(run, "_keyring_set", lambda k, v: store.__setitem__(k, v) or True)
    monkeypatch.setattr(run, "_keyring_delete", lambda k: deleted.append(k) or store.pop(k, None) is not None)

    removed = run._purge_keyring_tunables(run.REPO_ROOT)

    assert removed == 0
    assert deleted == []
    assert store.get(run.KEYRING_KEYS_SENTINEL) == "FALCON_CLOUD,DEFENDER_RO_CLIENT_SECRET"


def test_purge_keyring_vault_password_evicts_when_present(monkeypatch):
    """The ephemeral VAULT_PASSWORD must be evicted from keyring+sentinel on every
    bootstrap (not only on archive import), and the call must be idempotent.
    Guards the same steady-state gap closed for tunables, for a secret-class key."""
    import run

    store: dict = {
        run.KEYRING_KEYS_SENTINEL: "VAULT_PASSWORD,FALCON_CLOUD",
        "VAULT_PASSWORD": "hunter2",
        "FALCON_CLOUD": "us-1",
    }
    monkeypatch.setattr(run, "_keyring_get", lambda k: store.get(k))
    monkeypatch.setattr(run, "_keyring_set", lambda k, v: store.__setitem__(k, v) or True)
    monkeypatch.setattr(run, "_keyring_delete", lambda k: store.pop(k, None) is not None)

    assert run._purge_keyring_vault_password() is True
    assert "VAULT_PASSWORD" not in store
    assert "VAULT_PASSWORD" not in store.get(run.KEYRING_KEYS_SENTINEL, "")
    assert "FALCON_CLOUD" in store, "vault key must be preserved"
    # Idempotent: a second call on the now-clean store is a no-op.
    assert run._purge_keyring_vault_password() is False


# ── Bundle-persistence: decrypt refactor ─────────────────────────────

def _make_7z_bytes(files: dict, password: str) -> bytes:
    """Build an in-memory password-protected 7z holding {arcname: text}."""
    import io as _io
    import py7zr
    buf = _io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as z:
        z.set_encrypted_header(True)
        for name, text in files.items():
            z.writestr(text, name)
    return buf.getvalue()


def test_decrypt_7z_bytes_single_file_roundtrip():
    import run
    raw = _make_7z_bytes({".env": "A=1\nB=2\n"}, "pw")
    assert run._decrypt_7z_bytes(raw, "pw", label="t.7z") == "A=1\nB=2\n"


def test_decrypt_7z_bytes_rejects_multifile():
    import run
    import pytest
    raw = _make_7z_bytes({".env": "A=1\n", "extra.txt": "x"}, "pw")
    with pytest.raises(ValueError):
        run._decrypt_7z_bytes(raw, "pw", label="t.7z")


def test_decrypt_env_7z_returns_content_and_password(monkeypatch, tmp_path):
    import run
    raw = _make_7z_bytes({".env": "A=1\n"}, "pw")
    archive = tmp_path / ".env.7z"
    archive.write_bytes(raw)
    monkeypatch.setenv("VAULT_PASSWORD", "pw")
    content, password = run._decrypt_env_7z(archive)
    assert content == "A=1\n"
    assert password == "pw"


def test_decrypt_7z_bytes_rejects_empty_archive():
    """A zero-file archive must fail the single-file assertion, not pass silently."""
    import run
    import pytest
    raw = _make_7z_bytes({}, "pw")
    with pytest.raises(ValueError):
        run._decrypt_7z_bytes(raw, "pw", label="t.7z")


def test_decrypt_7z_bytes_wrong_password_raises():
    """Decrypting with the wrong password must raise (not return garbage)."""
    import run
    import pytest
    raw = _make_7z_bytes({".env": "A=1\n"}, "correct-pw")
    with pytest.raises(Exception):
        run._decrypt_7z_bytes(raw, "wrong-pw", label="t.7z")


# ── Bundle-persistence: _encrypt_env_7z primitive ────────────────────

def test_encrypt_env_7z_roundtrips(tmp_path):
    import run
    dest = tmp_path / ".env.7z"
    run._encrypt_env_7z("A=1\nB=2\n", dest, "pw")
    assert dest.exists()
    assert run._decrypt_7z_bytes(dest.read_bytes(), "pw", label=dest.name) == "A=1\nB=2\n"


def test_encrypt_env_7z_password_protected(tmp_path):
    import run
    import pytest
    dest = tmp_path / ".env.7z"
    run._encrypt_env_7z("A=1\n", dest, "pw")
    with pytest.raises(Exception):
        run._decrypt_7z_bytes(dest.read_bytes(), "wrong-pw", label=dest.name)


def test_encrypt_env_7z_verify_mismatch_preserves_original(tmp_path, monkeypatch):
    """If the round-trip verify fails, dest is NOT replaced and no .tmp lingers."""
    import run
    import pytest
    dest = tmp_path / ".env.7z"
    dest.write_bytes(b"ORIGINAL")  # pre-existing bundle
    # Force the verify decrypt to return something != content.
    monkeypatch.setattr(run, "_decrypt_7z_bytes", lambda raw, pw, label="x": "DIFFERENT")
    with pytest.raises(RuntimeError):
        run._encrypt_env_7z("A=1\n", dest, "pw")
    assert dest.read_bytes() == b"ORIGINAL", "original bundle must be left intact"
    assert not (tmp_path / ".env.7z.tmp").exists(), "temp file must be cleaned"


def test_encrypt_env_7z_io_failure_cleans_tmp_and_preserves_dest(tmp_path, monkeypatch):
    """An IO error during the tmp write must clean the .tmp and leave dest intact.

    Guards the security-relevant cleanup branch: a stale .tmp would hold a
    fully-formed encrypted copy of the secrets bundle.
    """
    import run
    import pytest
    from pathlib import Path as _P
    dest = tmp_path / ".env.7z"
    dest.write_bytes(b"ORIGINAL")            # pre-existing bundle (setup BEFORE patch)
    real_write_bytes = _P.write_bytes

    def _boom(self, data):
        if self.name.endswith(".tmp"):
            raise OSError("disk full")
        return real_write_bytes(self, data)

    monkeypatch.setattr(_P, "write_bytes", _boom)
    with pytest.raises(OSError):
        run._encrypt_env_7z("A=1\n", dest, "pw")
    assert dest.read_bytes() == b"ORIGINAL", "dest must be untouched on IO failure"
    assert not (tmp_path / ".env.7z.tmp").exists(), "tmp must be cleaned on IO failure"


# ── Bundle-persistence: import_env_vars persists the bundle ──────────

async def test_import_env_persists_autodetected_bundle(monkeypatch, tmp_path):
    """An auto-detected root .env.7z is re-encrypted (preserved), not deleted."""
    import run

    archive = tmp_path / ".env.7z"
    archive.write_bytes(b"placeholder")  # replaced by the persist step
    monkeypatch.setattr(run, "_find_env_file", lambda: archive)

    # Known content + password without real crypto on the input file.
    monkeypatch.setattr(run, "_decrypt_env_7z", lambda p: ("DEFENDER_TENANT_ID=t\n", "pw"))

    # Neutralise keyring/registry side effects.
    store: dict = {}
    monkeypatch.setattr(run, "_keyring_get", lambda k: store.get(k))
    monkeypatch.setattr(run, "_keyring_set", lambda k, v: store.__setitem__(k, v) or True)
    monkeypatch.setattr(run, "_keyring_delete", lambda k: store.pop(k, None) is not None)
    monkeypatch.setattr(run, "_get_setx_value", lambda k: None)
    monkeypatch.setattr(run, "_delete_setx_value", lambda k: True)

    await run.import_env_vars(None)  # None -> auto_detected

    assert archive.exists(), "bundle must be preserved, not deleted"
    assert run._decrypt_7z_bytes(archive.read_bytes(), "pw", label=archive.name) == "DEFENDER_TENANT_ID=t\n"


async def test_import_env_persist_failure_does_not_fail_bootstrap(monkeypatch, tmp_path):
    import run
    archive = tmp_path / ".env.7z"
    archive.write_bytes(b"ORIGINAL")
    monkeypatch.setattr(run, "_find_env_file", lambda: archive)
    monkeypatch.setattr(run, "_decrypt_env_7z", lambda p: ("A=1\n", "pw"))
    monkeypatch.setattr(run, "_keyring_get", lambda k: None)
    monkeypatch.setattr(run, "_keyring_set", lambda k, v: True)
    monkeypatch.setattr(run, "_keyring_delete", lambda k: True)
    monkeypatch.setattr(run, "_get_setx_value", lambda k: None)
    monkeypatch.setattr(run, "_delete_setx_value", lambda k: True)

    def _boom(content, dest, password):
        raise RuntimeError("disk full")
    monkeypatch.setattr(run, "_encrypt_env_7z", _boom)

    assert await run.import_env_vars(None) is True       # bootstrap still succeeds
    assert archive.read_bytes() == b"ORIGINAL"          # original intact


async def test_import_env_explicit_path_does_not_persist_or_delete(monkeypatch, tmp_path):
    """An explicit (non-auto-detected) path import must neither re-encrypt nor
    delete the archive — only the auto_detected branch persists."""
    import run
    archive = tmp_path / ".env.7z"
    archive.write_bytes(b"ORIGINAL")
    monkeypatch.setattr(run, "_decrypt_env_7z", lambda p: ("A=1\n", "pw"))
    monkeypatch.setattr(run, "_keyring_get", lambda k: None)
    monkeypatch.setattr(run, "_keyring_set", lambda k, v: True)
    monkeypatch.setattr(run, "_keyring_delete", lambda k: True)
    monkeypatch.setattr(run, "_get_setx_value", lambda k: None)
    monkeypatch.setattr(run, "_delete_setx_value", lambda k: True)
    calls = []
    monkeypatch.setattr(run, "_encrypt_env_7z", lambda *a, **k: calls.append(a))
    await run.import_env_vars(archive)  # explicit path -> auto_detected=False
    assert calls == [], "_encrypt_env_7z must not be called for an explicit-path import"
    assert archive.read_bytes() == b"ORIGINAL", "explicit-path archive must be unchanged"


async def test_import_env_real_decrypt_encrypt_chain(monkeypatch, tmp_path):
    """End-to-end: a real .env.7z through import_env_vars(None) with REAL decrypt
    and REAL re-encrypt (only keyring/registry stubbed). Closes the seam where
    decrypt and encrypt are otherwise exercised only separately — the bundle must
    persist and round-trip back to the imported content."""
    import run
    archive = tmp_path / ".env.7z"
    content = "DEFENDER_TENANT_ID=t\nFALCON_CLOUD=us-2\n"
    run._encrypt_env_7z(content, archive, "pw")          # build a REAL archive
    monkeypatch.setattr(run, "_find_env_file", lambda: archive)
    monkeypatch.setenv("VAULT_PASSWORD", "pw")            # REAL decrypt reads this
    store: dict = {}
    monkeypatch.setattr(run, "_keyring_get", lambda k: store.get(k))
    monkeypatch.setattr(run, "_keyring_set", lambda k, v: store.__setitem__(k, v) or True)
    monkeypatch.setattr(run, "_keyring_delete", lambda k: store.pop(k, None) is not None)
    monkeypatch.setattr(run, "_get_setx_value", lambda k: None)
    monkeypatch.setattr(run, "_delete_setx_value", lambda k: True)

    assert await run.import_env_vars(None) is True
    assert archive.exists(), "bundle must persist (not be deleted)"
    assert run._decrypt_7z_bytes(archive.read_bytes(), "pw", label=archive.name) == content


# ── Installed-mode gate (standalone WinPython installer) ──────────────

@pytest.mark.parametrize("value,expected", [
    ("1", True), ("true", True), ("TRUE", True), ("yes", True), (" 1 ", True),
    ("0", False), ("false", False), ("", False), ("no", False),
])
def test_is_installed_mode(monkeypatch, value: str, expected: bool) -> None:
    monkeypatch.setenv("SECOPS_INSTALLED", value)
    assert _mod._is_installed_mode() is expected


def test_is_installed_mode_absent(monkeypatch) -> None:
    monkeypatch.delenv("SECOPS_INSTALLED", raising=False)
    assert _mod._is_installed_mode() is False


def test_install_requirements_skips_pip_in_installed_mode(monkeypatch) -> None:
    """Installed mode must NOT shell out to pip (target is offline by design)."""
    monkeypatch.setenv("SECOPS_INSTALLED", "1")
    called: list = []
    monkeypatch.setattr(_mod.subprocess, "run", lambda *a, **k: called.append(a) or None)
    assert _mod.install_requirements() is True
    assert called == [], "pip must not be invoked in installed mode"


def test_install_requirements_runs_pip_in_dev_mode(monkeypatch) -> None:
    """Dev mode (env var absent) is unchanged — pip IS invoked."""
    monkeypatch.delenv("SECOPS_INSTALLED", raising=False)

    class _Result:
        returncode = 0

    called: list = []

    def _fake_run(cmd, *a, **k):
        called.append(cmd)
        return _Result()

    monkeypatch.setattr(_mod.subprocess, "run", _fake_run)
    assert _mod.install_requirements() is True
    assert any("pip" in part for cmd in called for part in cmd), "pip must run in dev mode"
