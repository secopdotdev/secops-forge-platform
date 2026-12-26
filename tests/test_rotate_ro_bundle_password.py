"""Tests for utilities/rotate-ro-bundle-password.py (SEC-04 / R1(b)).

Hermetic: no network, no MSAL, no live Key Vault/Graph. All 7z encrypt/decrypt
uses the real py7zr library against tmp_path fixtures (fast, in-memory-ish,
matches the sibling arm-ro-bundle*.py test conventions). The DPAPI keyring is
faked via a monkeypatched module-level dict.
"""
from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path

import py7zr
import pytest

from shared import secrets as S


def _load_rotate_module():
    """Load utilities/rotate-ro-bundle-password.py via importlib (hyphenated name)."""
    path = Path(__file__).resolve().parent.parent / "utilities" / "rotate-ro-bundle-password.py"
    spec = importlib.util.spec_from_file_location("rotate_ro_bundle_password", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _write_password_artifact(root: Path) -> None:
    (root / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({"version": 2, "mechanism": "password"}), encoding="utf-8",
    )


def _write_keyvault_artifact(root: Path) -> None:
    (root / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({
            "version": 2, "mechanism": "keyvault",
            "tenant_id": "t", "keyvault_uri": "https://v.vault.azure.net/", "secret_name": "s",
        }),
        encoding="utf-8",
    )


def _make_password_bundle(root: Path, password: str, env_body: str) -> None:
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)
        arc.writestr(env_body.encode("utf-8"), ".env")
    (root / S.RO_BUNDLE).write_bytes(buf.getvalue())


# ---------------------------------------------------------------------------
# assert_password_mechanism()
# ---------------------------------------------------------------------------

def test_assert_password_mechanism_passes_for_password_artifact(tmp_path: Path) -> None:
    rot = _load_rotate_module()
    _write_password_artifact(tmp_path)
    rot.assert_password_mechanism(tmp_path)  # must not raise


def test_assert_password_mechanism_rejects_keyvault_mechanism(tmp_path: Path) -> None:
    rot = _load_rotate_module()
    _write_keyvault_artifact(tmp_path)
    with pytest.raises(RuntimeError, match="keyvault"):
        rot.assert_password_mechanism(tmp_path)


def test_assert_password_mechanism_rejects_v3_artifact(tmp_path: Path) -> None:
    rot = _load_rotate_module()
    (tmp_path / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({"version": 3, "recipients": [{"type": "group", "tenant_id": "t",
                                                    "group_id": "g", "drive_item_path": "p"}]}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="version:3"):
        rot.assert_password_mechanism(tmp_path)


def test_assert_password_mechanism_rejects_missing_artifact(tmp_path: Path) -> None:
    rot = _load_rotate_module()
    with pytest.raises(RuntimeError, match="not found"):
        rot.assert_password_mechanism(tmp_path)


# ---------------------------------------------------------------------------
# load_current_ro_vars()
# ---------------------------------------------------------------------------

def test_load_current_ro_vars_round_trips_correct_password(tmp_path: Path) -> None:
    rot = _load_rotate_module()
    _make_password_bundle(tmp_path, "old-pw", "RO_VAR=hello\nOTHER=world\n")
    result = rot.load_current_ro_vars(tmp_path, "old-pw")
    assert result == {"RO_VAR": "hello", "OTHER": "world"}


def test_load_current_ro_vars_wrong_password_raises_clean_error(tmp_path: Path) -> None:
    rot = _load_rotate_module()
    _make_password_bundle(tmp_path, "old-pw", "RO_VAR=hello\n")
    with pytest.raises(RuntimeError, match="incorrect"):
        rot.load_current_ro_vars(tmp_path, "WRONG")


def test_load_current_ro_vars_missing_bundle_raises_filenotfound(tmp_path: Path) -> None:
    rot = _load_rotate_module()
    with pytest.raises(FileNotFoundError):
        rot.load_current_ro_vars(tmp_path, "any-pw")


# ---------------------------------------------------------------------------
# overlay_auto_rw_from_keyring()
# ---------------------------------------------------------------------------

def test_overlay_auto_rw_from_keyring_merges_auto_rw_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    rot = _load_rotate_module()
    store = {
        "__keys__": "FALCON_AUTO_RW_CLIENT_SECRET,DEFENDER_RO_CLIENT_ID",
        "FALCON_AUTO_RW_CLIENT_SECRET": "fresh-from-keyring",
    }
    import keyring
    monkeypatch.setattr(keyring, "get_password", lambda svc, k: store.get(k))

    merged = rot.overlay_auto_rw_from_keyring({
        "FALCON_AUTO_RW_CLIENT_SECRET": "stale-from-bundle",
        "SENTINEL_RO_CLIENT_ID": "unchanged",
    })
    assert merged["FALCON_AUTO_RW_CLIENT_SECRET"] == "fresh-from-keyring"
    assert merged["SENTINEL_RO_CLIENT_ID"] == "unchanged"
    # Non-AUTO_RW keyring keys (DEFENDER_RO_CLIENT_ID) are not overlaid -- RO-shaped
    # non-AUTO_RW keys are memory-only per shared.secrets, never in the keyring by design.
    assert "DEFENDER_RO_CLIENT_ID" not in merged


def test_overlay_auto_rw_from_keyring_returns_unchanged_when_keyring_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rot = _load_rotate_module()
    import keyring
    monkeypatch.setattr(keyring, "get_password", lambda svc, k: None)
    original = {"RO_VAR": "value"}
    assert rot.overlay_auto_rw_from_keyring(original) == original


# ---------------------------------------------------------------------------
# rotate_bundle_atomic()
# ---------------------------------------------------------------------------

def test_rotate_bundle_atomic_writes_decryptable_bundle_under_new_password(tmp_path: Path) -> None:
    rot = _load_rotate_module()
    _make_password_bundle(tmp_path, "old-pw", "RO_VAR=hello\n")
    content = "RO_VAR=hello\nNEW_VAR=added\n"

    digest = rot.rotate_bundle_atomic(tmp_path, content, "new-pw")

    assert isinstance(digest, str) and len(digest) == 64
    decrypted = S.decrypt_7z_bytes((tmp_path / S.RO_BUNDLE).read_bytes(), "new-pw", label=S.RO_BUNDLE)
    assert S.parse_env_text(decrypted) == {"RO_VAR": "hello", "NEW_VAR": "added"}
    # The OLD password must no longer decrypt the rotated bundle.
    with pytest.raises(Exception):
        S.decrypt_7z_bytes((tmp_path / S.RO_BUNDLE).read_bytes(), "old-pw", label=S.RO_BUNDLE)


def test_rotate_bundle_atomic_backs_up_prior_bundle(tmp_path: Path) -> None:
    rot = _load_rotate_module()
    _make_password_bundle(tmp_path, "old-pw", "RO_VAR=hello\n")
    rot.rotate_bundle_atomic(tmp_path, "RO_VAR=hello\n", "new-pw")
    backups = list(tmp_path.glob(f"{S.RO_BUNDLE}.bak.*"))
    assert len(backups) == 1


def test_rotate_bundle_atomic_never_leaves_tmp_file_on_success(tmp_path: Path) -> None:
    rot = _load_rotate_module()
    _make_password_bundle(tmp_path, "old-pw", "RO_VAR=hello\n")
    rot.rotate_bundle_atomic(tmp_path, "RO_VAR=hello\n", "new-pw")
    assert not (tmp_path / f"{S.RO_BUNDLE}.tmp").exists()


# ---------------------------------------------------------------------------
# run() -- end-to-end STAGE / PAUSE / SUBMIT orchestration
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_run_dry_run_writes_nothing_and_never_prints_passwords(
    tmp_path: Path, capsys: pytest.CaptureFixture,
) -> None:
    rot = _load_rotate_module()
    _write_password_artifact(tmp_path)
    _make_password_bundle(tmp_path, "old-secret-pw", "RO_VAR=hello\n")

    prompts = iter(["old-secret-pw", "new-secret-pw", "new-secret-pw"])
    exit_code = await rot.run(tmp_path, dry_run=True, getpass_fn=lambda prompt: next(prompts))

    assert exit_code == 0
    out = capsys.readouterr().out
    assert "old-secret-pw" not in out
    assert "new-secret-pw" not in out
    # Bundle content unchanged -- still decrypts with the OLD password.
    decrypted = S.decrypt_7z_bytes((tmp_path / S.RO_BUNDLE).read_bytes(), "old-secret-pw", label=S.RO_BUNDLE)
    assert S.parse_env_text(decrypted) == {"RO_VAR": "hello"}


@pytest.mark.asyncio
async def test_run_full_rotation_confirmed_rewrites_bundle_under_new_password(
    tmp_path: Path, capsys: pytest.CaptureFixture,
) -> None:
    rot = _load_rotate_module()
    _write_password_artifact(tmp_path)
    _make_password_bundle(tmp_path, "old-secret-pw", "RO_VAR=hello\n")

    prompts = iter(["old-secret-pw", "new-secret-pw", "new-secret-pw"])
    exit_code = await rot.run(
        tmp_path, dry_run=False,
        getpass_fn=lambda prompt: next(prompts),
        confirm_fn=lambda prompt: True,
    )

    assert exit_code == 0
    out = capsys.readouterr().out
    assert "old-secret-pw" not in out
    assert "new-secret-pw" not in out
    decrypted = S.decrypt_7z_bytes((tmp_path / S.RO_BUNDLE).read_bytes(), "new-secret-pw", label=S.RO_BUNDLE)
    assert S.parse_env_text(decrypted) == {"RO_VAR": "hello"}


@pytest.mark.asyncio
async def test_run_aborted_at_pause_leaves_bundle_untouched(tmp_path: Path) -> None:
    rot = _load_rotate_module()
    _write_password_artifact(tmp_path)
    _make_password_bundle(tmp_path, "old-secret-pw", "RO_VAR=hello\n")

    prompts = iter(["old-secret-pw", "new-secret-pw", "new-secret-pw"])
    exit_code = await rot.run(
        tmp_path, dry_run=False,
        getpass_fn=lambda prompt: next(prompts),
        confirm_fn=lambda prompt: False,   # operator declines at PAUSE
    )

    assert exit_code == 1
    # Still decrypts with the OLD password -- nothing was rotated.
    decrypted = S.decrypt_7z_bytes((tmp_path / S.RO_BUNDLE).read_bytes(), "old-secret-pw", label=S.RO_BUNDLE)
    assert S.parse_env_text(decrypted) == {"RO_VAR": "hello"}


@pytest.mark.asyncio
async def test_run_wrong_mechanism_fails_before_any_password_prompt(tmp_path: Path) -> None:
    rot = _load_rotate_module()
    _write_keyvault_artifact(tmp_path)

    def _boom(prompt: str) -> str:
        raise AssertionError("must not prompt for a passphrase against a non-password mechanism")

    exit_code = await rot.run(tmp_path, dry_run=True, getpass_fn=_boom)
    assert exit_code == 1


@pytest.mark.asyncio
async def test_run_mismatched_new_password_confirmation_fails(tmp_path: Path) -> None:
    rot = _load_rotate_module()
    _write_password_artifact(tmp_path)
    _make_password_bundle(tmp_path, "old-secret-pw", "RO_VAR=hello\n")

    prompts = iter(["old-secret-pw", "new-pw-A", "new-pw-B-typo"])
    exit_code = await rot.run(tmp_path, dry_run=False, getpass_fn=lambda prompt: next(prompts))
    assert exit_code == 1
    # Bundle untouched.
    decrypted = S.decrypt_7z_bytes((tmp_path / S.RO_BUNDLE).read_bytes(), "old-secret-pw", label=S.RO_BUNDLE)
    assert S.parse_env_text(decrypted) == {"RO_VAR": "hello"}


@pytest.mark.asyncio
async def test_run_wrong_old_password_fails_cleanly(tmp_path: Path) -> None:
    rot = _load_rotate_module()
    _write_password_artifact(tmp_path)
    _make_password_bundle(tmp_path, "old-secret-pw", "RO_VAR=hello\n")

    prompts = iter(["WRONG-OLD-PW", "new-pw", "new-pw"])
    exit_code = await rot.run(tmp_path, dry_run=True, getpass_fn=lambda prompt: next(prompts))
    assert exit_code == 1
