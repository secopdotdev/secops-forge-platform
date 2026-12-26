"""Tests for shared.secrets._resolve_secrets_dir() — the layered, first-hit-wins
secrets-directory resolver (D-04..D-07).

All tests are hermetic: tmp_path only, no network, no real DPAPI keyring (the
autouse `_isolate_keyring` fixture in conftest.py backs keyring with an
in-memory dict), and `Path.home()` / `SECOPS_FORGE_*` env vars are always
monkeypatched or explicitly cleared -- the real `~/.secops-forge` directory
on the host running this suite is never touched or relied upon.

Covers:
  (a) DIR-PRECEDENCE — SECOPS_FORGE_SECRETS_DIR > per-user dir
      (SECOPS_FORGE_HOME-relocatable) > baked default.
  (b) RO-PAIR-MUST-CO-LOCATE — a candidate missing either half of the RO pair
      is never a hit; the bundle and its key artifact never pair across two
      different directories (the D-05 prohibition).
  (c) RW-SINGLE-FILE — RW resolves on secrets-rw.7z presence alone.
  (d) NO-REGRESSION — zero-touch RO still decrypts from the baked default
      when no override env var is set.
"""
from __future__ import annotations

import io
import json
import os
from pathlib import Path

import py7zr
import pytest

from shared import secrets as S


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write_ro_pair(root: Path, password: str = "irrelevant") -> None:
    """Write a minimal, valid-shaped RO pair (password mechanism) into *root*."""
    root.mkdir(parents=True, exist_ok=True)
    (root / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({"version": 2, "mechanism": "password"}), encoding="utf-8"
    )
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)
        arc.writestr(b"RO_VAR=value\n", ".env")
    (root / S.RO_BUNDLE).write_bytes(buf.getvalue())


def _write_ro_bundle_only(root: Path, password: str = "irrelevant") -> None:
    """Write ONLY secrets-ro.7z -- the key artifact is deliberately absent."""
    root.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)
        arc.writestr(b"RO_VAR=value\n", ".env")
    (root / S.RO_BUNDLE).write_bytes(buf.getvalue())


def _write_ro_key_artifact_only(root: Path) -> None:
    """Write ONLY config.secrets-ro.local.json -- the bundle is deliberately absent."""
    root.mkdir(parents=True, exist_ok=True)
    (root / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({"version": 2, "mechanism": "password"}), encoding="utf-8"
    )


def _write_rw_bundle(root: Path, password: str = "rw-pass") -> None:
    root.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)
        arc.writestr(b"FALCON_RW_CLIENT_ID=rw-id\n", ".env")
    (root / S.RW_BUNDLE).write_bytes(buf.getvalue())


@pytest.fixture(autouse=True)
def _isolate_resolver_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Never touch the real per-user dir or ambient override env vars.

    Clears both new override vars before every test (defensive -- no ambient
    shell state leaks in), and points Path.home() at a throwaway tmp_path
    subdirectory so the default per-user tier never resolves to the real
    ``~/.secops-forge`` on the host running this suite (tests/test_schedule.py
    tmp_path-isolation discipline).
    """
    monkeypatch.delenv("SECOPS_FORGE_SECRETS_DIR", raising=False)
    monkeypatch.delenv("SECOPS_FORGE_HOME", raising=False)
    fake_home = tmp_path / "_fake_home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: fake_home)


# ---------------------------------------------------------------------------
# (a) DIR-PRECEDENCE
# ---------------------------------------------------------------------------

def test_precedence_secrets_dir_env_wins_over_per_user_and_baked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """With all three tiers populated, SECOPS_FORGE_SECRETS_DIR wins."""
    baked = tmp_path / "baked"
    per_user = Path.home() / ".secops-forge"
    override = tmp_path / "override"

    monkeypatch.setattr(S, "_repo_root", lambda: baked)
    _write_ro_pair(baked)
    _write_ro_pair(per_user)
    _write_ro_pair(override)
    monkeypatch.setenv("SECOPS_FORGE_SECRETS_DIR", str(override))

    resolved = S._resolve_secrets_dir(require_ro_pair=True)
    assert resolved == override


def test_precedence_per_user_wins_over_baked_when_no_override(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """With no SECOPS_FORGE_SECRETS_DIR set, the per-user dir wins over baked."""
    baked = tmp_path / "baked"
    per_user = Path.home() / ".secops-forge"

    monkeypatch.setattr(S, "_repo_root", lambda: baked)
    _write_ro_pair(baked)
    _write_ro_pair(per_user)

    resolved = S._resolve_secrets_dir(require_ro_pair=True)
    assert resolved == per_user


def test_precedence_secrets_forge_home_relocates_per_user_tier(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """SECOPS_FORGE_HOME relocates the whole per-user dir; it still wins over baked."""
    baked = tmp_path / "baked"
    relocated_home = tmp_path / "relocated"

    monkeypatch.setattr(S, "_repo_root", lambda: baked)
    _write_ro_pair(baked)
    _write_ro_pair(relocated_home)
    monkeypatch.setenv("SECOPS_FORGE_HOME", str(relocated_home))

    resolved = S._resolve_secrets_dir(require_ro_pair=True)
    assert resolved == relocated_home
    # The default (un-relocated) per-user dir must NOT have been consulted/selected.
    assert resolved != (Path.home() / ".secops-forge")


def test_no_override_no_per_user_falls_through_to_baked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """With neither env var set and only the baked dir holding the RO pair,
    the baked dir is returned (backward compatible)."""
    baked = tmp_path / "baked"
    monkeypatch.setattr(S, "_repo_root", lambda: baked)
    _write_ro_pair(baked)
    # Path.home() / ".secops-forge" (per the autouse fixture) holds nothing.

    resolved = S._resolve_secrets_dir(require_ro_pair=True)
    assert resolved == baked


# ---------------------------------------------------------------------------
# (b) RO-PAIR-MUST-CO-LOCATE
# ---------------------------------------------------------------------------

def test_ro_candidate_missing_key_artifact_is_skipped(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A per-user candidate holding ONLY secrets-ro.7z (no key artifact) is not
    an RO hit -- the resolver skips it and falls through to the baked dir,
    which holds the full pair."""
    baked = tmp_path / "baked"
    per_user = Path.home() / ".secops-forge"

    monkeypatch.setattr(S, "_repo_root", lambda: baked)
    _write_ro_pair(baked)
    _write_ro_bundle_only(per_user)  # bundle only, no key artifact

    resolved = S._resolve_secrets_dir(require_ro_pair=True)
    assert resolved == baked
    assert resolved != per_user


def test_ro_split_bundle_and_artifact_never_pair_across_dirs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A split arrangement -- secrets-ro.7z in the override dir, the key
    artifact in a completely different dir -- never resolves to a hit for
    the bundle-only dir (the D-05 prohibition: no naive 'find any .7z').

    Neither the baked dir nor the (empty) per-user dir holds a full pair
    either, so the resolver falls back to its tier-3 baked default (D-04) --
    but critically, it must NEVER select the override dir (bundle only) as
    though it were a valid RO hit, and the dir it DOES return must never hold
    the bundle without its paired key artifact (the invariant that prevents a
    mismatched-key decrypt attempt).
    """
    baked = tmp_path / "baked"          # empty -- fallback target only
    bundle_only_dir = tmp_path / "override_bundle_only"
    artifact_only_dir = tmp_path / "elsewhere_artifact_only"

    monkeypatch.setattr(S, "_repo_root", lambda: baked)
    baked.mkdir()
    _write_ro_bundle_only(bundle_only_dir)
    _write_ro_key_artifact_only(artifact_only_dir)
    monkeypatch.setenv("SECOPS_FORGE_SECRETS_DIR", str(bundle_only_dir))

    resolved = S._resolve_secrets_dir(require_ro_pair=True)

    assert resolved != bundle_only_dir
    assert resolved != artifact_only_dir
    # The co-location invariant: whatever dir is resolved, it never holds the
    # bundle without holding its paired key artifact too.
    assert not (
        (resolved / S.RO_BUNDLE).exists() and not (resolved / S.RO_KEY_ARTIFACT).exists()
    )


# ---------------------------------------------------------------------------
# (c) RW-SINGLE-FILE
# ---------------------------------------------------------------------------

def test_rw_resolves_on_bundle_presence_alone(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """RW has no key-artifact pairing -- secrets-rw.7z alone is a hit."""
    baked = tmp_path / "baked"
    per_user = Path.home() / ".secops-forge"

    monkeypatch.setattr(S, "_repo_root", lambda: baked)
    baked.mkdir()
    _write_rw_bundle(per_user)  # RW bundle only, no companion artifact needed

    resolved = S._resolve_secrets_dir()  # require_ro_pair defaults to False (RW)
    assert resolved == per_user
    assert (resolved / S.RW_BUNDLE).exists()


def test_rw_falls_back_to_baked_when_no_candidate_has_bundle(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    baked = tmp_path / "baked"
    monkeypatch.setattr(S, "_repo_root", lambda: baked)
    baked.mkdir()
    # Neither override, per-user, nor baked holds secrets-rw.7z.

    resolved = S._resolve_secrets_dir()
    assert resolved == baked


# ---------------------------------------------------------------------------
# (d) NO-REGRESSION — zero-touch RO still decrypts from the baked default
# ---------------------------------------------------------------------------

async def test_zero_touch_ro_still_decrypts_from_baked_default(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """With no override env vars set and the RO pair only in the baked
    default dir, the resolver returns the baked dir AND a real RO decrypt
    against that resolved dir succeeds -- proving the resolver threading
    does not regress the working zero-touch RO path.

    Uses the password mechanism (explicit passphrase via unlock_ro_password)
    so this stays fully hermetic -- no MSAL/Key Vault network mocking needed.
    """
    baked = tmp_path / "baked"
    monkeypatch.setattr(S, "_repo_root", lambda: baked)
    password = "operator-ro-password"
    _write_ro_pair(baked, password=password)
    monkeypatch.delenv("RO_VAR", raising=False)

    resolved = S._resolve_secrets_dir(require_ro_pair=True)
    assert resolved == baked

    injected = await S.unlock_ro_password(password, resolved)
    try:
        assert injected == ["RO_VAR"]
        assert os.environ.get("RO_VAR") == "value"
    finally:
        monkeypatch.delenv("RO_VAR", raising=False)
