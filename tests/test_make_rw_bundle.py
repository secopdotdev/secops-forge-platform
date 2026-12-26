"""Tests for utilities/make-rw-bundle.py (D-08, closes gap-041) and the
corrected portable RW "not found" error text / adjacent api/vault.py
messaging (D-09).

All hermetic: tmp_path only, no network, no real DPAPI keyring (autouse
`_isolate_keyring` in conftest.py backs keyring with an in-memory dict), no
real py7zr password beyond round-tripping a small in-memory archive, and
`Path.home()` is always monkeypatched to a throwaway tmp_path subdirectory --
the real per-user `~/.secops-forge` on the host running this suite is never
touched.

Covers:
  (a) required-key validation — missing source, template-shaped (blank)
      source rejected, filled source accepted.
  (b) getpass-only passphrase; never written to disk/keyring/log; STAGE
      summary never prints key values or the passphrase.
  (c) non-interactive refusal.
  (d) STAGE -> PAUSE -> SUBMIT: PAUSE reject leaves no file written; SUBMIT
      writes atomically to the resolved write target.
  (e) no Azure/KV call, no new dependency (only py7zr, already a dependency).
  (f) the corrected `_unlock_rw_via_web_sync` not-found error string (D-09).
  (g) api/vault.py's adjacent RW messages (docstring, /reload, /upload-archive
      next_step) no longer reference run.ps1.
  (h) api/vault.py `/status`'s RW-present check resolves via the layered
      secrets-dir resolver, not a bare `_REPO_ROOT` anchor.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

from shared import secrets as S
from tests.forge_client import forge_headers

# ---------------------------------------------------------------------------
# Load utilities/make-rw-bundle.py via importlib (hyphenated filename).
# ---------------------------------------------------------------------------
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location(
    "make_rw_bundle", _REPO_ROOT / "utilities" / "make-rw-bundle.py"
)
assert _SPEC is not None and _SPEC.loader is not None
mrb = importlib.util.module_from_spec(_SPEC)
sys.modules["make_rw_bundle"] = mrb
_SPEC.loader.exec_module(mrb)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_TEMPLATE_TEXT = (
    "# fixture RW template\n"
    "FALCON_RW_CLIENT_ID=\n"
    "FALCON_RW_CLIENT_SECRET=\n"
    "DEFENDER_RW_CLIENT_ID=\n"
    "DEFENDER_RW_CLIENT_SECRET=\n"
)

_FILLED_TEXT = (
    "# fixture RW filled source\n"
    "FALCON_RW_CLIENT_ID=falcon-id\n"
    "FALCON_RW_CLIENT_SECRET=falcon-secret-VALUE\n"
    "DEFENDER_RW_CLIENT_ID=defender-id\n"
    "DEFENDER_RW_CLIENT_SECRET=defender-secret-VALUE\n"
)


class _Args:
    def __init__(self, source: str, force: bool = False) -> None:
        self.source = source
        self.force = force


def _setup_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point make-rw-bundle's _REPO_ROOT at a throwaway dir with a template."""
    fake_repo = tmp_path / "fake_repo"
    fake_repo.mkdir()
    (fake_repo / mrb._TEMPLATE_NAME).write_text(_TEMPLATE_TEXT, encoding="utf-8")
    monkeypatch.setattr(mrb, "_REPO_ROOT", fake_repo)
    return fake_repo


@pytest.fixture(autouse=True)
def _isolate_write_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Never touch the real per-user dir. Points Path.home() at a throwaway dir."""
    monkeypatch.delenv("SECOPS_FORGE_SECRETS_DIR", raising=False)
    monkeypatch.delenv("SECOPS_FORGE_HOME", raising=False)
    fake_home = tmp_path / "_fake_home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: fake_home)


# ---------------------------------------------------------------------------
# (a) Required-key validation
# ---------------------------------------------------------------------------

def test_missing_source_file_rejects(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    _setup_repo(tmp_path, monkeypatch)
    rc = mrb._run(_Args(source=str(tmp_path / "nope.fill")))
    assert rc == 1
    assert "not found" in capsys.readouterr().err


def test_source_equal_to_template_rejects(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    fake_repo = _setup_repo(tmp_path, monkeypatch)
    rc = mrb._run(_Args(source=str(fake_repo / mrb._TEMPLATE_NAME)))
    assert rc == 1
    assert "blank" in capsys.readouterr().err


def test_template_shaped_blank_source_rejects(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    """A filled-copy that is still template-shaped (required values left blank) is rejected --
    the helper never encrypts empty RW secrets into the bundle."""
    _setup_repo(tmp_path, monkeypatch)
    source = tmp_path / "rw.env"
    source.write_text(_TEMPLATE_TEXT, encoding="utf-8")

    rc = mrb._run(_Args(source=str(source)))

    assert rc == 1
    err = capsys.readouterr().err
    assert "required RW key" in err
    assert "FALCON_RW_CLIENT_ID" in err


def test_source_missing_one_required_key_rejects(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    _setup_repo(tmp_path, monkeypatch)
    source = tmp_path / "rw.env"
    partially_filled = _FILLED_TEXT.replace("DEFENDER_RW_CLIENT_SECRET=defender-secret-VALUE\n",
                                             "DEFENDER_RW_CLIENT_SECRET=\n")
    source.write_text(partially_filled, encoding="utf-8")

    rc = mrb._run(_Args(source=str(source)))

    assert rc == 1
    err = capsys.readouterr().err
    assert "DEFENDER_RW_CLIENT_SECRET" in err
    assert "FALCON_RW_CLIENT_ID" not in err   # only the missing key is named


def test_filled_source_non_interactive_refuses(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    """A fully-filled source still refuses to run when no TTY/Jupyter is present --
    validation succeeds, but the interactive gate blocks unattended production."""
    _setup_repo(tmp_path, monkeypatch)
    source = tmp_path / "rw.env"
    source.write_text(_FILLED_TEXT, encoding="utf-8")
    monkeypatch.setattr(mrb, "_interactive", lambda: False)

    rc = mrb._run(_Args(source=str(source)))

    assert rc == 1
    assert "interactive" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# (b)-(e) Full success path: getpass-only passphrase, STAGE/PAUSE/SUBMIT,
# atomic write, no secret values printed.
# ---------------------------------------------------------------------------

def _run_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    *, confirm: bool = True, passphrase: str = "rw-bundle-pass",
) -> tuple[int, Path, Path]:
    _setup_repo(tmp_path, monkeypatch)
    source = tmp_path / "rw.env"
    source.write_text(_FILLED_TEXT, encoding="utf-8")

    dest_dir = tmp_path / "_written_secrets_dir"
    dest_dir.mkdir(parents=True, exist_ok=True)   # real _resolve_secrets_write_dir() also creates it
    monkeypatch.setattr(mrb, "_resolve_secrets_write_dir", lambda: dest_dir)
    monkeypatch.setattr(mrb, "_interactive", lambda: True)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": passphrase)
    monkeypatch.setattr(mrb, "confirm_with_timeout", lambda *a, **k: confirm)

    rc = mrb._run(_Args(source=str(source)))
    return rc, dest_dir / S.RW_BUNDLE, source


def test_success_writes_bundle_atomically_and_round_trips(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    rc, dest, source = _run_success(tmp_path, monkeypatch)

    assert rc == 0
    assert dest.exists()
    decrypted = S.decrypt_7z_bytes(dest.read_bytes(), "rw-bundle-pass", label="test")
    assert decrypted == _FILLED_TEXT
    # No leftover temp files in the destination dir.
    leftovers = [p for p in dest.parent.iterdir() if p != dest]
    assert leftovers == []

    out = capsys.readouterr().out
    assert "delete the plaintext" in out.lower()


def test_success_prints_no_secret_values_or_passphrase(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    rc, dest, _ = _run_success(tmp_path, monkeypatch, passphrase="super-secret-passphrase-xyz")
    assert rc == 0
    combined = "\n".join(capsys.readouterr())
    assert "falcon-secret-VALUE" not in combined
    assert "defender-secret-VALUE" not in combined
    assert "super-secret-passphrase-xyz" not in combined


def test_pause_reject_leaves_no_file_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    rc, dest, _ = _run_success(tmp_path, monkeypatch, confirm=False)
    assert rc == 1
    assert not dest.exists()
    assert "Aborted" in capsys.readouterr().err
    # dest_dir itself pre-exists (created by the test fixture, mirroring what
    # _resolve_secrets_write_dir() would have done) -- assert no leftover temp
    # file was left inside it after the abort.
    assert list(dest.parent.iterdir()) == []


def test_empty_passphrase_rejects(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    rc, dest, _ = _run_success(tmp_path, monkeypatch, passphrase="")
    assert rc == 1
    assert not dest.exists()
    assert "passphrase cannot be empty" in capsys.readouterr().err.lower()


def test_existing_bundle_requires_force(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    _setup_repo(tmp_path, monkeypatch)
    source = tmp_path / "rw.env"
    source.write_text(_FILLED_TEXT, encoding="utf-8")

    dest_dir = tmp_path / "_written_secrets_dir"
    dest_dir.mkdir()
    (dest_dir / S.RW_BUNDLE).write_bytes(b"pre-existing")
    monkeypatch.setattr(mrb, "_resolve_secrets_write_dir", lambda: dest_dir)
    monkeypatch.setattr(mrb, "_interactive", lambda: True)

    rc = mrb._run(_Args(source=str(source)))

    assert rc == 1
    assert "force" in capsys.readouterr().err.lower()
    assert (dest_dir / S.RW_BUNDLE).read_bytes() == b"pre-existing"  # untouched


def test_no_azure_or_keyvault_call(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Structural check: the module never imports azure.keyvault.secrets or
    touches the keyring -- it is a single-password-protected 7z, nothing more.

    Strips the module docstring/comments first (which legitimately *describe*
    the absence of any Azure/Key Vault/keyring call in prose) before scanning
    for an actual import/call of those facilities.
    """
    src = (_REPO_ROOT / "utilities" / "make-rw-bundle.py").read_text(encoding="utf-8")
    code_lines = [
        line for line in src.splitlines()
        if not line.strip().startswith("#")
    ]
    # Drop the leading module docstring (the first triple-quoted block).
    code = "\n".join(code_lines)
    first = code.find('"""')
    second = code.find('"""', first + 3) if first != -1 else -1
    code_no_docstring = code[second + 3:] if second != -1 else code

    assert "azure" not in code_no_docstring.lower()
    assert "keyvault" not in code_no_docstring.lower()
    assert "keyring" not in code_no_docstring.lower()
    assert not mrb.__dict__.get("keyring")


# ---------------------------------------------------------------------------
# (f) shared.secrets._unlock_rw_via_web_sync — corrected not-found error text (D-09)
# ---------------------------------------------------------------------------

def test_rw_not_found_error_names_real_path_and_producer(tmp_path: Path):
    with pytest.raises(RuntimeError) as excinfo:
        S._unlock_rw_via_web_sync("some-pass", tmp_path)
    message = str(excinfo.value)
    assert ".secops-forge" in message
    assert "make-rw-bundle" in message
    assert "run.ps1 --encrypt" not in message


# ---------------------------------------------------------------------------
# (g)/(h) api/vault.py — adjacent RW messages + resolver-based rw_present
# ---------------------------------------------------------------------------

async def test_vault_reload_rw_error_references_make_rw_bundle_not_run_ps1():
    import api.vault as vault
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as excinfo:
        await vault.vault_reload(vault.ReloadBody(tier="rw"))
    detail = str(excinfo.value.detail)
    assert "make-rw-bundle" in detail
    assert "run.ps1" not in detail


def test_module_docstring_does_not_claim_rw_unlock_is_run_ps1_prompted():
    import api.vault as vault
    assert vault.__doc__ is not None
    # The stale claim ("RW vault unlock is terminal-only (prompts via run.ps1)")
    # must be gone; a *corrected* reference explaining the RW bundle producer is
    # NOT run.ps1 is fine and expected.
    assert "prompts via run.ps1" not in vault.__doc__


async def test_upload_archive_rw_next_step_does_not_reference_run_ps1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import base64
    import api.vault as vault
    from httpx import AsyncClient, ASGITransport
    from server import app

    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path)
    raw = vault._SEVEN_ZIP_MAGIC + b"fake-archive-body"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as client:
        r = await client.post("/api/vault/upload-archive", json={
            "tier": "rw", "filename": "secrets-rw.7z",
            "content_b64": base64.b64encode(raw).decode(),
        })
    assert r.status_code == 200
    detail = r.json()["detail"]
    assert "unlock_rw" in detail
    assert "run.ps1" not in detail


async def test_vault_status_rw_present_resolves_via_resolver(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import api.vault as vault
    from httpx import AsyncClient, ASGITransport
    from server import app

    # Isolate the resolver's tier-3 baked default too -- the REAL repo root
    # this suite runs against may itself carry a live secrets-rw.7z (an
    # operator's real armed credential), which would make this assertion
    # pass for the wrong reason (tier-3 fallback hit, not the tier-1 override
    # under test).
    monkeypatch.setattr(S, "_repo_root", lambda: tmp_path / "isolated_baked_default")

    override_dir = tmp_path / "override_secrets_dir"
    override_dir.mkdir()
    (override_dir / S.RW_BUNDLE).write_bytes(b"fake-bundle-bytes")
    monkeypatch.setenv("SECOPS_FORGE_SECRETS_DIR", str(override_dir))
    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path / "unrelated_repo_root")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as client:
        r = await client.get("/api/vault/status")

    assert r.status_code == 200
    assert r.json()["rw"]["archive_present"] is True


async def test_vault_status_rw_absent_when_not_in_any_resolver_tier(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import api.vault as vault
    from httpx import AsyncClient, ASGITransport
    from server import app

    # Isolate ALL three resolver tiers -- including tier-3 (the real repo
    # root this suite runs against may itself carry a live secrets-rw.7z).
    monkeypatch.setattr(S, "_repo_root", lambda: tmp_path / "isolated_baked_default")

    empty_override = tmp_path / "empty_override"
    empty_override.mkdir()
    monkeypatch.setenv("SECOPS_FORGE_SECRETS_DIR", str(empty_override))
    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path / "unrelated_repo_root")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as client:
        r = await client.get("/api/vault/status")

    assert r.status_code == 200
    assert r.json()["rw"]["archive_present"] is False


# ---------------------------------------------------------------------------
# OPTIONAL-FEATURE-KEYS marker
# ---------------------------------------------------------------------------

def test_optional_feature_keys_do_not_block_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    """A key declared in an OPTIONAL-FEATURE-KEYS marker may stay blank; every other key is still required."""
    fake_repo = _setup_repo(tmp_path, monkeypatch)
    monkeypatch.setattr(mrb, "_interactive", lambda: False)
    (fake_repo / mrb._TEMPLATE_NAME).write_text(
        _TEMPLATE_TEXT + "# OPTIONAL-FEATURE-KEYS: SENTINEL_DEST_RW_CLIENT_ID, SENTINEL_DEST_RW_CLIENT_SECRET\n"
        "SENTINEL_DEST_RW_CLIENT_ID=\nSENTINEL_DEST_RW_CLIENT_SECRET=\n",
        encoding="utf-8",
    )
    source = tmp_path / "rw.env"
    source.write_text(_FILLED_TEXT, encoding="utf-8")
    rc = mrb._run(_Args(source=str(source)))
    err = capsys.readouterr().err
    assert "required RW key" not in err               # validation passed ...
    assert "interactive session" in err and rc == 1   # ... and stopped at the later interactive check


def test_a_required_key_next_to_optional_ones_still_blocks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    fake_repo = _setup_repo(tmp_path, monkeypatch)
    (fake_repo / mrb._TEMPLATE_NAME).write_text(
        _TEMPLATE_TEXT + "# OPTIONAL-FEATURE-KEYS: SENTINEL_DEST_RW_CLIENT_ID\nSENTINEL_DEST_RW_CLIENT_ID=\n",
        encoding="utf-8",
    )
    source = tmp_path / "rw.env"
    source.write_text(_FILLED_TEXT.replace("FALCON_RW_CLIENT_ID=falcon-id\n", "FALCON_RW_CLIENT_ID=\n"), encoding="utf-8")
    assert mrb._run(_Args(source=str(source))) == 1
    err = capsys.readouterr().err
    assert "FALCON_RW_CLIENT_ID" in err and "SENTINEL_DEST_RW_CLIENT_ID" not in err


def test_marker_naming_a_key_absent_from_the_template_is_refused():
    with pytest.raises(ValueError, match="OPTIONAL-FEATURE-KEYS names NOT_IN_TEMPLATE"):
        mrb._template_optional_keys("# OPTIONAL-FEATURE-KEYS: NOT_IN_TEMPLATE\nA=\n")


def test_real_template_markers_only_name_template_keys():
    from shared.secrets import parse_env_keys
    text = (Path(mrb._REPO_ROOT) / "rw-template.env").read_text(encoding="utf-8")
    assert mrb._template_optional_keys(text) <= parse_env_keys(text)
