"""ARM-01/ARM-02 permanent regression guard for run.py's `_encrypt_secrets`.

This file is the permanent home for the tests that close three independent
silent-downgrade paths of run.py's `_encrypt_secrets`. Five `test_arm01_*`
tests cover the RO group->password downgrade hermetically; three of them assert
the fail-closed guard (refusal, not clobber), and the other
two (absent-artifact, password-over-password) were already asserting the correct
boundary and are unchanged. The five `test_arm02_*` tests add ARM-02-specific
coverage: the explicit `--allow-password-downgrade` override, the keyvault-mechanism
superset, the flag's inertness when no downgrade occurs, archive-byte preservation on
refusal, and that no environment variable can enable the override. No live Entra,
Azure, or network access anywhere in this file; every test monkeypatches
`_mod.REPO_ROOT` to its own `tmp_path` (the hermetic seam -- see T-12-01), never the
real repo root.
"""
from __future__ import annotations

import importlib.util
import json
import sys as _sys
from pathlib import Path

import pytest

from shared.secrets import RO_KEY_ARTIFACT

_SCRIPT = Path(__file__).parent.parent / "run.py"
_spec = importlib.util.spec_from_file_location("run", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
_sys.modules.setdefault("run", _mod)
_spec.loader.exec_module(_mod)

_encrypt_secrets = _mod._encrypt_secrets
RO_BUNDLE_NAME = _mod.RO_BUNDLE_NAME


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    """Clean VAULT_PASSWORD from env before each test (run.ps1 clears it after use)."""
    monkeypatch.delenv("VAULT_PASSWORD", raising=False)
    yield
    monkeypatch.delenv("VAULT_PASSWORD", raising=False)


# Fixed, obviously-synthetic GUID-shaped defaults -- no real tenant/group/client/drive
# identifier appears in this committed file (T-12-02).
_SYNTHETIC_TENANT_ID = "00000000-0000-0000-0000-0000000000a1"
_SYNTHETIC_GROUP_ID = "00000000-0000-0000-0000-0000000000a2"
_SYNTHETIC_CLIENT_ID = "00000000-0000-0000-0000-0000000000a3"
_SYNTHETIC_DRIVE_ITEM_PATH = "/synthetic/test-channel/content_key.bin.enc"


def _seed_group_artifact(
    root: Path,
    *,
    tenant_id: str = _SYNTHETIC_TENANT_ID,
    group_id: str = _SYNTHETIC_GROUP_ID,
    client_id: str = _SYNTHETIC_CLIENT_ID,
    drive_item_path: str = _SYNTHETIC_DRIVE_ITEM_PATH,
) -> Path:
    """Write root/RO_KEY_ARTIFACT as a v2 group-mechanism artifact.

    Reproduces the exact six-key shape utilities/arm-ro-bundle-group.py writes
    (version, mechanism, tenant_id, group_id, drive_item_path, client_id), so the
    demonstration proves the real production artifact shape is clobbered -- not a
    paraphrase of it. Returns the artifact path.
    """
    artifact_path = root / RO_KEY_ARTIFACT
    artifact_path.write_text(
        json.dumps(
            {
                "version": 2,
                "mechanism": "group",
                "tenant_id": tenant_id,
                "group_id": group_id,
                "drive_item_path": drive_item_path,
                "client_id": client_id,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return artifact_path


def _seed_artifact(root: Path, mechanism: str, **extra) -> Path:
    """Write root/RO_KEY_ARTIFACT with an arbitrary mechanism value plus any extra keys.

    Sibling to `_seed_group_artifact` for ARM-02 coverage that needs a mechanism other
    than "group" (e.g. "keyvault") without duplicating the JSON-write boilerplate.
    """
    artifact_path = root / RO_KEY_ARTIFACT
    data = {"version": 2, "mechanism": mechanism}
    data.update(extra)
    artifact_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return artifact_path


def _prepare(tmp_path: Path, monkeypatch):
    """Seed a hermetic RO-encrypt invocation rooted at tmp_path.

    Sets VAULT_PASSWORD, writes an RO-safe plaintext env file, and monkeypatches
    `_mod.REPO_ROOT` to `tmp_path` -- the single seam that keeps `_encrypt_secrets` from
    ever touching the real repo root's live config.secrets-ro.local.json (T-12-01: an
    unpatched REPO_ROOT would clobber the developer's REAL, live group-armed artifact).
    Returns (plaintext_path, out_path).
    """
    monkeypatch.setenv("VAULT_PASSWORD", "test-password")
    plaintext = tmp_path / "test.env"
    plaintext.write_text("TEST_VAR=value\n", encoding="utf-8")
    monkeypatch.setattr(_mod, "REPO_ROOT", tmp_path)
    return plaintext, tmp_path / RO_BUNDLE_NAME


def test_arm01_group_artifact_is_clobbered_by_ro_password_reencrypt(tmp_path: Path, monkeypatch):
    """Permanent ARM-02 regression guard (D-03): a group-armed artifact MUST survive a
    plain --ro-password re-encrypt untouched -- refused, not clobbered, with the
    seeded group_id intact. This is the inversion of the pre-fix defect this
    test originally proved; the assertions below describe the fixed behavior, not the
    bug.
    """
    plaintext, out = _prepare(tmp_path, monkeypatch)
    artifact_path = _seed_group_artifact(tmp_path)

    result = _encrypt_secrets(
        plaintext,
        out,
        password_mode=True,
        force=False,
        ro_password=True,
    )

    assert result == 1
    artifact_data = json.loads(artifact_path.read_text(encoding="utf-8"))
    assert artifact_data["mechanism"] == "group"
    assert artifact_data["version"] == 2
    assert artifact_data["group_id"] == _SYNTHETIC_GROUP_ID


def test_arm01_archive_is_written_before_artifact_mechanism_decision(tmp_path: Path, monkeypatch):
    """Permanent ARM-02 regression guard (D-03): a refused downgrade must never reach the
    archive write -- the guard sits BEFORE _encrypt_env_7z, so secrets-ro.7z is never
    written at all on refusal, never a password-encrypted bundle stranded beside an
    untouched group artifact (the split-pair failure class this repo's own
    _resolve_secrets_dir sharp edge documents). This is the inversion of the
    pre-fix side-effect-order proof this test originally captured.
    """
    plaintext, out = _prepare(tmp_path, monkeypatch)
    _seed_group_artifact(tmp_path)

    result = _encrypt_secrets(
        plaintext,
        out,
        password_mode=True,
        force=False,
        ro_password=True,
    )

    assert result == 1
    assert not out.exists()


def test_arm01_absent_artifact_is_first_encrypt_not_a_downgrade(tmp_path: Path, monkeypatch):
    """ARM-01 boundary: no artifact seeded at all is the legitimate first-encrypt path --
    it is not a downgrade, and it must behave IDENTICALLY before and after 12-02's guard.
    12-02 must not change this test.
    """
    plaintext, out = _prepare(tmp_path, monkeypatch)

    result = _encrypt_secrets(
        plaintext,
        out,
        password_mode=True,
        force=False,
        ro_password=True,
    )

    assert result == 0
    artifact_path = tmp_path / RO_KEY_ARTIFACT
    assert artifact_path.exists()
    artifact_data = json.loads(artifact_path.read_text(encoding="utf-8"))
    assert artifact_data["mechanism"] == "password"


def test_arm01_password_over_password_is_not_a_downgrade(tmp_path: Path, monkeypatch):
    """ARM-01 boundary: equal existing and target mechanism (password over password) is
    not a downgrade -- no guard may fire here. 12-02 must not change this test.
    """
    plaintext, out = _prepare(tmp_path, monkeypatch)
    artifact_path = tmp_path / RO_KEY_ARTIFACT
    artifact_path.write_text(
        json.dumps({"version": 2, "mechanism": "password"}, indent=2),
        encoding="utf-8",
    )

    result = _encrypt_secrets(
        plaintext,
        out,
        password_mode=True,
        force=False,
        ro_password=True,
    )

    assert result == 0
    artifact_data = json.loads(artifact_path.read_text(encoding="utf-8"))
    assert artifact_data["mechanism"] == "password"


def test_arm01_unparseable_artifact_is_a_distinct_input_state(tmp_path: Path, monkeypatch):
    """Permanent ARM-02 regression guard (D-03): an unreadable artifact must be refused
    fail-closed, not silently overwritten like an absent one, because it cannot be
    PROVEN not to have been group/Key-Vault-armed. This is the inversion of
    the pre-fix behavior this test originally proved (today == absent's silent
    overwrite); the raw bytes must survive the refusal unchanged.
    """
    plaintext, out = _prepare(tmp_path, monkeypatch)
    artifact_path = tmp_path / RO_KEY_ARTIFACT
    raw_bytes = b"{not valid json::"
    artifact_path.write_bytes(raw_bytes)

    result = _encrypt_secrets(
        plaintext,
        out,
        password_mode=True,
        force=False,
        ro_password=True,
    )

    assert result == 1
    assert artifact_path.read_bytes() == raw_bytes


def test_arm02_flag_permits_downgrade_and_emits_warning(tmp_path: Path, monkeypatch, capsys):
    """ARM-02/D-03: --allow-password-downgrade is the single flagged, deliberate override
    that permits a group-armed artifact to be replaced with the password mechanism -- and
    it must WARN (not throw) when it actually does so, naming the mechanism replaced.
    """
    plaintext, out = _prepare(tmp_path, monkeypatch)
    artifact_path = _seed_group_artifact(tmp_path)

    result = _encrypt_secrets(
        plaintext,
        out,
        password_mode=True,
        force=False,
        ro_password=True,
        allow_password_downgrade=True,
    )

    assert result == 0
    artifact_data = json.loads(artifact_path.read_text(encoding="utf-8"))
    assert artifact_data["mechanism"] == "password"
    captured = capsys.readouterr()
    combined = captured.out + captured.err
    assert "WARNING" in combined
    assert "group" in combined


def test_arm02_keyvault_mechanism_is_also_preserved(tmp_path: Path, monkeypatch):
    """ARM-02 documented superset: a keyvault-mechanism artifact is preserved by the same
    guard as group -- the guard fires on any non-"password" mechanism, not just "group".
    """
    plaintext, out = _prepare(tmp_path, monkeypatch)
    artifact_path = _seed_artifact(tmp_path, "keyvault")

    result = _encrypt_secrets(
        plaintext,
        out,
        password_mode=True,
        force=False,
        ro_password=True,
    )

    assert result == 1
    artifact_data = json.loads(artifact_path.read_text(encoding="utf-8"))
    assert artifact_data["mechanism"] == "keyvault"


def test_arm02_flag_is_inert_when_no_artifact_exists(tmp_path: Path, monkeypatch, capsys):
    """ARM-02 edge case: passing --allow-password-downgrade when no downgrade occurs (no
    artifact present at all, the legitimate first-encrypt path) is an inert no-op -- it
    neither errors nor warns.
    """
    plaintext, out = _prepare(tmp_path, monkeypatch)

    result = _encrypt_secrets(
        plaintext,
        out,
        password_mode=True,
        force=False,
        ro_password=True,
        allow_password_downgrade=True,
    )

    assert result == 0
    artifact_path = tmp_path / RO_KEY_ARTIFACT
    artifact_data = json.loads(artifact_path.read_text(encoding="utf-8"))
    assert artifact_data["mechanism"] == "password"
    captured = capsys.readouterr()
    combined = captured.out + captured.err
    assert "WARNING" not in combined


def test_arm02_refusal_leaves_prior_archive_bytes_untouched(tmp_path: Path, monkeypatch):
    """ARM-02/D-03: proves the guard sits AFTER the -f/--force existing-output check and
    BEFORE the archive write -- a group-armed artifact plus force=True still refuses, and
    the pre-existing secrets-ro.7z bytes on disk are byte-identical afterwards.
    """
    import hashlib

    plaintext, out = _prepare(tmp_path, monkeypatch)
    _seed_group_artifact(tmp_path)
    sentinel_bytes = b"pre-existing archive bytes, not touched by a refused downgrade"
    out.write_bytes(sentinel_bytes)
    before_sha256 = hashlib.sha256(sentinel_bytes).hexdigest()

    result = _encrypt_secrets(
        plaintext,
        out,
        password_mode=True,
        force=True,
        ro_password=True,
    )

    assert result == 1
    after_sha256 = hashlib.sha256(out.read_bytes()).hexdigest()
    assert after_sha256 == before_sha256


def test_arm02_environment_cannot_enable_the_override(tmp_path: Path, monkeypatch):
    """ARM-02/D-03 (T-12-06): the override is reachable ONLY via the explicit CLI flag --
    no environment variable spelling of it can enable the downgrade. No production code
    exists to make this pass; it passes because no such env-var lookup exists.
    """
    plaintext, out = _prepare(tmp_path, monkeypatch)
    artifact_path = _seed_group_artifact(tmp_path)
    monkeypatch.setenv("ALLOW_PASSWORD_DOWNGRADE", "1")

    result = _encrypt_secrets(
        plaintext,
        out,
        password_mode=True,
        force=False,
        ro_password=True,
    )

    assert result == 1
    artifact_data = json.loads(artifact_path.read_text(encoding="utf-8"))
    assert artifact_data["mechanism"] == "group"
