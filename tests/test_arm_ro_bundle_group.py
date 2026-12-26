"""Tests for the v2 (Entra-group-bound, SharePoint) RO arming CLI.

Covers:
  - _write_artifact_atomic() writes the group-mechanism schema, no key material
  - Re-arming backs up the prior artifact
  - Bundle encrypt/decrypt round-trips using the canonical shared._derive_v2_password
  - --dry-run prints the artifact it would write (never content_key... wait, it DOES
    print content_key on stdout per the STAGE-preview contract) without uploading or
    writing to disk
  - The Graph upload helper is never invoked in --dry-run mode

All tests are hermetic — no network, no Graph, no MSAL.
"""
from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from shared import secrets as S


def _load_arm_group_module():
    """Load utilities/arm-ro-bundle-group.py via importlib (hyphenated names can't be imported)."""
    import importlib.util
    arm_path = Path(__file__).resolve().parent.parent / "utilities" / "arm-ro-bundle-group.py"
    spec = importlib.util.spec_from_file_location("arm_ro_bundle_group", arm_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


# ---------------------------------------------------------------------------
# _write_artifact_atomic()
# ---------------------------------------------------------------------------

def test_group_artifact_has_no_key_material(tmp_path: Path) -> None:
    arm = _load_arm_group_module()

    arm._write_artifact_atomic(
        tmp_path,
        tenant_id="aaaa-1111",
        group_id="grp-2222",
        drive_item_path="SecOpsRO/content_key.b64",
        client_id="client-3333",
    )
    data = json.loads((tmp_path / S.RO_KEY_ARTIFACT).read_text())
    assert data["version"] == 2
    assert data["mechanism"] == "group"
    assert data["group_id"] == "grp-2222"
    assert data["tenant_id"] == "aaaa-1111"
    assert data["drive_item_path"] == "SecOpsRO/content_key.b64"
    assert data["client_id"] == "client-3333"
    assert "keyvault_uri" not in data, "group artifact must never carry keyvault_uri"
    for key in ("content_key", "password", "key", "secret_value"):
        assert key not in data, f"group artifact must not contain {key!r}"


def test_group_artifact_is_accepted_by_is_primed(tmp_path: Path) -> None:
    """The written artifact round-trips through shared.secrets.is_primed()."""
    arm = _load_arm_group_module()
    arm._write_artifact_atomic(tmp_path, "tid", "gid", "path/key.b64", "cid")
    assert S.is_primed(tmp_path) is True


def test_group_artifact_backs_up_prior(tmp_path: Path) -> None:
    arm = _load_arm_group_module()

    arm._write_artifact_atomic(tmp_path, "tid1", "gid1", "path1", "cid1")
    first = json.loads((tmp_path / S.RO_KEY_ARTIFACT).read_text())
    assert first["group_id"] == "gid1"

    arm._write_artifact_atomic(tmp_path, "tid2", "gid2", "path2", "cid2")
    second = json.loads((tmp_path / S.RO_KEY_ARTIFACT).read_text())
    assert second["group_id"] == "gid2"

    bak_files = list(tmp_path.glob("*.bak.*"))
    assert len(bak_files) == 1, f"Expected 1 backup, found: {bak_files}"
    bak_data = json.loads(bak_files[0].read_text())
    assert bak_data["group_id"] == "gid1"


# ---------------------------------------------------------------------------
# Bundle encrypt/decrypt round-trip (shares the canonical KDF with the Key Vault CLI)
# ---------------------------------------------------------------------------

def test_bundle_encrypt_decrypt_roundtrip(tmp_path: Path) -> None:
    arm = _load_arm_group_module()

    content_key = b"\xDE\xAD" * 16
    password = arm._derive_v2_password(content_key)
    assert password == S._derive_v2_password(content_key), (
        "must reuse the canonical shared._derive_v2_password, not a reimplementation"
    )

    source = tmp_path / "ro.env"
    source.write_text("MY_SECRET=hunter2\nFOO=bar\n", encoding="utf-8")
    bundle = tmp_path / "test.7z"
    arm._encrypt_bundle(source, password, bundle)

    decrypted = S.decrypt_7z_bytes(bundle.read_bytes(), password, label="test.7z")
    assert "MY_SECRET=hunter2" in decrypted
    assert "FOO=bar" in decrypted


# ---------------------------------------------------------------------------
# --dry-run contract
# ---------------------------------------------------------------------------

def test_dry_run_does_not_write_to_disk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """--dry-run must not create secrets-ro.7z or config.secrets-ro.local.json."""
    source = tmp_path / "ro.env"
    source.write_text("DRY_KEY=val\n", encoding="utf-8")

    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    arm = _load_arm_group_module()
    monkeypatch.setattr(arm, "_REPO_ROOT", tmp_path)

    args = arm.argparse.Namespace(
        tenant_id="test-tenant",
        group_id="test-group",
        drive_item_path="SecOpsRO/content_key.b64",
        source_env=str(source),
        dry_run=True,
        device_code=False,
    )

    rc = asyncio.run(arm._run(args))
    assert rc == 0
    assert not (tmp_path / S.RO_BUNDLE).exists(), "Dry-run must not write secrets-ro.7z"
    assert not (tmp_path / S.RO_KEY_ARTIFACT).exists(), "Dry-run must not write artifact"


def test_dry_run_prints_artifact_without_content_key_field(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """--dry-run prints the artifact shape (tenant/group/path) — the JSON artifact
    block itself must never carry a content_key/password field (they are printed
    separately, clearly labeled, under the DRY-RUN VALUES banner)."""
    source = tmp_path / "ro.env"
    source.write_text("DRY_KEY=val\n", encoding="utf-8")

    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    arm = _load_arm_group_module()
    monkeypatch.setattr(arm, "_REPO_ROOT", tmp_path)

    args = arm.argparse.Namespace(
        tenant_id="tid-xyz",
        group_id="gid-xyz",
        drive_item_path="SecOpsRO/content_key.b64",
        source_env=str(source),
        dry_run=True,
        device_code=False,
    )
    rc = asyncio.run(arm._run(args))
    assert rc == 0

    out = capsys.readouterr().out
    assert '"mechanism": "group"' in out
    assert '"group_id": "gid-xyz"' in out
    assert '"tenant_id": "tid-xyz"' in out
    # Isolate the JSON artifact block printed after the "DRY-RUN artifact" marker —
    # it must not itself carry a content_key/password key.
    artifact_block = out.split("DRY-RUN artifact")[1].split("DRY-RUN: no Graph upload")[0]
    artifact_json = json.loads(artifact_block[artifact_block.index("{"):artifact_block.rindex("}") + 1])
    assert "content_key" not in artifact_json
    assert "password" not in artifact_json


def test_dry_run_never_uploads_to_graph(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--dry-run must never call the Graph upload helper."""
    source = tmp_path / "ro.env"
    source.write_text("DRY_KEY=val\n", encoding="utf-8")

    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    arm = _load_arm_group_module()
    monkeypatch.setattr(arm, "_REPO_ROOT", tmp_path)

    upload_mock = AsyncMock()
    monkeypatch.setattr(arm, "_upload_group_content_key", upload_mock)

    args = arm.argparse.Namespace(
        tenant_id="tid",
        group_id="gid",
        drive_item_path="SecOpsRO/content_key.b64",
        source_env=str(source),
        dry_run=True,
        device_code=False,
    )
    rc = asyncio.run(arm._run(args))
    assert rc == 0
    upload_mock.assert_not_called()


# ---------------------------------------------------------------------------
# Graph upload helper — mocked HTTP client
# ---------------------------------------------------------------------------

def test_upload_group_content_key_success(monkeypatch: pytest.MonkeyPatch) -> None:
    arm = _load_arm_group_module()

    resp = MagicMock()
    resp.status_code = 200
    resp.text = ""

    # Mock the GraphClient to have a put method that works
    mock_gc = AsyncMock()
    mock_gc.put = AsyncMock(return_value=resp)
    mock_gc.__aenter__ = AsyncMock(return_value=mock_gc)
    mock_gc.__aexit__ = AsyncMock(return_value=False)

    asyncio.run(
        arm._upload_group_content_key(
            client=mock_gc,
            group_id="gid",
            drive_item_path="SecOpsRO/content_key.b64",
            content_key=b"\x00" * 32,
        )
    )
    assert mock_gc.put.called
    call_args = mock_gc.put.call_args
    assert call_args.args[0] == "/groups/gid/drive/root:/SecOpsRO/content_key.b64:/content"
    assert call_args.kwargs["headers"]["Content-Type"] == "text/plain"
    # Uploaded content is the base64 of the raw content_key — never raw key bytes.
    assert call_args.kwargs["content"] == base64.b64encode(b"\x00" * 32)


def test_upload_group_content_key_failure_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    arm = _load_arm_group_module()

    resp = MagicMock()
    resp.status_code = 403
    resp.text = "Forbidden"

    mock_gc = AsyncMock()
    mock_gc.put = AsyncMock(return_value=resp)
    mock_gc.__aenter__ = AsyncMock(return_value=mock_gc)
    mock_gc.__aexit__ = AsyncMock(return_value=False)

    with pytest.raises(RuntimeError, match="403"):
        asyncio.run(
            arm._upload_group_content_key(
                client=mock_gc,
                group_id="gid",
                drive_item_path="SecOpsRO/content_key.b64",
                content_key=b"\x01" * 32,
            )
        )


# ---------------------------------------------------------------------------
# --provision-script-library (D-04) -- strictly additive SUBMIT-path step
# ---------------------------------------------------------------------------

def _run_full_submit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, provision: bool,
    fetch_side_effect=None, write_side_effect=None,
) -> tuple[object, list, list]:
    """Drive arm._run() through a fully-mocked SUBMIT path -- auth, tenant-tid
    verification, and every Graph call mocked. Returns (rc, fetch_calls, write_calls)."""
    source = tmp_path / "ro.env"
    source.write_text("DRY_KEY=val\n", encoding="utf-8")

    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    arm = _load_arm_group_module()
    monkeypatch.setattr(arm, "_REPO_ROOT", tmp_path)

    # Auth: skip real MSAL entirely -- token acquisition + tenant-tid verification
    # are both defense-in-depth layers orthogonal to what this test verifies
    # (the script-library provisioning wiring), not the arming identity flow.
    # _acquire_graph_token is a SYNC function (run via run_in_executor in a thread
    # pool) -- the fake must stay sync too, or run_in_executor returns an unawaited
    # coroutine object instead of the expected dict.
    def _fake_acquire_graph_token(tenant_id, client_id, cfg, device_code):
        return {"access_token": "tok"}

    monkeypatch.setattr(arm, "_acquire_graph_token", _fake_acquire_graph_token)
    monkeypatch.setattr(arm, "verify_token_tid", lambda result, tenant_id: None)
    monkeypatch.setattr(arm, "_upload_group_content_key", AsyncMock())
    monkeypatch.setattr(arm, "_confirm_with_timeout", lambda *a, **kw: True)

    fetch_calls: list = []
    write_calls: list = []

    async def _fake_fetch(cfg, *, group_id, folder, access_token):
        fetch_calls.append({"group_id": group_id, "folder": folder})
        if fetch_side_effect is not None:
            raise fetch_side_effect
        return {}

    async def _fake_write(cfg, *, group_id, folder, index_payload, access_token):
        write_calls.append({"group_id": group_id, "folder": folder, "index_payload": index_payload})
        if write_side_effect is not None:
            raise write_side_effect

    monkeypatch.setattr(arm, "fetch_mirrored_index", _fake_fetch)
    monkeypatch.setattr(arm, "write_mirrored_index", _fake_write)

    args = arm.argparse.Namespace(
        tenant_id="tid", group_id="gid", drive_item_path="SecOpsRO/content_key.b64",
        source_env=str(source), dry_run=False, device_code=False,
        provision_script_library=provision,
    )
    rc = asyncio.run(arm._run(args))
    return rc, fetch_calls, write_calls


def test_submit_without_flag_never_touches_script_library(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rc, fetch_calls, write_calls = _run_full_submit(tmp_path, monkeypatch, provision=False)
    assert rc == 0
    assert fetch_calls == []
    assert write_calls == []


def test_submit_with_flag_provisions_empty_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rc, fetch_calls, write_calls = _run_full_submit(tmp_path, monkeypatch, provision=True)
    assert rc == 0
    assert len(fetch_calls) == 1
    assert len(write_calls) == 1
    assert write_calls[0]["index_payload"] == {}


def test_submit_with_flag_second_run_leaves_existing_index_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A second run over an already-populated mirrored index is idempotent -- it
    fetches to check, finds content, and never calls write_mirrored_index."""
    source = tmp_path / "ro.env"
    source.write_text("DRY_KEY=val\n", encoding="utf-8")
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    arm = _load_arm_group_module()
    monkeypatch.setattr(arm, "_REPO_ROOT", tmp_path)

    def _fake_acquire_graph_token(tenant_id, client_id, cfg, device_code):
        return {"access_token": "tok"}

    monkeypatch.setattr(arm, "_acquire_graph_token", _fake_acquire_graph_token)
    monkeypatch.setattr(arm, "verify_token_tid", lambda result, tenant_id: None)
    monkeypatch.setattr(arm, "_upload_group_content_key", AsyncMock())
    monkeypatch.setattr(arm, "_confirm_with_timeout", lambda *a, **kw: True)

    write_calls: list = []

    async def _fake_fetch_populated(cfg, *, group_id, folder, access_token):
        return {"remediate": [{"version": 1, "file_name": "remediate-v1.ps1"}]}

    async def _fake_write(cfg, *, group_id, folder, index_payload, access_token):
        write_calls.append(index_payload)

    monkeypatch.setattr(arm, "fetch_mirrored_index", _fake_fetch_populated)
    monkeypatch.setattr(arm, "write_mirrored_index", _fake_write)

    args = arm.argparse.Namespace(
        tenant_id="tid", group_id="gid", drive_item_path="SecOpsRO/content_key.b64",
        source_env=str(source), dry_run=False, device_code=False,
        provision_script_library=True,
    )
    rc = asyncio.run(arm._run(args))
    assert rc == 0
    assert write_calls == []  # existing index left untouched


def test_provisioning_failure_yields_distinct_nonzero_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    rc, _, _ = _run_full_submit(
        tmp_path, monkeypatch, provision=True, fetch_side_effect=RuntimeError("boom"),
    )
    assert rc != 0
    assert rc != 1  # distinct from a generic failure code
    # The bundle + artifact were already written before provisioning ran --
    # arming itself was NOT unwound by the provisioning failure.
    assert (tmp_path / "secrets-ro.7z").exists()
    assert (tmp_path / "config.secrets-ro.local.json").exists()
