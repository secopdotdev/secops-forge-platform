"""Tests for the v2 (Entra-group-bound, Teams-private-channel SharePoint) RW arming CLI.

Covers:
  - _write_rw_artifact_atomic() writes the group-mechanism schema, no key material
  - The written artifact's shape matches shared.secrets._resolve_rw_group_fields()'s
    contract exactly
  - Re-arming backs up the prior artifact
  - Bundle encrypt/decrypt round-trips using the canonical shared._derive_v2_password
  - --dry-run performs zero disk writes and zero Graph calls (upload AND driveId
    resolution)
  - _resolve_drive_id()'s 404 branch names the Files-tab lazy-provisioning
    precondition; its 200 branch returns parentReference.driveId
  - _upload_group_content_key() succeeds/fails against a driveId-addressed PUT
  - The arm-then-unlock round trip: the CLI's SUBMIT path feeds
    shared.secrets.unlock_rw_group_bound() a real artifact + bundle pair and the
    source env's keys land in os.environ with their exact values
  - The post-SUBMIT write/read directory co-location check refuses to finish
    silently when the two resolvers disagree

All tests are hermetic — no network, no Graph, no MSAL, no py7zr mocking (the 7z
encrypt/decrypt round trips for real; only the Graph HTTP boundary is mocked).
"""
from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from shared import secrets as S
from shared.config import AppConfig


def _load_arm_rw_group_module():
    """Load utilities/arm-rw-bundle-group.py via importlib (hyphenated names can't be imported)."""
    import importlib.util
    arm_path = Path(__file__).resolve().parent.parent / "utilities" / "arm-rw-bundle-group.py"
    spec = importlib.util.spec_from_file_location("arm_rw_bundle_group", arm_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _base_args(**overrides) -> argparse.Namespace:
    defaults = dict(
        tenant_id="tid-default",
        team_id="team-default",
        channel_id="chan-default",
        drive_item_path="SecOpsRW/content_key.b64",
        client_id="client-default",
        source_env=None,
        dry_run=False,
        device_code=False,
    )
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


# ---------------------------------------------------------------------------
# _write_rw_artifact_atomic()
# ---------------------------------------------------------------------------

def test_group_artifact_shape_matches_resolver(tmp_path: Path) -> None:
    arm = _load_arm_rw_group_module()

    arm._write_rw_artifact_atomic(
        tmp_path,
        tenant_id="tid-shape",
        drive_id="drive-shape",
        drive_item_path="SecOpsRW/content_key.b64",
        client_id="client-shape",
    )
    data = json.loads((tmp_path / S.RW_KEY_ARTIFACT).read_text())
    assert data["version"] == 2
    assert data["mechanism"] == "group"
    assert "keyvault_uri" not in data
    assert "group_id" not in data, "RW artifact uses drive_id, not RO's group_id"
    assert S._resolve_rw_group_fields(data) == (
        "tid-shape", "drive-shape", "SecOpsRW/content_key.b64", "client-shape",
    )


def test_group_artifact_backs_up_prior(tmp_path: Path) -> None:
    arm = _load_arm_rw_group_module()

    arm._write_rw_artifact_atomic(tmp_path, "tid1", "drive1", "path1", "cid1")
    first = json.loads((tmp_path / S.RW_KEY_ARTIFACT).read_text())
    assert first["drive_id"] == "drive1"

    arm._write_rw_artifact_atomic(tmp_path, "tid2", "drive2", "path2", "cid2")
    second = json.loads((tmp_path / S.RW_KEY_ARTIFACT).read_text())
    assert second["drive_id"] == "drive2"

    bak_files = list(tmp_path.glob("*.bak.*"))
    assert len(bak_files) == 1, f"Expected 1 backup, found: {bak_files}"
    bak_data = json.loads(bak_files[0].read_text())
    assert bak_data["drive_id"] == "drive1"


# ---------------------------------------------------------------------------
# Bundle encrypt/decrypt round-trip (shares the canonical KDF with the RO CLIs)
# ---------------------------------------------------------------------------

def test_bundle_encrypt_decrypt_roundtrip(tmp_path: Path) -> None:
    arm = _load_arm_rw_group_module()

    content_key = b"\xDE\xAD" * 16
    password = arm._derive_v2_password(content_key)
    assert password == S._derive_v2_password(content_key), (
        "must reuse the canonical shared._derive_v2_password, not a reimplementation"
    )

    source = tmp_path / "rw.env"
    source.write_text("MY_RW_SECRET=hunter2\nFOO=bar\n", encoding="utf-8")
    bundle = tmp_path / "test.7z"
    arm._encrypt_bundle(source, password, bundle)

    decrypted = S.decrypt_7z_bytes(bundle.read_bytes(), password, label="test.7z")
    assert "MY_RW_SECRET=hunter2" in decrypted
    assert "FOO=bar" in decrypted


# ---------------------------------------------------------------------------
# --dry-run contract
# ---------------------------------------------------------------------------

async def test_dry_run_does_not_write_to_disk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """--dry-run must not create secrets-rw.7z or config.secrets-rw.local.json."""
    source = tmp_path / "rw.env"
    source.write_text("DRY_KEY=val\n", encoding="utf-8")

    monkeypatch.setenv("SECOPS_FORGE_SECRETS_DIR", str(tmp_path))
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    arm = _load_arm_rw_group_module()

    args = _base_args(source_env=str(source), dry_run=True, client_id=None)
    rc = await arm._run(args)
    assert rc == 0
    assert not (tmp_path / S.RW_BUNDLE).exists(), "Dry-run must not write secrets-rw.7z"
    assert not (tmp_path / S.RW_KEY_ARTIFACT).exists(), "Dry-run must not write artifact"
    # No stray temp files left behind either.
    assert list(tmp_path.glob("*.7z")) == []


async def test_run_falls_back_to_env_when_team_and_channel_id_omitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """RW_GROUP_TEAM_ID/RW_GROUP_CHANNEL_ID env vars supply team_id/channel_id when the
    --team-id/--channel-id flags are omitted (argparse default=None)."""
    source = tmp_path / "rw.env"
    source.write_text("DRY_KEY=val\n", encoding="utf-8")

    monkeypatch.setenv("SECOPS_FORGE_SECRETS_DIR", str(tmp_path))
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    monkeypatch.setenv("RW_GROUP_TEAM_ID", "env-team-id")
    monkeypatch.setenv("RW_GROUP_CHANNEL_ID", "env-channel-id")
    arm = _load_arm_rw_group_module()

    args = _base_args(source_env=str(source), dry_run=True, client_id=None, team_id=None, channel_id=None)
    rc = await arm._run(args)
    assert rc == 0
    out = capsys.readouterr().out
    assert "env-team-id" in out
    assert "env-channel-id" in out


async def test_run_errors_when_team_id_missing_and_no_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "rw.env"
    source.write_text("DRY_KEY=val\n", encoding="utf-8")

    monkeypatch.setenv("SECOPS_FORGE_SECRETS_DIR", str(tmp_path))
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    monkeypatch.delenv("RW_GROUP_TEAM_ID", raising=False)
    monkeypatch.delenv("RW_GROUP_CHANNEL_ID", raising=False)
    arm = _load_arm_rw_group_module()

    args = _base_args(source_env=str(source), dry_run=True, client_id=None, team_id=None, channel_id="chan-x")
    rc = await arm._run(args)
    assert rc == 1
    err = capsys.readouterr().err
    assert "RW_GROUP_TEAM_ID" in err


async def test_run_errors_when_channel_id_missing_and_no_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "rw.env"
    source.write_text("DRY_KEY=val\n", encoding="utf-8")

    monkeypatch.setenv("SECOPS_FORGE_SECRETS_DIR", str(tmp_path))
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    monkeypatch.delenv("RW_GROUP_TEAM_ID", raising=False)
    monkeypatch.delenv("RW_GROUP_CHANNEL_ID", raising=False)
    arm = _load_arm_rw_group_module()

    args = _base_args(source_env=str(source), dry_run=True, client_id=None, team_id="team-x", channel_id=None)
    rc = await arm._run(args)
    assert rc == 1
    err = capsys.readouterr().err
    assert "RW_GROUP_CHANNEL_ID" in err


async def test_dry_run_never_uploads_to_graph(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--dry-run must never resolve driveId or call the Graph upload helper."""
    source = tmp_path / "rw.env"
    source.write_text("DRY_KEY=val\n", encoding="utf-8")

    monkeypatch.setenv("SECOPS_FORGE_SECRETS_DIR", str(tmp_path))
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client-id")
    arm = _load_arm_rw_group_module()

    upload_mock = AsyncMock()
    resolve_mock = AsyncMock()
    monkeypatch.setattr(arm, "_upload_group_content_key", upload_mock)
    monkeypatch.setattr(arm, "_resolve_drive_id", resolve_mock)

    args = _base_args(source_env=str(source), dry_run=True, client_id=None)
    rc = await arm._run(args)
    assert rc == 0
    upload_mock.assert_not_called()
    resolve_mock.assert_not_called()


# ---------------------------------------------------------------------------
# _resolve_drive_id() — mocked HTTP client
# ---------------------------------------------------------------------------

async def test_resolve_drive_id_404_names_files_tab_precondition(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    arm = _load_arm_rw_group_module()

    resp = MagicMock()
    resp.status_code = 404
    resp.text = "Not Found"

    mock_gc = AsyncMock()
    mock_gc.get = AsyncMock(return_value=resp)
    mock_gc.__aenter__ = AsyncMock(return_value=mock_gc)
    mock_gc.__aexit__ = AsyncMock(return_value=False)

    with pytest.raises(RuntimeError, match="Files tab"):
        await arm._resolve_drive_id(
            client=mock_gc, team_id="team-1", channel_id="chan-1",
        )


async def test_resolve_drive_id_success_returns_parent_reference_drive_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    arm = _load_arm_rw_group_module()

    resp = MagicMock()
    resp.status_code = 200
    resp.json.return_value = {"parentReference": {"driveId": "the-resolved-drive-id"}}

    mock_gc = AsyncMock()
    mock_gc.get = AsyncMock(return_value=resp)
    mock_gc.__aenter__ = AsyncMock(return_value=mock_gc)
    mock_gc.__aexit__ = AsyncMock(return_value=False)

    drive_id = await arm._resolve_drive_id(
        client=mock_gc, team_id="team-1", channel_id="chan-1",
    )
    assert drive_id == "the-resolved-drive-id"
    call_args = mock_gc.get.call_args
    assert "teams/team-1/channels/chan-1/filesFolder" in call_args.args[0]


# ---------------------------------------------------------------------------
# _upload_group_content_key() — mocked HTTP client
# ---------------------------------------------------------------------------

async def test_upload_group_content_key_success(monkeypatch: pytest.MonkeyPatch) -> None:
    arm = _load_arm_rw_group_module()

    resp = MagicMock()
    resp.status_code = 200
    resp.text = ""

    mock_gc = AsyncMock()
    mock_gc.put = AsyncMock(return_value=resp)
    mock_gc.__aenter__ = AsyncMock(return_value=mock_gc)
    mock_gc.__aexit__ = AsyncMock(return_value=False)

    await arm._upload_group_content_key(
        client=mock_gc,
        drive_id="drive-xyz",
        drive_item_path="SecOpsRW/content_key.b64",
        content_key=b"\x00" * 32,
    )
    assert mock_gc.put.called
    call_args = mock_gc.put.call_args
    assert call_args.args[0] == "/drives/drive-xyz/root:/SecOpsRW/content_key.b64:/content"
    assert call_args.kwargs["headers"]["Content-Type"] == "text/plain"
    # Uploaded content is the base64 of the raw content_key — never raw key bytes.
    assert call_args.kwargs["content"] == base64.b64encode(b"\x00" * 32)


async def test_upload_group_content_key_failure_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    arm = _load_arm_rw_group_module()

    resp = MagicMock()
    resp.status_code = 403
    resp.text = "Forbidden"

    mock_gc = AsyncMock()
    mock_gc.put = AsyncMock(return_value=resp)
    mock_gc.__aenter__ = AsyncMock(return_value=mock_gc)
    mock_gc.__aexit__ = AsyncMock(return_value=False)

    with pytest.raises(RuntimeError, match="403"):
        await arm._upload_group_content_key(
            client=mock_gc,
            drive_id="drive-xyz",
            drive_item_path="SecOpsRW/content_key.b64",
            content_key=b"\x01" * 32,
        )


# ---------------------------------------------------------------------------
# Full SUBMIT flow — no key material lands in the artifact
# ---------------------------------------------------------------------------

async def test_group_artifact_has_no_key_material(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Runs a full (non-dry-run) SUBMIT with every Graph/auth call mocked, then
    proves the written artifact contains none of content_key/password/passphrase/
    secret and no base64 blob of the actually-generated content_key."""
    arm = _load_arm_rw_group_module()
    write_dir = tmp_path / "write"
    write_dir.mkdir()

    monkeypatch.setattr(arm, "_resolve_secrets_write_dir", lambda: write_dir)
    monkeypatch.setattr(arm, "_resolve_secrets_dir", lambda: write_dir)  # co-location OK
    monkeypatch.setattr(arm, "_confirm_with_timeout", lambda *a, **k: True)
    monkeypatch.setattr(arm, "_acquire_graph_token", lambda *a, **k: {"access_token": "tok"})
    monkeypatch.setattr(arm, "verify_token_tid", lambda *a, **k: None)

    fixed_key = b"\xAB" * 32
    monkeypatch.setattr("secrets.token_bytes", lambda n: fixed_key)

    async def fake_resolve_drive_id(client, team_id, channel_id):
        return "drive-id-xyz"
    monkeypatch.setattr(arm, "_resolve_drive_id", fake_resolve_drive_id)

    upload_mock = AsyncMock()
    monkeypatch.setattr(arm, "_upload_group_content_key", upload_mock)

    source = tmp_path / "rw.env"
    source.write_text("RW_TEST_KEY=value1\n", encoding="utf-8")

    args = _base_args(source_env=str(source))
    rc = await arm._run(args)
    assert rc == 0

    artifact_text = (write_dir / S.RW_KEY_ARTIFACT).read_text()
    data = json.loads(artifact_text)
    for key in ("content_key", "password", "passphrase", "secret"):
        assert key not in data, f"RW group artifact must not contain {key!r}"
    encoded_key = base64.b64encode(fixed_key).decode()
    assert encoded_key not in artifact_text, "generated content_key must never reach the artifact"


# ---------------------------------------------------------------------------
# The load-bearing closure test: producer + consumer agree end-to-end.
# ---------------------------------------------------------------------------

async def test_arm_then_unlock_round_trip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Arms a real artifact + bundle pair (Graph mocked at the boundary), then
    consumes them through the real shared.secrets.unlock_rw_group_bound() with a
    mocked Graph GET returning the SAME uploaded base64 body. Proves the producer
    and consumer agree on the KDF, the base64 encoding, the artifact field names,
    and the write/read directory co-location rule."""
    arm = _load_arm_rw_group_module()

    monkeypatch.setenv("SECOPS_FORGE_SECRETS_DIR", str(tmp_path))
    monkeypatch.setattr(arm, "_confirm_with_timeout", lambda *a, **k: True)
    monkeypatch.setattr(arm, "_acquire_graph_token", lambda *a, **k: {"access_token": "arm-tok"})
    monkeypatch.setattr(arm, "verify_token_tid", lambda *a, **k: None)

    async def fake_resolve_drive_id(client, team_id, channel_id):
        return "drive-round-trip"
    monkeypatch.setattr(arm, "_resolve_drive_id", fake_resolve_drive_id)

    captured: dict[str, bytes] = {}

    async def fake_upload(client, drive_id, drive_item_path, content_key):
        captured["content_key"] = content_key
    monkeypatch.setattr(arm, "_upload_group_content_key", fake_upload)

    source = tmp_path / "rw.env"
    source.write_text(
        "RW_ROUNDTRIP_KEY=roundtrip-value\nRW_ROUNDTRIP_KEY2=second-value\n", encoding="utf-8"
    )

    args = _base_args(
        tenant_id="tid-roundtrip",
        team_id="team-roundtrip",
        channel_id="chan-roundtrip",
        client_id="client-roundtrip",
        source_env=str(source),
    )
    rc = await arm._run(args)
    assert rc == 0
    assert "content_key" in captured, "arm SUBMIT must have uploaded a content_key"

    data = json.loads((tmp_path / S.RW_KEY_ARTIFACT).read_text())
    assert S._resolve_rw_group_fields(data) == (
        "tid-roundtrip", "drive-round-trip", "SecOpsRW/content_key.b64", "client-roundtrip",
    )
    assert (tmp_path / S.RW_BUNDLE).exists()

    # ---- Consume the freshly-armed pair via the real unlock path ----
    mock_app = MagicMock()
    mock_app.get_accounts.return_value = [MagicMock()]
    mock_app.acquire_token_silent.return_value = {"access_token": "unlock-tok"}

    class _FakeGraphResp:
        status_code = 200
        text = ""
        content = base64.b64encode(captured["content_key"])

    class _FakeUnlockClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc_info):
            return False

        async def get(self, url, headers=None, follow_redirects=False):
            return _FakeGraphResp()

    def fake_make_client(cfg, timeout=None):
        return _FakeUnlockClient()

    for key in ("RW_ROUNDTRIP_KEY", "RW_ROUNDTRIP_KEY2"):  # gitleaks:allow (env key names)
        monkeypatch.delenv(key, raising=False)
    S._RW_LOADED = False
    S._RW_INJECTED_KEYS = []

    with patch("shared.auth.get_public_app", return_value=mock_app), \
         patch("shared.http.make_client", fake_make_client):
        names = await S.unlock_rw_group_bound(tmp_path, AppConfig())

    assert os.environ.get("RW_ROUNDTRIP_KEY") == "roundtrip-value"
    assert os.environ.get("RW_ROUNDTRIP_KEY2") == "second-value"
    assert set(names) == {"RW_ROUNDTRIP_KEY", "RW_ROUNDTRIP_KEY2"}  # gitleaks:allow (env key names)

    S.lock_rw()
    assert "RW_ROUNDTRIP_KEY" not in os.environ
    assert "RW_ROUNDTRIP_KEY2" not in os.environ
    assert S.rw_injected_keys() == []


# ---------------------------------------------------------------------------
# Write/read directory co-location refusal (the correctness trap this plan
# calls out explicitly — a higher-precedence secrets-rw.7z elsewhere would
# silently shadow this arming).
# ---------------------------------------------------------------------------

async def test_split_pair_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    arm = _load_arm_rw_group_module()
    write_dir = tmp_path / "write"
    write_dir.mkdir()
    other_dir = tmp_path / "other"
    other_dir.mkdir()

    monkeypatch.setattr(arm, "_resolve_secrets_write_dir", lambda: write_dir)
    monkeypatch.setattr(arm, "_resolve_secrets_dir", lambda: other_dir)
    monkeypatch.setattr(arm, "_confirm_with_timeout", lambda *a, **k: True)
    monkeypatch.setattr(arm, "_acquire_graph_token", lambda *a, **k: {"access_token": "tok"})
    monkeypatch.setattr(arm, "verify_token_tid", lambda *a, **k: None)

    async def fake_resolve_drive_id(client, team_id, channel_id):
        return "drive-split"
    monkeypatch.setattr(arm, "_resolve_drive_id", fake_resolve_drive_id)

    upload_mock = AsyncMock()
    monkeypatch.setattr(arm, "_upload_group_content_key", upload_mock)

    source = tmp_path / "rw.env"
    source.write_text("RW_SPLIT_KEY=v\n", encoding="utf-8")

    args = _base_args(source_env=str(source))
    rc = await arm._run(args)
    assert rc != 0

    err = capsys.readouterr().err
    assert str(write_dir) in err
    assert str(other_dir) in err
    # The bundle/artifact WERE written to write_dir (SUBMIT ran) -- the refusal
    # is a post-write safety check, not a pre-write validation.
    assert (write_dir / S.RW_BUNDLE).exists()
    assert (write_dir / S.RW_KEY_ARTIFACT).exists()
