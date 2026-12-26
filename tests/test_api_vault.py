"""Tests for api.vault routes."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import keyring.errors
import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from httpx import AsyncClient, ASGITransport

import api.vault as vault
import shared.secrets as _secrets
from server import app
from tests.forge_client import forge_headers


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as c:
        yield c


def _isolate_ro_resolver(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Point api.vault's RO resolver (now _secrets._resolve_secrets_dir(require_ro_pair=True),
    not a bare _REPO_ROOT read) at tmp_path only.

    _resolve_secrets_dir()'s tier-3 fallback is shared.secrets._repo_root() -- a module-level
    function independent of api.vault._REPO_ROOT, so patching vault._REPO_ROOT alone (the
    pre-existing pattern in this file) no longer suffices once vault.py routes RO lookups
    through the layered resolver. Also isolate Path.home() so tier-2 (~/.secops-forge) can't
    leak a REAL per-user bundle from the machine running the tests into a test expecting an
    empty/controlled tmp_path (mirrors tests/test_resolve_secrets_dir.py's own isolation).
    """
    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(_secrets, "_repo_root", lambda: tmp_path)
    monkeypatch.delenv("SECOPS_FORGE_SECRETS_DIR", raising=False)
    monkeypatch.delenv("SECOPS_FORGE_HOME", raising=False)
    fake_home = tmp_path / "_no_such_home"
    monkeypatch.setattr(Path, "home", lambda: fake_home)


async def test_status_no_credentials(client):
    with patch("api.vault.keyring.get_password", return_value=None):
        r = await client.get("/api/vault/status")
    assert r.status_code == 200
    data = r.json()
    assert "ro" in data and "rw" in data
    assert data["ro"]["credentials_loaded"] == 0


async def test_status_password_reload_reports_in_process_keys_not_just_keyring(client):
    """fix-037 regression: a password-mechanism /reload unlocks RO purely in-process
    (_secrets.ro_injected_keys()), never touching the keyring sentinel. Before the fix,
    /api/vault/status's `_credential_keys()` read ONLY the keyring -- so a genuinely
    unlocked 19-key session still reported "2/2 credentials_loaded" (the stale keyring
    count). The fix unions in-process injected keys into `_credential_keys()` and counts
    a key as loaded when it's in EITHER source."""
    def fake_get(service, key):
        if key == "__keys__":
            return "KEY1,KEY2"  # only 2 keys ever persisted to the keyring
        return "somevalue"  # both keyring-known keys report loaded

    # Live-reproduced shape: 2 keyring-known keys + 17 additional in-process-only
    # keys the password-mechanism reload injected (19 total, matching the real
    # live-reproduction in fix-037 -- keyring had 2, in-process session had 19).
    injected_keys = ["KEY1", "KEY2"] + [f"RO_KEY_{i}" for i in range(17)]
    with patch("api.vault.keyring.get_password", side_effect=fake_get), \
         patch("api.vault._secrets.ro_injected_keys", return_value=injected_keys):
        r = await client.get("/api/vault/status")

    assert r.status_code == 200
    data = r.json()
    # OLD (buggy) behavior would have been total_keys=2, credentials_loaded=2.
    assert data["ro"]["total_keys"] == 19
    assert data["ro"]["credentials_loaded"] == 19


async def test_keys_password_reload_reports_in_process_keys_as_loaded(client):
    """Same fix-037 regression via GET /api/vault/keys: an in-process-injected key has
    no keyring value at all, so it must be reported loaded via ro_injected_keys(), not
    silently dropped or marked loaded:false."""
    def fake_get(service, key):
        if key == "__keys__":
            return ""  # nothing in the keyring sentinel at all
        return None  # no keyring value for any key

    injected_keys = ["FALCON_RO_CLIENT_ID", "AZURE_TENANT_ID"]
    with patch("api.vault.keyring.get_password", side_effect=fake_get), \
         patch("api.vault._secrets.ro_injected_keys", return_value=injected_keys):
        r = await client.get("/api/vault/keys")

    assert r.status_code == 200
    data = r.json()
    assert data["count"] == 2
    assert data["loaded"] == 2
    by_name = {k["name"]: k for k in data["keys"]}
    assert by_name["FALCON_RO_CLIENT_ID"]["loaded"] is True
    assert by_name["AZURE_TENANT_ID"]["loaded"] is True


async def test_credential_keys_with_injected_unions_without_duplicates(client):
    """_credential_keys_with_injected() must union keyring-known + in-process-injected
    names, keeping a key present in BOTH sources exactly once."""
    def fake_get(service, key):
        if key == "__keys__":
            return "KEY1,KEY2"
        return "somevalue"

    with patch("api.vault.keyring.get_password", side_effect=fake_get), \
         patch("api.vault._secrets.ro_injected_keys", return_value=["KEY2", "KEY3"]):
        keys = vault._credential_keys_with_injected()

    assert keys == ["KEY1", "KEY2", "KEY3"]  # KEY2 not duplicated


async def test_verify_ro_unaffected_by_credential_keys_with_injected_helper(client):
    """POST /api/vault/verify (tier=ro) must keep using the keyring-only
    _credential_keys(), NOT the new _credential_keys_with_injected() union -- its
    total/loaded/missing_count fields are deliberately keyring-only, with session
    state layered as separate additive fields (see test_verify_ro_layers_session_
    over_keyring_without_collapsing). This guards against a future refactor
    accidentally routing /verify through the union helper."""
    def fake_get(service, key):
        if key == "__keys__":
            return "KEY1,KEY2"
        return "somevalue"

    with patch("api.vault.keyring.get_password", side_effect=fake_get), \
         patch("api.vault._secrets.ro_injected_keys", return_value=["KEY1", "KEY2", "EXTRA_INJECTED_KEY"]), \
         patch("api.secrets.ro_is_unlocked", return_value=True):
        r = await client.post("/api/vault/verify", json={"tier": "ro"})

    assert r.status_code == 200
    data = r.json()
    assert data["total"] == 2  # keyring-only count, not inflated by EXTRA_INJECTED_KEY
    assert data["session_keys"] == 3  # session count reported separately/additively


async def test_verify_invalid_tier(client):
    r = await client.post("/api/vault/verify", json={"tier": "invalid"})
    assert r.status_code == 422


async def test_verify_ro_counts_credentials(client):
    def fake_get(service, key):
        if key == "__keys__":
            return "KEY1,KEY2,KEY3"
        return "somevalue" if key != "KEY2" else None
    with patch("api.vault.keyring.get_password", side_effect=fake_get):
        r = await client.post("/api/vault/verify", json={"tier": "ro"})
    assert r.status_code == 200
    data = r.json()
    assert data["total"] == 3
    assert data["loaded"] == 2
    assert data["missing_count"] == 1


async def test_verify_rw_session_reports_real_session_key_count(client):
    """ARCH-03/TD-9: verify {tier:rw} with an unlocked RW session returns the REAL
    in-memory session key count, never the stale keyring/AUTO_RW count."""
    with patch("api.secrets.rw_is_unlocked", return_value=True), \
         patch("api.vault._secrets.rw_injected_keys",
               return_value=["FALCON_RW_CLIENT_ID", "FALCON_RW_CLIENT_SECRET",
                              "DEFENDER_RW_CLIENT_ID", "DEFENDER_RW_CLIENT_SECRET",
                              "GRAPH_RW_CLIENT_ID", "GRAPH_RW_CLIENT_SECRET", "MAIL_CLIENT_ID"]), \
         patch("api.vault.keyring.get_password") as mock_kr:
        r = await client.post("/api/vault/verify", json={"tier": "rw"})
    assert r.status_code == 200
    data = r.json()
    assert data["session_unlocked"] is True
    assert data["session_keys"] == 7
    mock_kr.assert_not_called()  # RW query must NEVER read the DPAPI keyring (TD-9)


async def test_verify_rw_no_session_returns_unlocked_false_and_never_reads_keyring(client):
    """verify {tier:rw} with no active session reports unlocked:false / 0 session keys,
    and still must not fall back to a keyring read."""
    with patch("api.secrets.rw_is_unlocked", return_value=False), \
         patch("api.vault.keyring.get_password") as mock_kr:
        r = await client.post("/api/vault/verify", json={"tier": "rw"})
    assert r.status_code == 200
    data = r.json()
    assert data["session_unlocked"] is False
    assert data["session_keys"] == 0
    mock_kr.assert_not_called()


async def test_verify_ro_layers_session_over_keyring_without_collapsing(client):
    """verify {tier:ro} must layer session state (session_unlocked/session_keys) ON TOP
    of the existing keyring/AUTO_RW total/loaded/missing_count -- never replacing one
    data source with the other (Pitfall 1: AUTO_RW keys are legitimately keyring-backed
    even when no interactive RO session is active)."""
    def fake_get(service, key):
        if key == "__keys__":
            return "KEY1,KEY2,KEY3"
        return "somevalue" if key != "KEY2" else None
    with patch("api.vault.keyring.get_password", side_effect=fake_get), \
         patch("api.secrets.ro_is_unlocked", return_value=True), \
         patch("api.vault._secrets.ro_injected_keys", return_value=["SENTINEL_RO_CLIENT_ID"]):
        r = await client.post("/api/vault/verify", json={"tier": "ro"})
    assert r.status_code == 200
    data = r.json()
    # existing keyring/AUTO_RW fields untouched
    assert data["total"] == 3
    assert data["loaded"] == 2
    assert data["missing_count"] == 1
    # new session-layered fields, additive
    assert data["session_unlocked"] is True
    assert data["session_keys"] == 1


async def test_verify_ro_no_session_still_reports_keyring_counts(client):
    """verify {tier:ro} with NO active interactive session must still report the
    legitimately keyring-backed AUTO_RW count -- a fix must not zero it out (Pitfall 1
    regression: collapsing the keyring count whenever no session is active)."""
    def fake_get(service, key):
        if key == "__keys__":
            return "KEY1,KEY2"
        return "somevalue"
    with patch("api.vault.keyring.get_password", side_effect=fake_get), \
         patch("api.secrets.ro_is_unlocked", return_value=False):
        r = await client.post("/api/vault/verify", json={"tier": "ro"})
    assert r.status_code == 200
    data = r.json()
    assert data["total"] == 2
    assert data["loaded"] == 2
    assert data["session_unlocked"] is False
    assert data["session_keys"] == 0


async def test_verify_genuine_keyring_failure_returns_4xx_not_200_status_error(client):
    """A genuine backend failure (keyring backend error reading RO's credential
    inventory) must surface as a real 4xx, not HTTP 200 + a fake status:'error' body."""
    with patch("api.vault.keyring.get_password",
               side_effect=keyring.errors.KeyringError("backend unavailable")):
        r = await client.post("/api/vault/verify", json={"tier": "ro"})
    assert 400 <= r.status_code < 500
    assert "status" not in r.json() or r.json().get("status") != "ok"
    assert "detail" in r.json()


async def test_purge_requires_confirm(client):
    r = await client.post("/api/vault/purge", json={})
    assert r.status_code == 400


async def test_purge_deletes_keys(client):
    def fake_get(service, key):
        return "KEY1,KEY2" if key == "__keys__" else "val"
    with patch("api.vault.keyring.get_password", side_effect=fake_get), \
         patch("api.vault.keyring.delete_password") as mock_del:
        r = await client.post("/api/vault/purge", json={"confirm": "PURGE_CONFIRMED"})
    assert r.status_code == 200
    assert r.json()["credentials_purged"] == 2
    assert mock_del.call_count >= 2


async def test_keys_lists_names_and_loaded_status(client):
    """/keys returns key NAMES + a loaded flag (never values) for the live vault UI."""
    def fake_get(service, key):
        if key == "__keys__":
            return "FALCON_RO_CLIENT_ID,DEFENDER_RO_CLIENT_SECRET,AZURE_TENANT_ID,SENTINEL_WORKSPACE_ID,NETBOX_RO_API_KEY"
        return None if key == "DEFENDER_RO_CLIENT_SECRET" else "value"  # one not loaded
    with patch("api.vault.keyring.get_password", side_effect=fake_get):
        r = await client.get("/api/vault/keys")
    assert r.status_code == 200
    data = r.json()
    assert data["count"] == 5
    assert data["loaded"] == 4
    by_name = {k["name"]: k for k in data["keys"]}
    assert by_name["DEFENDER_RO_CLIENT_SECRET"]["loaded"] is False
    assert by_name["FALCON_RO_CLIENT_ID"]["type"] == "CLIENT_ID"
    assert by_name["DEFENDER_RO_CLIENT_SECRET"]["type"] == "SECRET"
    assert by_name["AZURE_TENANT_ID"]["type"] == "TENANT_ID"
    assert by_name["SENTINEL_WORKSPACE_ID"]["type"] == "WORKSPACE_ID"
    assert by_name["NETBOX_RO_API_KEY"]["type"] == "API_KEY"
    # No secret VALUES ever appear in the response.
    assert "value" not in r.text


def test_resolve_interpreter_prefers_existing_venv(tmp_path):
    """When a .venv python exists (dev mode), use it verbatim."""
    fake_venv = tmp_path / "python.exe"
    fake_venv.write_text("")  # exists() -> True
    assert vault._resolve_interpreter(fake_venv) == str(fake_venv)


def test_resolve_interpreter_falls_back_when_no_venv(tmp_path):
    """Installed app has no .venv -> must use the bundled runtime (sys.executable),
    never a non-existent .venv path (the FileNotFoundError bug in /reload)."""
    missing = tmp_path / "does-not-exist" / "python.exe"
    assert not missing.exists()
    assert vault._resolve_interpreter(missing) == sys.executable


def _fake_proc(*, returncode: int, stdout: bytes = b"", stderr: bytes = b""):
    proc = MagicMock()
    proc.communicate = AsyncMock(return_value=(stdout, stderr))
    proc.returncode = returncode
    return proc


async def test_reload_error_detail_falls_back_to_stdout(client, tmp_path, monkeypatch):
    """run.py's _fail()/_info()/_warn() print to stdout, not stderr -- a failing
    reload with empty stderr must still surface run.py's own diagnostic message,
    not an empty detail string."""
    _isolate_ro_resolver(monkeypatch, tmp_path)
    (tmp_path / "secrets-ro.7z").write_bytes(b"fake")  # no v2 artifact -> subprocess path
    msg = b"[FAIL] secrets-ro.7z is present but no valid v2 RO artifact was found."
    with patch(
        "api.vault.asyncio.create_subprocess_exec",
        AsyncMock(return_value=_fake_proc(returncode=1, stdout=msg, stderr=b"")),
    ):
        r = await client.post("/api/vault/reload", json={"tier": "ro"})
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "error"
    assert "no valid v2 RO artifact" in data["detail"]


async def test_reload_error_detail_prefers_stderr_over_stdout(client, tmp_path, monkeypatch):
    """When both streams have content, stderr (traceback/crash output) wins."""
    _isolate_ro_resolver(monkeypatch, tmp_path)
    (tmp_path / "secrets-ro.7z").write_bytes(b"fake")  # no v2 artifact -> subprocess path
    with patch(
        "api.vault.asyncio.create_subprocess_exec",
        AsyncMock(return_value=_fake_proc(
            returncode=1, stdout=b"[INFO] some diagnostic noise", stderr=b"Traceback: boom"
        )),
    ):
        r = await client.post("/api/vault/reload", json={"tier": "ro"})
    data = r.json()
    assert data["detail"] == "Traceback: boom"


# ── /reload password mechanism (CRIT-03: in-process, genuine 4xx) ──────────────────

def _write_password_artifact(tmp_path: Path) -> None:
    artifact = tmp_path / "config.secrets-ro.local.json"
    artifact.write_text('{"version": 2, "mechanism": "password"}', encoding="utf-8")


async def test_reload_password_mechanism_success_calls_unlock_in_process(client, tmp_path, monkeypatch):
    """Correct passphrase -> 2xx, unlock_ro_via_web called in-process (no subprocess
    shell-out for the password mechanism), and the real unlocked session is returned
    (no silent revert to the 2-key AUTO_RW-only fallback)."""
    _isolate_ro_resolver(monkeypatch, tmp_path)
    _write_password_artifact(tmp_path)

    calls = []

    async def _fake_unlock(*, root=None, passphrase=None, **kwargs):
        calls.append({"root": root, "passphrase": passphrase})

    with patch("api.vault._secrets.unlock_ro_via_web", side_effect=_fake_unlock), \
         patch("api.vault._secrets.ro_injected_keys", return_value=["FALCON_RO_CLIENT_ID", "AZURE_TENANT_ID"]), \
         patch("api.vault.asyncio.create_subprocess_exec") as mock_exec:
        r = await client.post(
            "/api/vault/reload", json={"tier": "ro", "passphrase": "correct horse battery staple"}
        )

    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "reloaded"
    assert "2 key(s)" in data["detail"]
    assert len(calls) == 1
    assert calls[0]["passphrase"] == "correct horse battery staple"
    mock_exec.assert_not_called()  # no run.py --reload-ro shell-out for the password mechanism


async def test_reload_password_mechanism_missing_passphrase_returns_422(client, tmp_path, monkeypatch):
    _isolate_ro_resolver(monkeypatch, tmp_path)
    _write_password_artifact(tmp_path)

    async def _fake_unlock(*, root=None, passphrase=None, **kwargs):
        raise ValueError("RO passphrase cannot be empty.")

    with patch("api.vault._secrets.unlock_ro_via_web", side_effect=_fake_unlock):
        r = await client.post("/api/vault/reload", json={"tier": "ro"})

    assert r.status_code == 422
    assert "passphrase" in r.json()["detail"].lower()


async def test_reload_password_mechanism_wrong_passphrase_returns_400(client, tmp_path, monkeypatch):
    _isolate_ro_resolver(monkeypatch, tmp_path)
    _write_password_artifact(tmp_path)

    async def _fake_unlock(*, root=None, passphrase=None, **kwargs):
        raise RuntimeError("RO passphrase incorrect (bundle decryption failed).")

    with patch("api.vault._secrets.unlock_ro_via_web", side_effect=_fake_unlock):
        r = await client.post("/api/vault/reload", json={"tier": "ro", "passphrase": "wrong"})

    assert r.status_code == 400
    assert "incorrect" in r.json()["detail"].lower()


async def test_reload_password_mechanism_never_logs_passphrase(client, tmp_path, monkeypatch, caplog):
    _isolate_ro_resolver(monkeypatch, tmp_path)
    _write_password_artifact(tmp_path)
    secret = "correct horse battery staple never logged"

    async def _fake_unlock(*, root=None, passphrase=None, **kwargs):
        return None

    with caplog.at_level("DEBUG"), \
         patch("api.vault._secrets.unlock_ro_via_web", side_effect=_fake_unlock), \
         patch("api.vault._secrets.ro_injected_keys", return_value=["FALCON_RO_CLIENT_ID"]):
        r = await client.post("/api/vault/reload", json={"tier": "ro", "passphrase": secret})

    assert r.status_code == 200
    assert secret not in r.text
    assert secret not in caplog.text


async def test_reload_nonpassword_mechanism_still_uses_subprocess_with_devnull_stdin(client, tmp_path, monkeypatch):
    """keyvault/group mechanisms retain the subprocess path, but the retained spawn
    must pass stdin=DEVNULL (same class of fix as CRIT-02)."""
    _isolate_ro_resolver(monkeypatch, tmp_path)
    artifact = tmp_path / "config.secrets-ro.local.json"
    artifact.write_text(
        '{"version": 2, "mechanism": "keyvault", "keyvault_uri": "https://kv.vault.azure.net"}',
        encoding="utf-8",
    )
    (tmp_path / "secrets-ro.7z").write_bytes(b"fake")

    with patch(
        "api.vault.asyncio.create_subprocess_exec",
        AsyncMock(return_value=_fake_proc(returncode=0, stdout=b"[OK] reloaded")),
    ) as mock_exec:
        r = await client.post("/api/vault/reload", json={"tier": "ro"})

    assert r.status_code == 200
    _args, kwargs = mock_exec.call_args
    assert kwargs.get("stdin") == asyncio.subprocess.DEVNULL


async def test_export_env_returns_403_when_rw_locked(client):
    """POST /api/vault/export-env returns 403 when RW is locked."""
    with patch("api.secrets.rw_is_unlocked", return_value=False):
        r = await client.post("/api/vault/export-env")
    assert r.status_code == 403
    data = r.json()
    assert data["detail"] == "Unlock RW to export credentials to your shell"


async def test_export_env_returns_200_when_rw_unlocked(client):
    """POST /api/vault/export-env returns 200 with instruction when RW is unlocked."""
    def fake_get(service, key):
        if key == "__keys__":
            return "KEY1,KEY2"
        return "value"

    with patch("api.secrets.rw_is_unlocked", return_value=True), \
         patch("api.vault.keyring.get_password", side_effect=fake_get):
        r = await client.post("/api/vault/export-env")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ok"
    assert data["key_count"] == 2
    assert "_activate.ps1" in data["instruction"]


async def test_arm_status_reports_password_mechanism(client, tmp_path, monkeypatch):
    _isolate_ro_resolver(monkeypatch, tmp_path)
    artifact = tmp_path / "config.secrets-ro.local.json"
    artifact.write_text('{"version": 2, "mechanism": "password"}', encoding="utf-8")

    r = await client.get("/api/vault/arm-status")

    assert r.status_code == 200
    data = r.json()
    assert data["primed"] is True
    assert data["mechanism"] == "password"
    assert "password" in data["detail"].lower()
    assert "KV: ?" not in data["detail"]


async def test_arm_status_reports_group_mechanism(client, tmp_path, monkeypatch):
    _isolate_ro_resolver(monkeypatch, tmp_path)
    artifact = tmp_path / "config.secrets-ro.local.json"
    artifact.write_text(
        '{"version": 2, "mechanism": "group", "tenant_id": "t1", "group_id": "g1"}',
        encoding="utf-8",
    )

    r = await client.get("/api/vault/arm-status")

    data = r.json()
    assert data["mechanism"] == "group"
    assert "group" in data["detail"].lower()


async def test_arm_status_reports_keyvault_mechanism_unchanged(client, tmp_path, monkeypatch):
    _isolate_ro_resolver(monkeypatch, tmp_path)
    artifact = tmp_path / "config.secrets-ro.local.json"
    artifact.write_text(
        '{"version": 2, "keyvault_uri": "https://kv.vault.azure.net"}',  # no "mechanism" key -- pre-upgrade artifact
        encoding="utf-8",
    )

    r = await client.get("/api/vault/arm-status")

    data = r.json()
    assert data["mechanism"] == "keyvault"  # defaults per shared.secrets._artifact_mechanism
    assert data["detail"] == "v2 — KV: https://kv.vault.azure.net"


async def test_arm_status_reports_v3_multi_recipient_artifact(client, tmp_path, monkeypatch):
    """Regression test (adversarial review, 2026-07-03): arm-status previously only recognized
    `version == 2`, so a fully-armed v3 multi-recipient artifact (ARCH-04) fell through to the
    final unarmed/v1 branch and was misreported as `primed: false`."""
    _isolate_ro_resolver(monkeypatch, tmp_path)
    artifact = tmp_path / "config.secrets-ro.local.json"
    artifact.write_text(
        '{"version": 3, "recipients": ['
        '{"type": "group", "tenant_id": "t1", "group_id": "g1"}, '
        '{"type": "password", "kdf": {}}'
        ']}',
        encoding="utf-8",
    )

    r = await client.get("/api/vault/arm-status")

    assert r.status_code == 200
    data = r.json()
    assert data["primed"] is True
    assert data["version"] == 3
    assert data["mechanism"] == "multi"
    assert set(data["recipient_types"]) == {"group", "password"}


async def test_arm_status_reports_v3_single_recipient_as_its_type(client, tmp_path, monkeypatch):
    """A v3 artifact with exactly one recipient reports that recipient's type directly
    (not "multi") -- mirrors shared.secrets._artifact_mechanism's own single-recipient rule."""
    _isolate_ro_resolver(monkeypatch, tmp_path)
    artifact = tmp_path / "config.secrets-ro.local.json"
    artifact.write_text(
        '{"version": 3, "recipients": [{"type": "password", "kdf": {}}]}',
        encoding="utf-8",
    )

    r = await client.get("/api/vault/arm-status")

    data = r.json()
    assert data["primed"] is True
    assert data["mechanism"] == "password"


async def test_reload_password_mechanism_works_for_v3_multi_recipient_artifact(client, tmp_path, monkeypatch):
    """Regression test (adversarial review, 2026-07-03): POST /api/vault/reload's
    _ro_artifact_mechanism() previously only recognized version==2, so a v3 artifact with a
    password recipient always fell through to the legacy subprocess reload path instead of the
    in-process unlock_ro_via_web() this same PR (01-03) built -- defeating the whole point of
    adding a password recipient (avoiding the group mechanism's device-code flow)."""
    _isolate_ro_resolver(monkeypatch, tmp_path)
    artifact = tmp_path / "config.secrets-ro.local.json"
    artifact.write_text(
        '{"version": 3, "recipients": ['
        '{"type": "group", "tenant_id": "t1", "group_id": "g1"}, '
        '{"type": "password", "kdf": {}}'
        ']}',
        encoding="utf-8",
    )
    fake_unlock = AsyncMock()
    with patch("api.vault._secrets.unlock_ro_via_web", fake_unlock), \
         patch("api.vault._secrets.ro_injected_keys", return_value=["K1", "K2"]):
        r = await client.post("/api/vault/reload", json={"tier": "ro", "passphrase": "correct-horse"})

    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "reloaded"
    fake_unlock.assert_awaited_once()
    _args, kwargs = fake_unlock.call_args
    assert kwargs["passphrase"] == "correct-horse"


async def test_template_returns_ro_template_content(client, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path)
    (tmp_path / "ro-template.env").write_text(
        "# comment above var\nFALCON_RO_CLIENT_ID=\n", encoding="utf-8"
    )

    r = await client.get("/api/vault/template", params={"tier": "ro"})

    assert r.status_code == 200
    data = r.json()
    assert data["tier"] == "ro"
    assert data["content"] == "# comment above var\nFALCON_RO_CLIENT_ID=\n"


async def test_template_returns_rw_template_content(client, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path)
    (tmp_path / "rw-template.env").write_text("FALCON_RW_CLIENT_ID=\n", encoding="utf-8")

    r = await client.get("/api/vault/template", params={"tier": "rw"})

    assert r.status_code == 200
    assert r.json()["content"] == "FALCON_RW_CLIENT_ID=\n"


async def test_template_rejects_bad_tier(client):
    r = await client.get("/api/vault/template", params={"tier": "bogus"})

    assert r.status_code == 422


async def test_template_404_when_missing(client, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path)

    r = await client.get("/api/vault/template", params={"tier": "ro"})

    assert r.status_code == 404


# ── /arm-password (browser-driven password-mechanism arming) ──────────────────────

class _FakeStdout:
    def __init__(self, lines):
        self._it = iter(lines)

    def __aiter__(self):
        return self

    async def __anext__(self):
        try:
            return next(self._it)
        except StopIteration:
            raise StopAsyncIteration


def _fake_stream_proc(*, returncode: int, lines=()):
    proc = MagicMock()
    proc.stdout = _FakeStdout(lines)
    proc.wait = AsyncMock(return_value=None)
    proc.returncode = returncode
    return proc


async def test_arm_password_ro_success_streams_done_and_cleans_up_temp_file(client):
    calls = []

    async def _fake_exec(*args, **kwargs):
        calls.append((args, kwargs))
        tmp_arg = Path(args[3])
        assert tmp_arg.exists()
        assert tmp_arg.read_text(encoding="utf-8") == "DEFENDER_TENANT_ID=abc123\n"
        return _fake_stream_proc(
            returncode=0, lines=[b"[OK] Wrote secrets-ro.7z (password-protected)."]
        )

    with patch("api.vault.asyncio.create_subprocess_exec", side_effect=_fake_exec):
        r = await client.post(
            "/api/vault/arm-password",
            json={
                "tier": "ro",
                "env_content": "DEFENDER_TENANT_ID=abc123\n",
                "passphrase": "correct horse battery staple",
                "force": True,
            },
        )

    assert r.status_code == 200
    assert '"type": "done"' in r.text
    assert len(calls) == 1
    args, kwargs = calls[0]
    assert "--ro-password" in args
    assert "-f" in args
    assert kwargs["env"]["VAULT_PASSWORD"] == "correct horse battery staple"
    assert "correct horse battery staple" not in " ".join(str(a) for a in args)  # never a CLI arg
    tmp_arg = Path(args[3])
    assert not tmp_arg.exists()  # cleaned up after completion


async def test_arm_password_rw_omits_ro_password_flag(client):
    calls = []

    async def _fake_exec(*args, **kwargs):
        calls.append((args, kwargs))
        return _fake_stream_proc(returncode=0, lines=[b"[OK] Wrote secrets-rw.7z."])

    with patch("api.vault.asyncio.create_subprocess_exec", side_effect=_fake_exec):
        r = await client.post(
            "/api/vault/arm-password",
            json={
                "tier": "rw",
                "env_content": "FALCON_RW_CLIENT_SECRET=x\n",
                "passphrase": "correct horse battery staple",
            },
        )

    assert r.status_code == 200
    args, _kwargs = calls[0]
    assert "--ro-password" not in args
    assert "-f" not in args  # force defaults False


async def test_arm_password_temp_file_cleaned_up_on_subprocess_failure(client):
    calls = []

    async def _fake_exec(*args, **kwargs):
        calls.append(args)
        return _fake_stream_proc(returncode=1, lines=[b"[FAIL] Password cannot be empty."])

    with patch("api.vault.asyncio.create_subprocess_exec", side_effect=_fake_exec):
        r = await client.post(
            "/api/vault/arm-password",
            json={"tier": "ro", "env_content": "X=1\n", "passphrase": "correct horse battery staple"},
        )

    assert r.status_code == 200
    assert '"type": "failed"' in r.text
    tmp_arg = Path(calls[0][3])
    assert not tmp_arg.exists()  # cleaned up even on failure


async def test_arm_password_rejects_invalid_tier(client):
    r = await client.post(
        "/api/vault/arm-password",
        json={"tier": "bogus", "env_content": "X=1\n", "passphrase": "correct horse battery staple"},
    )
    assert r.status_code == 422


async def test_arm_password_rejects_empty_env_content(client):
    r = await client.post(
        "/api/vault/arm-password",
        json={"tier": "ro", "env_content": "   \n", "passphrase": "correct horse battery staple"},
    )
    assert r.status_code == 422


async def test_arm_password_rejects_short_passphrase(client):
    r = await client.post(
        "/api/vault/arm-password",
        json={"tier": "ro", "env_content": "X=1\n", "passphrase": "short"},
    )
    assert r.status_code == 422


# ── FORGE-06: vault drag-and-drop archive upload ──────────────────────────────────

def _fake_7z_bytes(payload: bytes = b"fake-archive-body") -> bytes:
    return vault._SEVEN_ZIP_MAGIC + payload


def _b64(raw: bytes) -> str:
    import base64
    return base64.b64encode(raw).decode()


async def test_upload_archive_writes_file_atomically(client, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path)
    raw = _fake_7z_bytes()

    r = await client.post("/api/vault/upload-archive", json={
        "tier": "ro", "filename": "secrets-ro.7z", "content_b64": _b64(raw),
    })

    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ok"
    assert data["target"] == "secrets-ro.7z"
    assert data["bytes"] == len(raw)
    target = tmp_path / "secrets-ro.7z"
    assert target.exists()
    assert target.read_bytes() == raw
    assert not (tmp_path / "secrets-ro.7z.tmp").exists()  # no leftover temp file


async def test_upload_archive_rw_tier_writes_secrets_rw(client, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path)
    raw = _fake_7z_bytes()

    r = await client.post("/api/vault/upload-archive", json={
        "tier": "rw", "filename": "secrets-rw.7z", "content_b64": _b64(raw),
    })

    assert r.status_code == 200
    assert (tmp_path / "secrets-rw.7z").read_bytes() == raw


async def test_upload_archive_rejects_invalid_tier(client, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path)
    r = await client.post("/api/vault/upload-archive", json={
        "tier": "bogus", "filename": "secrets-ro.7z", "content_b64": _b64(_fake_7z_bytes()),
    })
    assert r.status_code == 422


async def test_upload_archive_rejects_non_7z_extension(client, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path)
    r = await client.post("/api/vault/upload-archive", json={
        "tier": "ro", "filename": "secrets-ro.zip", "content_b64": _b64(_fake_7z_bytes()),
    })
    assert r.status_code == 422


async def test_upload_archive_rejects_bad_magic_bytes(client, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path)
    r = await client.post("/api/vault/upload-archive", json={
        "tier": "ro", "filename": "secrets-ro.7z", "content_b64": _b64(b"not-a-7z-archive-at-all"),
    })
    assert r.status_code == 422
    assert not (tmp_path / "secrets-ro.7z").exists()


async def test_upload_archive_rejects_invalid_base64(client, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path)
    r = await client.post("/api/vault/upload-archive", json={
        "tier": "ro", "filename": "secrets-ro.7z", "content_b64": "not-valid-base64!!!",
    })
    assert r.status_code == 422


async def test_upload_archive_rejects_empty_content(client, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path)
    r = await client.post("/api/vault/upload-archive", json={
        "tier": "ro", "filename": "secrets-ro.7z", "content_b64": "",
    })
    assert r.status_code == 422


async def test_upload_archive_rejects_oversize(client, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(vault, "_MAX_ARCHIVE_UPLOAD_BYTES", 10)
    r = await client.post("/api/vault/upload-archive", json={
        "tier": "ro", "filename": "secrets-ro.7z", "content_b64": _b64(_fake_7z_bytes()),
    })
    assert r.status_code == 413


async def test_upload_archive_refuses_overwrite_without_force(client, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path)
    existing = tmp_path / "secrets-ro.7z"
    existing.write_bytes(b"original-content")

    r = await client.post("/api/vault/upload-archive", json={
        "tier": "ro", "filename": "secrets-ro.7z", "content_b64": _b64(_fake_7z_bytes()),
    })

    assert r.status_code == 409
    assert existing.read_bytes() == b"original-content"  # untouched


async def test_upload_archive_overwrites_with_force(client, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_REPO_ROOT", tmp_path)
    (tmp_path / "secrets-ro.7z").write_bytes(b"original-content")
    raw = _fake_7z_bytes(b"new-content")

    r = await client.post("/api/vault/upload-archive", json={
        "tier": "ro", "filename": "secrets-ro.7z", "content_b64": _b64(raw), "force": True,
    })

    assert r.status_code == 200
    assert (tmp_path / "secrets-ro.7z").read_bytes() == raw
