"""Synthetic end-to-end exercise of the two-tier secret model (hermetic).

v1 (embedded zero-touch derived-key RO decryption) has been retired entirely —
Builds a synthetic v2 artifact + secrets-ro.7z + secrets-rw.7z in tmp_path with
FAKE credentials, then drives the REAL decrypt code paths together (MSAL +
Key Vault SDK mocked at the network boundary only — the crypto/dispatch code
itself is real):

  RO tier:  unlock_ro_tenant_bound() (real decrypt, mocked MSAL/Key Vault)
              -> run.py._decrypt_ro_bundle  (dispatches via unlock_ro_via_web)
              -> os.environ ONLY, never the keyring (memory-only invariant)
            cold-keyring shared.config path -> os.environ, keyring UNTOUCHED
  RW tier:  unlock_rw (mocked interactive + getpass) -> os.environ, keyring UNTOUCHED

Invariants asserted across the seam:
  * RO bundle decrypts via the v2 web-unlock dispatch and lands in os.environ
    ONLY — never the keyring, never disk.
  * RW bundle unlocks only into session env — never the keyring, never disk.
  * RW creds mistakenly placed in the RO bundle are rejected by run.py's
    _drop_rw_keys() helper.

The LIVE getpass prompt is NOT exercised (no TTY in CI) — that is a documented
manual-handoff validation item, not covered here.
"""
import base64
import importlib.util
import io
import json
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import py7zr
import pytest

from shared import secrets as S


# --------------------------------------------------------------------------- #
# builders
# --------------------------------------------------------------------------- #

_TENANT_ID = "11111111-2222-3333-4444-555555555555"
_KEYVAULT_URI = "https://secops-vault.vault.azure.net/"
_SECRET_NAME = "edr-siem-tools-ro-content-key"
_CONTENT_KEY = b"\xDE\xAD" * 16  # 32 deterministic bytes for tests


def _write_v2_artifact(root: Path) -> None:
    (root / S.RO_KEY_ARTIFACT).write_text(
        json.dumps({
            "version": 2,
            "tenant_id": _TENANT_ID,
            "keyvault_uri": _KEYVAULT_URI,
            "secret_name": _SECRET_NAME,
        }),
        encoding="utf-8",
    )


def _make_bundle(path: Path, password: str, body: str) -> None:
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as a:
        a.set_encrypted_header(True)
        a.writestr(body, ".env")
    path.write_bytes(buf.getvalue())


def _load_run():
    spec = importlib.util.spec_from_file_location(
        "run", (Path(__file__).resolve().parent.parent / "run.py")
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_id_token(tenant_id: str) -> str:
    """Craft a minimal id_token JWT with a tid claim (unsigned — test only)."""
    header = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
    payload_bytes = json.dumps({"tid": tenant_id, "sub": "user1"}).encode()
    payload = base64.urlsafe_b64encode(payload_bytes).rstrip(b"=").decode()
    return f"{header}.{payload}.sig"


def _fake_msal_result(tenant_id: str, token: str = "fake-access-token") -> dict:
    return {"access_token": token, "id_token": _make_id_token(tenant_id)}


def _fake_secret_client(content_key: bytes):
    """Return a mock SecretClient.get_secret() that returns the encoded content_key."""
    secret_mock = MagicMock()
    secret_mock.value = base64.b64encode(content_key).decode("ascii")
    client_mock = MagicMock()
    client_mock.get_secret.return_value = secret_mock
    return client_mock


RO_BODY = "SENTINEL_RO_CLIENT_ID=ro-id\nSENTINEL_WORKSPACE_ID=ws-guid\nFALCON_CLOUD=us-1\n"
RW_BODY = "FALCON_RW_CLIENT_ID=rw-id\nFALCON_RW_CLIENT_SECRET=rw-secret\n"


@pytest.fixture
def two_tier(tmp_path):
    """A populated distribution dir: v2 artifact + both bundles."""
    _write_v2_artifact(tmp_path)
    ro_pw = S._derive_v2_password(_CONTENT_KEY)
    _make_bundle(tmp_path / S.RO_BUNDLE, ro_pw, RO_BODY)
    _make_bundle(tmp_path / S.RW_BUNDLE, "operator-rw-pass", RW_BODY)
    return tmp_path


# --------------------------------------------------------------------------- #
# RO tier
# --------------------------------------------------------------------------- #

async def test_ro_bundle_decrypts_via_run_v2_web_unlock(two_tier, monkeypatch):
    """run.py dispatches secrets-ro.7z through the real v2 unlock decrypt path
    (MSAL + Key Vault SDK mocked at the network boundary only) — no getpass
    prompt, values land in process env only."""
    run = _load_run()
    monkeypatch.setattr(run, "REPO_ROOT", two_tier, raising=False)
    # _resolve_secrets_dir()'s tier-3 fallback is shared.secrets._repo_root() --
    # a module-level Path(__file__)-anchored function, NOT run.REPO_ROOT. Without
    # patching it too, is_primed()/unlock_ro_via_web resolve against the REAL
    # repo root instead of the isolated `two_tier` fixture dir, which can find a
    # genuinely-armed RO artifact there and fall through to a real getpass prompt.
    monkeypatch.setattr(S, "_repo_root", lambda: two_tier)
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: pytest.fail("RO must not prompt"))
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    for k in ("SENTINEL_RO_CLIENT_ID", "SENTINEL_WORKSPACE_ID", "FALCON_CLOUD"):
        monkeypatch.delenv(k, raising=False)

    secret_client_mock = _fake_secret_client(_CONTENT_KEY)
    msal_result = _fake_msal_result(_TENANT_ID)

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.auth.verify_token_tid"), \
         patch.dict("sys.modules", {"azure.keyvault.secrets": MagicMock(
             SecretClient=MagicMock(return_value=secret_client_mock)
         ), "azure.core.credentials": MagicMock(
             AccessToken=MagicMock(side_effect=lambda t, e: (t, e))
         )}):
        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = msal_result
        mock_get_app.return_value = mock_app

        try:
            result = await run._decrypt_ro_bundle(two_tier / S.RO_BUNDLE)
            assert result is None, (
                "_decrypt_ro_bundle always returns None for v2 — env is "
                "populated directly inside unlock_ro_via_web()"
            )
            assert os.environ.get("SENTINEL_RO_CLIENT_ID") == "ro-id"
            assert os.environ.get("SENTINEL_WORKSPACE_ID") == "ws-guid"
        finally:
            S.lock_ro()


def test_ro_cold_path_loads_env_only_never_keyring(two_tier, monkeypatch):
    """shared.config cold path dispatches the real v2 unlock into os.environ
    ONLY — the keyring is never touched (memory-only invariant), no prompt."""
    from shared import config as cfg
    store: dict = {}
    import keyring
    monkeypatch.setattr(keyring, "get_password", lambda svc, k: store.get(k))
    monkeypatch.setattr(keyring, "set_password",
                        lambda svc, k, v: store.__setitem__(k, v))
    monkeypatch.setattr(cfg, "_repo_root", lambda: two_tier)
    monkeypatch.setattr(S, "_repo_root", lambda: two_tier)
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: pytest.fail("RO must not prompt"))
    monkeypatch.setenv("AZURE_CLIENT_ID", "fake-client")
    monkeypatch.delenv("SENTINEL_RO_CLIENT_ID", raising=False)

    secret_client_mock = _fake_secret_client(_CONTENT_KEY)
    msal_result = _fake_msal_result(_TENANT_ID)

    with patch("shared.auth.get_public_app") as mock_get_app, \
         patch("shared.auth.verify_token_tid"), \
         patch.dict("sys.modules", {"azure.keyvault.secrets": MagicMock(
             SecretClient=MagicMock(return_value=secret_client_mock)
         ), "azure.core.credentials": MagicMock(
             AccessToken=MagicMock(side_effect=lambda t, e: (t, e))
         )}):
        mock_app = MagicMock()
        mock_app.get_accounts.return_value = [MagicMock()]
        mock_app.acquire_token_silent.return_value = msal_result
        mock_get_app.return_value = mock_app

        try:
            cfg._ensure_secrets_loaded_sync()
            assert os.environ["SENTINEL_RO_CLIENT_ID"] == "ro-id"
            assert os.environ["SENTINEL_WORKSPACE_ID"] == "ws-guid"
        finally:
            S.lock_ro()

    assert store == {}, "v2 web-unlock is memory-only — must never write to the keyring"


# --------------------------------------------------------------------------- #
# RW tier
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_rw_unlock_session_only_never_keyring(two_tier, monkeypatch):
    """unlock_rw injects RW creds into env only; keyring is never written."""
    S._RW_LOADED = False
    for k in ("FALCON_RW_CLIENT_ID", "FALCON_RW_CLIENT_SECRET"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(S, "_interactive", lambda: True)
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: "operator-rw-pass")
    keyring_sets: list = []
    monkeypatch.setattr("keyring.set_password", lambda *a, **k: keyring_sets.append(a))

    await S.unlock_rw(two_tier)

    assert os.environ["FALCON_RW_CLIENT_ID"] == "rw-id"
    assert os.environ["FALCON_RW_CLIENT_SECRET"] == "rw-secret"
    assert keyring_sets == []                                  # RW never touches keyring
    # No plaintext RW artifact written to disk beside the bundle.
    assert not (two_tier / ".env").exists()
    assert {p.name for p in two_tier.iterdir()} == {
        S.RO_KEY_ARTIFACT, S.RO_BUNDLE, S.RW_BUNDLE,
    }


@pytest.mark.asyncio
async def test_rw_unlock_refuses_noninteractive(two_tier, monkeypatch):
    """A background/headless context cannot unlock RW (fails safe, no hang)."""
    S._RW_LOADED = False
    monkeypatch.delenv("FALCON_RW_CLIENT_ID", raising=False)
    monkeypatch.setattr(S, "_interactive", lambda: False)
    with pytest.raises(RuntimeError, match="interactive"):
        await S.unlock_rw(two_tier)
    assert "FALCON_RW_CLIENT_ID" not in os.environ


# --------------------------------------------------------------------------- #
# cross-tier invariant
# --------------------------------------------------------------------------- #

def test_rw_creds_in_ro_bundle_are_rejected(two_tier, monkeypatch):
    """A mis-packaged RO bundle carrying *_RW_* is filtered before keyring routing."""
    run = _load_run()
    all_vars = {"SENTINEL_RO_CLIENT_ID": "ro", "FALCON_RW_CLIENT_SECRET": "leak"}
    env_keys = set(all_vars)
    filtered_vars, filtered_keys = run._drop_rw_keys(all_vars, env_keys)
    assert "FALCON_RW_CLIENT_SECRET" not in filtered_vars
    assert "FALCON_RW_CLIENT_SECRET" not in filtered_keys
    assert "SENTINEL_RO_CLIENT_ID" in filtered_vars
