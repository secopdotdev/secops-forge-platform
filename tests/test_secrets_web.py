"""Web RW-unlock path in shared/secrets.py (Wave 2 trust-boundary core).

Hermetic: the 7z decrypt is mocked, so no real bundle/passphrase is needed. Asserts that
unlock injects exactly the bundle keys into os.environ, lock clears exactly those, and the
error cases raise the documented exceptions. RW values never go to keyring/disk here.
"""
from __future__ import annotations

import os
from unittest import mock

import pytest

import shared.secrets as S


@pytest.fixture(autouse=True)
def _reset_rw_state():
    # isolate module RW state + any injected env keys across tests
    S._RW_LOADED = False
    S._RW_INJECTED_KEYS = []
    yield
    for k in ("FALCON_RW_CLIENT_ID", "FALCON_RW_CLIENT_SECRET", "DEFENDER_RW_CLIENT_ID"):
        os.environ.pop(k, None)
    S._RW_LOADED = False
    S._RW_INJECTED_KEYS = []


def _bundle_root(tmp_path):
    (tmp_path / S.RW_BUNDLE).write_bytes(b"not-a-real-7z")   # only existence matters (decrypt mocked)
    return tmp_path


@pytest.mark.asyncio
async def test_unlock_injects_keys_then_lock_clears_them(tmp_path):
    root = _bundle_root(tmp_path)
    env_text = "FALCON_RW_CLIENT_ID=abc\nFALCON_RW_CLIENT_SECRET=shh\n"
    with mock.patch.object(S, "decrypt_7z_bytes", return_value=env_text):
        names = await S.unlock_rw_via_web("pw", root=root)
    assert set(names) == {"FALCON_RW_CLIENT_ID", "FALCON_RW_CLIENT_SECRET"}
    assert os.environ["FALCON_RW_CLIENT_ID"] == "abc"
    assert S._RW_LOADED is True
    assert set(S.rw_injected_keys()) == set(names)

    S.lock_rw()
    assert "FALCON_RW_CLIENT_ID" not in os.environ      # cleared from process env
    assert "FALCON_RW_CLIENT_SECRET" not in os.environ
    assert S.rw_injected_keys() == []
    assert S._RW_LOADED is False


@pytest.mark.asyncio
async def test_empty_passphrase_raises_valueerror(tmp_path):
    with pytest.raises(ValueError):
        await S.unlock_rw_via_web("", root=_bundle_root(tmp_path))


@pytest.mark.asyncio
async def test_missing_bundle_raises_runtimeerror(tmp_path):
    # no bundle written -> RuntimeError (web operator explicitly asked to unlock; never silently pass)
    with pytest.raises(RuntimeError):
        await S.unlock_rw_via_web("pw", root=tmp_path)


@pytest.mark.asyncio
async def test_wrong_passphrase_raises_clean_runtimeerror(tmp_path):
    root = _bundle_root(tmp_path)
    with mock.patch.object(S, "decrypt_7z_bytes", side_effect=Exception("py7zr parse error")):
        with pytest.raises(RuntimeError, match="incorrect"):
            await S.unlock_rw_via_web("wrong", root=root)


def test_lock_rw_is_idempotent():
    S.lock_rw()
    S.lock_rw()   # no error on a second call
    assert S.rw_injected_keys() == []


@pytest.mark.asyncio
async def test_tty_unlock_rw_still_refuses_non_interactive(tmp_path):
    """The trust boundary the ADR turns on: the TTY unlock_rw() must REFUSE a
    non-interactive caller even with a bundle present. The web path is the ONLY
    sanctioned non-interactive unlock. A refactor that dissolves this must fail here.
    """
    root = _bundle_root(tmp_path)
    with mock.patch.object(S, "_interactive", return_value=False), \
         mock.patch.object(S, "decrypt_7z_bytes", return_value="X=1\n"):
        with pytest.raises(RuntimeError, match="interactive"):
            await S.unlock_rw(root=root)
