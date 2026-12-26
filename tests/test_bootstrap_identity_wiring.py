"""End-to-end wiring test for BOOT-01: server lifespan -> os.environ -> auth_status.

The unit tests in test_bootstrap_identity.py prove load_bootstrap_identity() works in
isolation. This proves the WIRING the fix actually depends on: the FastAPI lifespan calls it,
which populates os.environ, which makes /api/pim/auth/status report client_id_set:true on a
cold start with no prior env — the exact path the hermetic AsyncClient+ASGITransport fixtures
do NOT exercise (they never fire lifespan). Env is restored so this never contaminates peers.
"""
from __future__ import annotations

import os
from unittest.mock import MagicMock

import pytest

import shared.config as config
import api.pim as pim


@pytest.fixture
def clean_azure_env(monkeypatch):
    monkeypatch.delenv("AZURE_CLIENT_ID", raising=False)
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)
    yield


async def test_lifespan_populates_client_id_from_bootstrap_file(tmp_path, monkeypatch, clean_azure_env):
    # A dist-like root carrying the plain identity file, resolved by both config._repo_root callers.
    (tmp_path / config.BOOTSTRAP_IDENTITY_FILE).write_text(
        "AZURE_CLIENT_ID=55555555-6666-7777-8888-999999999999\n"
        "AZURE_TENANT_ID=00000000-1111-2222-3333-444444444444\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(config, "_repo_root", lambda: tmp_path)
    monkeypatch.setattr(config, "_dotenv_root", lambda: tmp_path)
    (tmp_path / ".env").write_text("HUNT_ROW_LIMIT=50\n", encoding="utf-8")
    monkeypatch.setenv("HUNT_ROW_LIMIT", "")      # registers teardown restore
    # Keep auth_status offline: it only needs get_accounts() -> [] so it returns the
    # client_id_set flag (computed from real os.environ) without MSAL tenant discovery.
    fake_app = MagicMock()
    fake_app.get_accounts.return_value = []
    monkeypatch.setattr(pim, "_build_app", lambda: fake_app)

    # Before lifespan: cold env -> the chip's flag is false (the reported bug state).
    assert pim._client_id() == ""

    from server import app
    async with app.router.lifespan_context(app):
        # After lifespan startup the identity is in os.environ, so auth_status reports it set.
        assert os.environ.get("AZURE_CLIENT_ID") == "55555555-6666-7777-8888-999999999999"
        # In-process routers read tunables from os.environ; the lifespan must have loaded them.
        assert os.environ.get("HUNT_ROW_LIMIT") == "50"
        status = await pim.auth_status()
        assert status["client_id_set"] is True
