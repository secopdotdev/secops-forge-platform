"""Tests for shared.config.load_bootstrap_identity — BOOT-01.

The plain app-packager.env carries NON-SECRET Azure identity loaded at startup so a copied
dist folder's FORGE chip / PIM CLI has AZURE_CLIENT_ID before any RO unlock. The loader is
fail-closed: only allowlisted identity keys inject; secret-shaped keys are refused.
"""
from __future__ import annotations

import pytest

from shared.config import (
    BOOTSTRAP_IDENTITY_FILE,
    _is_bootstrap_identity_key,
    load_bootstrap_identity,
)


def _write(root, body: str) -> None:
    (root / BOOTSTRAP_IDENTITY_FILE).write_text(body, encoding="utf-8")


# ── allowlist predicate ───────────────────────────────────────────────────────

@pytest.mark.parametrize("key", [
    "AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_TENANT_IDS",
    "DEFENDER_TENANT_ID", "SENTINEL_WORKSPACE_ID",
    "AZURE_TENANT_ID_MATCHER_1", "AZURE_TENANT_ID_MATCHER_1_NAME",
])
def test_allowlist_accepts_non_secret_identity(key):
    assert _is_bootstrap_identity_key(key) is True


@pytest.mark.parametrize("key", [
    "AZURE_CLIENT_SECRET", "DEFENDER_RO_CLIENT_SECRET", "FALCON_RW_API_KEY",
    "VAULT_PASSWORD", "NETBOX_RO_API_KEY", "GRAPH_RW_CLIENT_SECRET",
])
def test_allowlist_refuses_secret_shaped(key):
    assert _is_bootstrap_identity_key(key) is False


# ── load behavior ─────────────────────────────────────────────────────────────

def test_loads_identity_only_if_blank(tmp_path, monkeypatch):
    monkeypatch.delenv("AZURE_CLIENT_ID", raising=False)
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)
    _write(tmp_path, "AZURE_CLIENT_ID=11111111-aaaa-bbbb-cccc-222222222222\n"
                     "AZURE_TENANT_ID=33333333-dddd-eeee-ffff-444444444444\n")
    n = load_bootstrap_identity(tmp_path)
    assert n == 2
    import os
    assert os.environ["AZURE_CLIENT_ID"] == "11111111-aaaa-bbbb-cccc-222222222222"
    assert os.environ["AZURE_TENANT_ID"] == "33333333-dddd-eeee-ffff-444444444444"


def test_existing_env_value_wins(tmp_path, monkeypatch):
    monkeypatch.setenv("AZURE_CLIENT_ID", "already-set-wins")
    _write(tmp_path, "AZURE_CLIENT_ID=from-file-should-not-apply\n")
    n = load_bootstrap_identity(tmp_path)
    import os
    assert n == 0
    assert os.environ["AZURE_CLIENT_ID"] == "already-set-wins"


def test_secret_shaped_key_is_refused_not_loaded(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("AZURE_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("AZURE_CLIENT_ID", raising=False)
    _write(tmp_path, "AZURE_CLIENT_ID=good\nAZURE_CLIENT_SECRET=leak-me\n")
    n = load_bootstrap_identity(tmp_path)
    import os
    assert n == 1                                   # only the identity key
    assert os.environ.get("AZURE_CLIENT_ID") == "good"
    assert "AZURE_CLIENT_SECRET" not in os.environ  # refused, never shipped
    assert "Refusing to load 'AZURE_CLIENT_SECRET'" in capsys.readouterr().err


def test_missing_file_is_silent_noop(tmp_path):
    assert load_bootstrap_identity(tmp_path) == 0


def test_blank_value_not_counted(tmp_path, monkeypatch):
    monkeypatch.delenv("AZURE_TENANT_IDS", raising=False)
    _write(tmp_path, "AZURE_TENANT_IDS=\n")
    assert load_bootstrap_identity(tmp_path) == 0
