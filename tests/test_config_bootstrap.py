"""shared.config.bootstrap(): one idempotent, never-raising, thread-safe loader for the plaintext config files."""
from __future__ import annotations

import logging
import os
import sys
import threading

import pytest

import shared.config as cfg

GUID_A = "55555555-6666-7777-8888-999999999999"
GUID_B = "00000000-1111-2222-3333-444444444444"


def _blank(monkeypatch, *names):
    """Register names with monkeypatch as blank so os.environ is restored at teardown."""
    for name in names:
        monkeypatch.setenv(name, "")


def test_bootstrap_loads_tunables_and_identity(tmp_path, monkeypatch):
    _blank(monkeypatch, "DEFENDER_INTERVAL_SECONDS", "AZURE_CLIENT_ID")
    (tmp_path / ".env").write_text("DEFENDER_INTERVAL_SECONDS=900\n", encoding="utf-8")
    (tmp_path / "app-packager.env").write_text(f"AZURE_CLIENT_ID={GUID_A}\n", encoding="utf-8")
    assert cfg.bootstrap(tmp_path) == 2
    assert os.environ["DEFENDER_INTERVAL_SECONDS"] == "900"
    assert os.environ["AZURE_CLIENT_ID"] == GUID_A


def test_only_if_blank_an_existing_value_wins(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNT_ROW_LIMIT", "999")
    (tmp_path / ".env").write_text("HUNT_ROW_LIMIT=50\n", encoding="utf-8")
    assert cfg.bootstrap(tmp_path) == 0
    assert os.environ["HUNT_ROW_LIMIT"] == "999"


def test_second_call_is_idempotent(tmp_path, monkeypatch):
    _blank(monkeypatch, "HUNT_ROW_LIMIT")
    (tmp_path / ".env").write_text("HUNT_ROW_LIMIT=50\n", encoding="utf-8")
    assert cfg.bootstrap(tmp_path) == 1
    assert cfg.bootstrap(tmp_path) == 0


def test_missing_files_are_a_silent_noop(tmp_path):
    assert cfg.bootstrap(tmp_path) == 0


def test_env_tunable_beats_identity_file_for_the_same_key(tmp_path, monkeypatch):
    _blank(monkeypatch, "AZURE_CLIENT_ID")
    (tmp_path / ".env").write_text(f"AZURE_CLIENT_ID={GUID_A}\n", encoding="utf-8")
    (tmp_path / "app-packager.env").write_text(f"AZURE_CLIENT_ID={GUID_B}\n", encoding="utf-8")
    cfg.bootstrap(tmp_path)
    assert os.environ["AZURE_CLIENT_ID"] == GUID_A


def test_secret_shaped_identity_key_is_still_refused_without_echoing_it(tmp_path, monkeypatch, capsys):
    _blank(monkeypatch, "GRAPH_RO_CLIENT_SECRET")
    (tmp_path / "app-packager.env").write_text("GRAPH_RO_CLIENT_SECRET=canary-not-real\n", encoding="utf-8")
    assert cfg.bootstrap(tmp_path) == 0
    assert os.environ["GRAPH_RO_CLIENT_SECRET"] == ""
    err = capsys.readouterr().err
    assert "GRAPH_RO_CLIENT_SECRET" in err and "canary" not in err


def test_never_raises_on_an_undecodable_file_and_logs_no_bytes(tmp_path, monkeypatch, caplog):
    _blank(monkeypatch, "HUNT_ROW_LIMIT", "AZURE_CLIENT_ID")
    (tmp_path / ".env").write_bytes(b"HUNT_ROW_LIMIT=\xff\xfe\x80\n")
    (tmp_path / "app-packager.env").write_text(f"AZURE_CLIENT_ID={GUID_A}\n", encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger=cfg.LOG.name):
        assert cfg.bootstrap(tmp_path) == 1          # identity still loads
    assert os.environ["AZURE_CLIENT_ID"] == GUID_A
    text = caplog.text
    assert "load_tunables" in text and "UnicodeDecodeError" in text and "Fix:" in text
    assert "0xff" not in text and "codec" not in text


def test_bootstrap_needs_neither_getpass_nor_keyring(tmp_path, monkeypatch):
    """query_runner never calls ensure_secrets_loaded (getpass hangs); bootstrap must work alone."""
    _blank(monkeypatch, "HUNT_ROW_LIMIT")
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: pytest.fail("bootstrap must not prompt"))
    monkeypatch.setitem(sys.modules, "keyring", None)   # `import keyring` now raises ImportError
    (tmp_path / ".env").write_text("HUNT_ROW_LIMIT=50\n", encoding="utf-8")
    assert cfg.bootstrap(tmp_path) == 1


def test_records_only_the_names_it_injected(tmp_path, monkeypatch):
    _blank(monkeypatch, "HUNT_ROW_LIMIT", "AZURE_CLIENT_ID")
    monkeypatch.setenv("NETBOX_PAGE_SIZE", "10")
    (tmp_path / ".env").write_text("HUNT_ROW_LIMIT=50\nNETBOX_PAGE_SIZE=20\n", encoding="utf-8")
    (tmp_path / "app-packager.env").write_text(f"AZURE_CLIENT_ID={GUID_A}\n", encoding="utf-8")
    cfg.bootstrap(tmp_path)
    assert cfg._BOOTSTRAP_INJECTED == {"HUNT_ROW_LIMIT", "AZURE_CLIENT_ID"}


def test_a_concurrent_environ_writer_is_never_recorded_as_injected(tmp_path, monkeypatch):
    """A real RO unlock writing os.environ on another thread mid-bootstrap must not be attributed to bootstrap."""
    _blank(monkeypatch, "HUNT_ROW_LIMIT", "GRAPH_RO_CLIENT_SECRET")
    (tmp_path / ".env").write_text("HUNT_ROW_LIMIT=50\n", encoding="utf-8")
    real = cfg.load_tunables

    def slow_load(root=None, *, _injected=None):
        t = threading.Thread(target=lambda: os.environ.__setitem__("GRAPH_RO_CLIENT_SECRET", "x"))
        t.start()
        t.join()
        return real(root, _injected=_injected)

    monkeypatch.setattr(cfg, "load_tunables", slow_load)
    cfg.bootstrap(tmp_path)
    assert "GRAPH_RO_CLIENT_SECRET" not in cfg._BOOTSTRAP_INJECTED
    assert "HUNT_ROW_LIMIT" in cfg._BOOTSTRAP_INJECTED


def test_packaging_pointers_are_ignored_silently(tmp_path, monkeypatch, capsys):
    """OD-9=B: ARM_* keys in app-packager.env are packaging pointers, never runtime config."""
    _blank(monkeypatch, "ARM_CLIENT_ID", "ARM_TENANT_ID", "ARM_GROUP_ID")
    (tmp_path / "app-packager.env").write_text(
        f"ARM_CLIENT_ID={GUID_A}\nARM_TENANT_ID={GUID_B}\nARM_GROUP_ID={GUID_A}\n", encoding="utf-8"
    )
    assert cfg.bootstrap(tmp_path) == 0
    assert os.environ["ARM_CLIENT_ID"] == "" and os.environ["ARM_TENANT_ID"] == ""
    assert capsys.readouterr().err == ""


def test_other_non_identity_keys_still_warn(tmp_path, monkeypatch, capsys):
    _blank(monkeypatch, "HUNT_ROW_LIMIT")
    (tmp_path / "app-packager.env").write_text("HUNT_ROW_LIMIT=5\n", encoding="utf-8")
    assert cfg.bootstrap(tmp_path) == 0
    assert "HUNT_ROW_LIMIT" in capsys.readouterr().err


def test_default_root_is_the_isolated_seam_not_the_live_repo_root(monkeypatch):
    """The autouse conftest fixture must keep bootstrap() off the operator's real files."""
    _blank(monkeypatch, "HUNT_ROW_LIMIT", "AZURE_CLIENT_ID", "DEFENDER_INTERVAL_SECONDS")
    assert cfg._dotenv_root() != cfg._repo_root()
    assert cfg.bootstrap() == 0
