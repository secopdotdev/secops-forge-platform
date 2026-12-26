import logging
import pytest
from shared.config import resolve_app_credentials


def test_returns_ro_pair_when_present(monkeypatch):
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "ro-id")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "ro-secret")
    assert resolve_app_credentials(["DEFENDER_RO", "DEFENDER_RW"]) == ("ro-id", "ro-secret")


def test_partial_ro_falls_through_as_unit(monkeypatch):
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "ro-id")          # secret missing
    monkeypatch.delenv("DEFENDER_RO_CLIENT_SECRET", raising=False)
    monkeypatch.setenv("DEFENDER_RW_CLIENT_ID", "rw-id")
    monkeypatch.setenv("DEFENDER_RW_CLIENT_SECRET", "rw-secret")
    # MUST return the RW pair as a unit — never ("ro-id", "rw-secret").
    assert resolve_app_credentials(["DEFENDER_RO", "DEFENDER_RW"]) == ("rw-id", "rw-secret")


def test_rw_fallback_emits_warning(monkeypatch, caplog):
    monkeypatch.delenv("DEFENDER_RO_CLIENT_ID", raising=False)
    monkeypatch.delenv("DEFENDER_RO_CLIENT_SECRET", raising=False)
    monkeypatch.setenv("DEFENDER_RW_CLIENT_ID", "rw-id")
    monkeypatch.setenv("DEFENDER_RW_CLIENT_SECRET", "rw-secret")
    with caplog.at_level(logging.WARNING):
        resolve_app_credentials(["DEFENDER_RO", "DEFENDER_RW"])
    assert any("least-privilege degraded" in r.message for r in caplog.records)


def test_no_pair_exits(monkeypatch):
    for k in ("DEFENDER_RO_CLIENT_ID", "DEFENDER_RO_CLIENT_SECRET",
              "DEFENDER_RW_CLIENT_ID", "DEFENDER_RW_CLIENT_SECRET"):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(SystemExit):
        resolve_app_credentials(["DEFENDER_RO", "DEFENDER_RW"])
