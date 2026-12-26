"""Tests for kpi-reporting/netbox-sentinel-push.py.

Hermetic: the NetBox fetch and the azure-monitor-ingestion SDK are mocked at the module
seams (`fetch_all`, `_make_ingestion_client`), so neither network nor the Azure package is
required. Covers record mapping, dry-run-makes-no-upload, live success, upload-error → error
row, and empty input.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest


def _import_module():
    script = Path(__file__).resolve().parent.parent / "kpi-reporting" / "netbox-sentinel-push.py"
    spec = importlib.util.spec_from_file_location("netbox_sentinel_push", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_module()


# ---------------------------------------------------------------------------
# Mapping (pure)
# ---------------------------------------------------------------------------

def test_map_ip_record_full(mod):
    rec = {
        "id": 42, "address": "10.0.0.5/24", "dns_name": "host.lan",
        "status": {"value": "active"}, "role": {"value": "loopback"},
        "tenant": {"name": "Acme"}, "vrf": {"name": "VRF-A"}, "description": "core sw",
        "tags": [{"name": "prod"}, {"name": "net"}],
        "assigned_object": {"name": "eth0", "device": {"name": "sw1", "site": {"name": "HQ"}}},
    }
    row = mod._map_ip_record(rec, "2026-06-06T00:00:00Z")
    assert row["Address"] == "10.0.0.5/24"
    assert row["IPAddress"] == "10.0.0.5"           # host portion split off the CIDR
    assert row["DnsName"] == "host.lan"
    assert row["Status"] == "active"
    assert row["Role"] == "loopback"
    assert row["Tenant"] == "Acme"
    assert row["AssignedDevice"] == "sw1"
    assert row["AssignedInterface"] == "eth0"
    assert row["Site"] == "HQ"
    assert row["Vrf"] == "VRF-A"
    assert row["Tags"] == "prod,net"
    assert row["NetBoxId"] == 42
    assert row["TimeGenerated"] == "2026-06-06T00:00:00Z"


def test_map_ip_record_sparse_defaults_safely(mod):
    row = mod._map_ip_record({"address": "192.168.1.1/32"}, "T")
    assert row["IPAddress"] == "192.168.1.1"
    assert row["Status"] == "" and row["Tenant"] == "" and row["AssignedDevice"] == ""
    assert row["Site"] == "" and row["Tags"] == ""
    empty = mod._map_ip_record({}, "T")
    assert empty["Address"] == "" and empty["IPAddress"] == "" and empty["NetBoxId"] is None


# ---------------------------------------------------------------------------
# Upload boundary
# ---------------------------------------------------------------------------

def test_upload_success_all_sent(mod):
    client = MagicMock()
    sent, failed, errors = mod._upload(client, "dcr-id", "Custom-X_CL", [{"a": 1}])
    assert (sent, failed, errors) == (1, 0, [])
    kwargs = client.upload.call_args.kwargs
    assert kwargs["rule_id"] == "dcr-id" and kwargs["stream_name"] == "Custom-X_CL"


def test_upload_collects_failed_logs_via_on_error(mod):
    client = MagicMock()

    def fake_upload(rule_id, stream_name, logs, on_error):
        err = MagicMock()
        err.error = "chunk boom"
        err.failed_logs = [logs[0]]
        on_error(err)

    client.upload.side_effect = fake_upload
    sent, failed, errors = mod._upload(client, "dcr", "stream", [{"a": 1}, {"b": 2}])
    assert sent == 1 and failed == 1 and errors == ["chunk boom"]


# ---------------------------------------------------------------------------
# main — STAGE/PAUSE/SUBMIT-ish flow
# ---------------------------------------------------------------------------

class _AsyncCM:
    async def __aenter__(self):
        return MagicMock()

    async def __aexit__(self, *_a):
        return False


_REQUIRED_ENV = [
    "NETBOX_URL", "NETBOX_RO_API_KEY", "SENTINEL_DCE_URI", "SENTINEL_DCR_IMMUTABLE_ID",
    "SENTINEL_INGEST_STREAM", "SENTINEL_INGEST_AUTO_RW_CLIENT_ID",
    "SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET", "SENTINEL_INGEST_TENANT_ID",
]


def _set_env(monkeypatch):
    for k in _REQUIRED_ENV:
        monkeypatch.setenv(k, "https://nb.test" if k == "NETBOX_URL" else f"val-{k}")


def _patch_pipeline(mod, monkeypatch, raw):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "load_auto_rw", AsyncMock())
    cfg = MagicMock()
    cfg.netbox.page_size = 100
    monkeypatch.setattr(mod, "load_config", lambda: cfg)
    monkeypatch.setattr(mod, "make_client", lambda c: _AsyncCM())
    monkeypatch.setattr(mod, "fetch_all", AsyncMock(return_value=raw))
    captured: dict = {}
    monkeypatch.setattr(
        mod, "write_results_csv",
        lambda rows, stem: captured.update(rows=list(rows), stem=stem) or Path("x.csv"),
    )
    return captured


async def test_main_dry_run_makes_no_upload(mod, monkeypatch):
    _set_env(monkeypatch)
    cap = _patch_pipeline(mod, monkeypatch, [{"address": "10.0.0.1/24"}])
    monkeypatch.setattr(mod, "_make_ingestion_client",
                        MagicMock(side_effect=AssertionError("must not build client in dry-run")))
    rc = await mod.main(["--dry-run"])
    assert rc == 0
    assert cap["rows"][0]["status"] == "dry-run"


async def test_main_dry_run_does_not_load_auto_rw(mod, monkeypatch):
    """Verify load_auto_rw is NOT called during dry-run — no keyring touch."""
    _set_env(monkeypatch)
    cap = _patch_pipeline(mod, monkeypatch, [{"address": "10.0.0.1/24"}])
    # Override load_auto_rw with a separate mock to track calls independently
    load_auto_rw_mock = AsyncMock()
    monkeypatch.setattr(mod, "load_auto_rw", load_auto_rw_mock)
    monkeypatch.setattr(mod, "_make_ingestion_client",
                        MagicMock(side_effect=AssertionError("must not build client in dry-run")))
    rc = await mod.main(["--dry-run"])
    assert rc == 0
    assert cap["rows"][0]["status"] == "dry-run"
    load_auto_rw_mock.assert_not_called()


async def test_main_live_push_success(mod, monkeypatch):
    _set_env(monkeypatch)
    cap = _patch_pipeline(mod, monkeypatch, [{"address": "10.0.0.1/24"}, {"address": "10.0.0.2/24"}])
    fake_client = MagicMock()
    monkeypatch.setattr(mod, "_make_ingestion_client", MagicMock(return_value=fake_client))
    rc = await mod.main([])
    assert rc == 0
    fake_client.upload.assert_called_once()
    assert cap["rows"][0]["status"] == "ok"
    assert cap["rows"][0]["records_sent"] == 2


async def test_main_upload_failure_writes_error_row(mod, monkeypatch):
    _set_env(monkeypatch)
    cap = _patch_pipeline(mod, monkeypatch, [{"address": "10.0.0.1/24"}])
    monkeypatch.setattr(mod, "_make_ingestion_client",
                        MagicMock(side_effect=RuntimeError("auth fail")))
    rc = await mod.main([])
    assert rc == 1
    assert cap["rows"][0]["status"] == "error"
    assert "auth fail" in cap["rows"][0]["detail"]


async def test_main_empty_input_no_upload(mod, monkeypatch):
    _set_env(monkeypatch)
    cap = _patch_pipeline(mod, monkeypatch, [])
    monkeypatch.setattr(mod, "_make_ingestion_client",
                        MagicMock(side_effect=AssertionError("must not build client when empty")))
    rc = await mod.main([])
    assert rc == 0
    assert cap["rows"][0]["status"] == "ok"
    assert cap["rows"][0]["records_sent"] == 0
