"""Tests for incident-response/falcon-contain-device.py.

Coverage targets:
  - _resolve_hostnames_via_shared: hostname resolution via shared.resolve (SUBMIT-only)
  - _contain_devices: contain / lift_containment action dispatch
  - CSV input parsing (device_id and hostname columns)
  - Dry-run returns expected rows without calling Falcon or shared.resolve
  - API error response produces status='error' rows
"""
from __future__ import annotations

import io
import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def _import_module():
    """Import the script under test. Adjusts sys.path for hyphenated filename."""
    import importlib.util
    script = Path(__file__).resolve().parent.parent / "incident-response" / "falcon-contain-device.py"
    spec = importlib.util.spec_from_file_location("falcon_contain_device", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# _resolve_hostnames_via_shared -- SUBMIT-only shared.resolve wiring (RES-01)
# ---------------------------------------------------------------------------

def _fake_ident(mod, **kw):
    defaults = dict(platform="falcon", tenant_id="cid-1", tenant_name="Falcon", native_id="a" * 32)
    defaults.update(kw)
    return mod.ResolvedIdentity(**defaults)


@pytest.mark.asyncio
async def test_resolve_hostnames_via_shared_resolves_unique_match():
    mod = _import_module()
    ident = _fake_ident(mod, native_id="abc123def456" + "0" * 20, label="MACHINE01")

    async def fake_resolve_device(identifier, *, providers):
        assert identifier == "MACHINE01"
        return mod.ResolveResult(identifier=identifier, matched=[ident], searched=["falcon/Falcon"])

    with patch.object(mod, "build_device_providers", return_value=[]), \
         patch.object(mod, "resolve_device", fake_resolve_device):
        resolved, error_rows = await mod._resolve_hostnames_via_shared(["MACHINE01"], "contain")

    assert resolved == {"MACHINE01": ident.native_id}
    assert error_rows == []


@pytest.mark.asyncio
async def test_resolve_hostnames_via_shared_zero_match_becomes_error_row():
    mod = _import_module()

    async def fake_resolve_device(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=[], searched=["falcon/Falcon"])

    with patch.object(mod, "build_device_providers", return_value=[]), \
         patch.object(mod, "resolve_device", fake_resolve_device):
        resolved, error_rows = await mod._resolve_hostnames_via_shared(["UNKNOWN-HOST"], "contain")

    assert resolved == {}
    assert len(error_rows) == 1
    assert error_rows[0]["status"] == "error"
    assert "0 targets matched" in error_rows[0]["detail"]


@pytest.mark.asyncio
async def test_resolve_hostnames_via_shared_ambiguous_becomes_error_row_never_included():
    """An ambiguous (>1 match) hostname refuses -- it must never appear in the resolved
    map that feeds the destructive contain/lift call (RES-06)."""
    mod = _import_module()
    a = _fake_ident(mod, tenant_name="Alpha", native_id="a" * 32, label="web-01")
    b = _fake_ident(mod, tenant_name="Bravo", native_id="b" * 32, label="web-01")

    async def fake_resolve_device(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=[a, b], searched=["falcon/Alpha", "falcon/Bravo"])

    with patch.object(mod, "build_device_providers", return_value=[]), \
         patch.object(mod, "resolve_device", fake_resolve_device):
        resolved, error_rows = await mod._resolve_hostnames_via_shared(["web-01"], "contain")

    assert resolved == {}
    assert len(error_rows) == 1 and error_rows[0]["status"] == "error"
    assert "Alpha" in error_rows[0]["detail"] and "Bravo" in error_rows[0]["detail"]


# ---------------------------------------------------------------------------
# _contain_devices
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_contain_devices_dry_run_returns_dry_run_rows():
    mod = _import_module()
    rows = await mod._contain_devices(None, ["id1", "id2"], "contain", dry_run=True)
    assert len(rows) == 2
    assert all(r["status"] == "dry-run" for r in rows)


@pytest.mark.asyncio
async def test_contain_devices_success():
    """_contain_devices now takes an already-built Falcon client (ctx.client(
    "falcon", write=True)) instead of building its own via FalconClient.create."""
    mod = _import_module()
    mock_client = AsyncMock()
    mock_client.call = AsyncMock(return_value=[])  # Empty resources on 2xx

    rows = await mod._contain_devices(mock_client, ["id1"], "contain", dry_run=False)
    assert rows[0]["status"] == "ok"


@pytest.mark.asyncio
async def test_contain_devices_api_error_returns_error_row():
    mod = _import_module()
    mock_client = AsyncMock()
    mock_client.call = AsyncMock(side_effect=RuntimeError("HTTP 403: Insufficient permissions"))

    rows = await mod._contain_devices(mock_client, ["id1"], "contain", dry_run=False)
    assert rows[0]["status"] == "error"
    assert "Insufficient permissions" in rows[0]["detail"]


# ---------------------------------------------------------------------------
# main() — gap-013: a --device-ids dry-run must need no RW unlock or real
# FalconPy client (no resolution needed, so no reason to construct one).
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_main_dry_run_device_ids_never_builds_falcon_client(monkeypatch, tmp_path):
    mod = _import_module()
    monkeypatch.setattr(mod, "unlock_rw",
                        AsyncMock(side_effect=AssertionError("no unlock in dry-run")))
    monkeypatch.setattr(mod, "write_results_csv",
                        lambda rows, stem, output_path=None: tmp_path / "x.csv")
    monkeypatch.setattr(
        sys, "argv",
        ["falcon-contain-device.py", "--device-ids", "id1,id2", "--dry-run"],
    )
    rc = await mod.main()
    assert rc == 0


# ---------------------------------------------------------------------------
# main() -- hostname path: STAGE stays credential-free (RES-01); SUBMIT resolves
# via shared.resolve and REFUSES (no destructive call) on an ambiguous resolve.
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_main_dry_run_hostname_never_resolves_or_unlocks(monkeypatch, tmp_path):
    """--hostname --dry-run must need no credentials and no shared.resolve lookup --
    previously this path unlocked RW and built a live Falcon client even in dry-run."""
    mod = _import_module()
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock(side_effect=AssertionError("no unlock in dry-run")))
    monkeypatch.setattr(mod, "resolve_device", AsyncMock(side_effect=AssertionError("no resolve in dry-run")))
    monkeypatch.setattr(mod, "write_results_csv",
                        lambda rows, stem, output_path=None: tmp_path / "x.csv")
    monkeypatch.setattr(
        sys, "argv",
        ["falcon-contain-device.py", "--hostname", "MACHINE01", "--dry-run"],
    )
    rc = await mod.main()
    assert rc == 0


@pytest.mark.asyncio
async def test_main_submit_hostname_resolves_then_acts_on_resolved_native_id(monkeypatch, tmp_path):
    mod = _import_module()
    monkeypatch.setenv("FALCON_RW_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RW_CLIENT_SECRET", "secret")
    # ctx.client("falcon", write=True) builds a real FalconClient (no network call,
    # just OAuth2 object construction) and requires FALCON_CLOUD to be set -- this
    # build now happens in main() itself (not inside the now-mocked _contain_devices).
    monkeypatch.setenv("FALCON_CLOUD", "us-1")
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())
    monkeypatch.setattr(mod, "build_device_providers", lambda: [])
    ident = mod.ResolvedIdentity(platform="falcon", tenant_id="cid-1", tenant_name="Falcon",
                                 native_id="a" * 32, label="MACHINE01")

    async def fake_resolve_device(identifier, *, providers):
        assert identifier == "MACHINE01"
        return mod.ResolveResult(identifier=identifier, matched=[ident], searched=["falcon/Falcon"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)

    contain = AsyncMock(return_value=[{
        "device_id": "a" * 32, "action": "contain", "status": "ok",
        "detail": "", "timestamp_utc": "2026-01-01T00:00:00+00:00",
    }])
    monkeypatch.setattr(mod, "_contain_devices", contain)
    monkeypatch.setattr(mod, "write_results_csv",
                        lambda rows, stem, output_path=None: tmp_path / "x.csv")
    monkeypatch.setattr(
        sys, "argv",
        ["falcon-contain-device.py", "--hostname", "MACHINE01", "--action", "contain"],
    )
    rc = await mod.main()
    assert rc == 0
    # Acted on the RESOLVED native_id, not the raw hostname. args[0] is now the
    # ctx-built Falcon client (ctx.client("falcon", write=True)); device_ids moved
    # to args[1].
    contain.assert_called_once()
    assert contain.call_args.args[1] == ["a" * 32]


@pytest.mark.asyncio
async def test_main_submit_missing_rw_creds_clean_exit_not_traceback(monkeypatch, tmp_path, capsys):
    """Regression test: FALCON_RW_CLIENT_ID/
    SECRET entirely absent (not merely locked) must produce a clean single-line
    stderr message and return 1 -- not an unhandled MissingCredentialsError
    traceback. Still goes through ctx.aclose() via the existing finally."""
    mod = _import_module()
    monkeypatch.delenv("FALCON_RW_CLIENT_ID", raising=False)
    monkeypatch.delenv("FALCON_RW_CLIENT_SECRET", raising=False)
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())
    monkeypatch.setattr(
        sys, "argv",
        ["falcon-contain-device.py", "--device-ids", "a" * 32, "--action", "contain"],
    )
    rc = await mod.main()
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.err.strip() != ""
    assert len(captured.err.strip().splitlines()) == 1
    assert "Traceback" not in captured.err


@pytest.mark.asyncio
async def test_main_submit_ambiguous_hostname_aborts_no_destructive_call(monkeypatch, tmp_path):
    mod = _import_module()
    monkeypatch.setenv("FALCON_RW_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RW_CLIENT_SECRET", "secret")
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock(side_effect=AssertionError("must not unlock RW")))
    monkeypatch.setattr(mod, "build_device_providers", lambda: [])
    a = mod.ResolvedIdentity(platform="falcon", tenant_id="cid-1", tenant_name="Alpha", native_id="a" * 32, label="web-01")
    b = mod.ResolvedIdentity(platform="falcon", tenant_id="cid-2", tenant_name="Bravo", native_id="b" * 32, label="web-01")

    async def fake_resolve_device(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=[a, b], searched=["falcon/Alpha", "falcon/Bravo"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)
    contain = MagicMock(side_effect=AssertionError("must not contain on an ambiguous resolve"))
    monkeypatch.setattr(mod, "_contain_devices", contain)
    monkeypatch.setattr(mod, "write_results_csv",
                        lambda rows, stem, output_path=None: tmp_path / "x.csv")
    monkeypatch.setattr(
        sys, "argv",
        ["falcon-contain-device.py", "--hostname", "web-01", "--action", "contain"],
    )
    rc = await mod.main()
    assert rc == 1
    contain.assert_not_called()


# ---------------------------------------------------------------------------
# FalconClient migration — test that module imports FalconClient
# ---------------------------------------------------------------------------

class TestUsesFalconClient:
    def test_module_imports_falcon_client(self):
        source = Path("incident-response/falcon-contain-device.py").read_text(encoding="utf-8")
        assert "from shared.platform.falcon import FalconClient" in source
