"""Tests for incident-response/defender-unisolate-devices.py.

Coverage:
  - _load_device_ids_file: missing file -> [] (BUG-4 regression), comment/blank skipping
  - default input filename matches the documented 'defender-device-ids.txt' (DRIFT-1)
  - _resolve_device_ids: --device-ids parsing
  - process_devices: 201 success rows; the 400 active-isolate -> cancel -> retry-201 path,
    preserving the original `failures` semantics (cancel-retry success still counts).
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest


def _import_module():
    """Import the script under test (hyphenated filename → load by path)."""
    script = Path(__file__).resolve().parent.parent / "incident-response" / "defender-unisolate-devices.py"
    spec = importlib.util.spec_from_file_location("defender_unisolate_devices", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_default_input_filename_matches_docs():
    """DRIFT-1: the default input file must be the documented name, which exists in-repo."""
    mod = _import_module()
    assert mod.DEFAULT_DEVICE_IDS_FILE == "defender-device-ids.txt"


def test_load_device_ids_file_missing_returns_empty(tmp_path):
    """BUG-4 regression: a missing file yields [] (caller exits 2), never FileNotFoundError."""
    mod = _import_module()
    assert mod._load_device_ids_file(str(tmp_path / "nope.txt")) == []


def test_load_device_ids_file_skips_comments_and_blanks(tmp_path):
    mod = _import_module()
    f = tmp_path / "ids.txt"
    f.write_text("# comment\n\nID1\n  ID2  \n# another\nID3\n", encoding="utf-8")
    assert mod._load_device_ids_file(str(f)) == ["ID1", "ID2", "ID3"]


def test_resolve_device_ids_from_flag():
    mod = _import_module()
    args = SimpleNamespace(device_ids="a, b ,,c", input_csv=None)
    assert mod._resolve_device_ids(args) == ["a", "b", "c"]


@pytest.mark.asyncio
async def test_process_devices_success(monkeypatch):
    mod = _import_module()
    monkeypatch.setattr(mod, "DELAY_BETWEEN_REQUESTS_SECONDS", 0)
    # Migration: process_devices(defender, device_ids) — defender is a DefenderClient,
    # unisolate_machine(defender, device_id, comment) uses defender.post() internally.

    async def fake_unisolate(defender, device_id, comment):
        return 201, {}, json.dumps({"id": "act1", "status": "Pending"})

    monkeypatch.setattr(mod, "unisolate_machine", fake_unisolate)

    failures, rows = await mod.process_devices(MagicMock(), ["d1"])
    assert failures == 0
    assert rows[0]["status"] == "ok"


@pytest.mark.asyncio
async def test_process_devices_active_isolate_cancel_and_retry(monkeypatch):
    mod = _import_module()
    monkeypatch.setattr(mod, "DELAY_BETWEEN_REQUESTS_SECONDS", 0)

    body_400 = (
        "Cannot unisolate device because Isolate action: "
        "123e4567-e89b-12d3-a456-426614174000"
    )
    calls = {"n": 0}

    async def fake_unisolate(defender, device_id, comment):
        calls["n"] += 1
        if calls["n"] == 1:
            return 400, {}, body_400
        return 201, {}, json.dumps({"id": "act2", "status": "Pending"})

    async def fake_cancel(defender, machine_action_id, comment):
        return 200, {}, "{}"

    monkeypatch.setattr(mod, "unisolate_machine", fake_unisolate)
    monkeypatch.setattr(mod, "cancel_machine_action", fake_cancel)

    failures, rows = await mod.process_devices(MagicMock(), ["d1"])
    assert calls["n"] == 2            # original call + retry after cancel
    assert rows[0]["status"] == "ok"  # retry succeeded -> true terminal outcome
    assert failures == 1              # preserved semantics: else-branch increment not reverted


# ---------------------------------------------------------------------------
# main() -- SUBMIT-only resolution via shared.resolve (RES-01): a raw 40-hex id
# skips resolve entirely; a hostname resolves and acts on the resolved id; an
# ambiguous resolve REFUSES (never a destructive unisolate call).
# ---------------------------------------------------------------------------

_DEV1 = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"


def _fake_ident(mod, **kw):
    defaults = dict(platform="defender", tenant_id="t-a", tenant_name="Alpha", native_id=_DEV1)
    defaults.update(kw)
    return mod.ResolvedIdentity(**defaults)


@pytest.mark.asyncio
async def test_main_execute_hex_device_id_skips_shared_resolve(monkeypatch, tmp_path):
    mod = _import_module()
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())
    # Migration: the write client is now built via
    # ctx.client("defender", write=True) -> AddonContext.app_for() + DefenderClient.from_app(),
    # not DefenderClient.from_env() -- retarget the patch onto that path.
    from shared.addons.context import AddonContext
    monkeypatch.setattr(AddonContext, "app_for", lambda self, service, *, write, tenant_id=None: object())
    monkeypatch.setattr(mod.DefenderClient, "from_app", lambda cfg, app: MagicMock())
    monkeypatch.setattr(mod, "build_device_providers",
                        MagicMock(side_effect=AssertionError("must not resolve a raw hex device id")))
    monkeypatch.setattr(mod, "process_devices", AsyncMock(return_value=(0, [{
        "device_id": _DEV1, "action": "unisolate", "status": "ok", "detail": "",
        "timestamp_utc": "2026-01-01T00:00:00+00:00",
    }])))
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem, output_path=None: tmp_path / "x.csv")
    monkeypatch.setattr(sys, "argv", ["defender-unisolate-devices.py", "--device-ids", _DEV1])
    rc = await mod.main()
    assert rc == 0


@pytest.mark.asyncio
async def test_main_execute_hostname_resolves_then_acts_on_resolved_id(monkeypatch, tmp_path):
    mod = _import_module()
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())
    # Migration: retarget onto ctx.client("defender", write=True)'s
    # AddonContext.app_for() + DefenderClient.from_app() path (see sibling fix above).
    from shared.addons.context import AddonContext
    monkeypatch.setattr(AddonContext, "app_for", lambda self, service, *, write, tenant_id=None: object())
    monkeypatch.setattr(mod.DefenderClient, "from_app", lambda cfg, app: MagicMock())
    monkeypatch.setattr(mod, "build_device_providers", lambda: [])
    ident = _fake_ident(mod, label="win-01.corp.com")

    async def fake_resolve_device(identifier, *, providers):
        assert identifier == "win-01.corp.com"
        return mod.ResolveResult(identifier=identifier, matched=[ident], searched=["defender/Alpha"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)
    process_devices = AsyncMock(return_value=(0, []))
    monkeypatch.setattr(mod, "process_devices", process_devices)
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem, output_path=None: tmp_path / "x.csv")
    monkeypatch.setattr(sys, "argv", ["defender-unisolate-devices.py", "--device-ids", "win-01.corp.com"])
    rc = await mod.main()
    assert rc == 0
    process_devices.assert_awaited_once()
    await_args = process_devices.await_args
    # process_devices(defender, device_ids) — args[0]=defender, args[1]=device_ids
    assert await_args is not None and await_args.args[1] == [_DEV1]   # resolved id, not raw hostname


@pytest.mark.asyncio
async def test_main_execute_ambiguous_hostname_aborts_no_destructive_call(monkeypatch, tmp_path):
    mod = _import_module()
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock(side_effect=AssertionError("must not unlock RW")))
    monkeypatch.setattr(mod, "build_device_providers", lambda: [])
    a = _fake_ident(mod, tenant_name="Alpha", native_id=_DEV1, label="web-01")
    b = _fake_ident(mod, tenant_name="Bravo", native_id="b" * 40, label="web-01")

    async def fake_resolve_device(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=[a, b], searched=["defender/Alpha", "defender/Bravo"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)
    process_devices = AsyncMock(side_effect=AssertionError("must not act on an ambiguous resolve"))
    monkeypatch.setattr(mod, "process_devices", process_devices)
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem, output_path=None: tmp_path / "x.csv")
    monkeypatch.setattr(sys, "argv", ["defender-unisolate-devices.py", "--device-ids", "web-01"])
    rc = await mod.main()
    assert rc == 1
    process_devices.assert_not_awaited()


class _CM:
    async def __aenter__(self): return MagicMock()
    async def __aexit__(self, *a): return False
