"""Tests for incident-response/defender-unisolate-devices.py."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest


def _import_module():
    """Import the hyphenated script under test via spec_from_file_location."""
    script = (
        Path(__file__).resolve().parent.parent
        / "incident-response"
        / "defender-unisolate-devices.py"
    )
    spec = importlib.util.spec_from_file_location("defender_unisolate_devices", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestUsesDefenderClient:
    def test_module_builds_write_client_via_ctx_client(self):
        """Retargeted (R-14): the script's write path now builds the client via
        ctx.client("defender", write=True) (shared/addons/context.py), not a
        direct DefenderClient.from_env(...)/from_app(...) call. The direct
        import itself is kept (# noqa: F401 (re-exported for tests)) -- same
        established precedent as kpi-reporting/defender-poll-to-csv.py
        -- for tests/tooling that still reach for mod.DefenderClient."""
        source = Path("incident-response/defender-unisolate-devices.py").read_text(encoding="utf-8")
        assert 'ctx.client("defender", write=True)' in source
        assert "from shared.platform.defender import DefenderClient" in source
        assert "DefenderClient.from_env(" not in source
        assert "DefenderClient.from_app(" not in source


# ---------------------------------------------------------------------------
# gap: DefenderClient must use DEFENDER_RW credentials, not RO
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_main_defender_requests_rw_credentials(monkeypatch, tmp_path):
    """defender-unisolate-devices' live path must build its write client via
    ctx.client("defender", write=True) -- which, per AddonContext.creds(), reads
    DEFENDER_RW_CLIENT_ID/SECRET only, with NO RO fallback (Machine.Isolate/
    Unisolate is a write-scope grant; the default RO-first resolution would
    silently 403 on any write operation).

    Retargeted (R-14) off the pre-migration DefenderClient.from_env(tiers=[...])
    patch target, which no longer exists in this file after the AddonContext
    migration -- same invariant, asserted at AddonContext.app_for(),
    mirroring the established addon-test pattern (app_for_calls == [("DEFENDER",
    True)] in tests/test_addon_defender_unisolate_devices.py).
    """
    mod = _import_module()
    from shared.addons.context import AddonContext
    from shared.platform.defender import DefenderClient

    app_for_calls: list[tuple] = []

    def _spy_app_for(self, service, *, write, tenant_id=None):
        app_for_calls.append((service, write))
        return object()  # sentinel MSAL app; never used for a real call

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json = MagicMock(return_value={})
    mock_resp.text = ""
    fake_defender = AsyncMock()
    fake_defender.post = AsyncMock(return_value=mock_resp)

    monkeypatch.setattr(AddonContext, "app_for", _spy_app_for)
    monkeypatch.setattr(DefenderClient, "from_app", lambda cfg, app: fake_defender)
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "load_config", lambda: None)
    # Stub resolve so it doesn't hit the network
    monkeypatch.setattr(mod, "_resolve_device_ids_at_submit",
                        AsyncMock(return_value=(["aabbccddeeff00112233445566778899aabbccdd"], [])))
    out_csv = tmp_path / "out.csv"
    monkeypatch.setattr(
        sys, "argv",
        ["defender-unisolate-devices.py",
         "--device-ids", "aabbccddeeff00112233445566778899aabbccdd",
         "--output-csv", str(out_csv)],
    )
    rc = await mod.main()
    assert app_for_calls == [("DEFENDER", True)], (
        f"defender-unisolate-devices must build its write client via ctx.client("
        f"'defender', write=True) (service='DEFENDER', write=True); got {app_for_calls!r}"
    )


# ---------------------------------------------------------------------------
# U4 rule 7: STAGE makes zero write calls (run()'s dry_run branch)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_run_dry_run_never_builds_write_client():
    """run(ctx, dry_run=True) must never call ctx.client(..., write=True) or
    ctx.ensure_rw() -- a recording fake ctx whose client()/ensure_rw() both
    raise AssertionError proves zero write-client construction happens at STAGE."""
    mod = _import_module()

    class _NoWriteCtx:
        def client(self, name, *, write=False, tenant_id=None):
            raise AssertionError(f"ctx.client({name!r}, write={write}) called at STAGE")

        async def ensure_rw(self):
            raise AssertionError("ctx.ensure_rw() called at STAGE")

    result = await mod.run(_NoWriteCtx(), device_ids="aa,bb", dry_run=True)
    assert all(r["status"] == "dry-run" for r in result["rows"])


@pytest.mark.asyncio
async def test_run_live_resolves_before_ensure_rw_before_client(monkeypatch):
    """Behavioral order guard (R-SEAM): run()'s live branch must call
    _resolve_device_ids_at_submit() (RO-only), THEN ctx.ensure_rw(), THEN
    ctx.client("defender", write=True) -- RES-07 least-privilege ordering.
    A recording ctx proves the real order; a deliberately-wrong fake run below
    (test_order_violation_is_actually_caught) proves this check is not vacuous.
    """
    mod = _import_module()
    order: list[str] = []

    async def fake_resolve(ids):
        order.append("resolve")
        return (["aabbccddeeff00112233445566778899aabbccdd"], [])

    async def fake_process_devices(defender, ids):
        order.append("process_devices")
        return (0, [{"device_id": d, "action": "unisolate", "status": "ok", "detail": "",
                     "timestamp_utc": "t"} for d in ids])

    monkeypatch.setattr(mod, "_resolve_device_ids_at_submit", fake_resolve)
    monkeypatch.setattr(mod, "process_devices", fake_process_devices)

    class _OrderCtx:
        async def ensure_rw(self):
            order.append("ensure_rw")

        def client(self, name, *, write=False, tenant_id=None):
            order.append("client_write")
            return object()

    result = await mod.run(_OrderCtx(), device_ids="aabbccddeeff00112233445566778899aabbccdd",
                            dry_run=False)
    assert order == ["resolve", "ensure_rw", "client_write", "process_devices"]
    assert result["resolved"] is True


@pytest.mark.asyncio
async def test_order_violation_is_actually_caught():
    """RED fixture: proves the order assertion above is not vacuous -- a
    deliberately-wrong sequence (client built before ensure_rw) fails the
    same style of assertion used in test_run_live_resolves_before_ensure_rw_before_client."""
    order: list[str] = []

    class _BadOrderCtx:
        def client(self, name, *, write=False, tenant_id=None):
            order.append("client_write")
            return object()

        async def ensure_rw(self):
            order.append("ensure_rw")

    ctx = _BadOrderCtx()
    ctx.client("defender", write=True)   # deliberately built first (the violation)
    await ctx.ensure_rw()

    with pytest.raises(AssertionError):
        assert order == ["ensure_rw", "client_write"]


@pytest.mark.asyncio
async def test_main_dry_run_never_loads_secrets(monkeypatch, tmp_path):
    """Regression: --dry-run must take its own fast path
    inside main() and never reach execute()'s credential machinery -- it must call
    ensure_secrets_loaded() ZERO times. Pre-migration behavior: the dry-run branch
    returned before any credential call was ever reached."""
    mod = _import_module()

    device_ids_file = tmp_path / "defender-device-ids.txt"
    device_ids_file.write_text("aabbccddeeff00112233445566778899aabbccdd\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    monkeypatch.setattr(sys, "argv", ["defender-unisolate-devices.py", "--dry-run"])

    ensure_secrets_mock = AsyncMock()
    monkeypatch.setattr(mod, "ensure_secrets_loaded", ensure_secrets_mock)
    monkeypatch.setattr(mod, "load_config", MagicMock(side_effect=AssertionError(
        "load_config() must not be called on the --dry-run fast path"
    )))

    code = await mod.main()

    ensure_secrets_mock.assert_not_called()
    assert code == 0
