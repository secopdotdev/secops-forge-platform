"""Tests for the bulk-alert-triage AddonSpec."""
import asyncio
import sys

import pytest

from shared.addons.context import AddonContext
from shared.addons.dispatch import AddonExecutionError, call_addon
from shared.addons.registry import discover_addon_tree


def test_bulk_alert_triage_addon_registered():
    from shared.addons.registry import discover_addon_tree
    addons = {a.id: a for a in discover_addon_tree()}
    assert "bulk-alert-triage" in addons
    assert addons["bulk-alert-triage"].category == "response"
    assert addons["bulk-alert-triage"].tier == "rw"


def test_bulk_alert_triage_addon_run_no_creds_returns_empty():
    from shared.config import load as load_config
    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    result = asyncio.run(addons["bulk-alert-triage"].run(ctx, dry_run=True, action="close",
                                                         input_text="alert_id\nA1\n"))
    assert result is not None


@pytest.mark.asyncio
async def test_bulk_alert_triage_addon_offline_raises_missing_credentials():
    """Retargeted (R-14): run()'s write client is now built via
    ctx.client("defender", write=True), which raises MissingCredentialsError
    directly (never silently degrades to a no-op / []) -- call_addon only wraps
    a SystemExit into AddonExecutionError (shared/addons/dispatch.py), so a
    missing write credential propagates as MissingCredentialsError itself,
    matching the established convention for every other migrated write addon
    (e.g. test_addon_defender_unisolate_devices.py::test_submit_without_rw_creds_raises)."""
    from shared.errors import MissingCredentialsError
    # Empty-env AddonContext with no credentials; expect MissingCredentialsError when submit is attempted
    with pytest.raises(MissingCredentialsError):
        await call_addon(_addon(), AddonContext(), params={"action": "close"}, dry_run=False,
                         input_text="alert_id\nA1\n")


@pytest.mark.asyncio
async def test_bulk_alert_triage_addon_dry_run_returns_preview(monkeypatch):
    # Mock triage_alerts to return dry-run results
    m = _m()
    async def mock_triage(defender, alert_ids, action, classification, assigned_to, dry_run):
        assert dry_run is True and defender is None
        return [{"alert_id": a, "status": "dry-run", "detail": ""} for a in alert_ids]

    monkeypatch.setattr(m._module, "triage_alerts", mock_triage)

    result = await call_addon(_addon(), AddonContext(), params={"action": "assign", "assigned_to": "soc@corp.com"},
                              dry_run=True, input_text="alert_id\nA1\n")
    assert isinstance(result, list)
    assert len(result) >= 1
    # Verify target_id is explicitly mapped from alert_id
    assert result[0]["target_id"] == "A1"
    assert result[0]["status"] == "dry-run"


def _addon():
    return {a.id: a for a in discover_addon_tree()}["bulk-alert-triage"]


def _m():
    return sys.modules[_addon().run.__module__]


@pytest.mark.asyncio
async def test_submit_patches_each_alert_and_reports_progress(monkeypatch):
    """Retargeted (R-14): the write client is now built via
    ctx.client("defender", write=True) -> ctx.app_for(...) -> DefenderClient.from_app(...)
    instead of DefenderClient.from_env(...) -- but triage_alerts() is mocked here
    (it never touches `defender`), so only ctx.app_for needs the "skip real MSAL
    build" patch; no DefenderClient patch target is needed at all."""
    m = _m()
    seen = []

    async def triage(defender, alert_ids, action, classification, assigned_to, dry_run):
        assert dry_run is False
        for a in alert_ids:
            m._module._emit_progress(a, "ok", "")
        return [{"alert_id": a, "status": "ok", "detail": ""} for a in alert_ids]

    monkeypatch.setattr(m._module, "triage_alerts", triage)

    ctx = AddonContext(env={"DEFENDER_RW_CLIENT_ID": "i", "DEFENDER_RW_CLIENT_SECRET": "s",
                            "DEFENDER_TENANT_ID": "t"},
                       progress=lambda tid, st, d="", **ex: seen.append((tid, st)))
    monkeypatch.setattr(ctx, "app_for", lambda *a, **k: object())  # skip real MSAL app build
    rows = await call_addon(_addon(), ctx, params={"action": "close"}, dry_run=False,
                            input_text="alert_id\nA1\nA2\n")
    assert [(r["target_id"], r["status"]) for r in rows] == [("A1", "ok"), ("A2", "ok")]
    assert seen == [("A1", "ok"), ("A2", "ok")]


@pytest.mark.asyncio
async def test_assign_without_assignee_is_refused_not_crash(monkeypatch):
    with pytest.raises(AddonExecutionError):
        await call_addon(_addon(), AddonContext(), params={"action": "assign"}, dry_run=True,
                         input_text="alert_id\nA1\n")


@pytest.mark.asyncio
async def test_submit_calls_patch_with_credentialed_defender_client(monkeypatch):
    """Credentialed-branch regression guard: triage_alerts(defender, alert_ids, ...)
    (incident-response/bulk-alert-triage.py) needs the async .patch()-capable
    DefenderClient — ctx.client("defender", write=True) must build a REAL
    DefenderClient (never a bare (client_id, secret) tuple) or the first
    triage_alerts() call to defender.patch(...) would blow up. Builds a
    create_autospec(DefenderClient) with .patch faked as the real PATCH HTTP edge,
    patches the GLOBAL DefenderClient.from_app (and ctx.app_for, to avoid a real
    MSAL call) so ctx.client(...) constructs THIS mock, and exercises the REAL
    triage_alerts() — never patches triage_alerts itself. Asserts the write method
    (.patch) is called once per alert, and that STAGE makes zero calls.

    Retargeted (R-14) off the pre-migration DefenderClient.from_env(...) patch
    target: bulk-alert-triage's run() now builds its write client via
    ctx.client("defender", write=True) -> ctx.app_for(...) -> DefenderClient.from_app(...),
    never DefenderClient.from_env(...)."""
    from unittest.mock import AsyncMock, MagicMock, create_autospec
    from shared.config import load as load_config
    from shared.platform.defender import DefenderClient

    m = _m()
    calls = []

    mock_defender = create_autospec(DefenderClient, instance=True)
    mock_defender.aclose = AsyncMock()

    async def _fake_patch(path, *, json=None):
        calls.append(path)
        resp = MagicMock()
        resp.status_code = 200
        resp.text = ""
        return resp

    mock_defender.patch = AsyncMock(side_effect=_fake_patch)
    monkeypatch.setattr(DefenderClient, "from_app", lambda cfg, app: mock_defender)

    cfg = load_config()
    ctx = AddonContext(cfg=cfg, env={"DEFENDER_RW_CLIENT_ID": "i", "DEFENDER_RW_CLIENT_SECRET": "s",
                            "DEFENDER_TENANT_ID": "t"})
    monkeypatch.setattr(ctx, "app_for", lambda *a, **k: object())  # skip real MSAL app build

    # STAGE (dry_run=True): should make zero patch calls
    rows_stage = await call_addon(_addon(), ctx, params={"action": "close"}, dry_run=True,
                                   input_text="alert_id\nA1\nA2\n")
    assert mock_defender.patch.await_count == 0
    assert len(rows_stage) == 2
    assert all(r["status"] == "dry-run" for r in rows_stage)

    # Reset for SUBMIT
    calls.clear()
    mock_defender.patch.reset_mock()

    # SUBMIT (dry_run=False): should make one patch call per alert
    rows_submit = await call_addon(_addon(), ctx, params={"action": "close",
                                                          "classification": "FalsePositive"},
                                   dry_run=False,
                                   input_text="alert_id\nA1\nA2\n")
    assert mock_defender.patch.await_count == 2
    assert calls == ["/api/alerts/A1", "/api/alerts/A2"]
    assert len(rows_submit) == 2
    assert all(r["status"] == "ok" for r in rows_submit)
