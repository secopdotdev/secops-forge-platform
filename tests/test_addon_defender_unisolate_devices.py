"""Tests for the defender-unisolate-devices AddonSpec."""
import asyncio


def test_defender_unisolate_devices_addon_registered():
    from shared.addons.registry import discover_addon_tree
    addons = {a.id: a for a in discover_addon_tree()}
    assert "defender-unisolate-devices" in addons
    assert addons["defender-unisolate-devices"].category == "response"
    assert addons["defender-unisolate-devices"].tier == "rw"


def test_defender_unisolate_devices_offline_returns_empty_list():
    from shared.addons.registry import discover_addon_tree
    from shared.addons.context import AddonContext
    from shared.config import load as load_config
    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    # dry_run with minimal input returns a dry-run row
    result = asyncio.run(addons["defender-unisolate-devices"].run(ctx, dry_run=True, input_text="device_id,hostname\ntest-device,\n"))
    assert len(result) == 1
    assert result[0]["status"] == "dry-run"


def test_defender_unisolate_devices_dry_run_returns_preview():
    from shared.addons.registry import discover_addon_tree
    from shared.addons.context import AddonContext
    from shared.config import load as load_config
    import unittest.mock as mock
    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    ctx.defender = mock.MagicMock()
    result = asyncio.run(addons["defender-unisolate-devices"].run(ctx, dry_run=True,
                                                                   input_text="device_id\naaa40\n"))
    assert isinstance(result, list)
    assert len(result) == 1
    assert result[0]["status"] == "dry-run"


import pytest
from unittest.mock import AsyncMock, MagicMock, create_autospec

from shared.addons.context import AddonContext
from shared.addons.dispatch import call_addon
from shared.addons.registry import discover_addon_tree
from shared.platform.defender import DefenderClient

ID40 = "a" * 40


def _addon():
    return {a.id: a for a in discover_addon_tree()}["defender-unisolate-devices"]


def _mod():
    import sys
    return sys.modules[_addon().run.__module__]


@pytest.mark.asyncio
async def test_stage_makes_no_calls_and_keys_rows(monkeypatch):
    """Retargeted (R-14): the write client is now built via
    ctx.client("defender", write=True) rather than a module-level DefenderClient
    name, so the STAGE-makes-zero-calls guard is asserted at ctx.client() itself."""
    m = _mod()
    monkeypatch.setattr(m._module, "process_devices", lambda *a, **k: pytest.fail("write at STAGE"))
    ctx = AddonContext()
    monkeypatch.setattr(
        ctx, "client",
        lambda *a, **k: pytest.fail("write client built at STAGE"),
    )
    rows = await call_addon(_addon(), ctx, params={}, dry_run=True,
                            input_text=f"device_id,hostname\n{ID40},\n,host-b\n")
    assert [(r["target_id"], r["status"]) for r in rows] == [(ID40, "dry-run"), ("host-b", "dry-run")]


@pytest.mark.asyncio
async def test_submit_resolves_per_target_and_unisolates(monkeypatch):
    """Credentialed-branch regression guard: process_devices(defender, device_ids)
    (incident-response/defender-unisolate-devices.py) needs the async .post()-capable
    DefenderClient — a prior wrapper version passed ctx.creds("DEFENDER", write=True),
    which returns a (client_id, secret) tuple, not a client, and would blow up the first
    time process_devices called defender.post(...). Builds a create_autospec(DefenderClient)
    with .post faked as the real unisolate/cancel HTTP edge, patches the GLOBAL
    DefenderClient.from_app (and ctx.app_for, to avoid a real MSAL call) so
    ctx.client("defender", write=True) constructs THIS mock, and exercises the REAL
    process_devices()/unisolate_machine() — never patches process_devices itself.
    Asserts the write method (.post) is called once per resolved device.

    Retargeted (R-14) off the pre-migration `m.DefenderClient` patch target
    (run() no longer imports DefenderClient directly — it builds the write
    client via ctx.client("defender", write=True))."""
    from shared.config import load as load_config
    m = _mod()
    calls = []

    async def resolve(ids):
        if ids == ["host-b"]:
            return (["b" * 40], [])
        elif all(len(i) == 40 for i in ids):  # already device IDs
            return (ids, [])
        else:
            return ([], [{"status": "error", "detail": "ambiguous"}])

    monkeypatch.setattr(m._module, "_resolve_device_ids_at_submit", resolve)

    mock_defender = create_autospec(DefenderClient, instance=True)
    mock_defender.aclose = AsyncMock()

    async def _fake_post(path, *, json=None):
        calls.append(path)
        resp = MagicMock()
        resp.status_code = 201
        resp.headers = {}
        resp.text = '{"id": "action-1", "status": "Succeeded"}'
        return resp

    mock_defender.post = AsyncMock(side_effect=_fake_post)
    monkeypatch.setattr(DefenderClient, "from_app", lambda cfg, app: mock_defender)

    cfg = load_config()
    ctx = AddonContext(cfg=cfg, env={"DEFENDER_RW_CLIENT_ID": "i", "DEFENDER_RW_CLIENT_SECRET": "s",
                            "DEFENDER_TENANT_ID": "t"})
    monkeypatch.setattr(ctx, "app_for", lambda *a, **k: object())  # skip real MSAL app build

    rows = await call_addon(_addon(), ctx, params={}, dry_run=False,
                            input_text=f"device_id,hostname\n{ID40},\n,host-b\n,host-c\n")

    # 2 resolved devices (ID40, "b"*40) -> process_devices -> 2 real unisolate_machine()
    # calls -> 2 defender.post() calls (the write method), never patched directly.
    assert mock_defender.post.await_count == 2
    assert calls == [f"/machines/{ID40}/unisolate", f"/machines/{'b' * 40}/unisolate"]
    mock_defender.aclose.assert_awaited_once()
    got = {r["target_id"]: r["status"] for r in rows}
    assert got == {ID40: "ok", "host-b": "ok", "host-c": "error"}


@pytest.mark.asyncio
async def test_submit_without_rw_creds_raises():
    from shared.addons.context import MissingCredentialsError
    with pytest.raises(MissingCredentialsError):
        await call_addon(_addon(), AddonContext(), params={}, dry_run=False,
                         input_text=f"device_id\n{ID40}\n")


@pytest.mark.asyncio
async def test_submit_builds_defender_client_via_from_app(monkeypatch):
    """The reach-in `defender._app = ctx.app_for(...)` must be retired: run() builds its
    RW-backed DefenderClient via ctx.client("defender", write=True), which internally
    resolves to DefenderClient.from_app(ctx.cfg, app).

    Retargeted (R-14) off the pre-migration `m.DefenderClient` patch target —
    patches the GLOBAL DefenderClient.from_app instead, since ctx.client(...)
    resolves the class via the platform registry, not a module-level import.
    The app_for_calls == [("DEFENDER", True)] assertion and its surrounding
    monkeypatch.setattr(ctx, "app_for", fake_app_for) setup are UNCHANGED (per
    these must stay byte-identical)."""
    from shared.config import load as load_config

    m = _mod()
    calls = []

    async def resolve(ids):
        return (ids, [])
    monkeypatch.setattr(m._module, "_resolve_device_ids_at_submit", resolve)

    async def process_devices(defender, device_ids):
        return ([], [{"device_id": d, "status": "ok", "detail": ""} for d in device_ids])
    monkeypatch.setattr(m._module, "process_devices", process_devices)

    fake_app = object()
    fake_defender = MagicMock()
    fake_defender.aclose = AsyncMock()

    def fake_from_app(cfg, app):
        calls.append(app)
        return fake_defender

    monkeypatch.setattr(DefenderClient, "from_app", fake_from_app)

    cfg = load_config()
    ctx = AddonContext(cfg=cfg, env={"DEFENDER_RW_CLIENT_ID": "i", "DEFENDER_RW_CLIENT_SECRET": "s",
                            "DEFENDER_TENANT_ID": "t"})
    app_for_calls = []

    def fake_app_for(service, *, write, tenant_id=None):
        app_for_calls.append((service, write))
        return fake_app
    monkeypatch.setattr(ctx, "app_for", fake_app_for)

    rows = await call_addon(_addon(), ctx, params={}, dry_run=False,
                            input_text=f"device_id\n{ID40}\n")

    assert calls == [fake_app]
    assert app_for_calls == [("DEFENDER", True)]  # RW write credential tier
    assert {r["target_id"]: r["status"] for r in rows} == {ID40: "ok"}
    fake_defender.aclose.assert_awaited_once()
