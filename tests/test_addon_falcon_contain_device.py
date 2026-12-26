"""Tests for incident-response/falcon_contain_device_addon.py AddonSpec wrapper.

Covers:
- Addon registered in incident_response_addons package with correct id/category/tier
- run() raises when ctx.falcon is None (offline / no creds) — fail-closed for RW action
- Multi-target input goes through InputSpec/parse_targets — each row carries target_id
  and reports its own ctx.progress(), instead of collapsing to one aggregate row
"""
import asyncio

from shared.addons.context import AddonContext
from shared.config import load as load_config


def test_falcon_contain_device_addon_registered():
    from shared.addons.registry import discover_addon_tree

    addons = {a.id: a for a in discover_addon_tree()}
    assert "falcon-contain-device" in addons
    spec = addons["falcon-contain-device"]
    assert spec.category == "response"
    assert spec.tier == "rw"
    assert spec.input is not None and spec.input.kind == "tokens"
    assert spec.emits_per_target_progress is True


def test_falcon_contain_device_addon_run_no_creds_raises_or_empty():
    from shared.addons.registry import discover_addon_tree

    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    # No Falcon credentials in an offline context — the addon must fail closed
    # (raise or return an explicit error), never silently no-op a write action.
    import pytest
    with pytest.raises(Exception):
        asyncio.run(addons["falcon-contain-device"].run(ctx, input_text="abc123", action="contain"))


def test_dry_run_never_calls_contain_devices(monkeypatch):
    from shared.addons.registry import discover_addon_tree
    # Must import via the incident-response/ path, not the incident_response_addons wrapper
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "incident-response"))
    import falcon_contain_device_addon as addon_mod

    called = {"contain": False}
    monkeypatch.setattr(
        addon_mod._module, "_contain_devices",
        lambda *a, **k: called.__setitem__("contain", True) or [],
    )
    # A fake ctx.falcon that answers get_device_details without a real network call.
    class _FakeAuth:
        pass
    class _FakeFalcon:
        auth = _FakeAuth()
        def service(self, cls):
            class _Svc:
                def get_device_details(self, ids):
                    return {"status_code": 200, "body": {"resources": [{"device_id": i} for i in ids]}}
            return _Svc()
    class _Ctx:
        falcon = _FakeFalcon()
        def progress(self, target_id, status, detail=""):
            pass

    addons = {a.id: a for a in discover_addon_tree()}
    result = asyncio.run(addons["falcon-contain-device"].run(
        _Ctx(), input_text="abc123", action="contain", dry_run=True,
    ))
    assert called["contain"] is False
    assert result  # some preview representation of the would-be action


def test_live_run_uses_ctx_falcon_auth_property_not_private_attr(monkeypatch):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "incident-response"))
    import falcon_contain_device_addon as addon_mod

    # ctx.falcon exposing ONLY the public .auth property (no ._auth) must still work —
    # proves the addon no longer reaches into the private attribute.
    class _FakeFalcon:
        @property
        def auth(self):
            return object()  # placeholder
        def service(self, cls):
            class _Svc:
                def get_device_details(self, ids):
                    return {"status_code": 200, "body": {"resources": [{"device_id": i} for i in ids]}}
            return _Svc()
    class _Ctx:
        falcon = _FakeFalcon()
        def client(self, name, *, write=False, tenant_id=None):
            return object()
        def progress(self, target_id, status, detail=""):
            pass

    # Patch the _contain_devices to track if it's called and return something.
    # _contain_devices now takes (falcon, device_ids, action, dry_run) -- an
    # already-built ctx.client("falcon", write=True) object as the first arg —
    # so the mock's signature must match the real one.
    async def _fake_contain(falcon, device_ids, action, dry_run):
        return [{"device_id": "abc123", "status": "contained"}]

    monkeypatch.setattr(addon_mod._module, "_contain_devices", _fake_contain)

    # Call addon_mod.run directly — discovery uses a synthetic sys.modules key so
    # patching addon_mod._module only affects the directly-imported module instance.
    result = asyncio.run(addon_mod.run(
        _Ctx(), input_text="abc123", action="contain", dry_run=False,
    ))
    assert result  # got a result from the live run


def test_submit_reports_per_target_progress_not_one_aggregate_row(monkeypatch):
    """AF review finding: without InputSpec, SUBMIT collapsed to one job row for the
    whole batch. With InputSpec/parse_targets wired in, each device gets its own
    target_id row and its own ctx.progress() call."""
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "incident-response"))
    import falcon_contain_device_addon as addon_mod

    # _contain_devices now takes (falcon, device_ids, action, dry_run).
    async def _fake_contain(falcon, device_ids, action, dry_run):
        return [
            {"device_id": i, "action": action, "status": "ok", "detail": ""} for i in device_ids
        ]

    monkeypatch.setattr(addon_mod._module, "_contain_devices", _fake_contain)

    class _FakeFalcon:
        @property
        def auth(self):
            return object()
        def service(self, cls):
            return object()
    class _Ctx:
        falcon = _FakeFalcon()
        def __init__(self):
            self.calls = []
        def client(self, name, *, write=False, tenant_id=None):
            return object()
        def progress(self, target_id, status, detail=""):
            self.calls.append((target_id, status, detail))

    ctx = _Ctx()
    result = asyncio.run(addon_mod.run(
        ctx, input_text="device-a,device-b", action="contain", dry_run=False,
    ))
    assert {r["target_id"] for r in result} == {"device-a", "device-b"}
    assert {c[0] for c in ctx.calls} == {"device-a", "device-b"}


def test_live_run_calls_real_contain_devices_with_matching_signature(monkeypatch):
    """Regression guard: exercises the REAL falcon-contain-device._contain_devices,
    not a mock standing in for it. A prior merge left the wrapper calling this
    function synchronously via run_in_executor with a stale 4-arg (falcon_hosts,
    ids, action, dry_run) shape, while the real function had become a 3-arg
    (device_ids, action, dry_run) async def that built its own FalconClient
    internally. Every mocked test above replaces _contain_devices outright and so
    never exercises the call boundary that actually broke.

    _contain_devices takes an already-built client as its first
    arg (ctx.client("falcon", write=True), strict RW-only) rather than building
    its own via FalconClient.create -- this test now fakes ctx.client(...) (the
    credential edge) instead of FalconClient.create."""
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "incident-response"))
    import falcon_contain_device_addon as addon_mod

    calls = []

    class _FakeAuth:
        pass

    class _FakeRwFalconClient:
        async def call(self, service_class, method_name, **kwargs):
            calls.append((service_class, method_name, kwargs))
            return [{"resource": "ok"}]

    class _FakeFalcon:
        auth = _FakeAuth()
        def service(self, cls):
            class _Svc:
                def get_device_details(self, ids):
                    return {"status_code": 200, "body": {"resources": [{"device_id": i} for i in ids]}}
            return _Svc()

    class _Ctx:
        falcon = _FakeFalcon()
        def __init__(self):
            self.calls = []
        def client(self, name, *, write=False, tenant_id=None):
            assert name == "falcon" and write is True
            return _FakeRwFalconClient()
        def progress(self, target_id, status, detail=""):
            self.calls.append((target_id, status, detail))

    ctx = _Ctx()
    result = asyncio.run(addon_mod.run(
        ctx, input_text="device-a,device-b", action="contain", dry_run=False,
    ))

    assert len(calls) == 1
    _svc, method_name, kwargs = calls[0]
    assert method_name == "perform_action"
    assert kwargs["ids"] == ["device-a", "device-b"]
    assert kwargs["action_name"] == "contain"
    assert {r["device_id"] for r in result} == {"device-a", "device-b"}
    assert all(r["status"] == "ok" for r in result)
