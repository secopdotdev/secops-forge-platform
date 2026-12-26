"""Tests for utilities/ioc_pusher_addon.py AddonSpec wrapper.

Covers:
- Addon registered in utilities package with correct id/tier
- run() returns [] gracefully when ctx.falcon and ctx.defender are both None (offline)
- dry_run=True with no clients still returns [] (offline guard fires first)
"""
import asyncio

from shared.addons.context import AddonContext
from shared.config import load as load_config


def test_ioc_pusher_addon_registered():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("utilities")}
    assert "ioc-pusher" in addons
    assert addons["ioc-pusher"].tier == "rw"
    assert addons["ioc-pusher"].category == "response"


def test_ioc_pusher_addon_run_no_creds_raises():
    import pytest
    from shared.addons.registry import discover_addons
    from shared.addons.context import MissingCredentialsError

    addons = {a.id: a for a in discover_addons("utilities")}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    # Both ctx.falcon and ctx.defender are None — offline guard raises
    with pytest.raises(MissingCredentialsError):
        asyncio.run(
            addons["ioc-pusher"].run(ctx, iocs="ip:1.2.3.4", dry_run=True)
        )


def test_dry_run_calls_real_push_functions_with_matching_signature():
    """Regression guard: exercises the REAL ioc-pusher._push_to_crowdstrike_sync
    and _push_to_defender in dry-run mode, not mocks. A prior merge left the
    wrapper calling _push_to_crowdstrike_sync via run_in_executor with 5 stale
    positional args and _push_to_defender with 4 stale positional args, while
    both real functions had become 2- and 3-arg async defs respectively. Neither
    real function touches its client in dry-run mode, so this exercises the call
    shape without needing network fakes.

    Here the "is this platform available" check for
    dry_run uses the plain ctx.falcon/ctx.defender fields (STAGE must not
    require ctx.client(name, write=True), i.e. an RW unlock) -- so the fake
    ctx needs those attributes populated, not a working .client()."""
    from shared.addons.registry import discover_addons

    class _Ctx:
        falcon = object()
        defender = object()
        def __init__(self):
            self.warnings = []
        def client(self, name, *, write=False, tenant_id=None):
            return object()
        class log:
            def warning(self, *a, **k):
                pass

    addons = {a.id: a for a in discover_addons("utilities")}
    result = asyncio.run(addons["ioc-pusher"].run(
        _Ctx(), iocs="ip:1.2.3.4,domain:evil.example", dry_run=True,
    ))

    by_platform = {(r["platform"]): r for r in result}
    assert by_platform["crowdstrike"]["status"] == "dry-run"
    assert by_platform["defender"]["status"] == "dry-run"


def test_dry_run_stage_does_not_require_rw_unlock():
    """Regression test: STAGE (dry_run=True)
    must not need RW credentials. Simulates the normal/default state before an
    operator unlocks RW: ctx.falcon/ctx.defender (RO-fallback-aware prebuilt
    fields) are populated because RO creds are present, but
    ctx.client(name, write=True) raises MissingCredentialsError because RW is
    locked. Before the fix, run() called ctx.client(name, write=True)
    unconditionally even for dry_run=True, so this raised MissingCredentialsError
    (HTTP 503 at the API layer) instead of returning a dry-run preview."""
    from shared.addons.registry import discover_addons
    from shared.addons.context import MissingCredentialsError

    class _Ctx:
        falcon = object()    # RO creds present -> prebuilt field populated
        defender = object()  # RO creds present -> prebuilt field populated
        def client(self, name, *, write=False, tenant_id=None):
            # RW locked: the strict write=True client always raises, even
            # though ctx.falcon/ctx.defender above are populated.
            raise MissingCredentialsError(f"{name} RW CLIENT_ID/CLIENT_SECRET not loaded — unlock RW credentials")
        class log:
            def warning(self, *a, **k):
                pass

    addons = {a.id: a for a in discover_addons("utilities")}
    result = asyncio.run(addons["ioc-pusher"].run(
        _Ctx(), iocs="ip:1.2.3.4,domain:evil.example", dry_run=True,
    ))

    by_platform = {(r["platform"]): r for r in result}
    assert by_platform["crowdstrike"]["status"] == "dry-run"
    assert by_platform["defender"]["status"] == "dry-run"


def test_live_run_calls_real_push_to_crowdstrike_sync_with_matching_signature():
    """Regression guard: exercises the REAL _push_to_crowdstrike_sync live path,
    not a mock. Only fakes ctx.client("falcon", write=True) (the credential
    edge) -- _push_to_crowdstrike_sync now takes an already-built client
    rather than calling FalconClient.create itself."""
    from shared.addons.registry import discover_addons
    from shared.addons.context import MissingCredentialsError

    calls = []

    class _FakeRwFalconClient:
        async def call(self, service_class, method_name, **kwargs):
            calls.append((service_class, method_name, kwargs))
            return {"resources": []}

    class _Ctx:
        def client(self, name, *, write=False, tenant_id=None):
            if name == "falcon":
                return _FakeRwFalconClient()
            raise MissingCredentialsError(f"no {name} creds")
        class log:
            def warning(self, *a, **k):
                pass

    addons = {a.id: a for a in discover_addons("utilities")}
    result = asyncio.run(addons["ioc-pusher"].run(
        _Ctx(), iocs="ip:1.2.3.4", platforms="crowdstrike", dry_run=False,
    ))

    assert len(calls) == 1
    assert calls[0][1] == "indicator_create_v1"
    assert result and result[0]["status"] == "ok"


def test_live_run_calls_real_push_to_defender_with_matching_signature():
    """Regression guard: exercises the REAL _push_to_defender live path, not a
    mock. Only fakes ctx.client("defender", write=True) (the credential edge)
    -- _push_to_defender takes the already-built DefenderClient directly."""
    from shared.addons.registry import discover_addons
    from shared.addons.context import MissingCredentialsError

    calls = []

    class _FakeResponse:
        status_code = 201
        text = ""

    class _FakeDefender:
        async def post(self, path, *, json=None):
            calls.append((path, json))
            return _FakeResponse()

    class _Ctx:
        def client(self, name, *, write=False, tenant_id=None):
            if name == "defender":
                return _FakeDefender()
            raise MissingCredentialsError(f"no {name} creds")
        class log:
            def warning(self, *a, **k):
                pass

    addons = {a.id: a for a in discover_addons("utilities")}
    result = asyncio.run(addons["ioc-pusher"].run(
        _Ctx(), iocs="ip:1.2.3.4", platforms="defender", dry_run=False,
    ))

    assert len(calls) == 1
    assert calls[0][0] == "/api/indicators"
    assert result and result[0]["status"] == "ok"
