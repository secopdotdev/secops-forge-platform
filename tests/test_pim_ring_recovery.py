"""Every ring issue the PIM modules raise is cleared when its operation next succeeds.

Rule: ONE ring line per issue, at most ONE reminder ~15 min later, then silent until CLEARED, and a
recovery must clear so the NEXT failure speaks again. Real RingBufferHandler, injected clock, real code paths.
"""
from __future__ import annotations

import asyncio
import logging
import re
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

import api.pim as pim
import shared.log_ring as lr
from shared import log_ring, probe_gate
from shared.auth import AuthError
from shared.pim_engine import WebPIMActivator, _MsalPublicTokenProvider, clear_ring_issue, log_pim_failure, log_pim_recovered
from tests.test_pim_cadence import _BLIP, _DEAD, _status_apps, env  # noqa: F401 - fixtures reused

_STS = ("AADSTS50020: user account does not exist in tenant. Trace ID: 0a1b2c3d Correlation ID: 0a1b2c3e "
        "Timestamp: 2026-10-22 16:36:01Z")  # an UNCLASSIFIED (not stale) STS failure: files a pim-arm-error-* issue
P = "pim-arm-error-"


@pytest.fixture
def ring(monkeypatch, tmp_path):
    """A real ring on the root logger whose reminder clock is ``ring.clk`` (patch order: request AFTER ``env``)."""
    handler, clk = log_ring.RingBufferHandler(), [0.0]
    logging.getLogger().addHandler(handler)
    monkeypatch.setattr(probe_gate, "_ring", lambda: handler)
    monkeypatch.setattr(lr.time, "monotonic", lambda: clk[0])
    monkeypatch.setattr(pim, "_DISK_CACHE_PATH", tmp_path / "c.json")
    handler.clk = clk
    yield handler
    logging.getLogger().removeHandler(handler)


def spoken(ring, needle):
    return [e["message"] for e in ring.since(0) if needle in e["message"]]


async def run_cycle(ring, call, flag, issue, needle):
    """fail -> one line; fail again inside 900 s -> still one; succeed -> cleared; fail again -> speaks AGAIN."""
    async def go(t, fail):
        ring.clk[0], flag["fail"] = float(t), fail
        try:
            await call()
        except Exception:  # noqa: BLE001 - the operation's own failure contract is not under test here
            pass
    await go(0, True)
    assert issue in ring._issues and len(spoken(ring, needle)) == 1, (issue, list(ring._issues), spoken(ring, needle))
    await go(300, True)
    assert len(spoken(ring, needle)) == 1
    await go(400, False)
    assert issue not in ring._issues, f"{issue} was not cleared by the success"
    await go(500, True)
    assert len(spoken(ring, needle)) == 2, spoken(ring, needle)
    assert not any(x in m for m in spoken(ring, needle) for x in ("Trace ID", "Correlation ID", "Timestamp"))


def _boom(flag, ret=None):
    async def fn(*_a, **_k):
        if flag["fail"]:
            raise RuntimeError(_STS)
        return [] if ret is None else ret
    return fn


def _act(flag):
    act = WebPIMActivator(credential=MagicMock(), justification="t", client=MagicMock(), dry_run=True)
    act._token_provider = MagicMock()
    act._token_provider.get_token = AsyncMock(return_value="tok")
    act._arm_all = act._graph_all = _boom(flag)
    act._list_active_entra_jit_roles = act._list_active_arm_jit_roles = AsyncMock(return_value=[])
    act._ensure_scope_names = AsyncMock()
    return act


async def _tok_fail(flag, *_a):
    if flag["fail"]:
        raise AuthError(_STS)
    return "tok"


def _case(method, *args, patch=(), real=(), **kw):
    """Factory: an activator whose ``patch`` attributes fail while ``flag`` says so; ``real`` keeps the real method."""
    def build(flag):
        act = _act(flag)
        for name in real:
            delattr(act, name)
        for name in patch:
            setattr(act, name, _boom(flag))
        return getattr(act, method) if not args and not kw else (lambda: getattr(act, method)(*args, **kw))
    return build


def _arm_token(flag):
    act = _act(flag)
    act._token_provider.get_token = lambda *a: _tok_fail(flag, *a)
    return lambda: act._eligible_arm(defer_max_hours=True)


def _scope_probe(flag):
    act = _act(flag)
    act._token_provider = MagicMock(spec=_MsalPublicTokenProvider)
    act._token_provider.get_token = _boom(flag, "tok")
    act._send_with_retry = AsyncMock(side_effect=ValueError("not under test"))
    return act._probe_entra_scope_fallback


def _cancel(plane):
    def build(flag):
        act = _act(flag)
        setattr(act, f"cancel_{plane}_roles", _boom(flag))
        return lambda: act.cancel_all_roles(cancel_entra=plane == "entra", cancel_arm=plane == "arm")
    return build


ENGINE_CASES = {  # id -> (factory(flag) -> call, the failure's `what`)
    "arm-token": (_arm_token, "ARM token acquisition"),
    "arm-enum": (_case("_eligible_arm", defer_max_hours=True), "ARM eligible-role enumeration"),
    "arm-active-root": (_case("_list_active_arm_jit_roles", real=("_list_active_arm_jit_roles",)),
                        "ARM active-role listing at tenant root"),
    "entra-active": (_case("list_active", patch=("_list_active_entra_jit_roles",)), "Entra active-role listing"),
    "arm-active": (_case("list_active", patch=("_list_active_arm_jit_roles",)), "ARM active-role listing"),
    "bulk-entra-policy": (_case("_entra_max_hours_map"),
                          "Bulk Entra directory-role policy fetch (falling back to default cap)"),
    "entra-policy": (_case("_entra_max_hours", "rd"), "Could not fetch Entra role policy"),
    "arm-policy": (_case("_arm_max_hours", "/subscriptions/s", "rd"), "Could not fetch ARM role policy"),
    "scope-probe": (_scope_probe, "Scope probe: unexpected error acquiring a Graph scope"),
    "cancel-entra": (_cancel("entra"), "Entra role cancellation"),
    "cancel-arm": (_cancel("arm"), "ARM role cancellation"),
}


def _slug(what):
    return re.sub(r"[^a-z0-9]+", "-", what.lower()).strip("-")


@pytest.mark.parametrize("case", sorted(ENGINE_CASES))
async def test_engine_issue_clears_on_recovery_and_the_next_failure_speaks_again(case, ring):
    flag = {"fail": False}
    build, what = ENGINE_CASES[case]
    await run_cycle(ring, build(flag), flag, P + _slug(what), what + " failed")


# --- api/pim.py call sites that need no auth-status rig ------------------------------------------------------

def _ensure_rig(monkeypatch, silent, interactive):
    app = MagicMock()
    app.get_accounts.return_value = [{"username": "u@x"}]
    app.acquire_token_silent_with_error.return_value = silent
    app.acquire_token_interactive.return_value = interactive
    return app


async def test_arm_token_silent_success_clears_all_three_ways_it_could_have_failed(ring):
    bad = {"error": "weird_error", "error_description": _STS}
    app = _ensure_rig(None, bad, bad)
    pim._ensure_arm_token(app)
    assert {P + _slug(w) for w in pim._ARM_TOKEN_WHATS[:2]} <= set(ring._issues), list(ring._issues)
    app.acquire_token_silent_with_error.return_value = {"access_token": "t"}
    assert pim._ensure_arm_token(app) is True
    assert not [k for k in ring._issues if k.startswith(P + "arm-")], list(ring._issues)
    ring.clk[0] = 400.0
    app.acquire_token_silent_with_error.return_value = bad
    pim._ensure_arm_token(app)
    assert len(spoken(ring, "ARM silent token acquisition failed")) == 2


async def test_arm_token_interactive_success_clears_consent_but_not_the_silent_failure(ring):
    bad = {"error": "weird_error", "error_description": _STS}
    app = _ensure_rig(None, bad, bad)
    pim._ensure_arm_token(app)
    app.acquire_token_interactive.return_value = {"access_token": "t"}
    assert pim._ensure_arm_token(app) is True
    assert P + _slug(pim._ARM_TOKEN_WHATS[0]) in ring._issues  # the silent attempt DID fail
    assert P + _slug(pim._ARM_TOKEN_WHATS[1]) not in ring._issues


def _bg(monkeypatch, flag, kind):
    monkeypatch.setattr(pim, "make_client", MagicMock(return_value=MagicMock(
        __aenter__=AsyncMock(return_value=MagicMock()), __aexit__=AsyncMock(return_value=False))))
    monkeypatch.setattr(pim, "_resolve_session", AsyncMock(return_value=(None, "u", None, [], {}, False)))

    async def enum(*_a, **_k):
        if flag["fail"] and kind == "raise":
            raise RuntimeError(_STS)
        return ([], f"ARM enumeration failed: RuntimeError: {_STS}" if flag["fail"] else None, False, []), True
    monkeypatch.setattr(pim, "_gated_enumerate", enum)
    pim._ELIGIBLE_CACHE.clear()
    return lambda: pim._refresh_eligible_bg("k", ("entra", "arm"))


@pytest.mark.parametrize("kind,what,issue", [("raise", "Background PIM cache refresh", "bg-refresh"),
                                             ("arm", "Background PIM cache refresh: ARM unavailable", "bg-refresh-arm")])
async def test_background_refresh_issue_clears_on_a_healthy_refresh(kind, what, issue, ring, monkeypatch):
    flag = {"fail": False}   # constant `what` + issue: the cache key (user + tenant ids) is never part of the ring line
    await run_cycle(ring, _bg(monkeypatch, flag, kind), flag, P + issue, what)


async def test_resolve_max_hours_issue_clears_on_recovery(ring):
    flag, act = {"fail": False}, MagicMock()
    act._arm_max_hours = _boom(flag, 8.0)
    role = {"plane": "arm", "scope": "/s", "role_definition_id": "rd", "display_name": "R"}
    what = "Fetch of ARM policy max (defaulting to 8h)"
    await run_cycle(ring, lambda: pim._resolve_max_hours(act, role), flag, P + _slug(what), what)


async def test_eager_refresh_issue_clears_on_a_healthy_warm(ring, monkeypatch):
    flag = {"fail": False}
    monkeypatch.setattr(pim, "has_cached_account", lambda: True)
    monkeypatch.setenv("AZURE_CLIENT_ID", "cid-1")
    monkeypatch.setattr(pim, "list_eligible", _boom(flag, {}))
    monkeypatch.setattr(pim, "list_active", _boom(flag, {}))
    monkeypatch.setattr(pim, "_run_queued_refresh", AsyncMock())
    await run_cycle(ring, lambda: pim.warm_pim("t"), flag, P + "eager-pim-refresh", "Eager PIM refresh")


async def test_arm_tenants_discovery_issue_clears_on_recovery(ring, monkeypatch):
    flag, base = {"fail": False}, MagicMock()
    base.discover_tenants = _boom(flag)
    what = "ARM /tenants discovery (falling back to env + home tenant)"
    await run_cycle(ring, lambda: pim._discover_tenants(MagicMock(), base), flag, P + _slug(what), what)


# --- auth-status family (gated silent acquisition; injected gate clock) --------------------------------------

def tick(env, ring, t):
    env.clk[0] = ring.clk[0] = float(t)


def _issues(ring, prefix):
    return sorted(k for k in ring._issues if k.startswith(prefix))


async def test_silent_acquisition_issue_clears_only_on_a_definitive_answer_and_speaks_again(env, ring, monkeypatch):
    home, _ = _status_apps(monkeypatch, ())
    flag = {"fail": True}
    home.acquire_token_silent_with_error.side_effect = lambda *a, **k: dict(_BLIP) if flag["fail"] else {"access_token": "t"}

    async def call():
        await pim.auth_status(fresh=True)
    await run_cycle(ring, call, flag, P + "auth-status-silent", "auth_status silent acquisition failed")


async def test_transient_unknown_does_not_clear_and_a_replayed_success_does_not_clear(env, ring, monkeypatch):
    home, apps = _status_apps(monkeypatch, ("t1",))
    home.acquire_token_silent_with_error.return_value = {"access_token": "t"}
    apps["t1"].acquire_token_silent_with_error.return_value = dict(_BLIP)
    await pim.auth_status(fresh=True)  # home: real success; t1: transient -> files the shared silent issue
    assert P + "auth-status-silent" in ring._issues
    tick(env, ring, 60)
    await pim.auth_status()  # home: REPLAY of the stored success; t1: replayed backoff
    assert P + "auth-status-silent" in ring._issues and len(spoken(ring, "auth_status silent acquisition failed")) == 1
    tick(env, ring, 120)
    apps["t1"].acquire_token_silent_with_error.side_effect = RuntimeError("blip")  # another transient: still unknown
    body = await pim.auth_status(fresh=True)
    assert body["tenants"][1]["state"] == "unknown" and P + "auth-status-silent" in ring._issues


def _tenant_rig(env, ring, monkeypatch, tids=("t1",)):
    home, apps = _status_apps(monkeypatch, tids)
    home.acquire_token_silent_with_error.return_value = {"access_token": "t"}
    return apps


async def test_tenant_issue_clears_when_that_tenants_real_run_authenticates_and_speaks_again(env, ring, monkeypatch):
    apps, flag = _tenant_rig(env, ring, monkeypatch), {"fail": True}
    apps["t1"].acquire_token_silent_with_error.side_effect = lambda *a, **k: dict(_DEAD) if flag["fail"] else {"access_token": "t"}

    async def call():
        await pim.auth_status(fresh=True)
    await run_cycle(ring, call, flag, "auth-status-tenant-t1", "one tenant is unhealthy")


async def test_tenant_issue_is_isolated_per_tenant_and_not_cleared_by_unknown(env, ring, monkeypatch):
    apps = _tenant_rig(env, ring, monkeypatch, ("t1", "t2"))
    for a in apps.values():
        a.acquire_token_silent_with_error.return_value = dict(_DEAD)
    await pim.auth_status(fresh=True)
    assert _issues(ring, "auth-status-tenant-") == ["auth-status-tenant-t1", "auth-status-tenant-t2"]
    tick(env, ring, 60)
    apps["t2"].acquire_token_silent_with_error.return_value = {"access_token": "t"}
    apps["t1"].acquire_token_silent_with_error.return_value = dict(_BLIP)  # t1: unknown, t2: authenticated
    await pim.auth_status(fresh=True)
    assert _issues(ring, "auth-status-tenant-") == ["auth-status-tenant-t1"]  # t2's success cleared only t2


async def test_tenant_probe_timeout_issue_clears_when_the_tenant_authenticates(env, ring, monkeypatch):
    apps, flag = _tenant_rig(env, ring, monkeypatch), {"fail": True}
    real = pim._tenant_status

    async def status(tid, name_map, *, fresh):
        if flag["fail"]:
            raise asyncio.TimeoutError
        return await real(tid, name_map, fresh=fresh)
    monkeypatch.setattr(pim, "_tenant_status", status)

    async def call():
        await pim.auth_status(fresh=True)
    await run_cycle(ring, call, flag, "auth-status-tenant-t1", "one tenant probe timed out")


async def test_per_tenant_probe_failure_clears_both_its_issue_and_the_tenant_issue(env, ring, monkeypatch):
    apps, flag = _tenant_rig(env, ring, monkeypatch), {"fail": True}
    monkeypatch.setattr(pim, "_build_tenant_app", lambda t: (_ for _ in ()).throw(RuntimeError(_STS)) if flag["fail"] else apps[t])

    async def call():
        await pim.auth_status(fresh=True)
    what = "auth_status per-tenant probe"      # the tenant is not in the line: a per-tenant ring key keeps N tenants N lines
    await run_cycle(ring, call, flag, P + "auth-status-probe-t1", what + " failed")
    assert "auth-status-tenant-t1" in ring._issues  # the failure round 3 re-raised it; round 2's success cleared it once


async def test_auth_status_app_build_issue_clears_on_recovery(env, ring, monkeypatch):
    home, _ = _status_apps(monkeypatch, ())
    flag = {"fail": True}
    monkeypatch.setattr(pim, "_build_app", lambda: (_ for _ in ()).throw(RuntimeError(_STS)) if flag["fail"] else home)
    what = "auth_status MSAL app build (check AZURE_TENANT_ID/CLIENT_ID)"
    await run_cycle(ring, lambda: pim.auth_status(fresh=True), flag, P + _slug(what), what)


async def test_per_tenant_bootstrap_issue_clears_on_a_clean_sign_in(env, ring, monkeypatch):
    flag = {"fail": False}
    monkeypatch.setattr(pim, "_discover_tenants", _boom(flag, ([], {}, False)))
    what = "Per-tenant bootstrap (home sign-in still valid)"
    await run_cycle(ring, pim.auth_login, flag, P + _slug(what), what)


# --- the helper itself -----------------------------------------------------------------------------------------

def test_helper_derives_the_same_id_as_log_pim_failure_and_never_raises(ring, monkeypatch):
    log_pim_failure("Some op", _STS, issue="k")
    log_pim_failure("Other op (x)", _STS)
    assert sorted(ring._issues) == [P + "k", P + "other-op-x"]
    log_pim_recovered("Other op (x)")
    log_pim_recovered(issue="k")
    log_pim_recovered()  # nothing to derive: a no-op
    log_pim_recovered("never raised")
    assert not ring._issues
    monkeypatch.setattr(probe_gate, "_ring", lambda: (_ for _ in ()).throw(RuntimeError("ring down")))
    log_pim_recovered("x")
    clear_ring_issue("y")
    monkeypatch.setattr(probe_gate, "_ring", lambda: None)
    log_pim_recovered("x")


# --- B5: pim-arm-error-* clears on a SUCCESSFUL sign-in only ---------------------------------------------------

_ARM_WHAT = "ARM incremental consent (Azure resource roles will be unavailable)"


def _seed_arm_error(ring):
    log_pim_failure(_ARM_WHAT, _STS)
    assert P + _slug(_ARM_WHAT) in ring._issues
    return P + _slug(_ARM_WHAT)


async def test_clean_sign_in_with_arm_clears_every_arm_error_issue_and_next_failure_speaks(env, ring, monkeypatch):
    key = _seed_arm_error(ring)
    log_pim_failure("Some other op", _STS, issue="other")
    await pim.auth_login()
    assert key not in ring._issues and P + "other" not in ring._issues
    log_pim_failure(_ARM_WHAT, _STS)
    assert len(spoken(ring, "ARM incremental consent")) == 2


async def test_failing_sign_in_loop_stays_at_one_ring_line(env, ring, monkeypatch):
    monkeypatch.setattr(pim, "_ensure_arm_token", lambda _a: (log_pim_failure(_ARM_WHAT, _STS), False)[1])
    for t in (0, 300, 600):
        ring.clk[0] = float(t)
        await pim.auth_login()
    assert len(spoken(ring, "ARM incremental consent")) == 1


async def test_arm_consent_failure_keeps_its_issue(env, ring, monkeypatch):
    key = _seed_arm_error(ring)
    monkeypatch.setattr(pim, "_ensure_arm_token", lambda _a: False)
    await pim.auth_login()
    assert key in ring._issues


async def test_bootstrap_failure_keeps_arm_error_issue(env, ring, monkeypatch):
    key = _seed_arm_error(ring)
    monkeypatch.setattr(pim, "_discover_tenants", _boom({"fail": True}))
    await pim.auth_login()
    assert key in ring._issues


async def test_logout_and_reset_do_not_clear_arm_error_issues(env, ring):
    key = _seed_arm_error(ring)
    pim.reset_pim_probe_state()
    assert key in ring._issues
    await pim.auth_logout()
    assert key in ring._issues


def test_clear_ring_issues_never_raises(ring, monkeypatch):
    from shared.pim_engine import clear_ring_issues
    _seed_arm_error(ring)
    clear_ring_issues("")
    assert ring._issues
    clear_ring_issues(P)
    assert not ring._issues
    monkeypatch.setattr(probe_gate, "_ring", lambda: (_ for _ in ()).throw(RuntimeError("ring down")))
    clear_ring_issues(P)
    monkeypatch.setattr(probe_gate, "_ring", lambda: None)
    clear_ring_issues(P)


# --- B5 follow-up: a tenant whose ARM step failed keeps its own issue (home arm alone is not enough) ------------

def _two_tenant_signin(monkeypatch, tenant_arm_ok=True, tenant_signin_fails=False):
    tenant_app = MagicMock()
    tenant_app.get_accounts.return_value = [{"username": "u@x"}]
    tenant_app.acquire_token_silent.return_value = None if tenant_signin_fails else {"access_token": "t"}
    tenant_app.acquire_token_interactive.side_effect = RuntimeError("no browser")
    monkeypatch.setattr(pim, "_is_home_tenant", lambda _t: False)
    monkeypatch.setattr(pim, "_build_tenant_app", lambda _t: tenant_app)

    def ensure(app):
        if app is tenant_app and not tenant_arm_ok:
            log_pim_failure("ARM incremental consent (tenant two)", _STS)
            return False
        return True
    monkeypatch.setattr(pim, "_ensure_arm_token", ensure)


async def test_tenant_arm_failure_loop_stays_at_one_line_and_keeps_its_issue(env, ring, monkeypatch):
    _two_tenant_signin(monkeypatch, tenant_arm_ok=False)
    for t in (0, 300, 600):
        ring.clk[0] = float(t)
        await pim.auth_login()
        assert P + _slug("ARM incremental consent (tenant two)") in ring._issues
    assert len(spoken(ring, "ARM incremental consent (tenant two)")) == 1


async def test_failed_tenant_sign_in_does_not_allow_the_clear(env, ring, monkeypatch):
    key = _seed_arm_error(ring)
    _two_tenant_signin(monkeypatch, tenant_signin_fails=True)
    await pim.auth_login()
    assert key in ring._issues


async def test_all_clean_multi_tenant_sign_in_still_clears(env, ring, monkeypatch):
    key = _seed_arm_error(ring)
    _two_tenant_signin(monkeypatch)
    await pim.auth_login()
    assert key not in ring._issues
