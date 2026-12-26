"""No PIM route and no PIM log call site can put raw STS identifiers in the Activity-Log ring."""
from __future__ import annotations

import ast
import logging
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.pim as pim
from shared.auth import AuthError
from shared.log_ring import RingBufferHandler
from shared.pim_engine import WebPIMActivator

_ROOT = Path(__file__).resolve().parent.parent
_RAW = ("invalid_grant: AADSTS70043: The refresh token has expired or is invalid due to sign-in frequency "
        "checks by conditional access. Trace ID: 1a2b3c4d-aaaa-bbbb-cccc-000000000001 "
        "Correlation ID: 1a2b3c4d-aaaa-bbbb-cccc-000000000002 Timestamp: 2026-10-22 16:36:01Z")
_IDS = ("Trace ID", "Correlation ID", "Timestamp:")
_HOME, _OTHER = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"

# ---------------------------------------------------------------------------
# Route test: every route is DRIVEN (with a stale-grant fake) or EXCLUDED (with a reason).
# ---------------------------------------------------------------------------


def _stale_app() -> MagicMock:
    app = MagicMock()
    app.get_accounts.return_value = [{"username": "u@x"}]
    stale = {"error": "invalid_grant", "error_description": _RAW.split("invalid_grant: ", 1)[1]}
    for fn in ("acquire_token_silent", "acquire_token_silent_with_error", "acquire_token_interactive"):
        getattr(app, fn).return_value = stale
    return app


def _stale_act() -> WebPIMActivator:
    act = WebPIMActivator(credential=MagicMock(), justification="t", client=MagicMock(), dry_run=True)
    act._token_provider = MagicMock()
    act._token_provider.get_token = AsyncMock(side_effect=AuthError(_RAW))
    return act


@pytest.fixture()
def ring():
    handler = RingBufferHandler()
    logging.getLogger().addHandler(handler)
    try:
        yield handler
    finally:
        logging.getLogger().removeHandler(handler)


@pytest.fixture()
def http(monkeypatch, tmp_path):
    """TestClient over api.pim.router with every sign-in path returning a stale grant."""
    monkeypatch.setenv("AZURE_CLIENT_ID", "cid")
    monkeypatch.setenv("AZURE_TENANT_ID", _HOME)
    monkeypatch.setenv("AZURE_TENANT_IDS", f"{_HOME},{_OTHER}")
    monkeypatch.setattr(pim, "_DISK_CACHE_PATH", tmp_path / "cache.json")
    pim._ELIGIBLE_CACHE.clear()
    app = _stale_app()
    session = (app, "u@x", _stale_act(), [_HOME, _OTHER], {}, False)
    client = MagicMock()
    with patch.object(pim, "_build_app", return_value=app), patch.object(pim, "_build_tenant_app", return_value=app), \
            patch.object(pim, "make_client") as mk, \
            patch.object(pim, "_resolve_session", AsyncMock(return_value=session)), \
            patch.object(pim, "_activator", AsyncMock(side_effect=lambda *a, **k: _stale_act())):
        mk.return_value.__aenter__ = AsyncMock(return_value=client)
        mk.return_value.__aexit__ = AsyncMock(return_value=False)
        api = FastAPI()
        api.include_router(pim.router)
        yield TestClient(api, raise_server_exceptions=False)
    pim._ELIGIBLE_CACHE.clear()


def _activate_live(c):
    r = c.post("/activate", json={"justification": "j", "roles": [{"id": "entra|r|/"}], "confirm": True, "dry_run": False})
    return [r, c.get(f"/activate/status/{r.json()['job_id']}")]


DRIVEN = {
    ("GET", "/auth/status"): lambda c: [c.get("/auth/status")],
    ("POST", "/auth/login"): lambda c: [c.post("/auth/login")],
    ("GET", "/eligible"): lambda c: [c.get("/eligible?fresh=1")],
    ("GET", "/active"): lambda c: [c.get("/active")],
    ("POST", "/activate"): lambda c: [c.post("/activate", json={"justification": "j", "roles": [{"id": "x"}]}),
                                      *_activate_live(c)],
    ("GET", "/activate/status/{job_id}"): lambda c: _activate_live(c)[1:],
    ("POST", "/activate-ir"): lambda c: [c.post("/activate-ir", json={"justification": "j", "dry_run": True})],
    ("POST", "/deactivate"): lambda c: [c.post("/deactivate", json={"ids": ["x"]})],
    ("POST", "/revoke-all"): lambda c: [c.post("/revoke-all", json={"confirm": False})],
}
EXCLUDED = {
    ("POST", "/auth/logout"): "no token or STS path: only removes cached accounts",
    ("GET", "/settings"): "no token or STS path: reads local PIM settings",
    ("PUT", "/settings"): "no token or STS path: writes local PIM settings",
    ("GET", "/schedule"): "no token or STS path: local scheduler state (tests/test_api_schedule.py)",
    ("PUT", "/schedule"): "no token or STS path: local scheduler state (tests/test_api_schedule.py)",
}
# Routes whose HTTP response body still carries the cause text (ring is asserted clean for ALL of them).
T37B = "T37b: HTTP cause text"
BODY_LEAKS = {("POST", "/revoke-all"): T37B}  # per-result "status": "error: <cause>" from the engine


def _route_keys() -> set:
    return {(m, r.path) for r in pim.router.routes for m in r.methods if m != "HEAD"}


def test_every_route_is_driven_or_excluded():
    keys = _route_keys()
    assert keys == set(DRIVEN) | set(EXCLUDED), (
        f"PIM route table drifted: {sorted(keys ^ (set(DRIVEN) | set(EXCLUDED)))}. "
        "Fix: add the route to DRIVEN (with a stale-grant fake) or EXCLUDED (with a reason)")
    assert not set(DRIVEN) & set(EXCLUDED) and all(EXCLUDED.values()) and set(BODY_LEAKS) <= set(DRIVEN)


@pytest.mark.parametrize("route", sorted(DRIVEN), ids=lambda k: f"{k[0]} {k[1]}")
def test_no_pim_route_can_put_aadsts_text_in_the_ring(route, http, ring, caplog):
    with caplog.at_level(logging.WARNING):
        resps = DRIVEN[route](http)
    assert all(r.status_code < 600 for r in resps)
    msgs = [e["message"] for e in ring.since(0)]
    for m in msgs:
        assert not any(i in m for i in _IDS), m
        assert not ("AADSTS" in m and any(i in m for i in _IDS)), m  # bare code in a short line is ruled OK


@pytest.mark.parametrize("route", [
    pytest.param(k, id=f"{k[0]} {k[1]}", marks=[pytest.mark.xfail(strict=True, reason=BODY_LEAKS[k])] if k in BODY_LEAKS else [])
    for k in sorted(DRIVEN)])
def test_no_pim_route_puts_id_text_in_an_http_body(route, http):
    for r in DRIVEN[route](http):
        assert not any(i in r.text for i in _IDS), r.text[:200]


# ---------------------------------------------------------------------------
# AST test: every LOG.warning/error/... call in the PIM modules is routed, tagged or allow-listed.
# ---------------------------------------------------------------------------

_LEVELS = {"warning", "error", "exception", "critical", "log"}
_TAGS = ("ui_issue", "ui_status", "_cold_cache_ui_status", "msal_log_extra")
# message prefix -> reason. Matched on the first string constant of the call; every entry must match >= 1 site.
ALLOWED = {
    "Disk cache read failed": "local disk/JSON error text, no token path",
    "Existing disk cache": "local disk/JSON error text, no token path",
    "Disk cache write failed": "local disk error text, no token path",
    "Disk cache entry removal failed": "local disk error text, no token path",
    "auth_status: silent token acquisition": "static text, no exception argument",
    "auth_login rejected": "static text",
    "get_eligible rejected": "request parameter only",
    "activate rejected": "static text",
    "activate_status: unknown": "request parameter only",
    "pim-schedule.ps1 invocation failed": "local subprocess error, no token path",
    "put_schedule rejected": "static text / request parameter only",
    "write_pim_schedule failed": "static text",
    "auth_login interactive flow failed": "static message; the traceback is not part of the ring message",
    "Async PIM activation job": "static message; the traceback is not part of the ring message",
}


_CLI = "CLI-only (main/argparse/auth flow)"
# utilities/azure-pim-requestor.py: (enclosing function, message prefix) -> reason. Everything else there must be routed/tagged.
REQ_ALLOWED = {(f, m): _CLI for f, m in [
    ("_log_failure", "%s failed"),  # fallback only when shared.pim_engine cannot be imported
    ("configure_ssl", "SSL VERIFICATION DISABLED"), ("__init__", "AZURE_PIM_REQUEST_DELAY"),
    ("_probe_entra_scope_fallback", "Entra scope fallback"),  # static text, no exception
    ("activate_entra_roles", "Cannot list Entra ID eligible roles"),  # HTTP status summary; CLI activation path
    ("activate_entra_roles", "Cannot list Entra ID eligible roles after"),
    ("activate_arm_roles", "  ARM eligible-role enumeration failed"),  # base class; engine overrides _eligible_arm
    ("_list_active_entra_jit_roles", "Cannot list active Entra role instances"),  # HTTP status summary only
    ("_list_active_arm_jit_roles", "ARM HTTP %d"), ("_list_active_arm_jit_roles", "Cannot list ARM role instances"),
    ("_validate_tenant_ids", "Invalid tenant ID"), ("_validate_tenant_ids", "Refusing to authenticate"),
    ("_configure_logging", "Could not open durable log file"), ("_resolve_public_client_id", "AZURE_CLIENT_ID is not set"),
    ("_warn_missing_graph_scopes", "Graph token has none"), ("_acquire_arm_token_once", "ARM token not in cache"),
    ("_acquire_arm_token_once", "ARM device-code flow"), ("_acquire_arm_token_once", "ARM consent failed"),
    ("_acquire_tenant_credential", "Shared sign-in could not"), ("_auth_tenant", "ARM token pre-fetch failed"),
    ("_auth_tenant", "Authentication failed for tenant"), ("_activate_remaining", "Entra role processing failed"),
    ("_activate_remaining", "Azure resource role processing failed"), ("_cancel_remaining", "Role cancellation failed for tenant"),
    ("main", "--service-principal"), ("main", "%s"), ("main", "ARM token pre-fetch failed"), ("main", "Shared sign-in"),
    ("main", "Unexpected auth error"), ("main", "Phase 1: authentication FAILED"), ("main", "--strict-auth"),
    ("main", "All tenant authentications failed"), ("main", "Bootstrap failed for tenant"),
]}


def scan(source: str, allowed: dict) -> tuple:
    """((lineno, message) of every level>=warning LOG call neither routed, tagged nor allow-listed, used allow keys)."""
    tree, bad, used = ast.parse(source), [], set()
    inside, owner = set(), {}
    for f in ast.walk(tree):
        if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for n in ast.walk(f):
                owner[id(n)] = f.name  # outer first, so the innermost function wins
                if f.name == "log_pim_failure":
                    inside.add(id(n))
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _LEVELS
                and isinstance(n.func.value, ast.Name) and n.func.value.id == "LOG") or id(n) in inside:
            continue
        extra = next((ast.get_source_segment(source, k.value) for k in n.keywords if k.arg == "extra"), None)
        if extra and any(t in extra for t in _TAGS):
            continue
        msg = next((a.value for a in n.args if isinstance(a, ast.Constant) and isinstance(a.value, str)), "")
        key = max((k for k in allowed if msg.startswith(k[1]) and k[0] in (None, owner.get(id(n)))),
                  key=lambda k: len(k[1]), default=None)  # longest prefix wins
        if key and extra is None:  # a bare `extra={}` never rides an allow-list entry
            used.add(key)
            continue
        bad.append((n.lineno, msg or "<dynamic>"))
    return bad, used


def scan_untagged_log_calls(source: str) -> list:
    return scan(source, {(None, k): v for k, v in ALLOWED.items()})[0]


def test_every_log_warning_or_error_in_pim_modules_is_tagged_or_allowlisted():
    for rel, allowed in (("api/pim.py", {(None, k): v for k, v in ALLOWED.items()}), ("shared/pim_engine.py", {}),
                         ("utilities/azure-pim-requestor.py", REQ_ALLOWED)):
        bad, used = scan((_ROOT / rel).read_text(encoding="utf-8"), allowed)
        assert not bad, f"{rel}: raw log sites reach the ring: {bad}. Fix: route via log_pim_failure/ui_issue or allow-list"
        assert used == set(allowed), (rel, set(allowed) - used)


def test_ast_test_catches_a_synthetic_raw_site():
    assert scan_untagged_log_calls('LOG.warning("x: %s", exc)\n') == [(1, "x: %s")]
    assert scan_untagged_log_calls('LOG.warning("x: %s", exc, extra={})\n') == [(1, "x: %s")]
    assert scan_untagged_log_calls('LOG.log(level, "Disk cache read failed: %s", exc, extra={})\n')
    assert not scan_untagged_log_calls('LOG.warning("x", extra={"ui_status": "suppress"})\n')
    raw = 'def cancel_all_roles():\n    LOG.error("x: %s", exc)\n'
    assert scan(raw, REQ_ALLOWED)[0] == [(2, "x: %s")]  # an allow-list keyed on function+text does not cover new sites
