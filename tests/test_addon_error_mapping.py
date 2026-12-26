"""Addon route error mapping: clear one-line messages, never raw 500 tracebacks.

Operator rule: errors read 'what failed: cause. Fix: action' (<= ~200 chars, no
traceback, no secrets, no query strings). Also pins the credential lock/unlock log
events (counts only, never values).
"""
import logging

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.actions as act
import api.secrets as sec
from shared.addons.context import MissingCredentialsError
from shared.addons.spec import AddonSpec
from shared.errors import StructuredReadError

GRAPH_URL = ("https://graph.microsoft.com/v1.0/identityProtection/riskyUsers"
             "?$filter=riskLevel eq 'high'&$top=500&access_token=SECRETQS")
LA_URL = ("https://api.loganalytics.io/v1/workspaces/"
          "11111111-2222-3333-4444-555555555555/query")


def _client(monkeypatch, run, addon_id="t-err"):
    spec = AddonSpec(id=addon_id, title="T", category="utility", run=run, summary="s")
    monkeypatch.setitem(act._ADDONS_BY_ID, spec.id, spec)
    monkeypatch.setitem(act._ALL_SPECS_BY_ID, spec.id, spec)
    app = FastAPI()
    app.include_router(act.router, prefix="/api/actions")
    return TestClient(app, raise_server_exceptions=False)


def _http_error(status, url=GRAPH_URL):
    req = httpx.Request("GET", url)
    resp = httpx.Response(status, request=req, text='{"error":{"code":"InsufficientAccess"}}')
    return httpx.HTTPStatusError(f"Client error '{status}' for url '{url}'", request=req, response=resp)


def _structured_error(status, url=LA_URL):
    req = httpx.Request("POST", url)
    resp = httpx.Response(status, request=req, text='{"error":{"code":"InsufficientAccess"}}')
    return StructuredReadError(response=resp, operation="query_workspace",
                               workspace_id="11111111-2222-3333-4444-555555555555")


def _assert_clean(detail):
    assert isinstance(detail, str) and "\n" not in detail and len(detail) <= 260
    assert "Traceback" not in detail and "?" not in detail
    assert "SECRETQS" not in detail and "access_token" not in detail
    assert "Fix:" in detail


def test_http_status_error_403_is_502_denied_access(monkeypatch):
    async def run(ctx):
        raise _http_error(403)
    resp = _client(monkeypatch, run).post("/api/actions/t-err/run", json={})
    assert resp.status_code == 502
    d = resp.json()["detail"]
    _assert_clean(d)
    assert "denied access" in d and "HTTP 403" in d
    assert "graph.microsoft.com" in d and "/v1.0/identityProtection/riskyUsers" in d


def test_structured_read_error_403_is_502_without_body_or_workspace_id(monkeypatch):
    async def run(ctx):
        raise _structured_error(403)
    resp = _client(monkeypatch, run).post("/api/actions/t-err/run", json={})
    assert resp.status_code == 502
    d = resp.json()["detail"]
    _assert_clean(d)
    assert "denied access" in d and "api.loganalytics.io" in d
    assert "InsufficientAccess" not in d and "11111111-2222" not in d


def test_http_status_error_401_is_502_rejected_token(monkeypatch):
    async def run(ctx):
        raise _http_error(401)
    resp = _client(monkeypatch, run).post("/api/actions/t-err/run", json={})
    assert resp.status_code == 502
    d = resp.json()["detail"]
    _assert_clean(d)
    assert "rejected the token (HTTP 401)" in d and "re-unlock secrets" in d


@pytest.mark.parametrize("status", [429, 500, 404])
def test_http_status_error_other_is_502_retry_later(monkeypatch, status):
    async def run(ctx):
        raise _http_error(status)
    resp = _client(monkeypatch, run).post("/api/actions/t-err/run", json={})
    assert resp.status_code == 502
    d = resp.json()["detail"]
    _assert_clean(d)
    assert f"returned HTTP {status}" in d and "retry later" in d


def test_value_error_is_422_trimmed(monkeypatch):
    async def run(ctx):
        raise ValueError("bad value " + "x" * 400)
    resp = _client(monkeypatch, run).post("/api/actions/t-err/run", json={})
    assert resp.status_code == 422
    d = resp.json()["detail"]
    assert d.startswith("bad value") and len(d) <= 200


def test_unexpected_exception_is_500_generic_and_logged(monkeypatch, caplog):
    async def run(ctx):
        raise RuntimeError("secret internal detail")
    client = _client(monkeypatch, run)
    with caplog.at_level(logging.ERROR, logger="api.actions"):
        resp = client.post("/api/actions/t-err/run", json={})
    assert resp.status_code == 500
    assert resp.json()["detail"] == "t-err failed unexpectedly (RuntimeError). Fix: see the server log."
    assert any(r.exc_info for r in caplog.records)  # LOG.exception kept the traceback server-side


def test_existing_422_mappings_unchanged(monkeypatch):
    async def run(ctx):
        raise SystemExit("missing FOO")
    resp = _client(monkeypatch, run).post("/api/actions/t-err/run", json={})
    assert resp.status_code == 422 and "missing FOO" in resp.json()["detail"]
    resp = _client(monkeypatch, run).post("/api/actions/t-err/run", json={"params": {"bogus": 1}})
    assert resp.status_code == 422


def test_missing_credentials_ro_locked_adds_unlock_hint(monkeypatch):
    async def run(ctx):
        raise MissingCredentialsError("DEFENDER_RO/RW CLIENT_ID+CLIENT_SECRET pair not set")
    monkeypatch.setattr(sec, "ro_is_unlocked", lambda: False)
    resp = _client(monkeypatch, run).post("/api/actions/t-err/run", json={})
    assert resp.status_code == 503
    d = resp.json()["detail"]
    assert d.startswith("DEFENDER_RO/RW CLIENT_ID+CLIENT_SECRET pair not set")
    assert d.endswith("Fix: unlock RO secrets.")


def test_missing_credentials_ro_unlocked_says_add_variables(monkeypatch):
    async def run(ctx):
        raise MissingCredentialsError("DEFENDER_RO/RW CLIENT_ID+CLIENT_SECRET pair not set")
    monkeypatch.setattr(sec, "ro_is_unlocked", lambda: True)
    resp = _client(monkeypatch, run).post("/api/actions/t-err/run", json={})
    assert resp.status_code == 503
    assert resp.json()["detail"].endswith("Fix: add the missing variables to the secrets bundle.")


def test_missing_credentials_write_locked_rw_hint(monkeypatch):
    async def run(ctx):
        raise MissingCredentialsError("graph has no write credentials", platform="graph", write=True)
    monkeypatch.setattr(sec, "rw_is_unlocked", lambda: False)
    monkeypatch.setattr(sec, "ro_is_unlocked", lambda: False)
    resp = _client(monkeypatch, run).post("/api/actions/t-err/run", json={})
    assert resp.status_code == 503
    assert resp.json()["detail"].endswith("Fix: unlock RW secrets.")


@pytest.mark.asyncio
async def test_job_run_maps_upstream_error_to_clear_job_error(monkeypatch):
    """The background job path goes through _addon_call: the job error is the clear line."""
    async def run(ctx, *, dry_run):
        raise _http_error(403)
    spec = AddonSpec(id="t-job", title="T", category="response", tier="rw", run=run, summary="s")
    monkeypatch.setitem(act._ADDONS_BY_ID, spec.id, spec)
    monkeypatch.setitem(act._ALL_SPECS_BY_ID, spec.id, spec)
    with pytest.raises(act.HTTPException) as exc:
        await act._addon_call(spec, act.RunBody(), dry_run=False)
    assert exc.value.status_code == 502
    _assert_clean(exc.value.detail)


# ---- credential lock / unlock events are logged (names/values never) ---------------

def _secrets_client():
    app = FastAPI()
    app.include_router(sec.router, prefix="/api/secrets")
    return TestClient(app)


def test_lock_routes_log_event_and_count_only(monkeypatch, caplog):
    monkeypatch.setattr(sec._secrets, "lock_ro", lambda: None)
    monkeypatch.setattr(sec._secrets, "lock_rw", lambda: None)
    monkeypatch.setattr(sec._secrets, "ro_injected_keys", lambda: ["TOPSECRETNAME_RO"])
    monkeypatch.setattr(sec._secrets, "rw_injected_keys", lambda: ["TOPSECRETNAME_RW", "B"])
    monkeypatch.setattr(sec, "_ro_unlocked_at", 1.0)
    monkeypatch.setattr(sec, "_unlocked_at", 1.0)
    client = _secrets_client()
    with caplog.at_level(logging.INFO, logger="api.secrets"):
        client.post("/api/secrets/lock-ro")
        monkeypatch.setattr(sec, "_unlocked_at", 1.0)
        client.post("/api/secrets/lock-rw")
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "RO credentials locked" in text and "1 key(s)" in text
    assert "RW credentials locked" in text and "2 key(s)" in text
    assert "TOPSECRETNAME" not in text


def test_idle_auto_lock_logs_event(monkeypatch, caplog):
    monkeypatch.setattr(sec._secrets, "lock_ro", lambda: None)
    monkeypatch.setattr(sec._secrets, "lock_rw", lambda: None)
    monkeypatch.setattr(sec._secrets, "ro_injected_keys", lambda: ["NAME_RO"])
    monkeypatch.setattr(sec._secrets, "rw_injected_keys", lambda: ["NAME_RW"])
    monkeypatch.setattr(sec, "_ro_unlocked_at", 1.0)    # monotonic far in the past -> expired
    monkeypatch.setattr(sec, "_unlocked_at", 1.0)
    monkeypatch.setattr(sec, "_RO_IDLE_S", -1)
    monkeypatch.setattr(sec, "_RW_IDLE_S", -1)
    with caplog.at_level(logging.INFO, logger="api.secrets"):
        assert sec.ro_is_unlocked() is False
        assert sec.rw_is_unlocked() is False
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "RO credentials auto-locked (idle timeout" in text
    assert "RW credentials auto-locked (idle timeout" in text
    assert "NAME_R" not in text
