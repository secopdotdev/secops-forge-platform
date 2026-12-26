"""GET /api/pim/auth/status with no cached account builds no MSAL app and makes no HTTP request.

Building the app fetches authority metadata (a construction plus two requests). The local cache answers "is anyone
signed in" for free, so the build waits until an account exists. Counting fakes: construction and Session.send.
"""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest
import requests

import api.pim as pim

pytestmark = pytest.mark.asyncio

NO_ACCOUNT = {"authenticated": False, "state": "unauthenticated", "username": None, "client_id_set": True, "tenants": []}


@pytest.fixture
def counts(monkeypatch):
    monkeypatch.setenv("AZURE_CLIENT_ID", "33333333-3333-4333-8333-333333333333")
    monkeypatch.setenv("AZURE_TENANT_ID", "00000000-0000-4000-8000-000000000001")
    pim._APP_MEMO.clear()
    c = {"built": 0, "http": 0}
    app = MagicMock()
    app.get_accounts.return_value = []

    def build(*a, **k):
        c["built"] += 1
        return app

    def send(self, request, **kw):
        c["http"] += 1
        raise AssertionError("no network in tests")

    monkeypatch.setattr(pim, "get_public_app", build)
    monkeypatch.setattr(requests.Session, "send", send)
    c["app"] = app
    yield c
    pim._APP_MEMO.clear()


async def test_no_cached_account_builds_no_app_and_makes_no_http_request(counts, monkeypatch):
    monkeypatch.setattr(pim, "has_cached_account", lambda: False)
    first = await pim.auth_status()
    second = await pim.auth_status(fresh=True)
    assert first == second == NO_ACCOUNT
    assert counts["built"] == 0 and counts["http"] == 0


async def test_unset_client_id_still_reports_client_id_set_false_without_a_build(counts, monkeypatch):
    monkeypatch.setattr(pim, "has_cached_account", lambda: False)
    monkeypatch.delenv("AZURE_CLIENT_ID", raising=False)
    assert await pim.auth_status() == {**NO_ACCOUNT, "client_id_set": False}
    assert counts["built"] == 0


async def test_a_cached_account_builds_the_app_once_and_reports_the_signed_in_state(counts, monkeypatch):
    monkeypatch.setattr(pim, "has_cached_account", lambda: True)
    counts["app"].get_accounts.return_value = [{"username": "u@x.test"}]
    seen = {}

    async def silent(key, app, account, fresh=False):
        seen["account"] = account
        return "authenticated", True, None

    monkeypatch.setattr(pim, "_silent_state", silent)
    monkeypatch.setattr(pim, "_last_known_tenant_set", lambda: [])
    r = await pim.auth_status()
    assert (r["authenticated"], r["state"], r["username"], r["client_id_set"]) == (True, "authenticated", "u@x.test", True)
    assert r["tenants"][0]["is_home"] is True and seen["account"] == {"username": "u@x.test"}
    assert counts["built"] == 1


async def test_an_app_build_failure_with_an_account_still_reports_state_unknown(counts, monkeypatch):
    monkeypatch.setattr(pim, "has_cached_account", lambda: True)
    monkeypatch.setattr(pim, "get_public_app", MagicMock(side_effect=ValueError("authority")))
    r = await pim.auth_status()
    assert r == {"authenticated": False, "state": "unknown", "username": None, "client_id_set": True, "tenants": []}
