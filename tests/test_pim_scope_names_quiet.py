"""Scope-name enrichment failures: an expected 403 is disk-only DEBUG; anything else is ONE standard-form ring line."""
from __future__ import annotations

import logging

import httpx
import pytest

from shared import log_ring
from shared.pim_engine import WebPIMActivator

_BODY_403 = {"error": {"code": "AuthorizationFailed", "message": (
    "The client 'u@x' with object id '0a1b2c3d-0000-4000-8000-000000000001' does not have authorization to "
    "perform action 'Microsoft.Management/managementGroups/read' over scope '/providers/Microsoft.Management'.")}}


def _status_error(status: int, body: dict) -> httpx.HTTPStatusError:
    req = httpx.Request("GET", "https://management.azure.com/providers/Microsoft.Management/managementGroups")
    return httpx.HTTPStatusError(f"Client error '{status}' for url '{req.url}'", request=req,
                                 response=httpx.Response(status, json=body, request=req))


@pytest.fixture
def ring():
    h = log_ring.RingBufferHandler()
    root = logging.getLogger()
    old = root.level
    root.addHandler(h)
    root.setLevel(logging.DEBUG)
    yield h
    root.removeHandler(h)
    root.setLevel(old)


def _act(monkeypatch, mg_exc):
    act = object.__new__(WebPIMActivator)

    async def arm_all(url, **_k):
        if "managementGroups" in url:
            raise mg_exc
        return [{"subscriptionId": "s1", "displayName": "Sub One"}]

    monkeypatch.setattr(act, "_arm_all", arm_all, raising=False)
    return act


async def test_expected_403_is_disk_only_no_ring_line(ring, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    act = _act(monkeypatch, _status_error(403, _BODY_403))
    subs, mgs = await act._lookup_scope_names()
    assert subs == {"s1": "Sub One"} and mgs == {}
    assert ring.since(0) == []
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert any(r.levelno == logging.DEBUG and "Management-group" in r.getMessage() for r in caplog.records)


async def test_empty_result_still_counts_as_gate_failure(ring, monkeypatch):
    act = _act(monkeypatch, _status_error(403, _BODY_403))

    async def none(url, **_k):
        raise _status_error(403, _BODY_403)

    monkeypatch.setattr(act, "_arm_all", none, raising=False)
    subs, mgs = await act._lookup_scope_names()
    assert not subs and not mgs  # the gate's fail_if=(not subs and not mgs) applies


async def test_500_surfaces_exactly_once_in_standard_form(ring, monkeypatch):
    act = _act(monkeypatch, _status_error(500, {"error": {"code": "InternalServerError", "message": "boom"}}))
    await act._lookup_scope_names()
    rows = ring.since(0)
    assert len(rows) == 1
    msg = rows[0]["message"]
    assert msg.startswith("Management-group display-name resolution failed: ") and ". Fix: " in msg
    assert "HTTPStatusError" not in msg and "for url" not in msg and "http" not in msg.lower().replace("http 500", "")


async def test_403_with_other_code_is_not_swallowed(ring, monkeypatch):
    act = _act(monkeypatch, _status_error(403, {"error": {"code": "SomethingElse", "message": "x"}}))
    await act._lookup_scope_names()
    assert len(ring.since(0)) == 1


def _auth_err():
    from shared.auth import AuthError
    return AuthError("No cached account for [x]. Re-run the script to sign in again.")


async def test_signed_out_auth_error_is_disk_only_no_ring_line(ring, monkeypatch):
    monkeypatch.setattr("shared.auth.has_cached_account", lambda: False)
    await _act(monkeypatch, _auth_err())._lookup_scope_names()
    assert ring.since(0) == []


async def test_signed_in_auth_error_surfaces_exactly_once(ring, monkeypatch):
    monkeypatch.setattr("shared.auth.has_cached_account", lambda: True)
    await _act(monkeypatch, _auth_err())._lookup_scope_names()
    rows = ring.since(0)
    assert len(rows) == 1 and ". Fix: " in rows[0]["message"]


async def test_both_lookups_signed_out_add_no_more_than_one(ring, monkeypatch):
    monkeypatch.setattr("shared.auth.has_cached_account", lambda: False)
    act = object.__new__(WebPIMActivator)

    async def boom(url, **_k):
        raise _auth_err()

    monkeypatch.setattr(act, "_arm_all", boom, raising=False)
    await act._lookup_scope_names()
    assert len(ring.since(0)) <= 1
