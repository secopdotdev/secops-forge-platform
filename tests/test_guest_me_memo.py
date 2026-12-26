"""Caller-handled status+code pairs are not escalated, and the guest /me fact is memoised per tenant+account."""
from __future__ import annotations

import base64
import json
import logging
from unittest.mock import MagicMock

import httpx
import pytest

import shared.pim_engine
from shared.troubleshooter import HttpTroubleshooter, ToastEscalator, TroubleshooterConfig

T, O = "tenant-a", "object-a"
GUEST = {"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}}


def _jwt(**claims) -> str:
    seg = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"e30.{seg}.sig"


def _token(tid=T, oid=O) -> str:
    claims = {"preferred_username": "u@example.test"}
    if tid is not None:
        claims["tid"] = tid
    if oid is not None:
        claims["oid"] = oid
    return _jwt(**claims)


class _Provider:
    def __init__(self, token: str) -> None:
        self._token = token

    async def get_token(self, scope: str) -> str:
        return self._token


@pytest.fixture
def engine_mod():
    return shared.pim_engine.engine()


@pytest.fixture
def escalate(monkeypatch):
    mock = MagicMock()
    monkeypatch.setattr(ToastEscalator, "escalate", mock)
    return mock


@pytest.fixture
def rig(engine_mod, escalate, tmp_env_file, tmp_state_file, tmp_log_file):
    """Build activators over a MockTransport; ``rig.me`` is the (status, body) /me answers, ``rig.calls`` counts /me."""
    class Rig:
        calls = {"me": 0, "other": 0}
        me = (403, GUEST)
        other = (403, GUEST)

    r = Rig()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/v1.0/me"):
            r.calls["me"] += 1
            status, body = r.me
        else:
            r.calls["other"] += 1
            status, body = r.other
        return httpx.Response(status, json=body)

    r.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    ts = HttpTroubleshooter(TroubleshooterConfig(
        env_file=tmp_env_file, state_file=tmp_state_file, log_file=tmp_log_file, disabled=False, dry_run=False))

    def make(token=None, cls=None):
        act = (cls or engine_mod.PIMActivator)(
            credential=_Provider(token or _token()), justification="j", client=r.client, tenant_id=T)
        act._troubleshooter = ts
        return act

    r.make = make
    return r


async def test_second_load_me_for_the_same_guest_skips_the_call(rig, escalate):
    for _ in range(2):
        act = rig.make()
        await act.load_me()
        assert act.me["id"] == O
        assert act.me["userPrincipalName"] == "u@example.test"
    assert rig.calls["me"] == 1 and escalate.call_count == 0


async def test_guest_403_is_not_escalated(rig, escalate):
    act = rig.make()
    await act.load_me()
    assert act.me["id"] == O
    assert escalate.call_count == 0


async def test_me_403_with_an_unexpected_code_still_escalates_and_is_not_memoised(rig, escalate):
    rig.me = (403, {"error": {"code": "ConditionalAccessBlock", "message": "AADSTS53003"}})
    await rig.make().load_me()
    assert escalate.call_count == 1
    await rig.make().load_me()
    assert rig.calls["me"] == 2


async def test_memo_expires_after_ttl(rig, engine_mod, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(engine_mod._GUEST_ME, "_clock", lambda: now[0])
    await rig.make().load_me()
    now[0] += engine_mod._GUEST_ME_TTL_S - 1
    await rig.make().load_me()
    assert rig.calls["me"] == 1
    now[0] += 2
    await rig.make().load_me()
    assert rig.calls["me"] == 2


async def test_different_account_or_tenant_is_not_memoised(rig):
    await rig.make(_token()).load_me()
    await rig.make(_token(oid="object-b")).load_me()
    await rig.make(_token(tid="tenant-b")).load_me()
    assert rig.calls["me"] == 3


async def test_member_200_is_not_memoised(rig, engine_mod, escalate):
    rig.me = (200, {"id": O, "userPrincipalName": "u@example.test"})
    for _ in range(2):
        await rig.make().load_me()
    assert rig.calls["me"] == 2 and len(engine_mod._GUEST_ME) == 0 and escalate.call_count == 0


@pytest.mark.parametrize("tid, oid", [(None, O), (T, None), (None, None), ("", O)])
async def test_token_without_tid_or_oid_never_uses_the_memo(rig, engine_mod, tid, oid):
    assert engine_mod._guest_me_key({"tid": tid, "oid": oid}) is None
    for _ in range(2):
        act = rig.make(_token(tid=tid, oid=oid))
        if oid:
            await act.load_me()
            assert act.me["id"] == O
        else:
            with pytest.raises(httpx.HTTPStatusError):
                await act.load_me()
    assert rig.calls["me"] == 2 and len(engine_mod._GUEST_ME) == 0


def test_guest_me_key_shape(engine_mod):
    assert engine_mod._guest_me_key({"tid": "t", "oid": "o"}) == "t|o"
    assert engine_mod._guest_me_key({"tid": "t", "oid": 5}) is None
    assert engine_mod._guest_me_key({}) is None


async def test_unexpected_403_elsewhere_still_escalates(rig, escalate):
    act = rig.make()
    with pytest.raises(httpx.HTTPStatusError):
        await act._graph_all("/users")
    assert escalate.call_count == 1


async def test_scope_probe_403s_are_expected(rig, engine_mod, escalate):
    class _Msal(engine_mod._MsalPublicTokenProvider):
        def __init__(self) -> None:
            pass

        async def get_token(self, scope: str) -> str:
            return _token()

    act = rig.make()
    act._token_provider = _Msal()
    assert await act._probe_entra_scope_fallback() is False
    assert rig.calls["other"] == len(act.GRAPH_ENTRA_READ_SCOPES)
    assert escalate.call_count == 0


async def test_scope_name_lookup_403_is_expected(rig, engine_mod, escalate):
    rig.other = (403, {"error": {"code": "AuthorizationFailed", "message": "no"}})
    act = rig.make(cls=shared.pim_engine.WebPIMActivator)
    subs, mgs = await act._lookup_scope_names()
    assert (subs, mgs) == ({}, {}) and rig.calls["other"] == 2
    assert escalate.call_count == 0


async def test_scope_name_lookup_403_with_another_code_escalates(rig, escalate):
    rig.other = (403, {"error": {"code": "InsufficientPrivileges", "message": "no"}})
    act = rig.make(cls=shared.pim_engine.WebPIMActivator)
    await act._lookup_scope_names()
    assert escalate.call_count >= 1


def test_expected_403_header_log_is_debug_not_warning(engine_mod, caplog):
    resp = httpx.Response(403, json=GUEST)
    with caplog.at_level(logging.DEBUG, logger=engine_mod.LOG.name):
        engine_mod._log_response_headers(resp, context="x", expected=True)
    recs = [r for r in caplog.records if r.name == engine_mod.LOG.name]
    assert recs and all(r.levelno == logging.DEBUG for r in recs)
    assert any("expected by the caller" in r.getMessage() for r in recs)
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger=engine_mod.LOG.name):
        engine_mod._log_response_headers(resp, context="x")
    assert any(r.levelno == logging.WARNING for r in caplog.records)


@pytest.mark.parametrize("payload", [[1], "x", 5, None, True])
def test_guest_me_key_tolerates_a_token_payload_that_is_not_an_object(engine_mod, payload):
    seg = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    assert engine_mod._guest_me_key(engine_mod._jwt_claims(f"e30.{seg}.sig")) is None


@pytest.mark.parametrize("payload", [[1], "x", 5, None])
async def test_load_me_with_a_non_object_token_payload_does_not_raise_on_a_200(rig, payload):
    rig.me = (200, {"id": O, "userPrincipalName": "u@example.test"})
    seg = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    act = rig.make(f"e30.{seg}.sig")
    await act.load_me()
    assert act.me["id"] == O


def test_every_activator_uses_the_one_shared_troubleshooter(engine_mod, monkeypatch):
    """PIMActivator takes ``HttpTroubleshooter.shared()`` (one toast schedule, one regulator), never ``from_env()``."""
    from shared import troubleshooter as ts_mod
    made = []
    monkeypatch.setattr(HttpTroubleshooter, "from_env", classmethod(lambda cls: made.append(object()) or made[-1]))
    ts_mod.reset_shared_troubleshooter()
    try:
        acts = [engine_mod.PIMActivator(credential=_Provider(_token()), justification="j", client=MagicMock(),
                                        tenant_id=T) for _ in range(2)]
    finally:
        ts_mod.reset_shared_troubleshooter()
    assert acts[0]._troubleshooter is acts[1]._troubleshooter is made[0] and len(made) == 1
