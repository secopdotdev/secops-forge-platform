"""The runtime user lookup follows the SAME Graph read fail-back relation health reports
(registry graph.failback_chain: DEFENDER_RO, DEFENDER_RW, GRAPH_RO, GRAPH_RW). Reads only, GET only,
one attempt per app. Fakes only: no network, fake ids."""
from __future__ import annotations

import pytest

from shared.config import AppConfig
from shared.platform import registry
from shared.resolve import build_user_providers, classify, make_graph_user_provider

_OK = {"value": [{"id": "u-1", "userPrincipalName": "alice@example.test"}]}
_DENIED = {"error": {"code": "Authorization_RequestDenied"}}


class _Resp:
    def __init__(self, status, js):
        self.status_code, self._js, self.text = status, js, str(js)

    def json(self):
        return self._js


class _Client:
    """Records (method, token) per call; `by_token` maps the bearer to (status, body)."""

    def __init__(self, by_token):
        self.by_token, self.calls = by_token, []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def get(self, url, headers=None, params=None):
        tok = headers["Authorization"].split(" ")[-1]
        self.calls.append(("GET", tok))
        return _Resp(*self.by_token[tok])

    async def post(self, *a, **k):  # pragma: no cover - the lookup must never write
        raise AssertionError("the user lookup never sends a write verb")


def _tok(name):
    async def get_token():
        return name
    return get_token


def _provider(client, **kw):
    return make_graph_user_provider(
        tenant_id="t-a", tenant_name="Alpha", get_token=_tok("tok-primary"), client_factory=lambda: client,
        label="GRAPH_RO", failbacks=[("DEFENDER_RO", _tok("tok-def-ro")), ("DEFENDER_RW", _tok("tok-def-rw"))], **kw)


async def _run(p):
    return await p("alice@example.test", classify("alice@example.test"))


async def test_primary_403_fallback_200_succeeds():
    c = _Client({"tok-primary": (403, _DENIED), "tok-def-ro": (200, _OK), "tok-def-rw": (200, _OK)})
    out = await _run(_provider(c))
    assert out.status == "matched" and out.matches[0].native_id == "u-1"
    assert c.calls == [("GET", "tok-primary"), ("GET", "tok-def-ro")]  # stops at the first app that answers


async def test_primary_200_makes_exactly_one_attempt():
    c = _Client({"tok-primary": (200, _OK)})
    out = await _run(_provider(c))
    assert out.status == "matched" and c.calls == [("GET", "tok-primary")]


async def test_every_app_403_is_one_line_naming_each_app_by_label_without_ids():
    c = _Client({"tok-primary": (403, _DENIED), "tok-def-ro": (403, _DENIED), "tok-def-rw": (403, _DENIED)})
    out = await _run(_provider(c))
    assert out.status == "error" and len(c.calls) == 3  # one attempt per app
    e = out.error
    assert "GRAPH_RO" in e and "DEFENDER_RO" in e and "DEFENDER_RW" in e
    assert "\n" not in e and "Fix:" in e and len(e) <= 200
    assert "tok-" not in e and "Authorization_RequestDenied" not in e  # no raw body, no tokens


async def test_non_permission_403_does_not_fail_back():
    body = {"error": {"code": "insufficient_claims"}}  # graph.GRAPH_NON_PERMISSION_CODES: not a permission gap
    c = _Client({"tok-primary": (403, body), "tok-def-ro": (200, _OK)})
    out = await _run(_provider(c))
    assert out.status == "error" and c.calls == [("GET", "tok-primary")]


async def test_non_403_error_does_not_fail_back():
    c = _Client({"tok-primary": (500, {"error": "boom"}), "tok-def-ro": (200, _OK)})
    out = await _run(_provider(c))
    assert out.status == "error" and "500" in out.error and len(c.calls) == 1


async def test_a_failback_app_that_cannot_get_a_token_is_skipped():
    async def dead():
        raise RuntimeError("secret-bearing text")

    c = _Client({"tok-primary": (403, _DENIED), "tok-def-rw": (200, _OK)})
    p = make_graph_user_provider(
        tenant_id="t-a", tenant_name="Alpha", get_token=_tok("tok-primary"), client_factory=lambda: c,
        label="GRAPH_RO", failbacks=[("DEFENDER_RO", dead), ("DEFENDER_RW", _tok("tok-def-rw"))])
    out = await _run(p)
    assert out.status == "matched" and c.calls == [("GET", "tok-primary"), ("GET", "tok-def-rw")]


async def test_a_dead_primary_is_never_masked_by_a_failback():
    async def dead():
        raise RuntimeError("secret-bearing text")

    c = _Client({"tok-def-ro": (200, _OK)})
    p = make_graph_user_provider(tenant_id="t-a", tenant_name="Alpha", get_token=dead, client_factory=lambda: c,
                                 label="GRAPH_RO", failbacks=[("DEFENDER_RO", _tok("tok-def-ro"))])
    out = await _run(p)
    assert out.status == "error" and "secret-bearing" not in out.error and c.calls == []


# ---- builder: the failbacks are the registry relation, not a second chain ----

_VARS = [f"{s}_{t}_CLIENT_{k}" for s in ("DEFENDER", "GRAPH") for t in ("RO", "RW") for k in ("ID", "SECRET")]


class _Built:
    def __init__(self, kw):
        self.kw = kw
        self.keys = [k for k, _ in kw.get("failbacks", ())]


@pytest.fixture
def _env(monkeypatch):
    for k in _VARS + ["AZURE_TENANT_IDS", "GRAPH_TENANT_ID", "DEFENDER_TENANT_ID"]:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AZURE_TENANT_ID", "t-1")
    monkeypatch.setattr("shared.resolve.make_graph_user_provider", lambda **kw: _Built(kw))
    return monkeypatch


def _pair(mp, prefix):
    mp.setenv(f"{prefix}_CLIENT_ID", f"id-{prefix}")
    mp.setenv(f"{prefix}_CLIENT_SECRET", f"sec-{prefix}")


def test_builder_attaches_the_registry_failback_order_minus_the_primary(_env):
    for p in ("GRAPH_RO", "GRAPH_RW", "DEFENDER_RO", "DEFENDER_RW"):
        _pair(_env, p)
    (prov,) = build_user_providers(cfg=AppConfig())
    keys = prov.keys
    chain = [p for p in registry.get("graph").failback_chain if p != "GRAPH_RO"]
    assert keys == chain == ["DEFENDER_RO", "DEFENDER_RW", "GRAPH_RW"]


def test_builder_without_a_graph_ro_pair_still_builds_no_provider(_env):
    _pair(_env, "DEFENDER_RO")
    _pair(_env, "GRAPH_RW")
    assert build_user_providers(cfg=AppConfig()) == []  # fail-back never invents a primary


def test_builder_skips_an_incomplete_failback_pair_and_dedups_by_client_id(_env):
    _pair(_env, "GRAPH_RO")
    _env.setenv("DEFENDER_RO_CLIENT_ID", "id-only")
    _pair(_env, "DEFENDER_RW")
    _env.setenv("GRAPH_RW_CLIENT_ID", "ID-GRAPH_RO")  # same client id as the primary, other case
    _env.setenv("GRAPH_RW_CLIENT_SECRET", "x")
    (prov,) = build_user_providers(cfg=AppConfig())
    assert prov.keys == ["DEFENDER_RW"] and prov.kw["label"] == "GRAPH_RO"


# ---- I-04 (wording): the refusal names the app count correctly ----

def _direct(client, failbacks):
    return make_graph_user_provider(
        tenant_id="t-a", tenant_name="Alpha", get_token=_tok("tok-primary"), client_factory=lambda: client,
        label="GRAPH_RO", failbacks=failbacks)


async def test_one_refusing_app_says_to_it_not_one_of_them():
    c = _Client({"tok-primary": (403, _DENIED)})
    out = await _run(_direct(c, ()))
    assert out.status == "error" and len(c.calls) == 1
    assert out.error.endswith("Fix: grant User.Read.All (application) to it and consent")
    assert "one of them" not in out.error and "\n" not in out.error and "tok-" not in out.error


async def test_two_refusing_apps_keep_the_one_of_them_wording():
    c = _Client({"tok-primary": (403, _DENIED), "tok-def-ro": (403, _DENIED)})
    out = await _run(_direct(c, [("DEFENDER_RO", _tok("tok-def-ro"))]))
    assert out.status == "error" and len(c.calls) == 2
    assert out.error == ("user lookup refused: HTTP 403 from GRAPH_RO, DEFENDER_RO. "
                         "Fix: grant User.Read.All (application) to one of them and consent")
