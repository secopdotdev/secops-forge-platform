"""GraphClient fail-back on an authorization 403: reads only, one retry per remaining app."""
from __future__ import annotations

import logging
from unittest.mock import patch

import httpx
import pytest

from shared.addons.context import AddonContext
from shared.auth import AuthError
from shared.config import AppConfig
from shared.pagination import PaginationError
from shared.platform import spn_discovery, tenancy
from shared.platform.graph import GraphClient

SENT_ID, SENT_SECRET = "sentinel-client-id-7f3a", "sentinel-secret-9c1d"
DENIED = (403, {"error": {"code": "Authorization_RequestDenied", "message": "denied"}})
OK = (200, {"results": [{"a": 1}], "value": [{"id": "x"}]})
HUNT = "/security/runHuntingQuery"


class _App:
    def __init__(self, name):
        self.name = name

    def __repr__(self):  # a mutation that logs the app object leaks these
        return f"<app {self.name} {SENT_ID} {SENT_SECRET}>"


class Rig:
    """A GraphClient over a MockTransport. ``behaviour[name]`` is a (status, json) pair or a
    request->Response callable, keyed by the app whose token the request carried."""

    def __init__(self, behaviour, fb=("GRAPH_RO", "GRAPH_RW"), forbidden=()):
        self.behaviour, self.forbidden = behaviour, set(forbidden)
        self.seen, self.token_calls, self.now, self.hosts = [], [], [0.0], []
        self.apps = {n: _App(n) for n in ("P", *fb)}
        self.client = GraphClient(AppConfig())
        self.client._app = self.apps["P"]
        self.client._clock = lambda: self.now[0]
        self.client._client = httpx.AsyncClient(transport=httpx.MockTransport(self._respond))
        if fb:
            self.client.set_failbacks([(n, self.apps[n]) for n in fb])

    async def _acquire(self, app, scopes):
        self.token_calls.append(app.name)
        assert app.name not in self.forbidden, f"token requested for {app.name}"
        return "tok-" + app.name

    def _respond(self, request):
        name = request.headers["authorization"].removeprefix("Bearer tok-")
        self.seen.append((name, request.method, request.url.path))
        self.hosts.append(request.url.host)
        b = self.behaviour.get(name, OK)
        return b(request) if callable(b) else httpx.Response(b[0], json=b[1])

    def patched(self):
        return patch("shared.platform.graph.acquire_token_async", new=self._acquire)


async def test_hunting_query_403_on_primary_retries_with_graph_ro_and_remembers(caplog):
    rig = Rig({"P": DENIED})
    caplog.set_level(logging.INFO)
    with rig.patched():
        assert await rig.client.run_hunting_query("T | take 1") == [{"a": 1}]
        assert await rig.client.run_hunting_query("T | take 2") == [{"a": 1}]
    assert [s[0] for s in rig.seen] == ["P", "GRAPH_RO", "GRAPH_RO"]  # 2nd call goes straight to RO
    assert rig.client.failback_keys == ("GRAPH_RO", "GRAPH_RW")
    assert "graph failback: /security/runHuntingQuery 403 (Authorization_RequestDenied) with primary; retried with GRAPH_RO -> 200" in caplog.text


async def test_403_on_all_apps_attempts_each_app_once_and_raises_the_original_403():
    rig = Rig({"P": (403, {"error": {"code": "Authorization_RequestDenied", "message": "primary"}}),
               "GRAPH_RO": (403, {"error": {"code": "accessDenied", "message": "ro"}}),
               "GRAPH_RW": (403, {"error": {"code": "accessDenied", "message": "rw"}})})
    with rig.patched(), pytest.raises(httpx.HTTPStatusError) as ei:
        await rig.client.run_hunting_query("T")
    assert [s[0] for s in rig.seen] == ["P", "GRAPH_RO", "GRAPH_RW"]
    assert ei.value.response.json()["error"]["message"] == "primary"


def _write_calls(c):
    return [lambda: c.patch("/security/alerts_v2/1", json={}), lambda: c.delete("/security/alerts_v2/1"),
            lambda: c.put("/x/y", json={}), lambda: c.post("/security/alerts_v2", json={}),
            lambda: c.update_alert("1", status="x"), lambda: c.update_incident("1", status="x"),
            lambda: c.create_detection_rule({"displayName": "r"}),
            lambda: c._read_send("patch", c._base + "/security/alerts_v2/1", json={}),
            lambda: c._read_send("post", c._base + "/security/alerts_v2", json={}),
            lambda: c._read_send("delete", c._base + "/security/alerts_v2/1"),
            lambda: c._read_send("put", c._base + "/x/y", json={})]


async def _attempt_writes(c) -> int:
    """Run every write verb on ``c`` (whose primary answers 403); each must come straight back as the 403."""
    calls = _write_calls(c)
    for call in calls:
        try:
            r = await call()
        except httpx.HTTPStatusError:
            continue
        assert (r[0] if isinstance(r, tuple) else r).status_code == 403
    return len(calls)


async def test_patch_delete_put_other_posts_and_detection_rule_writes_are_never_retried_on_another_app():
    rig = Rig({"P": DENIED}, forbidden=("GRAPH_RO", "GRAPH_RW"))
    with rig.patched():
        n = await _attempt_writes(rig.client)
    assert len(rig.seen) == n and {s[0] for s in rig.seen} == {"P"}
    assert set(rig.token_calls) == {"P"}  # the other apps' tokens were never requested


@pytest.mark.parametrize("status", [401, 429, 500, 503])
async def test_401_429_and_5xx_are_not_failed_back(status):
    hdr = {"Retry-After": "0"} if status in (429, 503) else {}
    rig = Rig({"P": lambda r: httpx.Response(status, json={}, headers=hdr)}, forbidden=("GRAPH_RO", "GRAPH_RW"))
    with rig.patched(), patch("shared.http.asyncio.sleep", new=lambda s: _noop()):
        resp = await rig.client.get("/security/incidents")
    assert resp.status_code == status
    assert {s[0] for s in rig.seen} == {"P"}


async def _noop():
    return None


async def test_403_with_a_non_permission_error_code_is_not_failed_back():
    rig = Rig({"P": (403, {"error": {"code": "insufficient_claims", "message": "ca"}})}, forbidden=("GRAPH_RO", "GRAPH_RW"))
    with rig.patched():
        resp = await rig.client.get("/security/incidents")
    assert resp.status_code == 403 and [s[0] for s in rig.seen] == ["P"]


async def test_403_with_an_unreadable_body_fails_back():
    rig = Rig({"P": lambda r: httpx.Response(403, content=b"<html>nope</html>")})
    with rig.patched():
        resp = await rig.client.get("/security/incidents")
    assert resp.status_code == 200 and [s[0] for s in rig.seen] == ["P", "GRAPH_RO"]


async def test_primary_app_is_not_replaced():
    rig = Rig({"P": DENIED})
    primary = rig.client._app
    with rig.patched():
        await rig.client.get("/security/incidents")
        await rig.client.patch("/security/alerts_v2/1", json={})
    assert rig.client._app is primary and rig.client.app is primary
    assert rig.seen[-1][0] == "P"  # a write after the sticky read still uses the primary


def _paged(request):
    if "page2" in str(request.url):
        return httpx.Response(200, json={"value": [{"id": "p2"}]})
    return httpx.Response(200, json={"value": [{"id": "p1"}], "@odata.nextLink": "https://graph.microsoft.com/v1.0/security/incidents?page2"})


async def test_paginate_fails_back_only_on_the_first_page():
    def second_page_denied(request):
        if "page2" in str(request.url):
            return httpx.Response(403, json=DENIED[1])
        return _paged(request)

    rig = Rig({"P": DENIED, "GRAPH_RO": second_page_denied})
    with rig.patched(), pytest.raises(httpx.HTTPStatusError):
        [i async for i in rig.client.paginate("/security/incidents")]
    # first page: P denied -> RO ok; page 2 denied on RO is NOT failed back to GRAPH_RW
    assert [s[0] for s in rig.seen] == ["P", "GRAPH_RO", "GRAPH_RO"]
    assert "GRAPH_RW" not in rig.token_calls


async def test_pagination_and_the_incident_alert_hop_use_the_sticky_apps_token():
    rig = Rig({"P": DENIED, "GRAPH_RO": _paged})
    with rig.patched():
        items = [i async for i in rig.client.paginate("/security/incidents")]
        assert [i["id"] for i in items] == ["p1", "p2"]
        assert [s[0] for s in rig.seen] == ["P", "GRAPH_RO", "GRAPH_RO"]
        rig.seen.clear()
        rig.behaviour["GRAPH_RO"] = lambda r: httpx.Response(200, json=(
            {"value": [{"id": "a2"}]} if "page2" in str(r.url) else
            {"alerts": [{"id": "a1"}], "alerts@odata.nextLink": "https://graph.microsoft.com/v1.0/security/incidents/9/alerts?page2"}))
        alerts = await rig.client.get_incident_alerts("9")
    assert [a["id"] for a in alerts] == ["a1", "a2"]
    assert {s[0] for s in rig.seen} == {"GRAPH_RO"}  # the nested hop used the sticky app, never the primary


async def test_detection_rule_reads_use_the_failback_hook():
    rig = Rig({"P": DENIED, "GRAPH_RO": lambda r: httpx.Response(200, json={"id": "r1", "value": [{"id": "r1"}]})})
    with rig.patched():
        assert await rig.client.get_detection_rule("r1") == {"id": "r1", "value": [{"id": "r1"}]}
        assert [r["id"] for r in await rig.client.list_detection_rules()] == ["r1"]
    assert all(s[2].startswith("/beta/security/rules/detectionRules") for s in rig.seen)
    assert "GRAPH_RO" in {s[0] for s in rig.seen} and "GRAPH_RW" not in rig.token_calls


async def test_from_app_and_mail_clients_have_no_failbacks():
    app = _App("M")
    for client in (GraphClient.from_app(AppConfig(), app), GraphClient(AppConfig())):
        assert client.failback_keys == ()
    client = GraphClient.from_app(AppConfig(), app)
    client._client = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(403, json=DENIED[1])))
    seen = []

    async def acquire(a, scopes):
        seen.append(a.name)
        return "t"

    with patch("shared.platform.graph.acquire_token_async", new=acquire):
        assert (await client.get("/security/incidents")).status_code == 403
    assert seen == ["M"]
    client.set_failbacks([("GRAPH_RO", _App("X"))])
    assert client.failback_keys == ("GRAPH_RO",)


async def test_sticky_choice_expires_after_15_minutes():
    rig = Rig({"P": DENIED})
    with rig.patched():
        await rig.client.get("/security/incidents")           # P denied -> RO, remembered
        rig.now[0] = 14 * 60
        await rig.client.get("/security/incidents/1")         # same route: straight to RO
        assert [s[0] for s in rig.seen] == ["P", "GRAPH_RO", "GRAPH_RO"]
        rig.behaviour["P"] = OK                                # a permission granted later
        rig.now[0] = 15 * 60 + 1
        await rig.client.get("/security/incidents")
        await rig.client.get("/security/alerts_v2")           # a different route is independent
    assert [s[0] for s in rig.seen][3:] == ["P", "P"]


async def test_log_line_carries_prefixes_only(caplog):
    rig = Rig({"P": DENIED})
    caplog.set_level(logging.DEBUG)
    with rig.patched():
        await rig.client.get("/users/someone@example.com/messages")
        await rig.client.run_hunting_query("T")
    ours = [r.getMessage() for r in caplog.records if r.name == "shared.platform.graph"]
    assert len(ours) == 2 and all(m.startswith("graph failback: /") for m in ours)
    assert not any(x in m for m in ours for x in (SENT_ID, SENT_SECRET, "tok-", "someone@example.com"))
    assert SENT_ID not in caplog.text and SENT_SECRET not in caplog.text and "tok-" not in caplog.text


async def test_a_failback_app_whose_token_cannot_be_acquired_is_skipped():
    rig = Rig({"P": DENIED})
    real = rig._acquire

    async def acquire(app, scopes):
        if app.name == "GRAPH_RO":
            raise AuthError("boom")
        return await real(app, scopes)

    with patch("shared.platform.graph.acquire_token_async", new=acquire):
        resp = await rig.client.get("/security/incidents")
    assert resp.status_code == 200 and [s[0] for s in rig.seen] == ["P", "GRAPH_RW"]


# -- wiring: the three build sites attach failbacks (graph, reads only) ------

TA, TB = "aaaaaaaa-0000-4000-8000-00000000000a", "bbbbbbbb-0000-4000-8000-00000000000b"
_PREFIXES = ("DEFENDER_RO", "DEFENDER_RW", "GRAPH_RO", "GRAPH_RW")
_ALL_VARS = [f"{p}_CLIENT_{k}" for p in _PREFIXES for k in ("ID", "SECRET")] + [
    "DEFENDER_TENANT_ID", "AZURE_TENANT_ID", "AZURE_TENANT_IDS", "TENANT_ACCESS"]


def _env(*prefixes, **extra):
    """Fake pairs: client id ``id-<PREFIX>``, which is also the name the fake app answers to."""
    env = {"DEFENDER_TENANT_ID": TA, "AZURE_TENANT_IDS": f"{TA},{TB}", **extra}
    for p in prefixes:
        env.update({f"{p}_CLIENT_ID": f"id-{p}", f"{p}_CLIENT_SECRET": f"sec-{p}"})
    return env


def _factory(monkeypatch, where):
    """Replace the confidential-app builder at ``where``; the app is named by the client id it was built for."""
    calls = []

    def build(tenant, cid, secret, cfg=None):
        calls.append((tenant, cid))
        return _App(cid)

    monkeypatch.setattr(f"{where}.get_confidential_app", build)
    return calls


async def _ctx(env, **kw):
    return await AddonContext.from_env(AppConfig(), env=env, platforms=kw.pop("platforms", ("graph",)), **kw)


def test_from_env_attaches_failbacks_for_remaining_complete_pairs(monkeypatch):
    for k in _ALL_VARS:
        monkeypatch.delenv(k, raising=False)
    env = _env("DEFENDER_RO", "DEFENDER_RW", "GRAPH_RW", GRAPH_RO_CLIENT_ID="id-GRAPH_RO")  # GRAPH_RO has no secret
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    calls = _factory(monkeypatch, "shared.platform.graph")
    client = GraphClient.from_env(AppConfig())
    assert client.app.name == "id-DEFENDER_RO" and client.failback_keys == ("DEFENDER_RW", "GRAPH_RW")
    assert calls == [(TA, "id-DEFENDER_RO")]  # only the primary app exists until a 403 needs another


async def test_prebuilt_graph_client_gets_failbacks_but_defender_and_arm_do_not(monkeypatch):
    calls = _factory(monkeypatch, "shared.addons.context")
    ctx = await _ctx(_env(*_PREFIXES), platforms=("graph", "defender", "arm"))
    assert ctx.graph.failback_keys == ("DEFENDER_RW", "GRAPH_RO", "GRAPH_RW")
    assert not any(hasattr(c, "set_failbacks") for c in (ctx.defender, ctx.arm))
    assert calls == [(TA, "id-DEFENDER_RO")]  # failback apps are lazy: one memoised group app, nothing more


async def test_client_for_skips_absent_spn_and_uses_the_token_tenant(monkeypatch):
    calls = _factory(monkeypatch, "shared.addons.context")
    monkeypatch.setattr(spn_discovery, "is_absent", lambda cid, tenant, path=None: (cid, tenant) == ("id-GRAPH_RO", TB))
    ctx = await _ctx(_env(*_PREFIXES))
    calls.clear()
    client = ctx.client_for("graph", TB)
    assert client.failback_keys == ("DEFENDER_RW", "GRAPH_RW")  # GRAPH_RO absent from TB only
    assert calls == [(TB, "id-DEFENDER_RO")]
    rig = Rig({"id-DEFENDER_RO": DENIED, "id-DEFENDER_RW": DENIED}, fb=())  # deny until the last app: every one gets built
    client._client = rig.client._client
    with rig.patched():
        assert (await client.get("/security/incidents")).status_code == 200
    assert calls == [(TB, "id-DEFENDER_RO"), (TB, "id-DEFENDER_RW"), (TB, "id-GRAPH_RW")]  # all on TB's authority
    assert ctx.client_for("graph", TA).failback_keys == ("DEFENDER_RW", "GRAPH_RO", "GRAPH_RW")


async def test_interactive_mode_attaches_no_failbacks(monkeypatch):
    calls = _factory(monkeypatch, "shared.addons.context")
    monkeypatch.setattr("shared.addons.context.get_public_app", lambda tenant, cid, cfg=None: _App("public"))
    ctx = await _ctx(_env(*_PREFIXES, AZURE_TENANT_ID=TA, DEFENDER_PUBLIC_CLIENT_ID="pub"), auth_mode="interactive")
    assert ctx.graph.app.name == "public" and ctx.graph.failback_keys == ()
    assert ctx.client_for("graph", TA).failback_keys == ()
    assert calls == []  # no confidential app was built for anything


async def test_write_clients_get_no_failbacks(monkeypatch):
    _factory(monkeypatch, "shared.addons.context")
    ctx = await _ctx(_env(*_PREFIXES, "MAIL"), platforms=("graph", "mail"))
    for name in ("graph", "mail"):
        assert ctx.client(name, write=True, tenant_id=TA).failback_keys == ()
    rw = await _ctx(_env(*_PREFIXES), tier="rw")  # a tier-rw client is not a read-only one, prebuilt or per tenant
    assert rw.graph.failback_keys == () and rw.client_for("graph", TB).failback_keys == ()


async def _build_at(site, monkeypatch):
    """A Graph client built through one site, with the three non-primary apps behind it."""
    if site == "from_env":
        for k in _ALL_VARS:
            monkeypatch.delenv(k, raising=False)
        for k, v in _env(*_PREFIXES).items():
            monkeypatch.setenv(k, v)
        _factory(monkeypatch, "shared.platform.graph")
        return GraphClient.from_env(AppConfig())
    _factory(monkeypatch, "shared.addons.context")
    ctx = await _ctx(_env(*_PREFIXES))
    return ctx.graph if site == "prebuilt" else ctx.client_for("graph", TA)


@pytest.mark.parametrize("site", ["from_env", "prebuilt", "client_for"])
async def test_a_client_from_each_build_site_never_sends_a_write_to_another_app(site, monkeypatch):
    rig = Rig({"id-DEFENDER_RO": DENIED}, fb=())  # primary 403s every request
    built = await _build_at(site, monkeypatch)
    assert built.failback_keys == ("DEFENDER_RW", "GRAPH_RO", "GRAPH_RW")  # not vacuous: reads CAN fail back
    built._client = rig.client._client
    rig.forbidden = {"id-DEFENDER_RW", "id-GRAPH_RO", "id-GRAPH_RW"}
    with rig.patched():
        n = await _attempt_writes(built)
        assert len(rig.seen) == n and {s[0] for s in rig.seen} == {"id-DEFENDER_RO"}
        assert set(rig.token_calls) == {"id-DEFENDER_RO"}  # no other app's token was even requested
        rig.forbidden.clear()
        assert (await built.get("/security/incidents")).status_code == 200  # control: the same client does fail back on a read
    assert rig.seen[-1][0] == "id-DEFENDER_RW"


# -- HF-RV-02-2: failback apps are lazy ------------------------------------------------------------

async def _lazy_built(site, monkeypatch):
    """(client, factory-call list) for one build site; the calls list is filled by every app build."""
    if site == "from_env":
        for k in _ALL_VARS:
            monkeypatch.delenv(k, raising=False)
        for k, v in _env(*_PREFIXES).items():
            monkeypatch.setenv(k, v)
        calls = _factory(monkeypatch, "shared.platform.graph")
        return GraphClient.from_env(AppConfig()), calls
    calls = _factory(monkeypatch, "shared.addons.context")
    ctx = await _ctx(_env(*_PREFIXES))
    if site == "client_for":
        calls.clear()  # the ctx's own group app is not what client_for builds
    return (ctx.graph if site == "prebuilt" else ctx.client_for("graph", TA)), calls


@pytest.mark.parametrize("site", ["from_env", "prebuilt", "client_for"])
async def test_failback_apps_are_built_lazily_each_once_and_only_when_a_403_needs_them(site, monkeypatch):
    client, calls = await _lazy_built(site, monkeypatch)
    assert client.failback_keys == ("DEFENDER_RW", "GRAPH_RO", "GRAPH_RW") and calls == [(TA, "id-DEFENDER_RO")]  # zero extra builds
    rig = Rig({"id-DEFENDER_RO": DENIED, "id-DEFENDER_RW": DENIED}, fb=())
    client._client = rig.client._client
    with rig.patched():
        assert (await client.get("/users/a")).status_code == 200  # primary and DEFENDER_RW deny, GRAPH_RO answers
        assert calls[1:] == [(TA, "id-DEFENDER_RW"), (TA, "id-GRAPH_RO")]  # exactly the apps tried, GRAPH_RW never built
        assert (await client.get("/groups/b")).status_code == 200  # another route: the same apps again, no rebuild
    assert len(calls) == 3 and rig.token_calls.count("id-DEFENDER_RW") == 2


async def test_a_failback_app_that_cannot_be_built_is_skipped_like_a_missing_token(caplog):
    rig = Rig({"P": DENIED})
    def broken():
        raise RuntimeError(f"discovery failed for {SENT_SECRET}")
    rig.client.set_failbacks([("GRAPH_RO", broken), ("GRAPH_RW", rig.apps["GRAPH_RW"])])
    caplog.set_level(logging.INFO)
    with rig.patched():
        assert (await rig.client.get("/security/incidents")).status_code == 200
    assert [s[0] for s in rig.seen] == ["P", "GRAPH_RW"] and SENT_SECRET not in caplog.text
    assert "graph failback: /security/incidents skipped GRAPH_RO (app unavailable)" in caplog.text


# -- HF-RV-02-3: token failures never become an AssertionError -----------------------------------------

def _failing_tokens(rig, *names):
    real = rig._acquire

    async def acquire(app, scopes):
        if app.name in names:
            raise AuthError(f"token endpoint down for {app.name}")
        return await real(app, scopes)
    return patch("shared.platform.graph.acquire_token_async", new=acquire)


async def _remember_graph_ro(rig):
    with rig.patched():
        assert (await rig.client.get("/security/incidents")).status_code == 200
    assert list(rig.client._sticky) and rig.seen[-1][0] == "GRAPH_RO"


async def test_every_token_failing_inside_the_sticky_window_raises_autherror_not_assertionerror():
    rig = Rig({"P": DENIED})
    await _remember_graph_ro(rig)
    with _failing_tokens(rig, "P", "GRAPH_RO", "GRAPH_RW"), pytest.raises(AuthError, match="token endpoint down for P"):
        await rig.client.get("/security/incidents")


async def test_a_dead_primary_is_not_masked_when_the_remembered_app_now_denies():
    rig = Rig({"P": DENIED})
    await _remember_graph_ro(rig)
    rig.behaviour["GRAPH_RO"] = DENIED
    with _failing_tokens(rig, "P"), pytest.raises(AuthError, match="token endpoint down for P"):
        await rig.client.get("/security/incidents")


async def test_primary_autherror_on_the_first_attempt_propagates_and_no_failback_token_is_requested():
    rig = Rig({"P": DENIED}, forbidden=("GRAPH_RO", "GRAPH_RW"))
    with _failing_tokens(rig, "P"), pytest.raises(AuthError):
        await rig.client.get("/security/incidents")
    assert rig.seen == [] and rig.token_calls == []  # no request left, and no fail-back token was even asked for


# -- HF-RV-02-4: one test per surviving mutant -----------------------------------------------------------

async def test_a_foreign_nextlink_after_a_failback_page_never_receives_the_failback_token():
    page = {"value": [{"id": "1"}], "@odata.nextLink": "https://evil.example.test/v1.0/security/alerts_v2?skip=1"}
    rig = Rig({"P": DENIED, "GRAPH_RO": (200, page)}, forbidden=("GRAPH_RW",))
    got = []
    with rig.patched(), pytest.raises(PaginationError, match="nextLink origin differs"):
        async for item in rig.client.paginate("/security/alerts_v2"):
            got.append(item)
    assert got == [{"id": "1"}] and "evil.example.test" not in rig.hosts  # the token never left graph.microsoft.com
    assert [s[0] for s in rig.seen] == ["P", "GRAPH_RO"]


async def test_error_access_denied_is_a_non_permission_403_and_is_not_failed_back():
    for code in ("ErrorAccessDenied", "errorAccessDenied"):
        rig = Rig({"P": (403, {"error": {"code": code, "message": "ews"}})}, forbidden=("GRAPH_RO", "GRAPH_RW"))
        with rig.patched():
            assert (await rig.client.get("/security/incidents")).status_code == 403
        assert [s[0] for s in rig.seen] == ["P"]


async def test_a_hostile_error_code_is_logged_as_unreadable_never_verbatim(caplog):
    rig = Rig({"P": (403, {"error": {"code": "x\nINJECTED graph failback: forged line", "message": "m"}})})
    caplog.set_level(logging.INFO)
    with rig.patched():
        assert (await rig.client.get("/security/incidents")).status_code == 200
    assert "INJECTED" not in caplog.text and "403 (unreadable) with primary; retried with GRAPH_RO -> 200" in caplog.text


@pytest.mark.parametrize("status", [401, 429, 500])
async def test_a_failback_app_that_answers_with_an_error_status_is_not_remembered(status):
    hdr = {"Retry-After": "0"} if status == 429 else {}
    rig = Rig({"P": DENIED, "GRAPH_RO": lambda r: httpx.Response(status, json={}, headers=hdr)})
    with rig.patched(), patch("shared.http.asyncio.sleep", new=lambda s: _noop()):
        assert (await rig.client.get("/security/incidents")).status_code == status
        assert rig.client._sticky == {}
        rig.seen.clear()
        await rig.client.get("/security/incidents")
    assert rig.seen[0][0] == "P"  # the next request starts at the primary again


def test_set_failbacks_drops_the_primary_and_duplicates():
    primary, ro = _App("P"), _App("GRAPH_RO")
    client = GraphClient.from_app(AppConfig(), primary)
    client.set_failbacks([("X", primary), ("GRAPH_RO", ro), ("DUP", ro)])
    assert client.failback_keys == ("GRAPH_RO",)


async def test_set_failbacks_forgets_the_remembered_app():
    rig = Rig({"P": DENIED})
    await _remember_graph_ro(rig)
    rig.client.set_failbacks([(n, rig.apps[n]) for n in ("GRAPH_RO", "GRAPH_RW")])
    rig.seen.clear()
    with rig.patched():
        await rig.client.get("/security/incidents")
    assert rig.seen[0][0] == "P"


@pytest.mark.parametrize("site", ["from_env", "prebuilt", "client_for"])
async def test_the_log_names_the_primary_prefix_of_a_client_from_each_site(site, monkeypatch, caplog):
    client, _ = await _lazy_built(site, monkeypatch)
    rig = Rig({"id-DEFENDER_RO": DENIED}, fb=())
    client._client = rig.client._client
    caplog.set_level(logging.INFO)
    with rig.patched():
        assert (await client.get("/security/incidents")).status_code == 200
    assert "403 (Authorization_RequestDenied) with DEFENDER_RO; retried with DEFENDER_RW -> 200" in caplog.text


# -- HF-RV-02-1: the query_runner Defender provider is a read build site ---------------------------------

async def test_toolkit_defender_provider_fails_back_when_its_primary_pair_is_denied(monkeypatch):
    from query_runner.providers._toolkit import ToolkitDefenderProvider

    for k in _ALL_VARS:
        monkeypatch.delenv(k, raising=False)
    for k, v in _env(*_PREFIXES).items():
        monkeypatch.setenv(k, v)
    calls = _factory(monkeypatch, "query_runner.providers._toolkit")
    rig = Rig({"id-DEFENDER_RO": DENIED, "id-DEFENDER_RW": DENIED}, fb=())
    monkeypatch.setattr("shared.platform.base.make_client", lambda cfg: rig.client._client)
    provider = ToolkitDefenderProvider(TA, "id-DEFENDER_RO", "sec-DEFENDER_RO", AppConfig())
    with rig.patched():
        assert await provider("T | take 1") == [{"a": 1}]
    assert [s[0] for s in rig.seen] == ["id-DEFENDER_RO", "id-DEFENDER_RW", "id-GRAPH_RO"]
    assert calls == [(TA, "id-DEFENDER_RO"), (TA, "id-DEFENDER_RW"), (TA, "id-GRAPH_RO")]  # lazy, in order, GRAPH_RW never built
