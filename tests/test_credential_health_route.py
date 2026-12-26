"""GET /api/tools/credential-health: the view model; no probe, no token, no raw value."""
from __future__ import annotations

import json
from dataclasses import asdict

import httpx
import pytest
from fastapi import FastAPI

from api import tools
from shared import token_claims
from shared.platform import health_probes as hp


@pytest.fixture()
def app(monkeypatch):
    async def no_probe(*a, **k):
        pytest.fail("credential-health must not run probes")
    monkeypatch.setattr(hp, "run_probes", no_probe)
    monkeypatch.setattr(tools, "_LAST_HEALTH_CHECK", None)
    monkeypatch.setattr(tools, "_USER_AT", None)
    token_claims.clear()
    a = FastAPI()
    a.include_router(tools.router, prefix="/api/tools")
    return a


async def _get(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        return await c.get("/api/tools/credential-health")


async def test_model_shape_and_no_value_echo(app, monkeypatch):
    monkeypatch.setenv("DEFENDER_RO_EXPIRES", "2000-01-01")
    monkeypatch.setenv("MAIL_RW_EXPIRES", "canary-secret-value-not-real")
    r = await _get(app)
    body = r.json()
    assert r.status_code == 200 and set(body) == {"expiry", "platforms", "health_check", "credentials", "tiers", "o365"}
    rows = {x["key"]: x for x in body["expiry"]}
    assert rows["DEFENDER_RO_EXPIRES"]["state"] == "expired" and rows["MAIL_RW_EXPIRES"]["state"] == "invalid"
    assert "canary" not in r.text and "eyJ" not in r.text
    assert body["health_check"]["ran"] is False


async def test_post_is_not_allowed(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        assert (await c.post("/api/tools/credential-health")).status_code == 405


# ── A locked bundle's rows and claims are never served; claims attribute to one credential ──

T1 = "22222222-bbbb-4bbb-8bbb-000000000001"
C1 = "11111111-aaaa-4aaa-8aaa-000000000001"
GRAPH = "https://graph.microsoft.com"


def _row(product, status, credential, bundle, required, detail="a: b. Fix: c.", app="SOC Reader"):
    return {"product": product, "tenant_id": T1, "workspace_id": None, "status": status, "detail": detail,
            "latency_ms": 1, "required": required, "tenant_name": None, "credential": credential, "bundle": bundle,
            "app_name": app, "app_name_source": "entra", "impact": "", "verified": True}


def _clear_entra_env(monkeypatch):
    for c in hp.CREDENTIALS:
        if c.kind == "entra":
            monkeypatch.delenv(f"{c.prefix}_CLIENT_ID", raising=False)
            monkeypatch.delenv(f"{c.prefix}_CLIENT_SECRET", raising=False)


def _jwt(payload):
    import base64
    import json
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': 'none'})}.{enc(payload)}.sig"


async def test_locked_bundle_rows_are_not_served(app, monkeypatch):
    """The RO bundle is unlocked, the RW bundle is locked: the RW card and its rows are never served."""
    from api import secrets as sec
    monkeypatch.setattr(sec, "ro_is_unlocked", lambda: True)
    monkeypatch.setattr(sec, "rw_is_unlocked", lambda: False)   # not ambient state: an earlier test may have unlocked RW
    monkeypatch.setattr(tools, "_LAST_HEALTH_CHECK", tools._health_view(
        [_row("crowdstrike", "ok", "FALCON_RO", "ro", [], "read succeeded.", "CS client"),
         _row("defender", "missing-access", "DEFENDER_RW", "rw", [["Machine.Isolate", "role", True]])],
        "manual-all", "t0", up=("ro", "rw")))
    body = (await _get(app)).json()
    assert {c["credential"] for c in body["credentials"]} == {"FALCON_RO"}
    assert all(r["product"] != "defender" for p in body["platforms"] for r in p["probe"])
    assert body["tiers"]["rw"]["state"] == "locked"


async def test_one_client_id_names_its_own_credential(app, monkeypatch):
    _clear_entra_env(monkeypatch)
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", C1)
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "not-a-real-secret")
    token_claims.observe(GRAPH + "/.default", C1, T1, _jwt({"idtyp": "app", "roles": []}))
    body = (await _get(app)).json()
    graph = next(p for p in body["platforms"] if p["product"] == "graph")
    names = {(m["permission"], m["credential"]) for m in graph["missing"]}
    assert ("ThreatHunting.Read.All", "DEFENDER_RO") in names
    assert all(m["fix"].endswith(".") and len(m["fix"]) <= 200 for m in graph["missing"])
    token_claims.clear()


async def test_one_client_id_for_two_credentials_attributes_no_claim(app, monkeypatch):
    """Ambiguous: the same client id is two credentials, so no claim can be attributed to either one."""
    _clear_entra_env(monkeypatch)
    for prefix in ("DEFENDER_RO", "GRAPH_RO"):
        monkeypatch.setenv(f"{prefix}_CLIENT_ID", C1)
        monkeypatch.setenv(f"{prefix}_CLIENT_SECRET", "not-a-real-secret")
    token_claims.observe(GRAPH + "/.default", C1, T1, _jwt({"roles": []}))
    body = (await _get(app)).json()
    graph = next(p for p in body["platforms"] if p["product"] == "graph")
    assert graph["missing"] == [] and graph["claims_status"] == "not-observed"
    token_claims.clear()


# ── An RW expiry between the route's two unlock reads; a public id shared with a confidential app

class _FakeClock:
    """api.secrets reads time.monotonic(); the values are served in order, then the last one repeats."""

    def __init__(self, *values):
        self._values, self.calls = list(values), 0

    def monotonic(self):
        value = self._values[min(self.calls, len(self._values) - 1)]
        self.calls += 1
        return value


async def test_rw_expiry_between_the_two_reads_serves_no_rw_claim(app, monkeypatch):
    """I-4: RW is unlocked at the route's first read and idle-expired at the second (inside health_check_last). The
    RW app's claim, observed before the expiry, must not reach the model. The reverted order (claims read before the
    unlock snapshot) fails this test."""
    import types
    import api.secrets as s
    monkeypatch.setattr(s, "_unlocked_at", 0.0)
    monkeypatch.setattr(s, "_ro_unlocked_at", None)
    monkeypatch.setattr(s, "time", types.SimpleNamespace(monotonic=_FakeClock(10_000.0, 41_000.0).monotonic))
    monkeypatch.setattr(s._secrets, "lock_rw", lambda: None)
    monkeypatch.setattr(s._secrets, "rw_injected_keys", lambda: [])
    _clear_entra_env(monkeypatch)
    monkeypatch.setenv("GRAPH_RW_CLIENT_ID", C1)
    monkeypatch.setenv("GRAPH_RW_CLIENT_SECRET", "not-a-real-secret")
    token_claims.observe(GRAPH + "/.default", C1, T1, _jwt({"roles": []}))
    rw_row = _row("graph", "missing-access", "GRAPH_RW", "rw", [["User.Read.All", "role", True]])
    monkeypatch.setattr(tools, "_LAST_HEALTH_CHECK", tools._health_view([rw_row], "manual-all", "t0", up=("ro", "rw")))
    body = (await _get(app)).json()
    assert "GRAPH_RW" not in {c["credential"] for c in body["credentials"]}
    assert all(m.get("credential") != "GRAPH_RW" for p in body["platforms"] for m in p["missing"])
    assert body["tiers"]["rw"]["state"] == "locked"
    token_claims.clear()


async def test_public_client_id_shared_with_a_confidential_app_attributes_nothing(app, monkeypatch):
    """M-3: a public app's id counts toward the ambiguity check too: the RO app's delegated token is not attributed."""
    _clear_entra_env(monkeypatch)
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", C1)
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "not-a-real-secret")
    monkeypatch.setenv("DEFENDER_PUBLIC_CLIENT_ID", C1)
    token_claims.observe(GRAPH + "/.default", C1, T1, _jwt({"roles": []}))
    body = (await _get(app)).json()
    graph = next(p for p in body["platforms"] if p["product"] == "graph")
    assert graph["missing"] == [] and graph["claims_status"] == "not-observed"
    token_claims.clear()


async def test_card_via_is_served_with_labels_and_no_new_top_level_key(app, monkeypatch):
    from api import secrets as sec
    monkeypatch.setattr(sec, "ro_is_unlocked", lambda: True)
    row = _row("graph", "ok", "DEFENDER_RO", "ro", [], "read succeeded.")
    row["via"] = [["ThreatHunting.Read.All", "GRAPH_RO", GRAPH]]
    monkeypatch.setattr(tools, "_LAST_HEALTH_CHECK", tools._health_view([row], "manual-all", "t0", up=("ro",)))
    body = (await _get(app)).json()
    assert set(body) == {"expiry", "platforms", "health_check", "credentials", "tiers", "o365"}
    assert body["credentials"][0]["via"] == [{"permission": "ThreatHunting.Read.All", "key": "GRAPH_RO", "audience": GRAPH,
                                              "flow": "app", "audience_label": "Microsoft Graph", "also_missing": False}]


# ── The passive path reads the token flow; an app-only MAIL token without Mail.* never reads green ──

def _mail_env(monkeypatch):
    _clear_entra_env(monkeypatch)
    monkeypatch.setenv("MAIL_CLIENT_ID", C1)
    monkeypatch.setenv("MAIL_CLIENT_SECRET", "not-a-real-secret")


async def _graph(app):
    return next(p for p in (await _get(app)).json()["platforms"] if p["product"] == "graph")


async def test_passive_app_observation_never_judges_scp_rows(app, monkeypatch):
    _mail_env(monkeypatch)
    token_claims.observe(GRAPH + "/.default", C1, T1, _jwt({"idtyp": "app", "roles": ["Mail.Send", "Mail.ReadWrite"]}))
    g = await _graph(app)
    assert g["missing"] == [] and g["claims_status"] == "ok" and g["unchecked"] == []
    token_claims.clear()
    # Mail.ReadWrite is optional: Mail.Send alone is green and the write permission is listed nowhere.
    token_claims.observe(GRAPH + "/.default", C1, T1, _jwt({"idtyp": "app", "roles": ["Mail.Send"]}))
    g = await _graph(app)
    assert g["missing"] == [] and g["claims_status"] == "ok" and g["unchecked"] == []
    assert json.dumps("Mail.ReadWrite") not in json.dumps(g)
    token_claims.clear()
    # Judged per group: only Mail.ReadWrite (no Mail.Send, its delegated twin unseen) is not green either.
    token_claims.observe(GRAPH + "/.default", C1, T1, _jwt({"idtyp": "app", "roles": ["Mail.ReadWrite"]}))
    g = await _graph(app)
    assert g["missing"] == [] and g["claims_status"] == "not-checkable" and g["claims_status"] != "ok"
    assert [u["credential"] for u in g["unchecked"]] == ["MAIL"]
    token_claims.clear()
    # Carried requirement: an app-only token with NO Mail.* role is not-tested (the scp twin is unseen), never ok, never missing.
    token_claims.observe(GRAPH + "/.default", C1, T1, _jwt({"idtyp": "app", "roles": []}))
    g = await _graph(app)
    assert g["missing"] == [] and g["claims_status"] == "not-checkable"
    assert [u["credential"] for u in g["unchecked"]] == ["MAIL"]
    token_claims.clear()


async def test_passive_unknown_flow_is_not_checkable(app, monkeypatch):
    _mail_env(monkeypatch)
    token_claims.observe(GRAPH + "/.default", C1, T1, _jwt({"roles": []}))     # no idtyp, no scp: flow unknown
    g = await _graph(app)
    assert g["missing"] == [] and g["claims_status"] == "not-checkable"
    token_claims.clear()


async def test_credential_health_get_still_makes_no_network_call(app, monkeypatch):
    """Stored user rows are served as a card with no probe, no MSAL app, no cache read and no socket."""
    import socket
    from dataclasses import asdict
    from shared import auth

    def refuse(*a, **k):
        pytest.fail("credential-health must make no network call and read no token cache")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    for name in ("get_public_app", "get_confidential_app", "has_cached_account", "cached_usernames"):
        monkeypatch.setattr(auth, name, refuse, raising=False)
    row = hp.ProbeResult("signed_in_user", "t", None, "ok", "Signed-in user token: ok.", None, (), None,
                         "SIGNED_IN_USER", "user", "FORGE sign-in app", "configured label",
                         via=(("Mail.Send", "SIGNED_IN_USER", GRAPH),))
    rows = [asdict(row), asdict(hp.ProbeResult("graph", "t", None, "ok", "read succeeded.", 5, (), None, "GRAPH_RO",
                                               "ro", "SOC Graph", "entra"))]
    monkeypatch.setattr(tools, "_LAST_HEALTH_CHECK", tools._health_view(rows, "manual-all", "2026-10-24T00:00:00+00:00",
                                                                       up=("ro",)))
    monkeypatch.setattr("api.secrets.ro_is_unlocked", lambda: True)
    body = (await _get(app)).json()
    card = next(c for c in body["credentials"] if c["credential"] == "SIGNED_IN_USER")
    assert card["bundle"] == "user" and card["via"][0]["flow"] == "user"


# ── The O365 section is read from process memory only ───────────────────────────────────────────────

_SU_ROWS = [
    {**asdict(hp.ProbeResult("signed_in_user", "t", None, "ok", "Microsoft Graph via signed-in user (SOC Sign-in App): ok.",
                             None, (), None, "SIGNED_IN_USER", "user", "SOC Sign-in App", "configured label",
                             via=(("User.Read", "SIGNED_IN_USER", GRAPH), ("Mail.Send", "SIGNED_IN_USER", GRAPH))))},
    {**asdict(hp.ProbeResult("signed_in_user", "t", None, "ok",
                             'MAIL app "Mail Sender" (home tenant): no application permission granted; delegated grants '
                             "exist; app-only send unavailable. Fix: if wanted, add application Mail.Send",
                             None, (), None, "SIGNED_IN_USER", "user", "SOC Sign-in App", "configured label",
                             via=(("Mail.ReadWrite", "MAIL_CLIENT_ID", GRAPH),)))},
]


def _store_user_rows(monkeypatch):
    monkeypatch.setattr(tools, "_LAST_HEALTH_CHECK", tools._health_view(
        [_row("graph", "ok", "GRAPH_RO", "ro", [], "read succeeded."), *[dict(r) for r in _SU_ROWS]], "manual-all", "2026-10-24T00:00:00+00:00", up=("ro",)))
    monkeypatch.setattr("api.secrets.ro_is_unlocked", lambda: True)


async def test_credential_health_get_makes_no_network_no_msal_and_no_cache_read(app, monkeypatch):
    import socket
    import msal
    import urllib.request
    from shared import auth, http as shared_http

    def refuse(*a, **k):
        pytest.fail("credential-health must make no network call, build no MSAL object and read no token cache")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", refuse)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", refuse)
    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(shared_http, "make_client", refuse)
    for name in ("PublicClientApplication", "ConfidentialClientApplication", "ClientApplication", "TokenCache",
                 "SerializableTokenCache"):
        monkeypatch.setattr(msal, name, refuse, raising=False)
    for name in ("get_public_app", "get_confidential_app", "has_cached_account", "cached_usernames", "selected_account",
                 "acquire_token_async", "acquire_token_silent_with_error", "_get_token_cache", "_cache_path", "cache_path",
                 "forge_signed_in_username", "recorded_forge_username", "remove_confidential_tokens"):
        monkeypatch.setattr(auth, name, refuse, raising=False)
    import msal_extensions

    class _Tripwire:                                   # the cache object itself: any touch fails
        def __getattr__(self, name):
            refuse()

    monkeypatch.setattr(auth, "_token_cache", _Tripwire())
    for name in ("PersistedTokenCache", "FilePersistence", "FilePersistenceWithDataProtection"):
        monkeypatch.setattr(msal_extensions, name, refuse, raising=False)
    _store_user_rows(monkeypatch)
    _mail_env(monkeypatch)
    token_claims.observe(GRAPH + "/.default", C1, T1, _jwt({"idtyp": "app", "roles": ["Mail.ReadWrite"]}))
    r = await _get(app)
    token_claims.clear()
    o365 = r.json()["o365"]
    assert r.status_code == 200 and o365["delegated"]["state"] == "observed"
    assert o365["mail_app"]["delegated_grants"] == ["Mail.ReadWrite"]
    assert o365["flow_used"] == "delegated" and o365["delegated"]["app_label"] == "SOC Sign-in App"


async def test_top_level_keys_only_gain_o365(app, monkeypatch):
    body = (await _get(app)).json()
    assert set(body) == {"expiry", "platforms", "health_check", "credentials", "tiers", "o365"}
    assert body["o365"]["delegated"]["state"] == "not-tested" and body["o365"]["flow_used"] == "none"
    assert "signed_in_user" not in {p["product"] for p in body["platforms"]}, "M-1: not a permissions platform"
    _store_user_rows(monkeypatch)
    _mail_env(monkeypatch)
    token_claims.observe(GRAPH + "/.default", C1, T1, _jwt({"idtyp": "app", "roles": ["Mail.Send"]}))
    served = (await _get(app)).json()
    assert "signed_in_user" not in {p["product"] for p in served["platforms"]}
    assert any(c["credential"] == "SIGNED_IN_USER" for c in served["credentials"])
    send = next(f for f in served["o365"]["features"] if f["permission"] == "Mail.Send")
    assert (send["application"], served["o365"]["flow_used"]) == ("held", "application")
    # the same client id on a second credential attributes no app-only claim to MAIL: application stays not-tested
    monkeypatch.setenv("GRAPH_RO_CLIENT_ID", C1)
    monkeypatch.setenv("GRAPH_RO_CLIENT_SECRET", "not-a-real-secret")
    shared = (await _get(app)).json()["o365"]
    token_claims.clear()
    assert {f["application"] for f in shared["features"]} == {"not-tested"}


async def test_another_apps_app_only_roles_are_not_shown_as_the_mail_apps(app, monkeypatch):
    """F3: only the MAIL client's own Graph app-only names reach the application column."""
    _store_user_rows(monkeypatch)
    _mail_env(monkeypatch)                                   # MAIL_CLIENT_ID = C1
    other = "0000000b-0000-4000-8000-00000000000b"
    token_claims.observe(GRAPH + "/.default", C1, T1, _jwt({"idtyp": "app", "roles": ["Mail.ReadWrite"]}))
    token_claims.observe(GRAPH + "/.default", other, T1, _jwt({"idtyp": "app", "roles": ["Mail.Send"]}))        # another app
    token_claims.observe("https://management.azure.com/.default", C1, T1, _jwt({"idtyp": "app", "roles": ["Files.ReadWrite.All"]}))
    o365 = (await _get(app)).json()["o365"]
    token_claims.clear()
    assert {f["permission"]: f["application"] for f in o365["features"]}["Mail.ReadWrite"] == "held"
    assert _feature(o365, "Mail.Send")["application"] == "absent"
    assert _feature(o365, "Files.ReadWrite.All")["application"] == "absent"
    assert o365["flow_used"] == "delegated"


def _feature(o365, perm):
    return next(f for f in o365["features"] if f["permission"] == perm)


# ── The MAIL application state is per tenant: held only when EVERY observed tenant holds it ──

T2 = "22222222-bbbb-4bbb-8bbb-000000000002"


def _mail_send(o365):
    return next(f for f in o365["features"] if f["permission"] == "Mail.Send")


async def test_mail_application_is_held_only_when_every_tenant_holds_it(app, monkeypatch):
    _mail_env(monkeypatch)
    token_claims.observe(GRAPH + "/.default", C1, T1, _jwt({"idtyp": "app", "roles": ["Mail.Send"]}))
    token_claims.observe(GRAPH + "/.default", C1, T2, _jwt({"idtyp": "app", "roles": ["User.Read.All"]}))   # tenant B lacks it
    o = (await _get(app)).json()["o365"]
    assert _mail_send(o)["application"] == "partial" and o["flow_used"] != "application"
    assert "in some tenants" in o["flow_note"] and "\n" not in o["flow_note"]
    token_claims.clear()
    token_claims.observe(GRAPH + "/.default", C1, T1, _jwt({"idtyp": "app", "roles": ["Mail.Send"]}))
    token_claims.observe(GRAPH + "/.default", C1, T2, _jwt({"idtyp": "app", "roles": ["Mail.Send"]}))
    o = (await _get(app)).json()["o365"]
    assert _mail_send(o)["application"] == "held" and o["flow_used"] == "application"
    token_claims.clear()
    token_claims.observe(GRAPH + "/.default", C1, T1, _jwt({"idtyp": "app", "roles": ["User.Read.All"]}))
    token_claims.observe(GRAPH + "/.default", C1, T2, _jwt({"idtyp": "app", "roles": ["User.Read.All"]}))
    assert _mail_send((await _get(app)).json()["o365"])["application"] == "absent"
    token_claims.clear()
