"""Only permission NAMES (roles/scp) are ever kept from a token; nothing else, never the token."""
from __future__ import annotations

import ast
import asyncio
import base64
import json
import logging
import threading
from pathlib import Path

import msal
import pytest

from shared import token_claims as tc

C1 = "11111111-aaaa-4aaa-8aaa-000000000001"
T1 = "22222222-bbbb-4bbb-8bbb-000000000001"
SEC = "https://api.security.microsoft.com"
GRAPH = "https://graph.microsoft.com"
ROOT = Path(__file__).resolve().parent.parent
CANARY_UPN = "canary@example.test"
CANARY_NAME = "Canary Person"
CANARY_OID = "33333333-cccc-4ccc-8ccc-000000000003"
CANARY_TID = "token-tid"
CANARY_APPID = "token-appid"


def _jwt(payload: dict) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': 'none'})}.{enc(payload)}.sig"


@pytest.fixture(autouse=True)
def _clean():
    tc.clear()
    yield
    tc.clear()


def _factory_app(monkeypatch, acquire_fn):
    """An app built by the real factory (so it carries forge_tenant_id and forge_epoch); only msal is stubbed."""
    from shared import auth

    class FakeCCA:
        def __init__(self, client_id, authority=None, client_credential=None, token_cache=None):
            self.client_id = client_id
            self.acquire_token_for_client = acquire_fn

    monkeypatch.setattr(auth, "_get_token_cache", lambda: msal.SerializableTokenCache())
    monkeypatch.setattr(auth.msal, "ConfidentialClientApplication", FakeCCA)
    return auth.get_confidential_app(T1, C1, "s", None)


def test_roles_and_scp_names_only():
    tok = _jwt({"roles": ["A.Read.All", "B.Read.All"], "scp": "c.read d.read", "upn": "canary@example.test",
                "name": "Canary Person"})
    assert tc.permission_names(tok) == frozenset({"A.Read.All", "B.Read.All", "c.read", "d.read"})


@pytest.mark.parametrize("tok", ["opaque-token", "a.b", "a.!!!.c", _jwt(["not", "a", "dict"])])
def test_undecodable_tokens_record_nothing(tok):
    assert tc.permission_names(tok) is None
    tc.observe("https://graph.microsoft.com/.default", C1, T1, tok)
    assert tc.snapshot() == {}


@pytest.mark.parametrize("payload", [{"roles": "A.Read.All"}, {"roles": {"a": 1}}, {"scp": ["c.read"]}])
def test_claim_shapes_the_comparator_cannot_read_are_not_observed(payload):
    """M-3: a roles claim that is not a list, or a scp claim that is not a str, is refused (None), not read as empty."""
    tok = _jwt(payload)
    assert tc.permission_names(tok) is None
    tc.observe(f"{SEC}/.default", C1, T1, tok)
    assert tc.snapshot() == {}


def test_null_claims_are_absent_not_malformed():
    assert tc.permission_names(_jwt({"roles": None, "scp": "x.read"})) == frozenset({"x.read"})


def test_observe_keys_by_caller_ids_and_audience():
    tok = _jwt({"roles": ["X.Read.All"], "upn": "canary@example.test", "tid": "token-tid", "appid": "token-appid"})
    tc.observe("https://api.security.microsoft.com/.default", C1.upper(), T1, tok)
    snap = tc.snapshot()
    assert snap == {("https://api.security.microsoft.com", C1, T1): frozenset({"X.Read.All"})}
    assert "canary" not in repr(snap) and "token-tid" not in repr(snap) and tok not in repr(snap)


def test_audience_of():
    assert tc.audience_of("https://graph.microsoft.com/.default") == "https://graph.microsoft.com"
    assert tc.audience_of("https://api.loganalytics.io/") == "https://api.loganalytics.io"


def test_audience_scheme_and_host_are_lower_cased():
    """M-5: an upper-case scope is filed under the same audience the manifest names."""
    assert tc.audience_of("HTTPS://GRAPH.MICROSOFT.COM/.default") == "https://graph.microsoft.com"
    tc.observe("HTTPS://API.SECURITY.MICROSOFT.COM/.default", C1, T1, _jwt({"roles": ["X.Read.All"]}))
    assert list(tc.snapshot()) == [(SEC, C1, T1)]


def test_clear_empties_the_registry_and_advances_the_epoch():
    tc.observe(f"{SEC}/.default", C1, T1, _jwt({"roles": ["X.Read.All"]}))
    before = tc.epoch()
    tc.clear()
    assert tc.snapshot() == {}
    assert tc.epoch() == before + 1


def test_observe_with_a_stale_epoch_records_nothing():
    tok = _jwt({"roles": ["X.Read.All"]})
    stale = tc.epoch()
    tc.clear()
    tc.observe(f"{SEC}/.default", C1, T1, tok, since=stale)
    assert tc.snapshot() == {}
    tc.observe(f"{SEC}/.default", C1, T1, tok, since=tc.epoch())
    assert tc.snapshot() == {(SEC, C1, T1): frozenset({"X.Read.All"})}


async def test_acquire_token_async_observes_and_still_returns_the_token(monkeypatch):
    from shared.auth import acquire_token_async
    tok = _jwt({"roles": ["AdvancedQuery.Read.All"]})
    app = _factory_app(monkeypatch, lambda scopes: {"access_token": tok})
    assert await acquire_token_async(app, [f"{SEC}/.default"]) == tok
    assert tc.snapshot()[(SEC, C1, T1)] == frozenset({"AdvancedQuery.Read.All"})


async def test_observer_failure_never_breaks_acquisition(monkeypatch):
    from shared.auth import acquire_token_async
    monkeypatch.setattr(tc, "observe", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    tok = _jwt({"roles": []})
    app = _factory_app(monkeypatch, lambda scopes: {"access_token": tok})
    assert await acquire_token_async(app, [f"{GRAPH}/.default"]) == tok


async def test_untagged_app_acquires_but_records_nothing():
    """C5: an app that did not come from the factories carries no tenant or epoch tag, so nothing is observed."""
    from shared.auth import acquire_token_async
    tok = _jwt({"roles": ["AdvancedQuery.Read.All"]})
    app = object.__new__(msal.ConfidentialClientApplication)
    app.client_id = C1
    app.acquire_token_for_client = lambda scopes: {"access_token": tok}
    assert await acquire_token_async(app, [f"{SEC}/.default"]) == tok
    assert tc.snapshot() == {}


async def test_scope_must_be_a_list_of_exactly_one(monkeypatch):
    """C3/C4: two scopes, or a bare str, are not filed under scopes[0]; nothing is recorded."""
    from shared.auth import acquire_token_async
    tok = _jwt({"roles": ["AdvancedQuery.Read.All"]})
    app = _factory_app(monkeypatch, lambda scopes: {"access_token": tok})
    assert await acquire_token_async(app, [f"{GRAPH}/.default", f"{SEC}/.default"]) == tok
    assert await acquire_token_async(app, f"{SEC}/.default") == tok
    assert tc.snapshot() == {}


async def test_acquisition_in_flight_during_a_lock_is_not_recorded(monkeypatch):
    """I-1 / F1: the acquisition is inside the executor when a lock runs; its names must not survive the lock."""
    from shared.auth import acquire_token_async
    import api.secrets as S
    started, release = threading.Event(), threading.Event()
    tok = _jwt({"roles": ["AdvancedQuery.Read.All"]})

    def blocking(scopes):
        started.set()
        release.wait(10)
        return {"access_token": tok}

    app = _factory_app(monkeypatch, blocking)
    task = asyncio.ensure_future(acquire_token_async(app, [f"{SEC}/.default"]))
    await asyncio.get_running_loop().run_in_executor(None, started.wait, 10)
    S._after_lock_clear_claims()
    release.set()
    assert await task == tok
    assert tc.snapshot() == {}


async def test_app_built_before_a_lock_is_not_recorded_after_it(monkeypatch):
    """I-1 / F2: an app built before a lock and used after it must not re-populate the registry."""
    from shared.auth import acquire_token_async
    import api.secrets as S
    tok = _jwt({"roles": ["AdvancedQuery.Read.All"]})
    app = _factory_app(monkeypatch, lambda scopes: {"access_token": tok})
    S._after_lock_clear_claims()
    assert await acquire_token_async(app, [f"{SEC}/.default"]) == tok
    assert tc.snapshot() == {}


async def test_app_built_after_a_lock_is_recorded(monkeypatch):
    """Positive control for F2: the epoch rule must not switch observation off altogether."""
    from shared.auth import acquire_token_async
    import api.secrets as S
    tok = _jwt({"roles": ["AdvancedQuery.Read.All"]})
    S._after_lock_clear_claims()
    app = _factory_app(monkeypatch, lambda scopes: {"access_token": tok})
    assert await acquire_token_async(app, [f"{SEC}/.default"]) == tok
    assert tc.snapshot() == {(SEC, C1, T1): frozenset({"AdvancedQuery.Read.All"})}


async def test_no_log_record_at_any_level_carries_a_canary_or_the_token(caplog, monkeypatch):
    """I-3(a): observe, acquire and observer failure, with DEBUG captured: no claim value and no token in any record."""
    from shared.auth import acquire_token_async
    caplog.set_level(logging.DEBUG)
    tok = _jwt({"roles": ["X.Read.All"], "upn": CANARY_UPN, "name": CANARY_NAME, "oid": CANARY_OID,
                "tid": CANARY_TID, "appid": CANARY_APPID})
    tc.observe(f"{SEC}/.default", C1, T1, tok)
    tc.observe(f"{SEC}/.default", C1, T1, "opaque-" + CANARY_UPN)
    app = _factory_app(monkeypatch, lambda scopes: {"access_token": tok})
    assert await acquire_token_async(app, [f"{SEC}/.default"]) == tok
    monkeypatch.setattr(tc, "observe", lambda *a, **k: (_ for _ in ()).throw(RuntimeError(f"boom {tok}")))
    assert await acquire_token_async(app, [f"{SEC}/.default"]) == tok
    text = caplog.text + "\n".join(f"{r.getMessage()} {r.args!r} {r.exc_text or ''}" for r in caplog.records)
    for secret in (CANARY_UPN, CANARY_NAME, CANARY_OID, CANARY_TID, CANARY_APPID, tok):
        assert secret not in text, secret
    for value in vars(tc).values():
        assert tok not in repr(value)


def test_token_claims_module_has_no_logging_and_no_extra_module_state():
    """I-3(b): the module imports no logging and binds no module-level state beyond the lock, the registry and the epoch."""
    tree = ast.parse((ROOT / "shared" / "token_claims.py").read_text(encoding="utf-8"))
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert "logging" not in imported
    assert imported <= {"__future__", "base64", "json", "threading", "typing", "urllib"}, imported
    module_names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            module_names |= {t.id for t in targets if isinstance(t, ast.Name)}
    assert module_names <= {"_LOCK", "_OBSERVED", "_BY_FLOW", "_EPOCH"}, module_names
    declared = {name for n in ast.walk(tree) if isinstance(n, ast.Global) for name in n.names}
    assert declared <= {"_EPOCH"}, declared


async def test_api_lock_wrapper_and_lock_routes_empty_the_registry():
    """I-3(c): the api wrapper and every lock route leave an empty registry."""
    import api.secrets as S

    def seed():
        tc.observe(f"{SEC}/.default", C1, T1, _jwt({"roles": ["AdvancedQuery.Read.All"]}))
        assert tc.snapshot()

    seed()
    S._after_lock_clear_claims()
    assert tc.snapshot() == {}
    seed()
    await S.lock_ro()
    assert tc.snapshot() == {}
    seed()
    await S.lock_rw()
    assert tc.snapshot() == {}
    seed()
    S.lock_both_tiers()
    assert tc.snapshot() == {}


def test_shared_secrets_lock_primitives_empty_the_registry():
    """I-2: the shared lock primitives (called by the routes, the idle paths and every unlock path) clear it too."""
    import shared.secrets as SS
    tok = _jwt({"roles": ["AdvancedQuery.Read.All"]})
    tc.observe(f"{SEC}/.default", C1, T1, tok)
    SS.lock_ro()
    assert tc.snapshot() == {}
    tc.observe(f"{SEC}/.default", C1, T1, tok)
    SS.lock_rw()
    assert tc.snapshot() == {}


def test_factories_tag_the_tenant(monkeypatch):
    from shared import auth
    monkeypatch.setattr(auth, "_get_token_cache", lambda: msal.SerializableTokenCache())

    class FakeCCA:
        def __init__(self, client_id, authority=None, client_credential=None, token_cache=None):
            self.client_id = client_id

    monkeypatch.setattr(auth.msal, "ConfidentialClientApplication", FakeCCA)
    for app in (auth.get_confidential_app(T1, C1, "s", None), auth.get_confidential_app_ephemeral(T1, C1, "s", None)):
        assert app.forge_tenant_id == T1
        assert isinstance(app.forge_epoch, int)


def test_every_lock_site_clears_the_registry():
    src = (ROOT / "api" / "secrets.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    for name in ("_enforce_expiry", "_enforce_ro_expiry", "lock_ro", "lock_both_tiers", "lock_rw"):
        fn = next(n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name)
        calls = {getattr(c.func, "id", getattr(c.func, "attr", "")) for c in ast.walk(fn) if isinstance(c, ast.Call)}
        assert "_after_lock_clear_claims" in calls, name
        # one clear per tier lock in the same function (lock_both_tiers locks two tiers, so two clears)
        locks = sum(1 for c in ast.walk(fn) if isinstance(c, ast.Call) and getattr(c.func, "attr", "") in ("lock_ro", "lock_rw"))
        clears = sum(1 for c in ast.walk(fn) if isinstance(c, ast.Call) and getattr(c.func, "id", "") == "_after_lock_clear_claims")
        assert clears >= locks >= 1, (name, locks, clears)


def test_every_tier_lock_is_followed_by_a_clear_in_source_order():
    """I-3(d): in each lock route the clear comes after its lock, never before (the race window)."""
    tree = ast.parse((ROOT / "api" / "secrets.py").read_text(encoding="utf-8"))
    for name in ("_enforce_expiry", "_enforce_ro_expiry", "lock_ro", "lock_rw", "lock_both_tiers"):
        fn = next(n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name)
        events = []
        for c in ast.walk(fn):
            if not isinstance(c, ast.Call):
                continue
            if getattr(c.func, "attr", "") in ("lock_ro", "lock_rw") and getattr(c.func.value, "id", "") == "_secrets":
                events.append((c.lineno, c.col_offset, "lock"))
            elif getattr(c.func, "id", "") == "_after_lock_clear_claims":
                events.append((c.lineno, c.col_offset, "clear"))
        events.sort()
        assert events, name
        pending = False
        for _line, _col, kind in events:
            if kind == "lock":
                assert not pending, (name, "a lock has no clear before the next lock")
                pending = True
            else:
                pending = False
        assert not pending, (name, "the last lock has no clear after it")


def test_flow_scp_only_is_user():
    assert tc.token_flow(_jwt({"scp": "User.Read Mail.Send"})) == "user"


def test_flow_roles_only_is_app():
    assert tc.token_flow(_jwt({"roles": ["AdvancedQuery.Read.All"]})) == "app"


def test_flow_idtyp_app_without_roles_is_app():
    assert tc.token_flow(_jwt({"idtyp": "app"})) == "app"


def test_flow_neither_claim_is_none():
    assert tc.token_flow(_jwt({"aud": "x"})) is None
    assert tc.token_flow(_jwt({"scp": "", "roles": []})) is None


def test_flow_both_claims_is_user():
    assert tc.token_flow(_jwt({"scp": "User.Read", "roles": ["A.Read.All"]})) == "user"


@pytest.mark.parametrize("tok", ["", "opaque", "a.b", "a.!!!.c", _jwt([1])])
def test_flow_malformed_token_is_none(tok):
    assert tc.token_flow(tok) is None


def test_snapshot_unchanged_for_existing_callers():
    tc.observe(f"{SEC}/.default", C1, T1, _jwt({"roles": ["A.Read.All"], "scp": "B.Read"}))
    assert tc.snapshot() == {(SEC, C1, T1): frozenset({"A.Read.All", "B.Read"})}


def test_app_and_user_tokens_for_one_client_do_not_overwrite_each_other():
    tc.observe(f"{SEC}/.default", C1, T1, _jwt({"roles": ["A.Read.All"]}))
    tc.observe(f"{SEC}/.default", C1, T1, _jwt({"scp": "B.Read"}))
    tc.observe(f"{SEC}/.default", C1, T1, _jwt({"aud": "x"}))
    assert tc.snapshot_by_flow() == {
        (SEC, C1, T1): {
            "app": frozenset({"A.Read.All"}),
            "user": frozenset({"B.Read"}),
            "unknown": frozenset(),
        }
    }


def test_clear_clears_both_and_bumps_the_epoch():
    e = tc.epoch()
    tc.observe(f"{SEC}/.default", C1, T1, _jwt({"roles": ["A.Read.All"]}))
    tc.clear()
    assert tc.snapshot() == {} and tc.snapshot_by_flow() == {}
    assert tc.epoch() == e + 1
    tc.observe(f"{SEC}/.default", C1, T1, _jwt({"roles": ["A"]}), since=e)
    assert tc.snapshot_by_flow() == {}
