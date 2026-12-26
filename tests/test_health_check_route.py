"""Health checks: manual per-platform and run-all routes test every UNLOCKED bundle; one automatic run per
bundle (first RO unlock -> RO, first RW unlock -> RW), each at most once per process; one function; one
audit line per bundle tested with its trigger; a lock drops that bundle's results; never an unlock."""
from __future__ import annotations

import ast
import asyncio
import json
import logging
import re
from dataclasses import asdict
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from api import tools
from shared.platform import health_probes as hp
from tests._repo_files import repo_files

ROOT = Path(__file__).resolve().parent.parent
LINE = re.compile(r"^[^\n]+: [^\n]+(\.|…) Fix: [^\n]+$")
STATE = {"ro": False, "rw": False}


@pytest.fixture()
def app(monkeypatch, tmp_path):
    import shared.audit as audit
    import api.secrets as s
    monkeypatch.setattr(audit, "_default_log_path", lambda: tmp_path / "audit.jsonl")
    monkeypatch.setattr(tools, "_AUTO_RUN_FIRED_RO", False)
    monkeypatch.setattr(tools, "_AUTO_RUN_FIRED_RW", False)
    monkeypatch.setattr(tools, "_LAST_HEALTH_CHECK", None)
    monkeypatch.setattr(tools, "_USER_AT", None)
    monkeypatch.setattr(tools, "_HEALTH_CHECK_LOCK", asyncio.Lock())
    STATE.update(ro=False, rw=False)
    monkeypatch.setattr(s, "ro_is_unlocked", lambda: STATE["ro"])
    monkeypatch.setattr(s, "rw_is_unlocked", lambda: STATE["rw"])
    monkeypatch.setattr(s, "recorded_unlocked_bundles", lambda: tuple(b for b in ("ro", "rw") if STATE[b]),
                        raising=False)
    a = FastAPI()
    a.include_router(tools.router, prefix="/api/tools")
    return a


class _Calls(list):
    """(products, credential bundles) per run; `.user` is the "user" bundle flag of each run."""
    def __init__(self):
        super().__init__()
        self.user = []


@pytest.fixture()
def calls(monkeypatch):
    seen = _Calls()

    async def fake_run(env, cfg, products=None, bundles=("ro",)):
        seen.append((list(products), tuple(b for b in bundles if b not in ("packager", "user"))))
        seen.user.append("user" in bundles)
        return [hp.ProbeResult(p, "t", None, "ok", "read succeeded.", 5, (), None, f"{b.upper()}_APP", b, "App", "entra")
                for p in products for b in bundles if b not in ("packager", "user")]

    monkeypatch.setattr(hp, "run_probes", fake_run)
    return seen


async def _req(app, method, path):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        return await getattr(c, method)("/api/tools/health-check" + path)


def _audit(tmp_path):
    f = tmp_path / "audit.jsonl"
    return [json.loads(l) for l in f.read_text(encoding="utf-8").splitlines()] if f.exists() else []


ALL = list(hp.platforms())


async def test_everything_locked_explains_and_never_probes(app, calls, tmp_path):
    r = (await _req(app, "post", "")).json()
    assert r["ran"] is False and LINE.match(r["detail"]) and calls == [] and _audit(tmp_path) == []
    assert r["tiers"] == {"ro": "locked", "rw": "locked"}


async def test_run_all_tests_every_unlocked_bundle_with_one_audit_line_each(app, calls, tmp_path):
    STATE.update(ro=True, rw=True)
    r = (await _req(app, "post", "")).json()
    assert r["ran"] is True and r["trigger"] == "manual-all" and calls == [(ALL, ("ro", "rw"))]
    assert [(x["event_type"], x["tier"], x["trigger"]) for x in _audit(tmp_path)] == [
        ("probe", "ro", "manual-all"), ("probe", "rw", "manual-all"), ("probe", "user", "manual-all")]   # L-1: the user rows too
    assert all(x["action_id"] == ",".join(sorted(ALL)) and "read succeeded" not in json.dumps(x) for x in _audit(tmp_path))
    assert r["tiers"] == {"ro": "tested", "rw": "tested"} and set(r["credentials"]) == {"RO_APP", "RW_APP"}


async def test_a_locked_bundle_is_reported_not_unlocked(app, calls, monkeypatch):
    STATE.update(ro=True)
    import api.secrets as s
    for name in ("unlock_rw", "unlock_rw_group", "unlock_ro", "unlock_ro_password"):
        monkeypatch.setattr(s, name, lambda *a, **k: pytest.fail("a health check must never unlock"))
    r = (await _req(app, "post", "")).json()
    assert calls == [(ALL, ("ro",))] and r["tiers"] == {"ro": "tested", "rw": "locked"}


async def test_one_platform_alone(app, calls, tmp_path):
    STATE.update(ro=True)
    r = (await _req(app, "post", "/graph")).json()
    assert calls == [(["graph"], ("ro",))] and r["trigger"] == "manual-platform"
    assert [x["trigger"] for x in _audit(tmp_path)] == ["manual-platform"]


async def test_summary_is_the_worst_row_per_platform_and_credentials_are_listed(app, monkeypatch):
    STATE.update(ro=True)

    async def two_rows(env, cfg, products=None, bundles=("ro",)):
        return [hp.ProbeResult("graph", "t1", None, "ok", "read succeeded.", 5, (), "Contoso", "GRAPH_RO", "ro",
                               "SOC Graph Reader", "entra"),
                hp.ProbeResult("graph", "t2", None, "missing-access", "Graph read failed: HTTP 403. Fix: grant it.", 7,
                               (("Organization.Read.All", "role", True),), None, "GRAPH_RO", "ro", "SOC Graph Reader",
                               "entra", "Investigations: Risky user check unavailable")]

    monkeypatch.setattr(hp, "run_probes", two_rows)
    body = (await _req(app, "post", "/graph")).json()
    assert body["summary"] == {"graph": {"status": "missing-access", "latency_ms": 7,
                                         "detail": "Graph read failed: HTTP 403. Fix: grant it."}}
    c = body["credentials"]["GRAPH_RO"]
    assert (c["app_name"], c["status"], c["missing"]) == ("SOC Graph Reader", "missing-access", ["Organization.Read.All"])
    assert body["results"][0]["tenant_name"] == "Contoso"


async def test_unknown_platform_is_404(app, calls):
    STATE.update(ro=True)
    r = await _req(app, "post", "/nope")
    assert r.status_code == 404 and "Fix:" in r.json()["detail"] and calls == []


async def test_last_merges_runs_and_a_lock_drops_only_its_bundle(app, calls):
    STATE.update(ro=True, rw=True)
    await _req(app, "post", "/graph")
    await _req(app, "post", "/defender")
    last = (await _req(app, "get", "/last")).json()
    assert last["products"] == ["defender", "graph"] and {r["bundle"] for r in last["results"]} == {"ro", "rw"}
    STATE.update(rw=False)
    tools.clear_last_health_check("rw")
    after = (await _req(app, "get", "/last")).json()
    assert {r["bundle"] for r in after["results"]} == {"ro"} and after["tiers"]["rw"] == "locked"
    assert "RW_APP" not in after["credentials"]
    tools.clear_last_health_check("ro")
    gone = (await _req(app, "get", "/last")).json()
    assert gone["ran"] is False and LINE.match(gone["detail"])


async def test_last_before_any_unlock_says_unlock_to_run(app, calls):
    r = (await _req(app, "get", "/last")).json()
    assert r["ran"] is False and "unlock" in r["detail"].lower() and calls == []


async def test_audit_failure_blocks_the_run(app, calls, monkeypatch):
    STATE.update(ro=True)

    def boom(event, path=None):
        raise OSError("disk full")

    monkeypatch.setattr("shared.audit.append_audit_event", boom)
    monkeypatch.setattr("shared.audit.append_audit_events", boom, raising=False)
    r = (await _req(app, "post", "")).json()
    assert r["ran"] is False and calls == [] and LINE.match(r["detail"])


async def test_manual_click_during_a_run_is_refused(app, calls):
    STATE.update(ro=True)
    async with tools._HEALTH_CHECK_LOCK:
        r = (await _req(app, "post", "")).json()
    assert r["ran"] is False and "in progress" in r["detail"] and calls == []


async def test_get_on_run_routes_is_not_allowed(app, calls):
    assert (await _req(app, "get", "")).status_code == 405 and calls == []


async def _drain():
    for t in list(tools._AUTO_TASKS):
        await t


async def test_each_bundle_runs_automatically_once_and_never_again(app, calls, tmp_path):
    STATE.update(ro=True)
    tools.on_ro_unlocked()
    await _drain()
    STATE.update(rw=True)
    tools.on_rw_unlocked()
    await _drain()
    tools.clear_last_health_check("rw")      # RW relock, then unlock again
    tools.clear_last_health_check("ro")      # RO relock, then unlock again
    for _ in range(2):
        tools.on_ro_unlocked()
        tools.on_rw_unlocked()
    await _drain()
    assert calls == [(ALL, ("ro",)), (ALL, ("rw",))]
    assert [(x["tier"], x["trigger"]) for x in _audit(tmp_path)] == [
        ("ro", "auto-first-unlock-ro"), ("user", "auto-first-unlock-ro"),
        ("rw", "auto-first-unlock-rw"), ("user", "auto-first-unlock-rw")]


async def test_ro_unlock_never_tests_rw_and_rw_unlock_never_tests_ro(app, calls):
    STATE.update(ro=True, rw=True)
    tools.on_ro_unlocked()
    await _drain()
    assert calls == [(ALL, ("ro",))]
    tools.on_rw_unlocked()
    await _drain()
    assert calls[1] == (ALL, ("rw",))


async def test_rw_auto_run_does_nothing_while_rw_is_locked(app, calls):
    STATE.update(ro=True)
    tools.on_rw_unlocked()
    await _drain()
    STATE.update(rw=True)
    tools.on_rw_unlocked()
    await _drain()
    assert calls == [] and tools._AUTO_RUN_FIRED_RW is True


async def test_auto_run_waits_for_a_manual_run_instead_of_racing_or_vanishing(app, calls, tmp_path):
    STATE.update(rw=True)
    async with tools._HEALTH_CHECK_LOCK:
        tools.on_rw_unlocked()
        await asyncio.sleep(0)
        assert calls == []
    await _drain()
    assert [x["trigger"] for x in _audit(tmp_path)] == ["auto-first-unlock-rw"] * 2 and len(calls) == 1   # rw + user


def _fn(tree, name):
    return next(n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name)


def _call_lines(fn, name):
    return [c.lineno for c in ast.walk(fn) if isinstance(c, ast.Call)
            and getattr(c.func, "attr", getattr(c.func, "id", "")) == name]


@pytest.mark.parametrize("fn_name,hook,stamp", [
    ("unlock_ro", "on_ro_unlocked", "_ro_unlocked_at"), ("unlock_ro_password", "on_ro_unlocked", "_ro_unlocked_at"),
    ("unlock_rw", "on_rw_unlocked", "_unlocked_at"), ("unlock_rw_group", "on_rw_unlocked", "_unlocked_at")])
def test_hooks_are_called_only_after_a_successful_unlock(fn_name, hook, stamp):
    fn = _fn(ast.parse((ROOT / "api" / "secrets.py").read_text(encoding="utf-8")), fn_name)
    hooks = _call_lines(fn, hook)
    stamps = [a.lineno for a in ast.walk(fn) if isinstance(a, ast.Assign)
              and any(isinstance(t, ast.Name) and t.id == stamp for t in a.targets)
              and not (isinstance(a.value, ast.Constant) and a.value.value is None)]
    assert len(hooks) == 1 and stamps and hooks[0] > max(stamps), fn_name


@pytest.mark.parametrize("fn_name,hook,other", [
    ("unlock_ro", "on_ro_unlocked", "on_rw_unlocked"), ("unlock_ro_password", "on_ro_unlocked", "on_rw_unlocked"),
    ("unlock_rw", "on_rw_unlocked", "on_ro_unlocked"), ("unlock_rw_group", "on_rw_unlocked", "on_ro_unlocked")])
def test_each_unlock_fires_only_its_own_bundle_hook(fn_name, hook, other):
    """An RO unlock must never start the RW one-shot, and the reverse (the brief's gate counts
    only the bundle's own hook, so a stray call to the other hook passed it)."""
    fn = _fn(ast.parse((ROOT / "api" / "secrets.py").read_text(encoding="utf-8")), fn_name)
    assert _call_lines(fn, hook) and _call_lines(fn, other) == [], fn_name


@pytest.mark.parametrize("fn_name,bundles", [
    ("_enforce_ro_expiry", {"ro"}), ("lock_ro", {"ro"}), ("_enforce_expiry", {"rw"}), ("lock_rw", {"rw"}),
    ("lock_both_tiers", {"ro", "rw"})])
def test_every_lock_site_drops_its_bundle_results(fn_name, bundles):
    fn = _fn(ast.parse((ROOT / "api" / "secrets.py").read_text(encoding="utf-8")), fn_name)
    got = {c.args[0].value for c in ast.walk(fn) if isinstance(c, ast.Call)
           and getattr(c.func, "id", "") == "_after_lock_clear_health"}
    assert got == bundles, fn_name


def _flag_writes(tree) -> list:
    """Every write to a one-shot flag, as (lineno, col_offset, target kind, constant value). Both plain names
    (`_AUTO_RUN_FIRED_RO = True`) and attributes (`tools._AUTO_RUN_FIRED_RO = True`) count."""
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                name = t.id if isinstance(t, ast.Name) else getattr(t, "attr", "")
                if name.startswith("_AUTO_RUN_FIRED"):
                    out.append((node.lineno, node.col_offset, type(t).__name__, getattr(node.value, "value", None)))
    return out


def _flag_write_problems(rel: str, tree) -> list:
    """Allowed: the module-level `= False` initialisers and the `global` `= True` writes, both plain names in
    api/tools.py. Anything else is a problem: an attribute write, a write in another file, a False inside a function."""
    problems = []
    for lineno, col, kind, value in _flag_writes(tree):
        ok = rel == "api/tools.py" and kind == "Name" and ((value is False and col == 0) or (value is True and col > 0))
        if not ok:
            problems.append(f"{rel}:{lineno} {kind} write of a one-shot flag")
    return problems


@pytest.mark.repo_guard
def test_hooks_have_no_other_caller_and_the_flags_are_never_reset():
    files = repo_files(ROOT, "*.py")
    callers, problems, falses, trues = set(), [], [], 0
    for rel in filter(None, files):
        if rel.startswith("tests/"):
            continue
        tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
        for fn in tree.body:                 # module-level functions (nested stream helpers count as their owner)
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                    _call_lines(fn, "on_ro_unlocked") or _call_lines(fn, "on_rw_unlocked")):
                callers.add(f"{rel}::{fn.name}")
        problems += _flag_write_problems(rel, tree)
        for lineno, col, _kind, value in _flag_writes(tree):
            if value is False:
                falses.append((rel, lineno, col))
            trues += value is True
    assert callers == {"api/secrets.py::unlock_ro", "api/secrets.py::unlock_ro_password",
                       "api/secrets.py::unlock_rw", "api/secrets.py::unlock_rw_group"}, callers
    assert problems == [], problems
    assert len(falses) == 2 and all(r[0] == "api/tools.py" and r[2] == 0 for r in falses), falses   # module init
    assert trues == 2, trues                                                                        # the two hooks


def test_the_gate_refuses_an_attribute_write_of_a_one_shot_flag():
    """The gate must catch an attribute write, not only a plain-name write."""
    assert _flag_write_problems("api/tools.py", ast.parse("import api.tools as t\nt._AUTO_RUN_FIRED_RW = False\n"))
    assert _flag_write_problems("api/secrets.py", ast.parse("_AUTO_RUN_FIRED_RO = True\n"))


# ── Further defect checks ──────────────────

def test_a_check_never_extends_the_rw_idle_window():
    """No function in api/tools.py calls touch_rw_activity (a check must not reset the RW timer)."""
    tree = ast.parse((ROOT / "api" / "tools.py").read_text(encoding="utf-8"))
    assert [c.lineno for c in ast.walk(tree) if isinstance(c, ast.Call)
            and getattr(c.func, "attr", getattr(c.func, "id", "")) == "touch_rw_activity"] == []


def _rows(bundles):
    return [hp.ProbeResult(p, "t", None, "ok", "read succeeded.", 5, (), None, f"{b.upper()}_APP", b, "App", "entra")
            for p in ALL for b in bundles]


async def test_a_click_racing_the_automatic_run_starts_one_batch(app, monkeypatch, calls, tmp_path):
    """A manual run that got the lock first tests the bundle; the automatic run that waited
    behind it must not run the same bundle again."""
    STATE.update(rw=True)
    gate = asyncio.Event()
    seen = []

    async def slow(env, cfg, products=None, bundles=("ro",)):
        seen.append(tuple(b for b in bundles if b not in ("packager", "user")))
        await gate.wait()
        return _rows(tuple(b for b in bundles if b not in ("packager", "user")))

    monkeypatch.setattr(hp, "run_probes", slow)
    manual = asyncio.ensure_future(_req(app, "post", ""))
    while not seen:                                  # the manual run holds the lock, inside its batch
        await asyncio.sleep(0)
    tools.on_rw_unlocked()                           # the automatic run queues behind it
    for _ in range(3):
        await asyncio.sleep(0)
    gate.set()
    r = (await manual).json()
    await _drain()
    assert r["ran"] is True and seen == [("rw",)]
    assert [x["trigger"] for x in _audit(tmp_path)] == ["manual-all"] * 2          # rw + user, one batch


async def test_a_failed_automatic_run_is_logged_by_type_name_only(app, monkeypatch, caplog):
    STATE.update(ro=True)

    async def boom(env, cfg, products=None, bundles=("ro",)):
        raise RuntimeError("SECRET-LOOKING TEXT for tenant Contoso")

    monkeypatch.setattr(hp, "run_probes", boom)
    with caplog.at_level(logging.WARNING, logger="api.tools"):
        tools.on_ro_unlocked()
        pending = set(tools._AUTO_TASKS)
        await asyncio.wait(pending)
        await asyncio.sleep(0)
    assert "RuntimeError" in caplog.text
    assert "SECRET-LOOKING" not in caplog.text and "Contoso" not in caplog.text


# ── More defect checks ─────────────────────────────────────────────────────────────────────────────
# Real expiry: the unlock timestamps and the idle window are the code's own (time patched, nothing else stubbed
# except the lock side effects, which are counted instead of run).

def _row_dicts(bundles):
    return [asdict(x) for x in _rows(bundles)]


def _count(monkeypatch, obj, name) -> list:
    seen = []
    orig = getattr(obj, name)

    def counted(*a, **k):
        seen.append(name)
        return orig(*a, **k)

    monkeypatch.setattr(obj, name, counted)
    return seen


@pytest.fixture()
def real_app(monkeypatch, tmp_path):
    import shared.audit as audit
    import api.secrets as s
    monkeypatch.setattr(audit, "_default_log_path", lambda: tmp_path / "audit.jsonl")
    monkeypatch.setattr(tools, "_AUTO_RUN_FIRED_RO", False)
    monkeypatch.setattr(tools, "_AUTO_RUN_FIRED_RW", False)
    monkeypatch.setattr(tools, "_LAST_HEALTH_CHECK", None)
    monkeypatch.setattr(tools, "_RUN_TASK", None, raising=False)
    monkeypatch.setattr(tools, "_HEALTH_CHECK_LOCK", asyncio.Lock())
    monkeypatch.setattr(s, "_unlocked_at", None)
    monkeypatch.setattr(s, "_ro_unlocked_at", None)
    # The lock calls are counted, not run: no env clears, no identity restore, no artifact reads.
    monkeypatch.setattr(s._secrets, "lock_rw", lambda: None)
    monkeypatch.setattr(s._secrets, "lock_ro", lambda: None)
    monkeypatch.setattr(s, "_after_ro_lock", lambda: None)
    monkeypatch.setattr(s, "_status", lambda: {"unlocked": False})
    monkeypatch.setattr(s, "_ro_status", lambda: {"unlocked": False})
    a = FastAPI()
    a.include_router(tools.router, prefix="/api/tools")
    return a


@pytest.fixture()
def clock(monkeypatch):
    import types
    import api.secrets as s
    now = {"t": 10_000.0}
    monkeypatch.setattr(s, "time", types.SimpleNamespace(monotonic=lambda: now["t"]))
    return now


async def test_get_last_after_a_real_rw_idle_expiry_serves_no_rw_rows(real_app, clock):
    """Fix round 1 I-1 (E1): the first GET that observes the RW idle expiry must not serve RW rows."""
    import api.secrets as s
    t0 = clock["t"]
    s._unlocked_at = t0
    s._ro_unlocked_at = t0 + 3600                    # RO unlocked later: only RW is idle-expired below
    tools._LAST_HEALTH_CHECK = tools._health_view(_row_dicts(("ro", "rw")), "manual-all", "t0", up=("ro", "rw"))
    clock["t"] = t0 + s._RW_IDLE_S + 1
    first = (await _req(real_app, "get", "/last")).json()
    second = (await _req(real_app, "get", "/last")).json()
    for r in (first, second):
        assert {x["bundle"] for x in r["results"]} == {"ro"}, r["tiers"]
        assert r["tiers"]["rw"] == "locked" and "RW_APP" not in r["credentials"]


@pytest.mark.parametrize("bundle", ["rw", "ro"])
async def test_one_real_expiry_locks_once_with_no_re_entry(real_app, clock, caplog, monkeypatch, bundle):
    """Fix round 1 I-2 (E2a, E13): one expiry is one lock, one clear and one log line; no nested lock calls."""
    import api.secrets as s
    t0 = clock["t"]
    if bundle == "rw":
        s._unlocked_at, s._ro_unlocked_at = t0, t0 + 3600
        fn, lock_name = s._enforce_expiry, "lock_rw"
    else:
        s._ro_unlocked_at, s._unlocked_at = t0, t0 + 3600
        fn, lock_name = s._enforce_ro_expiry, "lock_ro"
    tools._LAST_HEALTH_CHECK = tools._health_view(_row_dicts(("ro", "rw")), "manual-all", "t0", up=("ro", "rw"))
    clock["t"] = t0 + s._RW_IDLE_S + 1
    locks = _count(monkeypatch, s._secrets, lock_name)
    clears = _count(monkeypatch, tools, "clear_last_health_check")
    with caplog.at_level(logging.INFO, logger="api.secrets"):
        fn()
    assert len(locks) == 1 and len(clears) == 1, (locks, clears)
    assert sum("auto-locked" in m for m in caplog.messages) == 1, caplog.messages
    assert {x["bundle"] for x in tools._LAST_HEALTH_CHECK["results"]} == ({"ro", "rw"} - {bundle})


async def test_the_lock_route_while_expired_locks_once_and_logs_once(real_app, clock, caplog, monkeypatch):
    """Fix round 1 I-2 (E13): the lock route, run while RW is idle-expired, makes one lock and one log line."""
    import api.secrets as s
    t0 = clock["t"]
    s._unlocked_at, s._ro_unlocked_at = t0, t0 + 3600
    tools._LAST_HEALTH_CHECK = tools._health_view(_row_dicts(("ro", "rw")), "manual-all", "t0", up=("ro", "rw"))
    clock["t"] = t0 + s._RW_IDLE_S + 1
    locks = _count(monkeypatch, s._secrets, "lock_rw")
    clears = _count(monkeypatch, tools, "clear_last_health_check")
    with caplog.at_level(logging.INFO, logger="api.secrets"):
        await s.lock_rw()
    assert len(locks) == 1 and len(clears) == 1, (locks, clears)
    assert sum(("auto-locked" in m) or ("locked via web" in m) for m in caplog.messages) == 1, caplog.messages
    assert {x["bundle"] for x in tools._LAST_HEALTH_CHECK["results"]} == {"ro"}


async def test_a_manual_run_after_a_real_rw_expiry_tests_ro_only(real_app, clock, calls):
    import api.secrets as s
    t0 = clock["t"]
    s._unlocked_at, s._ro_unlocked_at = t0, t0 + 3600
    clock["t"] = t0 + s._RW_IDLE_S + 1
    r = (await _req(real_app, "post", "")).json()
    assert calls == [(ALL, ("ro",))] and r["tiers"]["rw"] == "locked"


async def test_a_lock_mid_run_cancels_the_run_and_serves_nothing_of_that_bundle(app, monkeypatch, tmp_path):
    """Fix round 1 I-4 (ruled): a lock cancels the run in flight; no RW call follows the lock; no rows are served."""
    import api.secrets as s
    STATE.update(ro=True, rw=True)
    started, gate = asyncio.Event(), asyncio.Event()
    seen = {"cancelled": 0, "rw_after_lock": 0, "locked": False, "run": None}

    async def in_flight(env, cfg, products=None, bundles=("ro",)):
        seen["run"] = asyncio.current_task()     # the run task itself (the fake runs inside it)
        started.set()
        try:
            await gate.wait()                        # in-flight reads, RW among them
        except asyncio.CancelledError:
            seen["cancelled"] += 1
            raise
        if seen["locked"] and "rw" in bundles:
            seen["rw_after_lock"] += 1
        return _rows(("ro", "rw"))

    monkeypatch.setattr(hp, "run_probes", in_flight)
    manual = asyncio.ensure_future(_req(app, "post", ""))
    await asyncio.wait_for(started.wait(), 5)
    STATE.update(rw=False)
    seen["locked"] = True
    s._after_lock_clear_health("rw")                 # what the lock route calls
    done, _ = await asyncio.wait({manual}, timeout=5)
    gate.set()                                       # a failing run must not hang the suite
    assert manual in done, "the run kept going after its bundle was locked"
    r = manual.result().json()
    assert seen["cancelled"] == 1 and seen["rw_after_lock"] == 0
    assert seen["run"] is not None and seen["run"].cancelled()
    assert tools._RUN_TASK is None and not tools._HEALTH_CHECK_LOCK.locked()
    assert r["ran"] is False and LINE.match(r["detail"]), r
    assert "rw" not in {x.get("bundle") for x in r["results"]}
    last = (await _req(app, "get", "/last")).json()
    assert last["ran"] is False and last["results"] == []


async def test_a_lock_mid_run_that_leaves_no_bundle_says_so(app, monkeypatch):
    STATE.update(rw=True)
    started, gate = asyncio.Event(), asyncio.Event()

    async def in_flight(env, cfg, products=None, bundles=("ro",)):
        started.set()
        await gate.wait()
        return _rows(("rw",))

    monkeypatch.setattr(hp, "run_probes", in_flight)
    manual = asyncio.ensure_future(_req(app, "post", ""))
    await asyncio.wait_for(started.wait(), 5)
    STATE.update(rw=False)
    import api.secrets as s
    s._after_lock_clear_health("rw")
    done, _ = await asyncio.wait({manual}, timeout=5)
    gate.set()
    assert manual in done
    r = manual.result().json()
    assert r["ran"] is False and LINE.match(r["detail"]) and r["tiers"]["rw"] == "locked"
    assert (await _req(app, "get", "/last")).json()["ran"] is False


async def test_a_failed_audit_write_leaves_no_line_of_that_run(app, calls, tmp_path, monkeypatch):
    """Fix round 1 Minor 1 (E7): the run's audit lines are one write. A refused write leaves none, never the RO line
    alone. Refuses only the batch that carries the RW line, so the old per-line writes would leave the RO line."""
    import os
    STATE.update(ro=True, rw=True)
    real_write = os.write

    def refuse_rw_batch(fd, data):
        if b'"tier": "rw"' in data:
            raise OSError("disk full")
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", refuse_rw_batch)
    r = (await _req(app, "post", "")).json()
    assert r["ran"] is False and LINE.match(r["detail"]) and calls == []
    assert _audit(tmp_path) == []


async def test_an_unknown_trigger_is_refused_before_anything_runs(app, calls, tmp_path):
    """Fix round 1 Minor 2 (E7): trigger is an allow-list at run entry, checked before anything else: even with every
    bundle locked (where AuditEvent is never reached) it is refused; nothing runs and nothing is written."""
    STATE.update(ro=False, rw=False)
    with pytest.raises(ValueError):
        await tools.run_health_check(ALL, "anything at all, free text")
    assert calls == [] and _audit(tmp_path) == []


def test_an_audit_event_refuses_a_trigger_outside_the_allow_list():
    from shared import audit
    assert set(audit.TRIGGERS) == {"auto-first-unlock-ro", "auto-first-unlock-rw", "manual-platform", "manual-all"}
    with pytest.raises(ValueError):
        audit.AuditEvent(event_type="probe", timestamp_utc="t", tier="ro", trigger="free text")


@pytest.mark.parametrize("route", ["ro_password", "ro_stream", "rw_route", "rw_group"])
async def test_an_unlock_succeeds_when_its_automatic_health_hook_fails(route, monkeypatch, caplog, tmp_path):
    """Fix round 1 Minor 3: the hook never fails an unlock; the log names the exception type only."""
    import api.secrets as s
    import shared.audit as audit
    monkeypatch.setattr(audit, "_default_log_path", lambda: tmp_path / "audit.jsonl")
    for name, value in (("_ro_unlocked_at", None), ("_unlocked_at", None), ("_ro_fail_count", 0),
                        ("_ro_locked_until", None), ("_rw_fail_count", 0), ("_rw_locked_until", None)):
        monkeypatch.setattr(s, name, value)
    monkeypatch.setattr(s, "_schedule_spn_discovery", lambda tier: None)
    monkeypatch.setattr(s, "_status", lambda: {"unlocked": True})
    monkeypatch.setattr(s, "_ro_status", lambda: {"unlocked": True})

    async def unlocked(*a, **k):
        return None

    def no_artifact(*a, **k):
        raise OSError("no artifact in this test")

    def hook_fails(*a, **k):
        raise RuntimeError("tenant Contoso secret text")

    monkeypatch.setattr(s._secrets, "_load_ro_artifact", no_artifact)
    monkeypatch.setattr(s._secrets, "unlock_ro_password", unlocked)
    monkeypatch.setattr(s._secrets, "unlock_ro_via_web", unlocked)
    monkeypatch.setattr(s._secrets, "unlock_rw_via_web", unlocked)
    monkeypatch.setattr(tools, "on_ro_unlocked", hook_fails)
    monkeypatch.setattr(tools, "on_rw_unlocked", hook_fails)
    with caplog.at_level(logging.WARNING, logger="api.secrets"):
        if route == "ro_password":
            await s.unlock_ro_password(s.UnlockBody(passphrase="x"))
            now_unlocked = s._ro_unlocked_at is not None
            streamed = ""
        elif route == "rw_route":
            await s.unlock_rw(s.UnlockBody(passphrase="x"))
            now_unlocked = s._unlocked_at is not None
            streamed = ""
        else:
            resp = await (s.unlock_ro() if route == "ro_stream" else s.unlock_rw_group())
            streamed = "".join([c async for c in resp.body_iterator])
            now_unlocked = (s._ro_unlocked_at if route == "ro_stream" else s._unlocked_at) is not None
    assert now_unlocked, route
    if streamed:
        assert '"type": "done"' in streamed, streamed
    assert "RuntimeError" in caplog.text
    assert "Contoso" not in caplog.text and "secret text" not in caplog.text


async def test_a_lock_route_path_does_not_hold_a_stale_recorded_unlock(real_app, clock):
    """The clear inside a lock reads the RECORDED state (no expiry check): a bundle locked by its own route is
    not reported as still unlocked in the view stored by the clear."""
    import api.secrets as s
    t0 = clock["t"]
    s._unlocked_at, s._ro_unlocked_at = t0, t0
    tools._LAST_HEALTH_CHECK = tools._health_view(_row_dicts(("ro", "rw")), "manual-all", "t0", up=("ro", "rw"))
    await s.lock_rw()
    assert tools._LAST_HEALTH_CHECK["tiers"]["rw"] == "locked"


# ── The signed-in user's rows join the health run, replace on a rerun and leave the tiles alone ──────

USER_BUNDLE = "user"
GRAPH_AUD = "https://graph.microsoft.com"


def _user_row(detail="Signed-in user token: ok.", status="ok", names=("Mail.Send",)):
    return hp.ProbeResult("signed_in_user", "t", None, status, detail, None, (), None, "SIGNED_IN_USER", USER_BUNDLE,
                          "FORGE sign-in app", "configured label",
                          via=tuple((n, "SIGNED_IN_USER", GRAPH_AUD) for n in names))


@pytest.fixture()
def user_runs(monkeypatch):
    """A fake probe run that returns one credential row per platform and bundle plus one user row when asked."""
    seen = []
    state = {"detail": "Signed-in user token: ok.", "status": "ok"}

    async def fake_run(env, cfg, products=None, bundles=("ro",)):
        seen.append(tuple(bundles))
        cred = [hp.ProbeResult(p, "t", None, "ok", "read succeeded.", 5, (), None, f"{b.upper()}_APP", b, "App", "entra")
                for p in products for b in bundles if b not in ("packager", "user")]
        return cred + ([_user_row(state["detail"], state["status"])] if "user" in bundles else [])

    monkeypatch.setattr(hp, "run_probes", fake_run)
    return seen, state


async def test_user_bundle_is_added_only_for_a_run_that_covers_every_platform(app, user_runs, tmp_path):
    seen, _ = user_runs
    STATE.update(ro=True, rw=True)
    await tools.run_health_check(ALL, "auto-first-unlock-ro", bundles=("ro",), wait=True)   # the automatic run
    assert seen == [("ro", "packager", "user")]
    await tools.run_health_check(ALL, "manual-platform")                       # every platform named: covered
    await tools.run_health_check(ALL[:3], "manual-platform")                   # a subset: not covered
    await tools.run_health_check(["graph"], "manual-platform")
    assert ["user" in b for b in seen] == [True, True, False, False]


async def test_manual_all_always_observes_and_a_platform_button_never_does(app, user_runs):
    seen, _ = user_runs
    STATE.update(ro=True)
    assert [(await _req(app, "post", "")).status_code for _ in range(2)] == [200, 200]    # no floor: both observe
    await tools.run_health_check(["graph"], "manual-all")                                   # an explicit click, always
    assert ["user" in b for b in seen] == [True, True, True]
    for product in ALL:
        await _req(app, "post", "/" + product)
    assert ["user" in b for b in seen[3:]] == [False] * len(ALL)


async def test_user_rows_replace_the_previous_user_rows_on_a_rerun(app, user_runs):
    seen, state = user_runs
    STATE.update(ro=True)
    await tools.run_health_check(ALL, "manual-all")
    state.update(detail="Signed-in user token: second run.")
    r = await tools.run_health_check(ALL, "manual-all")
    mine = [x for x in r["results"] if x["bundle"] == USER_BUNDLE]
    assert [x["detail"] for x in mine] == ["Signed-in user token: second run."]
    await tools.run_health_check(["graph"], "manual-platform")                  # a button run leaves them as they were
    last = (await _req(app, "get", "/last")).json()
    assert [x["detail"] for x in last["results"] if x["bundle"] == USER_BUNDLE] == ["Signed-in user token: second run."]
    assert list(last["credentials"]["SIGNED_IN_USER"]["via"][0]) == ["permission", "key", "audience", "flow"]


async def test_summary_tiles_ignore_user_rows(app, user_runs):
    _, state = user_runs
    STATE.update(ro=True)
    state.update(status="auth_error", detail="Signed-in user check: the sign-in expired. Fix: sign in to FORGE again.")
    r = await tools.run_health_check(ALL, "manual-all")
    assert "signed_in_user" not in r["summary"] and set(r["summary"]) == set(ALL)
    assert {v["status"] for v in r["summary"].values()} == {"ok"}               # a user row never makes a tile red
    assert r["credentials"]["SIGNED_IN_USER"]["status"] == "auth_error"        # ... but it is a card
    rows = [asdict(x) for x in (_user_row(status="error"),)]
    assert tools._summary(rows) == {}


async def test_locking_ro_keeps_user_rows_while_rw_rows_remain(app, user_runs):
    STATE.update(ro=True, rw=True)
    await tools.run_health_check(ALL, "manual-all")
    STATE.update(ro=False)
    tools.clear_last_health_check("ro")
    after = (await _req(app, "get", "/last")).json()
    assert {x["bundle"] for x in after["results"]} == {"rw", USER_BUNDLE} and "SIGNED_IN_USER" in after["credentials"]
    STATE.update(rw=False)
    tools.clear_last_health_check("rw")                                         # nothing unlocked: no stale user card
    gone = (await _req(app, "get", "/last")).json()
    assert gone["ran"] is False and gone["results"] == []


async def test_known_bundles_accepts_user_and_still_rejects_unknown_names(monkeypatch):
    async def no_user(run, env, cfg):
        return []
    monkeypatch.setattr(hp, "_observe_user_safely", no_user)           # never touches the real token cache
    assert "user" in hp.KNOWN_BUNDLES
    ok = await hp.run_probes({}, None, ["graph"], bundles=("user",))
    assert [r for r in ok if r.status == "error"] == []
    bad = await hp.run_probes({}, None, ["graph"], bundles=("user", "bogus"))
    errs = [r for r in bad if r.status == "error"]
    assert [r.product for r in errs] == ["bogus"] and "unknown bundle 'bogus'" in errs[0].detail


async def test_the_user_observation_has_its_audit_line_in_the_same_single_append_before_any_request(
        app, calls, tmp_path, monkeypatch):
    """L-1: the user probes make authenticated requests, so Run all appends tier "user" with the bundles' lines in ONE
    write that happens before the probes start; a one-platform button never observes the user and adds no such line."""
    import shared.audit as audit
    STATE.update(ro=True)
    order, real = [], audit.append_audit_events
    monkeypatch.setattr(audit, "append_audit_events", lambda ev: (order.append(("audit", [e.tier for e in ev])), real(ev))[1])
    real_run = hp.run_probes

    async def spy(*a, **k):
        order.append(("run", None))
        return await real_run(*a, **k)
    monkeypatch.setattr(hp, "run_probes", spy)
    assert (await _req(app, "post", "")).json()["ran"] is True
    assert order[:2] == [("audit", ["ro", "user"]), ("run", None)] and len([o for o in order if o[0] == "audit"]) == 1
    (line,) = [x for x in _audit(tmp_path) if x["tier"] == "user"]
    assert (line["event_type"], line["trigger"], line["action_id"]) == ("probe", "manual-all", ",".join(sorted(ALL)))
    order.clear()
    await _req(app, "post", "/graph")
    assert order[0] == ("audit", ["ro"])


async def test_o365_at_is_when_the_user_rows_were_observed_not_the_latest_run(app, user_runs):
    """F1: a one-platform run carries the old user rows forward; the section keeps THEIR time."""
    STATE.update(ro=True)
    first = await tools.run_health_check(ALL, "manual-all")
    assert (await tools.credential_health())["o365"]["delegated"]["at"] == first["at"]
    second = await tools.run_health_check(["graph"], "manual-platform")
    assert second["at"] != first["at"] and any(r["bundle"] == USER_BUNDLE for r in second["results"])
    assert (await tools.credential_health())["o365"]["delegated"]["at"] == first["at"]
    third = await tools.run_health_check(ALL, "manual-all")
    assert (await tools.credential_health())["o365"]["delegated"]["at"] == third["at"] != first["at"]
    assert "user_at" not in third and "user_at" not in await tools.health_check_last()     # the response shape is unchanged
