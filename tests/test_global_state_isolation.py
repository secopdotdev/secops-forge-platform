"""The autouse fixture in tests/conftest.py restores the module state in STATE_MODULES and clears token_claims.

Before it existed a test that left RW unlocked made a later, order-dependent test fail (seen under a shuffled run:
tests/test_credential_health_route.py::test_locked_bundle_rows_are_not_served), and a test that filled api.pim's eligible-role
cache made a later /auth/status probe real tenants. Each check below is ONE test that runs the fixture's snapshot/restore logic
directly, so it passes alone, reversed and shuffled; tests/test_autouse_fixtures_run_between_tests.py proves the fixture itself.
"""
from __future__ import annotations

import ast
import time
from pathlib import Path

from shared import token_claims
from tests.conftest import (STATE_ALLOWLIST, STATE_CLEARABLE, STATE_MODULES, restore_global_state,
                            snapshot_global_state)

ROOT = Path(__file__).resolve().parent.parent


def _dirty_secrets(secrets_mod) -> None:
    now = time.monotonic()           # the idle-expiry check would treat an old stamp as already locked
    secrets_mod._unlocked_at = now
    secrets_mod._ro_unlocked_at = now
    secrets_mod._rw_fail_count = 7
    secrets_mod._rw_locked_until = 99.0
    secrets_mod._ro_fail_count = 8
    secrets_mod._ro_locked_until = 98.0
    secrets_mod._SPN_TASKS.add("leaked-task")


def test_restore_undoes_an_rw_and_ro_unlock_and_the_throttle_counters():
    import api.secrets as secrets_mod
    snap = snapshot_global_state()
    try:
        _dirty_secrets(secrets_mod)
        assert secrets_mod.rw_is_unlocked() and secrets_mod.ro_is_unlocked()
        restore_global_state(snap)
        assert not secrets_mod.rw_is_unlocked() and not secrets_mod.ro_is_unlocked()
        assert (secrets_mod._rw_fail_count, secrets_mod._rw_locked_until) == (0, None)
        assert (secrets_mod._ro_fail_count, secrets_mod._ro_locked_until) == (0, None)
        assert secrets_mod._SPN_TASKS == set()
    finally:
        restore_global_state(snap)


def test_restore_undoes_the_health_state_of_api_tools():
    from api import tools
    snap = snapshot_global_state()
    try:
        tools._LAST_HEALTH_CHECK = {"stale": True}
        tools._USER_AT = "2026-01-01T00:00:00Z"
        tools._AUTO_RUN_FIRED_RO = tools._AUTO_RUN_FIRED_RW = True
        tools._RUN_TASK = object()
        tools._AUTO_TASKS.add("leaked")
        restore_global_state(snap)
        assert (tools._LAST_HEALTH_CHECK, tools._USER_AT, tools._RUN_TASK) == (None, None, None)
        assert (tools._AUTO_RUN_FIRED_RO, tools._AUTO_RUN_FIRED_RW) == (False, False)
        assert tools._AUTO_TASKS == set()
    finally:
        restore_global_state(snap)


def test_restore_undoes_the_pim_caches():
    import api.pim as pim
    snap = snapshot_global_state()
    try:
        pim._ELIGIBLE_CACHE["leaked-key"] = (None, [], None, None, [])     # type: ignore[assignment]
        pim._AUTH_LAST["k"] = True
        pim._ACTIVATE_JOBS["j"] = {}
        pim._REFRESH_IN_PROGRESS.add("k")
        pim._RESET_TOMBSTONES.add("k")
        restore_global_state(snap)
        assert not (pim._ELIGIBLE_CACHE or pim._AUTH_LAST or pim._ACTIVATE_JOBS or pim._REFRESH_IN_PROGRESS
                    or pim._RESET_TOMBSTONES)
    finally:
        restore_global_state(snap)


def test_restore_puts_back_the_snapshotted_values_not_blank_ones():
    import api.secrets as secrets_mod
    from api import tools
    secrets_mod._rw_fail_count = 3
    tools._USER_AT = "kept"
    secrets_mod._SPN_TASKS.add("kept-task")
    snap = snapshot_global_state()
    try:
        _dirty_secrets(secrets_mod)
        tools._USER_AT = "overwritten"
        restore_global_state(snap)
        assert secrets_mod._rw_fail_count == 3 and tools._USER_AT == "kept" and secrets_mod._SPN_TASKS == {"kept-task"}
    finally:
        secrets_mod._rw_fail_count = 0
        secrets_mod._SPN_TASKS.clear()
        tools._USER_AT = None


def test_a_container_is_restored_in_place_not_replaced():
    import api.secrets as secrets_mod
    same = secrets_mod._SPN_TASKS
    snap = snapshot_global_state()
    same.add("leaked")
    restore_global_state(snap)
    assert secrets_mod._SPN_TASKS is same and not same


def test_restore_clears_the_shared_token_claims_observations():
    snap = snapshot_global_state()
    token_claims._OBSERVED[("aud", "client", "tenant")] = frozenset({"Mail.Send"})
    token_claims._BY_FLOW[("aud", "client", "tenant")] = {"app": frozenset({"Mail.Send"})}
    restore_global_state(snap)
    assert token_claims.snapshot() == {} and token_claims.snapshot_by_flow() == {}


def test_restore_gives_back_an_ambient_value_instead_of_deleting_it():
    """A bundle key that shares a name with a variable of the operator's shell: the restore puts the shell value back."""
    import os
    from shared import secrets as S
    os.environ["ZZ_AMBIENT_KEY"] = "ambient"
    snap = snapshot_global_state()
    try:
        os.environ["ZZ_AMBIENT_KEY"] = "injected"                    # what an unlock does
        os.environ["ZZ_NEW_KEY"] = "injected"
        S._RO_INJECTED_KEYS.extend(["ZZ_AMBIENT_KEY", "ZZ_NEW_KEY"])
        restore_global_state(snap)
        assert os.environ.get("ZZ_AMBIENT_KEY") == "ambient"         # restored, not deleted
        assert "ZZ_NEW_KEY" not in os.environ                        # a name that was not there is removed
    finally:
        os.environ.pop("ZZ_AMBIENT_KEY", None)
        os.environ.pop("ZZ_NEW_KEY", None)
        restore_global_state(snap)


def test_restore_empties_the_resolve_cache_singleton_and_the_spn_locks_and_drops_the_lazy_semaphore():
    import asyncio
    import shared.http as http_mod
    from api.resolve_cache import CACHE
    from shared.platform import spn_discovery as sd
    snap = snapshot_global_state()
    try:
        CACHE.set("crowdstrike", "host", "H1", "id-1")
        sd._LOCKS[(1, "p")] = asyncio.Lock()
        http_mod._get_global_sem()
        assert len(CACHE) == 1 and hasattr(http_mod, "_GLOBAL_HTTP_SEM")
        restore_global_state(snap)
        assert len(CACHE) == 0 and sd._LOCKS == {}
        assert not hasattr(http_mod, "_GLOBAL_HTTP_SEM")
    finally:
        restore_global_state(snap)


_CONTAINER_CALLS = {"set", "dict", "list", "deque", "defaultdict", "OrderedDict", "Counter", "WeakSet",
                    "WeakValueDictionary"}
_MUTATORS = {"add", "discard", "update", "append", "extend", "insert", "clear", "pop", "popitem", "remove", "setdefault"}


def _is_container(value: ast.AST) -> bool:
    return isinstance(value, (ast.Set, ast.Dict, ast.List, ast.SetComp, ast.DictComp, ast.ListComp)) or (
        isinstance(value, ast.Call) and getattr(value.func, "id", getattr(value.func, "attr", "")) in _CONTAINER_CALLS)


def _is_self_attr(node: ast.AST) -> bool:
    return isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "self"


def _class_mutates_self(cls: ast.ClassDef) -> bool:
    """True when a method other than __init__ assigns to / mutates an attribute of self (best effort)."""
    for fn in cls.body:
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or fn.name == "__init__":
            continue
        for node in ast.walk(fn):
            targets = (node.targets if isinstance(node, (ast.Assign, ast.Delete)) else
                       [node.target] if isinstance(node, (ast.AugAssign, ast.AnnAssign)) else [])
            if any(_is_self_attr(t) or (isinstance(t, ast.Subscript) and _is_self_attr(t.value)) for t in targets):
                return True
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _MUTATORS \
                    and _is_self_attr(node.func.value):
                return True
    return False


def _mutable_state(tree: ast.Module) -> tuple[set, set]:
    """({names rebound through a `global` statement}, {top-level containers the module mutates in place, plus top-level
    singletons of a class defined in the same module whose methods mutate self}). Best effort: see the RCA doc for the limits."""
    rebound = {name for node in ast.walk(tree) if isinstance(node, ast.Global) for name in node.names}
    top = set()
    mutating = {c.name for c in tree.body if isinstance(c, ast.ClassDef) and _class_mutates_self(c)}
    singletons = set()
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call) \
                and isinstance(node.value.func, ast.Name) and node.value.func.id in mutating:
            ts = node.targets if isinstance(node, ast.Assign) else [node.target]
            singletons |= {t.id for t in ts if isinstance(t, ast.Name)}
    for node in tree.body:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None and _is_container(node.value):
            top |= {t.id for t in targets if isinstance(t, ast.Name)}
    mutated = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _MUTATORS:
            target = node.func.value
            while isinstance(target, ast.Subscript):           # _D[k].append(...): a container nested in the container
                target = target.value
            if isinstance(target, ast.Name):
                mutated.add(target.id)
        targets = (node.targets if isinstance(node, (ast.Assign, ast.Delete)) else
                   [node.target] if isinstance(node, ast.AugAssign) else [])
        mutated |= {t.value.id for t in targets if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name)}
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            mutated.add(node.target.id)
    return rebound, (top & mutated) | singletons


def _modules_under_api_and_shared() -> dict[str, Path]:
    """{dotted module name: source path} of every module under api/ and shared/."""
    found = {}
    for base in ("api", "shared"):
        for path in sorted((ROOT / base).rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            parts = path.relative_to(ROOT).with_suffix("").parts
            found[".".join(parts[:-1] if parts[-1] == "__init__" else parts)] = path
    return found


def _top_level_names(tree: ast.Module) -> set:
    names = set()
    for node in tree.body:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
        names |= {t.id for t in targets if isinstance(t, ast.Name)}
    return names


def _state_of(source: str) -> tuple[set, set]:
    return _mutable_state(ast.parse(source))


def test_the_scan_detects_a_counter_a_collections_counter_and_the_other_container_calls():
    src = ("import collections\nfrom collections import Counter\n_A = Counter()\n_B = collections.Counter()\n"
           "_C = collections.deque()\n_D = collections.defaultdict(list)\n_E = {}\n_F = []\n_G = set()\n"
           "def f():\n    _A['x'] += 1\n    _B.update('y')\n    _C.append(1)\n    _D['k'].append(1)\n    _E['k'] = 1\n"
           "    _F.append(1)\n    _G.add(1)\n")
    assert _state_of(src) == (set(), {"_A", "_B", "_C", "_D", "_E", "_F", "_G"})


def test_the_scan_ignores_a_container_nothing_mutates_and_names_it_cannot_see():
    assert _state_of("_CONST = {'a': 1}\n_LIST = [1, 2]\ndef f():\n    return _CONST['a']\n") == (set(), set())


def test_the_scan_detects_a_singleton_of_a_class_whose_methods_mutate_self_only():
    mutating = ("class Cache:\n    def __init__(self):\n        self._d = {}\n    def put(self, k, v):\n"
                "        self._d[k] = v\nCACHE = Cache()\n")
    pure = "class Calc:\n    def __init__(self):\n        self._k = 2\n    def twice(self, x):\n        return x * self._k\nC = Calc()\n"
    counting = "class N:\n    def __init__(self):\n        self.n = 0\n    def bump(self):\n        self.n += 1\nN1 = N()\n"
    foreign = "from fastapi import APIRouter\nrouter = APIRouter()\n"
    assert _state_of(mutating) == (set(), {"CACHE"})
    assert _state_of(counting) == (set(), {"N1"})
    assert _state_of(pure) == (set(), set()) and _state_of(foreign) == (set(), set())


def test_every_mutable_module_state_in_api_and_shared_is_restored_or_allowlisted_with_a_reason():
    """EVERY module under api/ and shared/: `global`-rebound names and top-level containers mutated in place must be in
    STATE_MODULES (restored) or STATE_ALLOWLIST (with a reason). A module that imports fine but holds such state is a leak
    waiting for the first test that touches it (H3: shared.secrets._RO_INJECTED_KEYS made /api/vault/keys list a 6th key)."""
    missing = []
    for modname, path in _modules_under_api_and_shared().items():
        rebound, containers = _mutable_state(ast.parse(path.read_text(encoding="utf-8")))
        names, held = STATE_MODULES.get(modname, ({}, {}))
        covered = set(names) | set(held) | set(STATE_CLEARABLE.get(modname, ())) | set(STATE_ALLOWLIST.get(modname, {}))
        missing += [f"{modname}.{n}" for n in sorted((rebound | containers) - covered)]
    assert not missing, (f"module state that no test restore covers: {missing}. Fix: add each name to STATE_MODULES in "
                         "tests/conftest.py, or to STATE_ALLOWLIST with the reason it is safe")


def test_the_restore_tables_name_real_state_and_every_allowlist_entry_has_a_reason():
    import importlib
    modules = _modules_under_api_and_shared()
    for modname, (names, held) in STATE_MODULES.items():
        top = _top_level_names(ast.parse(modules[modname].read_text(encoding="utf-8")))
        assert all(n in top for n in (*names, *held, *STATE_CLEARABLE.get(modname, ()))), modname      # a gone name fails
        assert all(isinstance(blank, (set, dict)) for blank in held.values()), modname      # restored with clear()+update()
        importlib.import_module(modname)
    for modname, entries in STATE_ALLOWLIST.items():
        top = _top_level_names(ast.parse(modules[modname].read_text(encoding="utf-8")))
        for name, reason in entries.items():
            assert name in top and len(reason) > 10, (modname, name)           # a stale entry (name gone) fails
        assert not (set(entries) & (set(STATE_MODULES.get(modname, ({}, {}))[0]) | set(STATE_MODULES.get(modname, ({}, {}))[1]))), \
            f"{modname}: a name is both restored and allowlisted"


def test_the_restore_fixture_is_autouse_and_registered(request):
    assert "_restore_global_state" in request.fixturenames
