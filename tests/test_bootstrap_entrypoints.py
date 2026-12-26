"""AST gate: every entry point must reach shared.config.bootstrap().

Replaces the text-grep tests/test_tunables_wiring.py, which a comment or a string containing
"load_tunables" satisfied. This gate parses each module and looks at real Call nodes.

Reach rule (per module): an entry point is covered when its AST calls one of REACH_CALLS and
does not define a function of that name itself (shadowing). ``ensure_secrets_loaded`` and
``run_script`` count because carrier_problems() proves they reach ``bootstrap()``. Routers under
api/ are covered when server.py includes them AND server.py::_lifespan calls bootstrap(), or when
they reach it themselves. Scope: repo files (tracked plus untracked-not-ignored) under SCRIPT_DIRS plus server.py and run.py.
Limits: it does not prove the call runs on every path of a module. Enforcement tier: pytest
(no CI in this repo).
"""
from __future__ import annotations

import ast
import sys
import textwrap
from pathlib import Path

import pytest
from tests._repo_files import repo_files

pytestmark = pytest.mark.repo_guard

ROOT = Path(__file__).resolve().parent.parent

SCRIPT_DIRS = ("investigations", "incident-response", "kpi-reporting", "utilities", "threat-hunting", "query_runner")
FIXED_ENTRY_POINTS = ("server.py", "run.py")
API_DIR = "api"
REACH_CALLS = frozenset({"bootstrap", "ensure_secrets_loaded", "run_script"})

# rel path -> reason (OD-6=A). Every entry must still be an entry point (stale entries fail).
EXEMPT: dict[str, str] = {
    "utilities/arm-ro-bundle.py": "arming tool; reads AZURE_CLIENT_ID from ambient env only (no --client-id flag) - wiring candidate",
    "utilities/arm-ro-bundle-group.py": "arming tool; AZURE_CLIENT_ID only as fallback for --client-id",
    "utilities/arm-rw-bundle-group.py": "arming tool; env only as fallback for explicit flags",
    "utilities/azure-pim-env-import.py": "bundle import helper; works on an explicit file argument",
    "utilities/make-rw-bundle.py": "bundle builder; works on an explicit --source file",
    "utilities/rotate-ro-bundle-password.py": "bundle maintenance; works on explicit artifacts",
    "threat-hunting/build_notebook.py": "notebook generator; emits cell text, reads no config",
    "threat-hunting/patch_rw_unlock.py": "notebook patcher; reads no config",
}


def _parse(path: Path) -> ast.Module:
    return ast.parse(Path(path).read_text(encoding="utf-8"), filename=str(path))


def _called_names(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                names.add(func.id)
            elif isinstance(func, ast.Attribute):
                names.add(func.attr)
    return names


def _carried_calls(fn: ast.AST) -> set[str]:
    """Names a carrier function really calls: direct calls, plus the names in a ``for x in (a, b)``
    tuple/list whose loop variable ``x`` is called inside that loop (bootstrap() loops its loaders).
    A bare reference, a string or a comment never counts."""
    names = _called_names(fn)
    for node in ast.walk(fn):
        if (isinstance(node, ast.For) and isinstance(node.target, ast.Name)
                and isinstance(node.iter, (ast.Tuple, ast.List))
                and node.target.id in {n for stmt in node.body for n in _called_names(stmt)}):
            names |= {e.id for e in node.iter.elts if isinstance(e, ast.Name)}
    return names


def _defined_names(tree: ast.AST) -> set[str]:
    return {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


def _reaches(tree: ast.AST) -> bool:
    return bool((_called_names(tree) & REACH_CALLS) - _defined_names(tree))


def _has_main_guard(tree: ast.Module) -> bool:
    for node in tree.body:
        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
            left, comps = node.test.left, node.test.comparators
            if (isinstance(left, ast.Name) and left.id == "__name__" and comps
                    and isinstance(comps[0], ast.Constant) and comps[0].value == "__main__"):
                return True
    return False


def _py_files(root: Path) -> list[str]:
    """Repo .py paths (tracked plus untracked-not-ignored; a plain walk without .git: fixtures, git archive copies)."""
    return repo_files(root, "*.py")


def discover_entry_points(root: Path) -> list[str]:
    files = _py_files(root)
    found = [rel for rel in FIXED_ENTRY_POINTS if rel in files]
    for rel in files:
        if rel.split("/")[0] in SCRIPT_DIRS and _has_main_guard(_parse(root / rel)):
            found.append(rel)
    return found


def _router_modules(root: Path) -> list[str]:
    out: list[str] = []
    for rel in _py_files(root):
        if not (rel.startswith(API_DIR + "/") and rel.count("/") == 1):
            continue
        for node in ast.walk(_parse(root / rel)):
            if (isinstance(node, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == "router" for t in node.targets)
                    and isinstance(node.value, ast.Call)
                    and "APIRouter" in ast.unparse(node.value.func)):
                out.append(rel)
                break
    return out


def _server_covers(root: Path) -> tuple[bool, set[str]]:
    """(server.py::_lifespan calls bootstrap, api modules whose router server.py includes)."""
    server = root / "server.py"
    if not server.is_file():
        return False, set()
    tree = _parse(server)
    lifespan_ok = False
    alias_to_module: dict[str, str] = {}
    included: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "_lifespan":
            lifespan_ok = "bootstrap" in _called_names(node)
        elif isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("api."):
            for alias in node.names:
                if alias.name == "router":
                    alias_to_module[alias.asname or alias.name] = node.module.split(".", 1)[1]
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr == "include_router" and node.args and isinstance(node.args[0], ast.Name)):
            included.add(node.args[0].id)
    return lifespan_ok, {alias_to_module[a] for a in included if a in alias_to_module}


def carrier_problems(root: Path) -> list[str]:
    """Prove the names in REACH_CALLS really lead to bootstrap(); otherwise the gate is hollow."""
    problems: list[str] = []
    cfg, cli = root / "shared" / "config.py", root / "shared" / "cli.py"
    if not cfg.is_file():
        return ["shared/config.py is missing. Fix: restore it."]
    fns = {n.name: n for n in ast.walk(_parse(cfg)) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    for fn, callee in (("ensure_secrets_loaded", "bootstrap"), ("bootstrap", "load_tunables"),
                       ("bootstrap", "load_bootstrap_identity")):
        if fn not in fns or callee not in _carried_calls(fns[fn]):
            problems.append(f"shared/config.py::{fn} does not call {callee}(). Fix: restore the call.")
    if not cli.is_file():
        problems.append("shared/cli.py is missing. Fix: restore it.")
    else:
        rs = [n for n in ast.walk(_parse(cli)) if isinstance(n, ast.FunctionDef) and n.name == "run_script"]
        if not rs or "ensure_secrets_loaded" not in _called_names(rs[0]):
            problems.append("shared/cli.py::run_script does not reach ensure_secrets_loaded(). Fix: restore the call.")
    return problems


def uncovered_entry_points(root: Path, exempt: dict[str, str]) -> list[str]:
    """Problems found; an empty list means every entry point reaches bootstrap()."""
    entries = discover_entry_points(root)
    if not entries:
        return ["no entry points discovered. Fix: the gate is scanning the wrong root."]
    problems: list[str] = []
    lifespan_ok, included = _server_covers(root)
    for rel in entries:
        if rel in exempt:
            continue
        if rel == "server.py":
            if not lifespan_ok:
                problems.append("server.py: _lifespan never calls bootstrap(). Fix: call shared.config.bootstrap() there.")
            continue
        if not _reaches(_parse(root / rel)):
            problems.append(f"{rel}: never reaches bootstrap() (needs a call to one of {sorted(REACH_CALLS)}). "
                            "Fix: await ensure_secrets_loaded() or use run_script.")
    for rel in _router_modules(root):
        if not (_reaches(_parse(root / rel)) or (lifespan_ok and Path(rel).stem in included)):
            problems.append(f"{rel}: router is not included by server.py and never reaches bootstrap(). "
                            "Fix: include it in server.py.")
    for rel in exempt:
        if rel not in entries:
            problems.append(f"EXEMPT entry {rel} is not an entry point any more. Fix: delete it from EXEMPT.")
    problems.extend(carrier_problems(root))
    return problems


# --------------------------------------------------------------------------- fixtures

def _mk(root: Path, files: dict[str, str]) -> None:
    for rel, src in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(src), encoding="utf-8")


CARRIERS = {
    "shared/config.py": """
        def load_tunables(root=None): return 0
        def load_bootstrap_identity(root=None): return 0
        def bootstrap(root=None):
            load_tunables(root)
            load_bootstrap_identity(root)
        async def ensure_secrets_loaded():
            bootstrap()
    """,
    "shared/cli.py": """
        def run_script(main):
            async def _run():
                await ensure_secrets_loaded()
            return _run
    """,
}
GOOD = """
    from shared.config import ensure_secrets_loaded
    async def main():
        await ensure_secrets_loaded()
    if __name__ == "__main__":
        pass
"""
VIA_RUN_SCRIPT = """
    from shared.cli import run_script
    async def main(cfg):
        return 0
    if __name__ == "__main__":
        raise SystemExit(run_script(main))
"""
LACKING = """
    import os
    if __name__ == "__main__":
        pass
"""
TRICKS = {
    "comment": "# bootstrap() ensure_secrets_loaded() run_script(main)\nif __name__ == \"__main__\":\n    pass\n",
    "string": "NOTE = 'await ensure_secrets_loaded(); bootstrap()'\nif __name__ == \"__main__\":\n    pass\n",
    "import-only": "from shared.config import ensure_secrets_loaded, bootstrap\nif __name__ == \"__main__\":\n    pass\n",
    "shadowed-def": "def bootstrap():\n    pass\nbootstrap()\nif __name__ == \"__main__\":\n    pass\n",
}
SERVER_OK = """
    from contextlib import asynccontextmanager
    from api.pim import router as pim_router
    @asynccontextmanager
    async def _lifespan(app):
        from shared.config import bootstrap
        bootstrap()
        yield
    app.include_router(pim_router, prefix="/api/pim")
"""
SERVER_NO_BOOTSTRAP = SERVER_OK.replace("        bootstrap()\n", "        pass\n")
SERVER_NO_INCLUDE = SERVER_OK.replace('    app.include_router(pim_router, prefix="/api/pim")\n', "")
ROUTER = "    router = APIRouter()\n"


def test_gate_fails_on_empty_fixture(tmp_path):
    problems = uncovered_entry_points(tmp_path, {})
    assert problems and "no entry points discovered" in problems[0]


def test_gate_fails_on_entry_point_lacking_the_call(tmp_path):
    _mk(tmp_path, {**CARRIERS, "investigations/bad.py": LACKING})
    assert any("investigations/bad.py" in p and "never reaches bootstrap()" in p
               for p in uncovered_entry_points(tmp_path, {}))


def test_gate_passes_on_correct_entry_point(tmp_path):
    _mk(tmp_path, {**CARRIERS, "investigations/ok.py": GOOD})
    assert uncovered_entry_points(tmp_path, {}) == []


@pytest.mark.parametrize("trick", sorted(TRICKS))
def test_gate_is_not_fooled(tmp_path, trick):
    """The tricks a text grep falls for: the name present, but never really called."""
    _mk(tmp_path, {**CARRIERS})
    (tmp_path / "investigations").mkdir()
    (tmp_path / "investigations" / "sneaky.py").write_text(TRICKS[trick], encoding="utf-8")
    assert any("investigations/sneaky.py" in p for p in uncovered_entry_points(tmp_path, {}))


def test_gate_accepts_run_script_entry_point(tmp_path):
    _mk(tmp_path, {**CARRIERS, "kpi-reporting/viaruns.py": VIA_RUN_SCRIPT})
    assert uncovered_entry_points(tmp_path, {}) == []


def test_gate_flags_stale_exempt_entry(tmp_path):
    _mk(tmp_path, {**CARRIERS, "investigations/ok.py": GOOD})
    assert any("EXEMPT entry utilities/gone.py" in p
               for p in uncovered_entry_points(tmp_path, {"utilities/gone.py": "reason"}))


def test_gate_flags_a_broken_carrier(tmp_path):
    broken = dict(CARRIERS)
    broken["shared/config.py"] = CARRIERS["shared/config.py"].replace("            bootstrap()\n", "            pass\n", 1)
    _mk(tmp_path, {**broken, "investigations/ok.py": GOOD})
    assert any("ensure_secrets_loaded does not call bootstrap()" in p for p in uncovered_entry_points(tmp_path, {}))


def test_gate_flags_router_not_included_by_server(tmp_path):
    _mk(tmp_path, {**CARRIERS, "server.py": SERVER_NO_INCLUDE, "api/pim.py": ROUTER})
    assert any("api/pim.py" in p and "not included" in p for p in uncovered_entry_points(tmp_path, {}))


def test_gate_accepts_router_included_by_a_bootstrapping_server(tmp_path):
    _mk(tmp_path, {**CARRIERS, "server.py": SERVER_OK, "api/pim.py": ROUTER})
    assert uncovered_entry_points(tmp_path, {}) == []


def test_gate_flags_server_lifespan_without_bootstrap(tmp_path):
    _mk(tmp_path, {**CARRIERS, "server.py": SERVER_NO_BOOTSTRAP, "api/pim.py": ROUTER})
    assert any("server.py: _lifespan never calls bootstrap()" in p for p in uncovered_entry_points(tmp_path, {}))


@pytest.mark.parametrize("script_dir", SCRIPT_DIRS)
def test_gate_flags_new_script_in_every_script_dir_with_main_guard_and_no_call(tmp_path, script_dir):
    """A brand-new script with a __main__ guard and no reach call is caught in each scanned dir."""
    _mk(tmp_path, {**CARRIERS, f"{script_dir}/brand_new.py": LACKING})
    assert any(f"{script_dir}/brand_new.py" in p and "never reaches bootstrap()" in p
               for p in uncovered_entry_points(tmp_path, {}))


def test_gate_flags_a_missing_run_script_carrier(tmp_path):
    broken = dict(CARRIERS)
    broken["shared/cli.py"] = CARRIERS["shared/cli.py"].replace("await ensure_secrets_loaded()", "pass")
    _mk(tmp_path, {**broken, "kpi-reporting/viaruns.py": VIA_RUN_SCRIPT})
    assert any("run_script does not reach ensure_secrets_loaded()" in p for p in uncovered_entry_points(tmp_path, {}))


def test_gate_flags_bootstrap_that_drops_a_loader(tmp_path):
    broken = dict(CARRIERS)
    broken["shared/config.py"] = CARRIERS["shared/config.py"].replace("            load_tunables(root)\n", "", 1)
    _mk(tmp_path, {**broken, "investigations/ok.py": GOOD})
    assert any("bootstrap does not call load_tunables()" in p for p in uncovered_entry_points(tmp_path, {}))


LOOPED_BOOTSTRAP = """
    def load_tunables(root=None): return 0
    def load_bootstrap_identity(root=None): return 0
    def bootstrap(root=None):
        for loader in (load_tunables, load_bootstrap_identity):
            loader(root)
    async def ensure_secrets_loaded():
        bootstrap()
"""
REFERENCED_NOT_CALLED = LOOPED_BOOTSTRAP.replace("            loader(root)\n", "            pass\n")


def test_gate_accepts_bootstrap_that_loops_over_its_loaders(tmp_path):
    _mk(tmp_path, {**CARRIERS, "shared/config.py": LOOPED_BOOTSTRAP, "investigations/ok.py": GOOD})
    assert uncovered_entry_points(tmp_path, {}) == []


def test_gate_flags_bootstrap_that_only_names_its_loaders(tmp_path):
    _mk(tmp_path, {**CARRIERS, "shared/config.py": REFERENCED_NOT_CALLED, "investigations/ok.py": GOOD})
    assert any("bootstrap does not call" in p for p in uncovered_entry_points(tmp_path, {}))


def test_gate_flags_router_that_server_imports_but_never_includes(tmp_path):
    """Router imported (so a text grep for the name passes) but only another router is included."""
    server = SERVER_OK.replace("from api.pim import router as pim_router",
                               "from api.pim import router as pim_router\n    from api.logs import router as logs_router")
    server = server.replace("app.include_router(pim_router", "app.include_router(logs_router")
    _mk(tmp_path, {**CARRIERS, "server.py": server, "api/pim.py": ROUTER, "api/logs.py": ROUTER})
    problems = uncovered_entry_points(tmp_path, {})
    assert any("api/pim.py" in p and "not included" in p for p in problems)
    assert not any("api/logs.py" in p for p in problems)


def test_gate_flags_stripped_carrier_files(tmp_path):
    """A carrier module removed outright must fail, not silently pass."""
    _mk(tmp_path, {"investigations/ok.py": GOOD})
    problems = uncovered_entry_points(tmp_path, {})
    assert any("shared/config.py is missing" in p for p in problems)


def test_exempt_entries_have_a_reason_and_a_tracked_file():
    for rel, reason in EXEMPT.items():
        assert reason.strip(), f"EXEMPT[{rel}] has no reason. Fix: write the one-line reason."
        assert rel in _py_files(ROOT), f"EXEMPT entry {rel} is not a tracked file. Fix: delete it from EXEMPT."


def test_real_tree_every_entry_point_reaches_bootstrap():
    assert uncovered_entry_points(ROOT, EXEMPT) == []


def test_real_tree_gate_catches_a_stripped_script(monkeypatch):
    """Same gate, real files, one real script rewritten in memory to drop its reach call."""
    target = "investigations/risky-user-check.py"
    real_parse = _parse

    class _Strip(ast.NodeTransformer):
        def visit_Call(self, node):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
            return ast.Constant(value=None) if name in REACH_CALLS else self.generic_visit(node)

    def fake_parse(path):
        tree = real_parse(path)
        if Path(path).resolve().relative_to(ROOT).as_posix() == target:
            tree = ast.fix_missing_locations(_Strip().visit(tree))
        return tree

    monkeypatch.setattr(sys.modules[__name__], "_parse", fake_parse)
    assert any(target in p for p in uncovered_entry_points(ROOT, EXEMPT))
