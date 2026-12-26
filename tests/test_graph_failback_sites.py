"""Gate (HF-RV-02-1): every production place that constructs a ``GraphClient`` is either a READ build site that calls
``attach_read_failbacks`` or sits on the allow-list below with a one-line reason. A new unlisted site fails this test."""
from __future__ import annotations

import ast
import os
from pathlib import Path

import pytest

pytestmark = pytest.mark.repo_guard

_ROOT = Path(__file__).resolve().parent.parent
_SKIP_DIRS = {"tests", "docs", "node_modules", "venv", "build", "dist", "tmp", "__pycache__", "worktrees"}

# (file, enclosing function) of every READ build site: it must call attach_read_failbacks itself.
READ_SITES = {
    ("shared/platform/graph.py", "GraphClient.from_env"),
    ("shared/addons/context.py", "_build_prebuilt"),
    ("shared/addons/context.py", "AddonContext.client_for"),
    ("query_runner/providers/_toolkit.py", "ToolkitDefenderProvider.__call__"),
}
# Everything else, each with the reason it never fails back.
ALLOWED = {
    ("shared/platform/graph.py", "GraphClient.from_app"): "explicit app handed in by a write/mail/per-tenant caller",
    ("shared/addons/context.py", "AddonContext._build_write"): "strict RW write clients (ctx.client(..., write=True), mail)",
    ("incident-response/close-incidents.py", "_graph_for_tenant"): "write script: per-tenant explicit credentials",
    ("utilities/emailer.py", "_send"): "mail: explicit sender credentials",
    ("utilities/arm-ro-bundle-group.py", "_run"): "uses a cached delegated token for the bundle drive, not an app credential",
    ("utilities/arm-ro-bundle-group.py", "_run_add_password_recipient"): "uses a cached delegated token for the bundle drive",
    ("utilities/arm-rw-bundle-group.py", "_run"): "uses a cached delegated token for the bundle drive, not an app credential",
}


def _production_sources(root: Path = _ROOT) -> dict[str, str]:
    out = {}
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and "venv" not in d and not d.startswith(".")]
        for f in files:
            if f.endswith(".py"):
                p = Path(base, f)
                out[p.relative_to(root).as_posix()] = p.read_text(encoding="utf-8")
    return out


def _is_graph_build(call: ast.Call, path: str) -> bool:
    f = call.func
    if isinstance(f, ast.Name):
        return f.id == "GraphClient" or (f.id == "cls" and path == "shared/platform/graph.py")
    if isinstance(f, ast.Attribute) and f.attr in ("from_env", "from_app"):
        text = ast.unparse(f.value)
        return "GraphClient" in text or text == "klass" or "load_client" in text
    return False


def build_sites(sources: dict[str, str]) -> dict[tuple[str, str], bool]:
    """``{(file, enclosing function): calls attach_read_failbacks}`` for every GraphClient construction."""
    found: dict[tuple[str, str], bool] = {}

    def walk(node, path, scope):
        for child in ast.iter_child_nodes(node):
            name = scope
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{scope}.{child.name}" if scope else child.name
            if isinstance(child, ast.Call) and _is_graph_build(child, path):
                attaches = any(isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", "")) == "attach_read_failbacks"
                               for n in ast.walk(_enclosing[scope]))
                found[(path, scope)] = found.get((path, scope), False) or attaches
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _enclosing[name] = child
            walk(child, path, name)

    for path, src in sources.items():
        if "GraphClient" in src or "klass" in src or "cls(" in src:
            _enclosing = {"": ast.Module(body=[], type_ignores=[])}
            walk(ast.parse(src), path, "")
    return found


def violations(sources: dict[str, str]) -> list[str]:
    bad = []
    for (path, fn), attaches in sorted(build_sites(sources).items()):
        if (path, fn) in READ_SITES:
            if not attaches:
                bad.append(f"{path}:{fn} builds a read GraphClient without attach_read_failbacks")
        elif (path, fn) not in ALLOWED:
            bad.append(f"{path}:{fn} builds a GraphClient and is on neither READ_SITES nor ALLOWED")
    return bad


def test_every_graph_client_build_site_is_wired_or_allow_listed():
    sources = _production_sources()
    assert len(sources) > 150  # the walk really found the production tree
    assert violations(sources) == []
    found = set(build_sites(sources))
    stale = (READ_SITES | set(ALLOWED)) - found
    assert not stale, f"READ_SITES/ALLOWED entries no longer match a build site: {sorted(stale)}"


def test_an_unlisted_site_and_a_read_site_without_the_helper_both_fail_the_gate():
    sources = dict(_production_sources())
    sources["utilities/new_hunt_helper.py"] = (
        "from shared.platform.graph import GraphClient\n\ndef build(cfg, app):\n    return GraphClient.from_app(cfg, app)\n")
    assert violations(sources) == [
        "utilities/new_hunt_helper.py:build builds a GraphClient and is on neither READ_SITES nor ALLOWED"]
    sources = dict(_production_sources())
    key = "query_runner/providers/_toolkit.py"
    sources[key] = sources[key].replace("attach_read_failbacks(", "print(")
    assert violations(sources) == [f"{key}:ToolkitDefenderProvider.__call__ builds a read GraphClient without attach_read_failbacks"]
