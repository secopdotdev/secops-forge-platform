"""Interim: the old probe routes stay registered and functional, but
nothing internal calls them, the page never calls them, and the reference marks them deprecated."""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest
from tests._repo_files import repo_files

pytestmark = pytest.mark.repo_guard

ROOT = Path(__file__).resolve().parent.parent
OLD_PATHS = ("/api/tools/test", "/api/tools/test-all")
# Text files server.py serves by name (serve_ui, serve_pim_config, the brand routes); the Monaco mount is listed apart.
SERVED_TEXT = ("docs/app-prototype.html", "docs/pim-config.js", "docs/favicon.svg", "docs/site.webmanifest")
MONACO_MOUNT = "docs/vendor/monaco-kusto/"   # app.mount("/vendor/monaco-kusto", ...): every tracked file under it is served
# An old route quoted in a served file: "/api/tools/test" or "/api/tools/test-all" as a whole path, or built by
# concatenation ("tools/" + "test"), as the page did before.
OLD_CALL = re.compile(r"/api/tools/test(?:-all)?(?![\w-])|tools/['\"`]\s*\+\s*['\"`]test")
OLD_HANDLERS = {"test_tool", "test_all", "_probe_sentinel", "_probe_crowdstrike", "_probe_defender", "_probe_graph",
                "_probe_multi_tenant", "_cc_token"}


def test_old_routes_are_still_registered():
    from server import app
    paths = app.openapi()["paths"]
    for path in OLD_PATHS:
        assert "post" in paths.get(path, {}), path


def test_no_internal_caller_and_no_page_call():
    files = repo_files(ROOT, "*.py")
    offenders = []
    for rel in filter(None, files):
        if rel.startswith("tests/"):
            continue
        for node in ast.walk(ast.parse((ROOT / rel).read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and getattr(node.func, "attr", getattr(node.func, "id", "")) in {"test_tool", "test_all"}:
                offenders.append(f"{rel}:{node.lineno}")
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.endswith(("/tools/test", "/tools/test-all")):
                offenders.append(f"{rel}:{node.lineno}")
    hits = []
    for rel in _served_text_files():
        text = _text(rel)
        for number, line in enumerate((text or "").splitlines(), 1):
            if OLD_CALL.search(line):
                hits.append(f"{rel}:{number}")
    assert offenders == [] and hits == [], offenders + hits


def _text(rel: str):
    """The file as text, or None when it is not UTF-8 (a binary asset)."""
    try:
        return (ROOT / rel).read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return None


def _served_text_files() -> list:
    """Every repo text file (tracked or untracked-not-ignored) that server.py serves: the names come from server.py itself (the asserts fail when a
    route stops naming one, so the list cannot go stale unnoticed) and the Monaco mount covers every repo file under
    it. The matrix and the reference quote the old routes on purpose and are not served; tests/ is not served either."""
    server = (ROOT / "server.py").read_text(encoding="utf-8")
    tracked = repo_files(ROOT)
    for rel in SERVED_TEXT:
        assert rel in tracked, f"{rel} is served but not tracked"
        assert f'"{rel.split("/", 1)[1]}"' in server, f"server.py no longer names {rel}: update SERVED_TEXT"
    assert '"/vendor/monaco-kusto"' in server, "the Monaco mount moved: update MONACO_MOUNT"
    candidates = list(SERVED_TEXT) + [rel for rel in tracked if rel.startswith(MONACO_MOUNT)]
    return [rel for rel in candidates if rel and _text(rel) is not None]


def test_new_paths_never_reach_old_handlers():
    tree = ast.parse((ROOT / "api" / "tools.py").read_text(encoding="utf-8"))
    new = {"run_health_check", "on_ro_unlocked", "on_rw_unlocked", "_fire_once", "_unlocked_bundles", "_health_view",
           "health_check_all", "health_check_one", "health_check_last", "credential_health", "clear_last_health_check",
           "_summary"}
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.name in new:
            called = {getattr(c.func, "attr", getattr(c.func, "id", "")) for c in ast.walk(fn) if isinstance(c, ast.Call)}
            assert not (called & OLD_HANDLERS), (fn.name, called & OLD_HANDLERS)
