"""AST-based import-boundary checker: an addon module (one that defines a module-level ADDON
constant) may not import requests/msal/aiohttp/httpx/urllib3 directly — only shared.http/
shared.auth. Used as both a pre-commit hook and a CI check (see .pre-commit-config.yaml,
.github/workflows/ci.yml).

AST-based rather than grep-based to avoid false positives on comments, strings, and docstrings
that happen to mention a forbidden library name.
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

FORBIDDEN_MODULES = {"requests", "msal", "aiohttp", "httpx", "urllib3"}


def _defines_addon_constant(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "ADDON":
                    return True
    return False


def _forbidden_imports(tree: ast.Module) -> list[str]:
    hits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top in FORBIDDEN_MODULES:
                    hits.append(top)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                top = node.module.split(".")[0]
                if top in FORBIDDEN_MODULES:
                    hits.append(top)
    return hits


def find_violations(paths: list[str]) -> list[str]:
    violations = []
    for path_str in paths:
        path = Path(path_str)
        if not path.exists() or path.suffix != ".py":
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except SyntaxError:
            continue
        if not _defines_addon_constant(tree):
            continue
        for module_name in _forbidden_imports(tree):
            violations.append(f"{path}: forbidden direct import of '{module_name}' "
                               f"(addon modules must use shared.http/shared.auth)")
    return violations


def main(argv: list[str] | None = None) -> int:
    paths = argv if argv is not None else sys.argv[1:]
    violations = find_violations(paths)
    for v in violations:
        print(v, file=sys.stderr)
    return 1 if violations else 0


if __name__ == "__main__":
    raise SystemExit(main())
