#!/usr/bin/env python3
"""G2 cross-module static gate (spec 2026-10-08-shared-platform-unification section 8.2).

Hyphenated scripts cannot be imported, so the repo loads them with
``importlib.util.spec_from_file_location``. Nothing type-checks a call made across that
seam (AF-17 / AF-26 shipped calls to functions that did not exist, async functions handed
to ``run_in_executor``, and a call with the wrong arity). This checker resolves every
``spec_from_file_location`` site to a repo-relative target file with a deliberately small
path-folding grammar, binds the loaded module to a name, and checks every ``X.attr`` use:

* (a) MISSING-ATTR    ``attr`` is not a name bound at the target module's top level
                      (a target defining module ``__getattr__`` is skipped with a note).
* (b) ASYNC-IN-EXEC   an ``async def`` (local, or reached as ``X.attr``) is the callable
                      passed to ``run_in_executor`` / ``asyncio.to_thread`` (directly or
                      inside ``functools.partial`` / ``lambda``).
* (c) ARITY           ``X.attr(args...)`` whose positional count / keywords cannot bind to
                      the target's signature (``*args`` / ``**kwargs`` calls are skipped
                      with a note).

Path folding grammar -- exactly this, nothing else. A path expression folds when it is
(1) a string literal; (2) ``Path(__file__)`` followed by any chain of ``.resolve()``,
``.parent``, ``.parents[<int>]``; (3) ``<folded> / <string literal>``; (4) a name assigned
exactly once at module scope, or exactly once in the same function body (any nesting depth,
not inside nested defs), from a foldable expression; (5) a helper whose body contains
``spec_from_file_location(..., <folded> / <param>)`` (directly or through a once-assigned
local) where every call site in the file passes a string literal for ``<param>``.
Bindings: ``X = module_from_spec(S)`` for a folded site ``S``; ``X = helper(literal, ...)``;
``X = helper()`` for a helper whose body folds; one-hop aliases ``A = X``.
Anything that does not fold is ``unresolved: <file>:<expr>`` and fails unless a line
``path<TAB>expr<TAB>reason`` is in the allowlist; an allowlist line matching no unresolved
site is stale.

Usage:
    check_cross_module_calls.py [--root DIR] [--allowlist PATH] [--files-from -] [paths...]

With no paths the file set is ``git ls-files '*.py'`` minus ``tests/``, ``.claude/``,
``docs/``. With ``--root DIR`` and no paths it is every ``*.py`` under DIR (``os.walk``,
no git, no directory exclusions); folded paths and allowlist ``path`` columns are then
relative to DIR.

Output: stdout carries only finding lines (sorted); notes and the summary go to stderr.
Exit 0 = clean, 1 = findings / stale allowlist line / syntax error, 2 = usage error,
unreadable allowlist, or zero files scanned (``0 files scanned`` on stdout).

Stdlib only (pre-commit hooks run with the system python3).
"""
from __future__ import annotations

import argparse
import ast
import os
import posixpath
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

_DEFAULT_EXCLUDED_PREFIXES = ("tests/", ".claude/", "docs/")
_MODULE_DUNDERS = frozenset({
    "__name__", "__doc__", "__file__", "__spec__", "__loader__", "__package__",
    "__dict__", "__path__", "__builtins__", "__cached__", "__annotations__",
    "__class__", "__all__",
})
_PARAM = object()  # binding marker: function parameter
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)


# ---------------------------------------------------------------------------
# Scope model
# ---------------------------------------------------------------------------

class Scope:
    def __init__(self, node: ast.AST, parent: "Scope | None", kind: str) -> None:
        self.node = node
        self.parent = parent
        self.kind = kind  # module | function | class | lambda
        self.bindings: dict[str, list[object]] = {}
        self.globals: set[str] = set()

    def bind(self, name: str, value: object) -> None:
        self.bindings.setdefault(name, []).append(value)


@dataclass
class Assign:
    name: str
    scope: Scope  # scope that holds the binding
    value: ast.expr
    node: ast.AST
    use_scope: Scope  # scope the statement executes in


class _Builder(ast.NodeVisitor):
    """One pass: scopes, bindings, and the scope each node lives in."""

    def __init__(self, tree: ast.Module) -> None:
        self.module = Scope(tree, None, "module")
        self.cur = self.module
        self.node_scope: dict[int, Scope] = {}
        self.assigns: list[Assign] = []
        self.func_scope: dict[int, Scope] = {}
        self._in_comp = 0
        self.visit(tree)

    def visit(self, node: ast.AST) -> None:  # type: ignore[override]
        self.node_scope[id(node)] = self.cur
        super().visit(node)

    def _target_scope(self, name: str) -> Scope:
        return self.module if name in self.cur.globals else self.cur

    def _bind(self, name: str, value: object) -> None:
        if self._in_comp:
            return
        self._target_scope(name).bind(name, value)

    def _bind_target(self, target: ast.AST) -> None:
        for sub in ast.walk(target):
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                self._bind(sub.id, None)

    def visit_Global(self, node: ast.Global) -> None:
        self.cur.globals.update(node.names)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self._bind(target.id, node.value)
                if not self._in_comp:
                    self.assigns.append(Assign(target.id, self._target_scope(target.id),
                                               node.value, node, self.cur))
            else:
                self._bind_target(target)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            if isinstance(node.target, ast.Name):
                self._bind(node.target.id, node.value)
                if not self._in_comp:
                    self.assigns.append(Assign(node.target.id, self._target_scope(node.target.id),
                                               node.value, node, self.cur))
            else:
                self._bind_target(node.target)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name):
            self._bind(node.target.id, None)
        self.generic_visit(node)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self._bind(node.target.id, None)
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        self._bind_target(node.target)
        self.generic_visit(node)

    visit_AsyncFor = visit_For

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            if item.optional_vars is not None:
                self._bind_target(item.optional_vars)
        self.generic_visit(node)

    visit_AsyncWith = visit_With

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self._bind(node.name, None)
        self.generic_visit(node)

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self._bind(target.id, None)
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._bind((alias.asname or alias.name.split(".")[0]), None)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            if alias.name != "*":
                self._bind(alias.asname or alias.name, None)

    def _visit_comp(self, node: ast.AST) -> None:
        self._in_comp += 1
        self.generic_visit(node)
        self._in_comp -= 1

    visit_ListComp = visit_SetComp = visit_DictComp = visit_GeneratorExp = _visit_comp

    def _visit_def(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._bind(node.name, node)
        for dec in node.decorator_list:
            self.visit(dec)
        for default in [*node.args.defaults, *[d for d in node.args.kw_defaults if d is not None]]:
            self.visit(default)
        scope = Scope(node, self.cur, "function")
        self.func_scope[id(node)] = scope
        a = node.args
        for p in [*a.posonlyargs, *a.args, *a.kwonlyargs, *([a.vararg] if a.vararg else []),
                  *([a.kwarg] if a.kwarg else [])]:
            scope.bind(p.arg, _PARAM)
        outer = self.cur
        self.cur = scope
        for stmt in node.body:
            self.visit(stmt)
        self.cur = outer

    visit_FunctionDef = visit_AsyncFunctionDef = _visit_def

    def visit_Lambda(self, node: ast.Lambda) -> None:
        scope = Scope(node, self.cur, "lambda")
        a = node.args
        for p in [*a.posonlyargs, *a.args, *a.kwonlyargs, *([a.vararg] if a.vararg else []),
                  *([a.kwarg] if a.kwarg else [])]:
            scope.bind(p.arg, _PARAM)
        outer = self.cur
        self.cur = scope
        self.visit(node.body)
        self.cur = outer

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._bind(node.name, node)
        for dec in node.decorator_list:
            self.visit(dec)
        for base in [*node.bases, *[k.value for k in node.keywords]]:
            self.visit(base)
        scope = Scope(node, self.cur, "class")
        outer = self.cur
        self.cur = scope
        for stmt in node.body:
            self.visit(stmt)
        self.cur = outer


def _resolve_name(name: str, scope: Scope) -> Scope | None:
    """Scope whose bindings decide `name` (class scopes are skipped unless starting there)."""
    s: Scope | None = scope
    first = True
    while s is not None:
        if name in s.globals:
            s = _module_of(s)
            first = False
            if name in s.bindings:
                return s
            return None
        if (s.kind != "class" or first) and name in s.bindings:
            return s
        first = False
        s = s.parent
    return None


def _module_of(scope: Scope) -> Scope:
    while scope.parent is not None:
        scope = scope.parent
    return scope


# ---------------------------------------------------------------------------
# Path folding
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _ParamPart:
    name: str


class _ParamRef:
    def __init__(self, name: str) -> None:
        self.name = name


def _join(parts: tuple, segments: list) -> tuple | None:
    out = list(parts)
    for seg in segments:
        if isinstance(seg, _ParamPart):
            out.append(seg)
        elif seg in ("", "."):
            continue
        elif seg == "..":
            if not out or isinstance(out[-1], _ParamPart):
                return None
            out.pop()
        else:
            out.append(seg)
    return tuple(out)


def _literal_segments(value: str) -> list | None:
    if value.startswith("/") or value.startswith("\\") or (len(value) > 1 and value[1] == ":"):
        return None
    if "\\" in value:
        return None
    return value.split("/")


def _chain_parts(expr: ast.expr, file_parts: tuple) -> tuple | None:
    """Rule 2: Path(__file__) followed by .resolve() / .parent / .parents[int]."""
    if isinstance(expr, ast.Call):
        if (isinstance(expr.func, ast.Name) and expr.func.id == "Path" and not expr.keywords
                and len(expr.args) == 1 and isinstance(expr.args[0], ast.Name)
                and expr.args[0].id == "__file__"):
            return file_parts
        if (isinstance(expr.func, ast.Attribute) and expr.func.attr == "resolve"
                and not expr.args and not expr.keywords):
            return _chain_parts(expr.func.value, file_parts)
        return None
    if isinstance(expr, ast.Attribute) and expr.attr == "parent":
        inner = _chain_parts(expr.value, file_parts)
        return inner[:-1] if inner else None
    if (isinstance(expr, ast.Subscript) and isinstance(expr.value, ast.Attribute)
            and expr.value.attr == "parents" and isinstance(expr.slice, ast.Constant)
            and type(expr.slice.value) is int and expr.slice.value >= 0):
        inner = _chain_parts(expr.value.value, file_parts)
        n = expr.slice.value + 1
        return inner[:-n] if inner is not None and len(inner) >= n else None
    return None


class _Folder:
    def __init__(self, rel: str, builder: _Builder) -> None:
        self.file_parts = tuple(rel.split("/"))
        self.b = builder

    def fold(self, expr: ast.expr, scope: Scope, env: frozenset | None = None,
             _seen: frozenset = frozenset()) -> tuple | None:
        """Folded path as a tuple of segments (may hold _ParamPart), or None."""
        res = self._fold(expr, scope, env, _seen)
        if isinstance(res, _ParamRef):
            return None
        return res

    def _fold(self, expr: ast.expr, scope: Scope, env: frozenset | None,
              seen: frozenset) -> tuple | _ParamRef | None:
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):  # rule 1
            segs = _literal_segments(expr.value)
            return _join((), segs) if segs is not None else None
        chain = _chain_parts(expr, self.file_parts)  # rule 2
        if chain is not None:
            return chain
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):  # rule 3 (+ param, rule 5)
            left = self._fold(expr.left, scope, env, seen)
            if left is None or isinstance(left, _ParamRef):
                return None
            right = expr.right
            if isinstance(right, ast.Constant) and isinstance(right.value, str):
                segs = _literal_segments(right.value)
                return _join(left, segs) if segs is not None else None
            if isinstance(right, ast.Name) and env is not None:
                rs = _resolve_name(right.id, scope)
                if rs is scope and rs.bindings.get(right.id) == [_PARAM] and right.id in env:
                    return _join(left, [_ParamPart(right.id)])
            return None
        if isinstance(expr, ast.Name):  # rule 4 (+ bare param inside a helper)
            ds = _resolve_name(expr.id, scope)
            if ds is None:
                return None
            binds = ds.bindings[expr.id]
            if len(binds) != 1:
                return None
            if binds[0] is _PARAM:
                return None if env is None or expr.id not in env or ds is not scope \
                    else _ParamRef(expr.id)
            if ds.kind not in ("module", "function") or (ds.kind == "function" and ds is not scope):
                return None
            key = (id(ds), expr.id)
            if key in seen:
                return None
            value = binds[0]
            if not isinstance(value, ast.expr):
                return None
            return self._fold(value, ds, env if ds is scope else None, seen | {key})
        return None


# ---------------------------------------------------------------------------
# Target modules
# ---------------------------------------------------------------------------

@dataclass
class Target:
    path: str
    error: str | None = None
    names: set = field(default_factory=set)
    counts: dict = field(default_factory=dict)
    defs: dict = field(default_factory=dict)  # name -> [def nodes]
    has_getattr: bool = False
    star_import: bool = False


def _target_names(stmts: list, t: Target) -> None:
    def add(name: str, node: ast.AST | None = None) -> None:
        t.names.add(name)
        t.counts[name] = t.counts.get(name, 0) + 1
        if node is not None:
            t.defs.setdefault(name, []).append(node)

    def add_target(target: ast.AST) -> None:
        for sub in ast.walk(target):
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                add(sub.id)

    for st in stmts:
        if isinstance(st, (*_FUNCS, ast.ClassDef)):
            add(st.name, st)
        elif isinstance(st, ast.Assign):
            for target in st.targets:
                add_target(target)
        elif isinstance(st, ast.AnnAssign):
            if st.value is not None:
                add_target(st.target)
        elif isinstance(st, ast.AugAssign):
            add_target(st.target)
        elif isinstance(st, ast.Import):
            for alias in st.names:
                add(alias.asname or alias.name.split(".")[0])
        elif isinstance(st, ast.ImportFrom):
            for alias in st.names:
                if alias.name == "*":
                    t.star_import = True
                else:
                    add(alias.asname or alias.name)
        elif isinstance(st, ast.If):
            _target_names(st.body, t)
            _target_names(st.orelse, t)
        elif isinstance(st, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            _target_names(st.body, t)
            for handler in st.handlers:
                if handler.name:
                    add(handler.name)
                _target_names(handler.body, t)
            _target_names(st.orelse, t)
            _target_names(st.finalbody, t)
        elif isinstance(st, (ast.With, ast.AsyncWith)):
            for item in st.items:
                if item.optional_vars is not None:
                    add_target(item.optional_vars)
            _target_names(st.body, t)
        elif isinstance(st, (ast.For, ast.AsyncFor)):
            add_target(st.target)
            _target_names(st.body, t)
            _target_names(st.orelse, t)
        elif isinstance(st, ast.While):
            _target_names(st.body, t)
            _target_names(st.orelse, t)


# ---------------------------------------------------------------------------
# Signature binding
# ---------------------------------------------------------------------------

def _bind_error(fn: ast.FunctionDef | ast.AsyncFunctionDef, call: ast.Call) -> str | None:
    a = fn.args
    pos_params = [p.arg for p in [*a.posonlyargs, *a.args]]
    n_posonly = len(a.posonlyargs)
    required_pos = pos_params[:len(pos_params) - len(a.defaults)]
    npos = len(call.args)
    if npos > len(pos_params) and a.vararg is None:
        return f"{npos} positional argument(s) given, at most {len(pos_params)} accepted"
    filled = set(pos_params[:npos])
    kw_ok = set(pos_params[n_posonly:]) | {p.arg for p in a.kwonlyargs}
    for kw in call.keywords:
        name = kw.arg
        if name in filled:
            return f"multiple values for argument '{name}'"
        if name in kw_ok:
            filled.add(name)
        elif a.kwarg is None:
            return f"unexpected keyword argument '{name}'"
    missing = [p for p in required_pos if p not in filled]
    missing += [p.arg for p, d in zip(a.kwonlyargs, a.kw_defaults)
                if d is None and p.arg not in filled]
    if missing:
        return "missing required argument(s): " + ", ".join(missing)
    return None


# ---------------------------------------------------------------------------
# Checker
# ---------------------------------------------------------------------------

@dataclass(order=True)
class Finding:
    path: str
    line: int
    text: str


@dataclass
class UnresolvedSite:
    path: str
    line: int
    expr: str


@dataclass
class _Site:
    call: ast.Call
    scope: Scope
    expr: str
    func: ast.AST | None
    kind: str  # direct | param | unresolved
    parts: tuple | None = None


def _callee_name(call: ast.Call) -> str | None:
    f = call.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return None


class Checker:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.findings: list[Finding] = []
        self.unresolved: list[UnresolvedSite] = []
        self.notes: list[str] = []
        self._targets: dict[str, Target] = {}
        self._noted: set = set()

    # -- targets ---------------------------------------------------------
    def target(self, path: str) -> Target:
        t = self._targets.get(path)
        if t is not None:
            return t
        t = Target(path)
        full = self.root / path
        try:
            tree = ast.parse(full.read_bytes(), filename=path)
        except FileNotFoundError:
            t.error = "target file not found"
        except (SyntaxError, ValueError) as exc:
            t.error = f"target does not parse: {exc}"
        except OSError as exc:
            t.error = f"target unreadable: {exc}"
        else:
            _target_names(tree.body, t)
            for node in ast.walk(tree):
                if isinstance(node, ast.Global):
                    t.names.update(node.names)
            t.has_getattr = "__getattr__" in t.names
        self._targets[path] = t
        return t

    def note(self, text: str) -> None:
        if text not in self._noted:
            self._noted.add(text)
            self.notes.append(text)

    # -- per file --------------------------------------------------------
    def check_file(self, rel: str) -> None:
        full = self.root / rel
        try:
            tree = ast.parse(full.read_bytes(), filename=rel)
        except (SyntaxError, ValueError) as exc:
            line = getattr(exc, "lineno", None) or 1
            msg = getattr(exc, "msg", None) or str(exc)
            self.findings.append(Finding(rel, line, f"SYNTAX-ERROR {rel}:{line}: {msg}"))
            return
        except OSError as exc:
            self.findings.append(Finding(rel, 1, f"SYNTAX-ERROR {rel}:1: unreadable: {exc}"))
            return
        _FileCheck(self, rel, tree).run()


class _FileCheck:
    def __init__(self, checker: Checker, rel: str, tree: ast.Module) -> None:
        self.c = checker
        self.rel = rel
        self.tree = tree
        self.b = _Builder(tree)
        self.folder = _Folder(rel, self.b)
        self.spec_names = {"spec_from_file_location"}
        self.mfs_names = {"module_from_spec"}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name == "spec_from_file_location" and alias.asname:
                        self.spec_names.add(alias.asname)
                    if alias.name == "module_from_spec" and alias.asname:
                        self.mfs_names.add(alias.asname)
        self.calls_by_name: dict[str, list[ast.Call]] = {}
        self.sites: dict[int, _Site] = {}
        self.bound: dict[tuple, str] = {}  # (id(scope), name) -> target path
        self.extra_attrs: dict[str, set] = {}  # target path -> attrs stored by this file

    # -- helpers ---------------------------------------------------------
    def scope_of(self, node: ast.AST) -> Scope:
        return self.b.node_scope.get(id(node), self.b.module)

    def finding(self, node: ast.AST, text: str) -> None:
        line = getattr(node, "lineno", 1)
        self.c.findings.append(Finding(self.rel, line, f"{text.replace('@@', f'{self.rel}:{line}')}"))

    def run(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                name = _callee_name(node)
                if isinstance(node.func, ast.Name) and name:
                    self.calls_by_name.setdefault(name, []).append(node)
        self.collect_sites()
        self.collect_bindings()
        self.collect_stores()
        self.check_uses()

    # -- spec sites ------------------------------------------------------
    def collect_sites(self) -> None:
        for node in ast.walk(self.tree):
            if not (isinstance(node, ast.Call) and _callee_name(node) in self.spec_names):
                continue
            arg = node.args[1] if len(node.args) > 1 else next(
                (k.value for k in node.keywords if k.arg == "location"), None)
            scope = self.scope_of(node)
            expr = ast.unparse(arg) if arg is not None else "<missing>"
            func = scope.node if scope.kind == "function" else None
            site = _Site(node, scope, expr, func, "unresolved")
            self.sites[id(node)] = site
            if arg is None:
                self.unresolve(site)
                continue
            params = frozenset(self.param_names(func)) if func is not None else frozenset()
            parts = self.folder.fold(arg, scope, params if func is not None else None)
            if parts is None:
                self.unresolve(site)
            elif any(isinstance(p, _ParamPart) for p in parts):
                site.kind, site.parts = "param", parts
                if self.helper_values(site) is None:
                    site.kind = "unresolved"
                    self.unresolve(site)
            else:
                site.kind, site.parts = "direct", parts

    @staticmethod
    def param_names(func: ast.AST) -> list[str]:
        a = func.args  # type: ignore[attr-defined]
        return [p.arg for p in [*a.posonlyargs, *a.args, *a.kwonlyargs]]

    def unresolve(self, site: _Site) -> None:
        self.c.unresolved.append(UnresolvedSite(self.rel, site.call.lineno, site.expr))

    def call_sites_of(self, func: ast.AST) -> list[ast.Call]:
        out = []
        for call in self.calls_by_name.get(func.name, []):  # type: ignore[attr-defined]
            ds = _resolve_name(func.name, self.scope_of(call))  # type: ignore[attr-defined]
            if ds is not None and ds.bindings[func.name] == [func]:  # type: ignore[attr-defined]
                out.append(call)
        return out

    def literal_arg(self, call: ast.Call, func: ast.AST, param: str) -> str | None:
        if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
            return None
        a = func.args  # type: ignore[attr-defined]
        positional = [p.arg for p in [*a.posonlyargs, *a.args]]
        node = None
        if param in positional and positional.index(param) < len(call.args):
            node = call.args[positional.index(param)]
        else:
            node = next((k.value for k in call.keywords if k.arg == param), None)
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        return None

    def helper_values(self, site: _Site) -> list[tuple[ast.Call, tuple]] | None:
        """Rule 5: per call site of the helper, the folded path; None unless every call
        site passes a string literal for every parameter the path depends on."""
        used = {p.name for p in site.parts or () if isinstance(p, _ParamPart)}
        calls = self.call_sites_of(site.func) if site.func is not None else []
        if not calls:
            return None
        out = []
        for call in calls:
            values = {}
            for name in used:
                lit = self.literal_arg(call, site.func, name)
                if lit is None:
                    return None
                values[name] = lit
            parts: list = []
            for p in site.parts or ():
                if isinstance(p, _ParamPart):
                    segs = _literal_segments(values[p.name])
                    if segs is None:
                        return None
                    parts.append(segs)
                else:
                    parts.append([p])
            flat = _join((), [s for chunk in parts for s in chunk])
            if flat is None:
                return None
            out.append((call, flat))
        return out

    # -- bindings --------------------------------------------------------
    def site_path(self, expr: ast.expr, scope: Scope) -> str | None:
        """Target path of a direct spec_from_file_location site named/inlined by `expr`."""
        if isinstance(expr, ast.Call):
            site = self.sites.get(id(expr))
        elif isinstance(expr, ast.Name):
            ds = _resolve_name(expr.id, scope)
            if ds is None or len(ds.bindings[expr.id]) != 1:
                return None
            site = self.sites.get(id(ds.bindings[expr.id][0]))
        else:
            return None
        if site is None or site.kind != "direct":
            return None
        return "/".join(site.parts or ())

    def helper_path(self, func: ast.AST, call: ast.Call) -> str | None:
        """Path of the module returned by `func(...)` at `call`, if it is a module loader."""
        if not self.returns_module(func):
            return None
        fscope = self.b.func_scope.get(id(func))
        own = [s for s in self.sites.values() if s.scope is fscope]
        if len(own) != 1:
            return None
        site = own[0]
        if site.kind == "direct":
            return "/".join(site.parts or ())
        if site.kind == "param":
            for c, parts in self.helper_values(site) or []:
                if c is call:
                    return "/".join(parts)
        return None

    def returns_module(self, func: ast.AST) -> bool:
        """The helper hands back a value from its own body (a local, or a cached global
        the helper assigns from its folded spec site); spec 8.2 binds on the folded site."""
        fscope = self.b.func_scope.get(id(func))
        if fscope is None:
            return False
        return any(isinstance(node, ast.Return) and node.value is not None
                   and self.scope_of(node) is fscope for node in ast.walk(func))

    def collect_bindings(self) -> None:
        direct: dict[tuple, str] = {}
        for a in self.b.assigns:
            if len(a.scope.bindings.get(a.name, [])) != 1:
                continue
            path = None
            v = a.value
            if isinstance(v, ast.Call):
                cname = _callee_name(v)
                if cname in self.mfs_names and v.args:
                    path = self.site_path(v.args[0], a.use_scope)
                elif isinstance(v.func, ast.Name):
                    ds = _resolve_name(v.func.id, a.use_scope)
                    if ds is not None and len(ds.bindings[v.func.id]) == 1:
                        target = ds.bindings[v.func.id][0]
                        if isinstance(target, _FUNCS):
                            path = self.helper_path(target, v)
            if path is not None:
                direct[(id(a.scope), a.name)] = path
        self.bound.update(direct)
        for a in self.b.assigns:  # one-hop aliases A = X
            if len(a.scope.bindings.get(a.name, [])) != 1 or not isinstance(a.value, ast.Name):
                continue
            src = _resolve_name(a.value.id, a.use_scope)
            if src is None:
                continue
            path = direct.get((id(src), a.value.id)) if len(src.bindings[a.value.id]) == 1 else None
            if path is not None:
                self.bound[(id(a.scope), a.name)] = path

    def module_path(self, name_node: ast.expr) -> str | None:
        if not isinstance(name_node, ast.Name):
            return None
        ds = _resolve_name(name_node.id, self.scope_of(name_node))
        if ds is None or len(ds.bindings[name_node.id]) != 1:
            return None
        return self.bound.get((id(ds), name_node.id))

    def collect_stores(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
                path = self.module_path(node.value)
                if path is not None:
                    self.extra_attrs.setdefault(path, set()).add(node.attr)

    # -- uses ------------------------------------------------------------
    def check_uses(self) -> None:
        for site in self.sites.values():
            self.check_site_target(site)
        seen_targets: set = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
                path = self.module_path(node.value)
                if path is not None:
                    self.check_attr(node, path, seen_targets)
            if isinstance(node, ast.Call):
                self.check_call(node)
                self.check_executor(node)

    def check_site_target(self, site: _Site) -> None:
        paths: list[str] = []
        if site.kind == "direct":
            paths = ["/".join(site.parts or ())]
        elif site.kind == "param":
            paths = ["/".join(p) for _, p in self.helper_values(site) or []]
        for path in paths:
            t = self.c.target(path)
            if t.error:
                self.finding(site.call, f"TARGET-MISSING @@: {site.expr} -> {path} ({t.error})")

    def top_level_attr(self, t: Target, attr: str, path: str) -> bool:
        return (attr in t.names or attr in _MODULE_DUNDERS or attr in self.extra_attrs.get(path, ())
                or t.star_import)

    def check_attr(self, node: ast.Attribute, path: str, seen: set) -> None:
        t = self.c.target(path)
        if t.error:
            return
        var = ast.unparse(node.value)
        if t.has_getattr:
            self.c.note(f"{self.rel}: {var}.{node.attr}: target {path} defines module __getattr__; "
                        "attribute check skipped")
            return
        if t.star_import and node.attr not in t.names:
            self.c.note(f"{self.rel}: {var}.{node.attr}: target {path} has a star import; "
                        "attribute check skipped")
            return
        if not self.top_level_attr(t, node.attr, path):
            self.finding(node, f"MISSING-ATTR @@: {var}.{node.attr} "
                               f"(not bound at the top level of {path})")

    def check_call(self, call: ast.Call) -> None:
        f = call.func
        if not isinstance(f, ast.Attribute):
            return
        path = self.module_path(f.value)
        if path is None:
            return
        t = self.c.target(path)
        if t.error or t.has_getattr or f.attr not in t.names:
            return
        var = f"{ast.unparse(f.value)}.{f.attr}"
        if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
            self.c.note(f"{self.rel}:{call.lineno}: {var}(...): call uses *args/**kwargs expansion; "
                        "arity check skipped")
            return
        defs = t.defs.get(f.attr, [])
        if t.counts.get(f.attr, 0) != 1 or len(defs) != 1 or not isinstance(defs[0], _FUNCS):
            return
        fn = defs[0]
        if fn.decorator_list:
            self.c.note(f"{self.rel}:{call.lineno}: {var}(...): target {path} function is decorated; "
                        "arity check skipped")
            return
        err = _bind_error(fn, call)
        if err:
            self.finding(call, f"ARITY @@: {var} ({err}; target {path}: "
                               f"def {fn.name}({ast.unparse(fn.args)}))")

    def check_executor(self, call: ast.Call) -> None:
        name = _callee_name(call)
        if name == "run_in_executor" and isinstance(call.func, ast.Attribute) and len(call.args) >= 2:
            fn_expr, via = call.args[1], "run_in_executor"
        elif name == "to_thread" and call.args:
            fn_expr, via = call.args[0], "asyncio.to_thread"
        else:
            return
        what = self.async_ref(fn_expr)
        if what:
            self.finding(call, f"ASYNC-IN-EXEC @@: {what} (async def passed to {via}; "
                               "the coroutine is never awaited)")

    def async_ref(self, expr: ast.expr) -> str | None:
        if isinstance(expr, ast.Attribute):
            path = self.module_path(expr.value)
            if path is None:
                return None
            t = self.c.target(path)
            defs = t.defs.get(expr.attr, [])
            if (not t.error and defs and t.counts.get(expr.attr, 0) == len(defs)
                    and all(isinstance(d, ast.AsyncFunctionDef) for d in defs)):
                return f"{ast.unparse(expr.value)}.{expr.attr}"
            return None
        if isinstance(expr, ast.Name):
            ds = _resolve_name(expr.id, self.scope_of(expr))
            if ds is not None and len(ds.bindings[expr.id]) == 1 \
                    and isinstance(ds.bindings[expr.id][0], ast.AsyncFunctionDef):
                return expr.id
            return None
        if isinstance(expr, ast.Call):
            if _callee_name(expr) == "partial" and expr.args:
                return self.async_ref(expr.args[0])
            return None
        if isinstance(expr, ast.Lambda):
            body = expr.body
            if isinstance(body, ast.Call):
                return self.async_ref(body.func)
        return None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _read_allowlist(path: Path) -> list[tuple[str, str, str, int]]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"cannot read allowlist {path}: {exc}") from exc
    entries = []
    for n, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        cols = raw.split("\t")
        if len(cols) != 3 or not all(c.strip() for c in cols):
            raise ValueError(f"allowlist {path}:{n}: expected 'path<TAB>expr<TAB>reason' with a non-empty reason")
        entries.append((cols[0].strip(), cols[1].strip(), cols[2].strip(), n))
    return entries


_WALK_SKIP_DIRS = frozenset({".venv", "__pycache__", ".git", "node_modules"})


def _git_files(root: Path) -> list[str]:
    """Tracked plus untracked-not-ignored *.py files (a new file is checked before it is staged); a tree walk
    when ``root`` has no .git (a `git archive` copy). A .git whose git fails raises (never a walk: ignored files)."""
    if not (root / ".git").exists():
        files = []
        for dirpath, dirs, names in os.walk(root):
            dirs[:] = [d for d in dirs if d not in _WALK_SKIP_DIRS]
            files += [Path(dirpath, n).relative_to(root).as_posix() for n in names if n.endswith(".py")]
    else:
        try:
            out = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "*.py"],
                                 cwd=root, check=True, capture_output=True).stdout
        except (OSError, subprocess.CalledProcessError) as exc:
            raise ValueError(f"git ls-files failed: {exc}") from exc
        files = [f for f in out.decode("utf-8").split("\0") if f]
    return sorted({f for f in files if not f.startswith(_DEFAULT_EXCLUDED_PREFIXES)})


def _walk_files(root: Path) -> list[str]:
    found = []
    for dirpath, _dirs, names in os.walk(root):
        for name in names:
            if name.endswith(".py"):
                found.append(Path(dirpath, name).relative_to(root).as_posix())
    return sorted(found)


def _normalise_given(root: Path, given: str) -> str:
    p = Path(given)
    full = p if p.is_absolute() else root / p
    try:
        return full.resolve().relative_to(root.resolve()).as_posix()
    except ValueError as exc:
        raise ValueError(f"{given}: outside root {root}") from exc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="check_cross_module_calls.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", default=None, help="scan every *.py under DIR (no git); paths are relative to DIR")
    ap.add_argument("--allowlist", default=None, help="path<TAB>expr<TAB>reason lines for unresolved sites")
    ap.add_argument("--files-from", default=None, choices=["-"],
                    help="read the file list from stdin, one path per line")
    ap.add_argument("paths", nargs="*")
    args = ap.parse_args(argv)

    root = Path(args.root) if args.root else Path.cwd()
    if not root.is_dir():
        print(f"error: --root {root} is not a directory", file=sys.stderr)
        return 2

    allow: list[tuple[str, str, str, int]] = []
    if args.allowlist:
        try:
            allow = _read_allowlist(Path(args.allowlist))
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    explicit = bool(args.paths) or args.files_from == "-"
    try:
        if explicit:
            given = list(args.paths)
            if args.files_from == "-":
                given += [ln.strip() for ln in sys.stdin.read().splitlines() if ln.strip()]
            files = sorted({_normalise_given(root, g) for g in given if g.endswith(".py")})
            missing = [f for f in files if not (root / f).is_file()]
            if missing:
                print(f"error: no such file: {missing[0]}", file=sys.stderr)
                return 2
        elif args.root:
            files = _walk_files(root)
        else:
            files = [f for f in _git_files(root) if (root / f).is_file()]
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not files:
        print("0 files scanned")
        return 2

    checker = Checker(root)
    for rel in files:
        checker.check_file(rel)

    allowed = {(p, e) for p, e, _r, _n in allow}
    matched = set()
    findings = list(checker.findings)
    for site in checker.unresolved:
        key = (site.path, site.expr)
        if key in allowed:
            matched.add(key)
        else:
            findings.append(Finding(site.path, site.line, f"unresolved: {site.path}:{site.expr}"))
    scanned = set(files)
    for p, e, _r, n in allow:
        if (p, e) in matched:
            continue
        if explicit and p not in scanned:
            continue  # a partial scan cannot judge entries for files it did not read
        findings.append(Finding(p, 0, f"stale-allowlist: {p}:{e} (allowlist line {n} matches no unresolved site)"))

    for f in sorted(findings):
        print(f.text)
    for note in checker.notes:
        print(f"note: {note}", file=sys.stderr)
    print(f"{len(files)} files scanned, {len(findings)} finding(s)", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
