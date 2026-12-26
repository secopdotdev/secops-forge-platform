"""Static gate: every state-changing fetch in docs/app-prototype.html carries the FORGE_HDR constant.

The constant must mirror shared.request_guard.HEADER_NAME/HEADER_VALUE and sit inside the page slice
(from `let _pimSignInWarned = false;` to `let BUILD_AT_LOAD`) that the node-based UI tests execute.
"""
from __future__ import annotations

import re
from pathlib import Path

from shared import request_guard as rg

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "docs" / "app-prototype.html"
SLICE_START = "let _pimSignInWarned = false;"
SLICE_END = "let BUILD_AT_LOAD"
STATE_METHODS = {"POST", "PUT", "DELETE", "PATCH"}

_CONST_RE = re.compile(r"""const\s+FORGE_HDR\s*=\s*\{\s*(['"])([^'"]*)\1\s*:\s*(['"])([^'"]*)\3\s*\}""")
_ALIAS_RES = [
    re.compile(r"\b(?:window|self|globalThis)\s*\.\s*fetch\b"),
    re.compile(r"\bfetch\s*\.\s*(?:call|apply|bind)\b"),
    re.compile(r"[=(,:]\s*fetch\s*[;,)]"),
    re.compile(r"""\[\s*['"]fetch['"]\s*\]"""),
]
_FETCH_RE = re.compile(r"\bfetch\s*(?:\?\.\s*)?\(")
_METHOD_RE = re.compile(r"""\bmethod\b['"]?\]?\s*:\s*(\S[^,}\n]*)""")


def _real() -> str:
    return PAGE.read_text(encoding="utf-8")


def _line_start(html: str, idx: int) -> int:
    return html.rfind("\n", 0, idx) + 1


def _strip_line_comments(html: str) -> str:
    """Blank out whole-line `//` comments only; a `//` inside a string earlier on a code line hides nothing."""
    return re.sub(r"(?m)^[ \t]*//[^\n]*", "", html)


def _walk(html: str, open_idx: int) -> int:
    """Index of the `)` / `}` matching the opener at open_idx, skipping '..', \"..\" and `..` literals."""
    pairs = {"(": ")", "{": "}", "[": "]"}
    stack = [pairs[html[open_idx]]]
    i = open_idx + 1
    n = len(html)
    while i < n and stack:
        c = html[i]
        if c in "'\"`":
            q = c
            i += 1
            while i < n and html[i] != q:
                if html[i] == "\\":
                    i += 1
                i += 1
        elif c in pairs:
            stack.append(pairs[c])
        elif c in ")}]":
            if c != stack[-1]:
                return -1
            stack.pop()
            if not stack:
                return i
        i += 1
    return -1


def _split_args(args: str) -> list[str]:
    """Top-level comma split of a call's argument text, skipping literals and nested brackets."""
    out, depth, cur, i, n = [], 0, [], 0, len(args)
    while i < n:
        c = args[i]
        if c in "'\"`":
            q = c
            j = i + 1
            while j < n and args[j] != q:
                if args[j] == "\\":
                    j += 1
                j += 1
            cur.append(args[i:j + 1])
            i = j + 1
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    tail = "".join(cur)
    if tail.strip():
        out.append(tail)
    return out


def _cannot_prove_get(opts: str, has_method: bool) -> bool:
    """Default-deny: a spread other than ...FORGE_HDR, or (no method key) any top-level key other than signal."""
    inner = opts[1:-1] if opts.endswith("}") else opts[1:]
    for prop in _split_args(inner):
        prop = prop.strip()
        if prop.startswith("..."):
            return True
        key = prop.split(":", 1)[0].strip().strip("'\"")
        if not has_method and key not in ("signal", ""):
            return True
    return False


def _calls(html: str) -> list[tuple[int, str]]:
    """(index, argument text) of every real `fetch(` call; only a whole-line `//` comment skips a match."""
    found = []
    for m in _FETCH_RE.finditer(html):
        ls = _line_start(html, m.start())
        if html[ls:m.start()].lstrip().startswith("//"):
            continue
        open_idx = m.end() - 1
        close = _walk(html, open_idx)
        found.append((m.start(), html[open_idx + 1:close] if close != -1 else None))
    return found


def _api_call_opts(html: str) -> str | None:
    m = re.search(r"async function apiCall\b", html)
    if not m:
        return None
    o = re.compile(r"const\s+opts\s*=\s*\{").search(html, m.end())
    if not o:
        return None
    close = _walk(html, o.end() - 1)
    return html[o.end() - 1:close + 1] if close != -1 else None


def _route(args: str) -> str:
    m = re.search(r"""['"](/api/[^'"]*)['"]""", args)
    return m.group(1) if m else args.strip()[:40]


def _parse(html: str) -> tuple[list[str], int, int]:
    """Return (problems, parsed fetch call count, parsed POST/PUT/DELETE/PATCH object-literal fetch count)."""
    problems: list[str] = []
    # (1) the constant: exactly one, equal to the Python constants, inside the node-test slice
    consts = list(_CONST_RE.finditer(html))
    if len(consts) != 1 or len(re.findall(r"const\s+FORGE_HDR\b", html)) != 1:
        problems.append("FORGE_HDR must be defined exactly once as const FORGE_HDR = {'X-Forge-Request': '1'}")
    else:
        c = consts[0]
        if (c.group(2), c.group(4)) != (rg.HEADER_NAME, rg.HEADER_VALUE):
            problems.append("FORGE_HDR does not equal request_guard.HEADER_NAME/HEADER_VALUE")
        if SLICE_START not in html or SLICE_END not in html:
            problems.append("page slice markers missing")
        elif not html.index(SLICE_START) < c.start() < html.index(SLICE_END):
            problems.append(f"FORGE_HDR is outside the page slice ({SLICE_START} .. {SLICE_END}) the node tests execute")
    # (2) no aliasing of fetch outside // comments
    bare = _strip_line_comments(html)
    for rx in _ALIAS_RES:
        for m in rx.finditer(bare):
            problems.append(f"aliased fetch: {m.group().strip()!r}")
    # (3)-(5) every fetch call
    calls = _calls(html)
    n_calls = 0
    n_state = 0
    opts_literal = _api_call_opts(html)
    for idx, args in calls:
        n_calls += 1
        if args is None:
            problems.append(f"unbalanced fetch( call at offset {idx}")
            continue
        parts = _split_args(args)
        if len(parts) <= 1:
            continue  # no options: a GET
        opts = parts[1].strip()
        route = _route(parts[0])
        if opts == "opts" and re.fullmatch(r"SERVER_URL\s*\+\s*path", parts[0].strip()):
            if opts_literal is None or "...FORGE_HDR" not in opts_literal:
                problems.append("apiCall options literal does not contain ...FORGE_HDR")
            continue
        if not opts.startswith("{"):
            problems.append(f"fetch options for {route} is not an object literal")
            continue
        meth = _METHOD_RE.search(opts)
        if "...FORGE_HDR" not in opts and _cannot_prove_get(opts, meth is not None):
            problems.append(f"fetch options for {route} have a spread or unknown keys and no ...FORGE_HDR: cannot prove GET")
            continue
        if meth is None:
            continue  # no method key, nothing but signal: GET
        lit = re.fullmatch(r"""\s*(['"])([A-Za-z]+)\1\s*""", meth.group(1))
        if lit is None:
            problems.append(f"fetch method for {route} is not a string literal")
            continue
        if lit.group(2).upper() in STATE_METHODS:
            n_state += 1
            if "...FORGE_HDR" not in opts:
                problems.append(f"state-changing fetch to {route} lacks ...FORGE_HDR")
    # (6) other transports
    for needle in ("XMLHttpRequest", "sendBeacon"):
        if needle in html:
            problems.append(f"{needle} used: it would bypass FORGE_HDR")
    if re.search(r"<form\b[^>]*\bmethod", html, re.I):
        problems.append("<form method=...> used: it would bypass FORGE_HDR")
    return problems, n_calls, n_state


def ui_problems(html: str) -> list[str]:
    return _parse(html)[0]


def _remove_line(text: str, needle: str) -> str:
    out = [ln for ln in text.splitlines(keepends=True) if needle not in ln]
    return "".join(out)


def test_real_ui_is_compliant():
    html = _real()
    problems, n_calls, n_state = _parse(html)
    assert problems == []
    assert n_calls >= 10
    assert n_state >= 6
    assert html.count("FORGE_HDR") >= 8


def test_empty_html_fails():
    assert ui_problems("") != []


def test_header_removed_from_headless_hunt_site_fails():
    real = _real()
    mutated = _remove_line(real, "headers: {...FORGE_HDR},")
    assert mutated != real
    assert any("/api/hunt/headless/" in p for p in ui_problems(mutated))


def test_header_removed_from_apicall_fails():
    real = _real()
    mutated = real.replace("'Content-Type': 'application/json', ...FORGE_HDR", "'Content-Type': 'application/json'")
    assert mutated != real
    assert any("apiCall" in p for p in ui_problems(mutated))


def test_wrong_constant_value_fails():
    real = _real()
    mutated = real.replace("'X-Forge-Request': '1'", "'X-Forge-Request': '2'")
    assert mutated != real
    assert ui_problems(mutated) != []


def test_constant_outside_the_node_slice_fails():
    real = _real()
    line = "const FORGE_HDR = {'X-Forge-Request': '1'};\n"
    assert line in real
    moved = real.replace(line, "")
    anchor = re.search(r"^const SERVER_URL = .*\n", moved, re.M)
    moved = moved[:anchor.end()] + line + moved[anchor.end():]
    assert moved != real
    assert any("outside the page slice" in p for p in ui_problems(moved))


def test_aliased_fetch_fails():
    mutated = _real() + "\nconst f = fetch;\n"
    assert ui_problems(mutated) != []


def test_new_unheadered_post_fails():
    mutated = _real() + "\nfetch('/api/x', {method:'POST'});\n"
    assert any("/api/x" in p for p in ui_problems(mutated))


def test_compliant_additions_do_not_fail():
    extra = (
        "\nfetch('/api/x', {method:'POST', headers:{...FORGE_HDR}});\n"
        "fetch('/api/y');\n"
        "fetch(SERVER_URL + '/api/z', {signal: AbortSignal.timeout(1)});\n"
    )
    assert ui_problems(_real() + extra) == []


def test_get_fetches_need_no_header():
    html = _real()
    for route in ("'/api/health'", "fetch(url, {signal"):
        assert route in html
    assert ui_problems(html) == []


def _flagged(snippet: str) -> bool:
    return ui_problems(_real() + "\n" + snippet + "\n") != []


def test_quoted_method_key_post_without_header_fails():
    assert _flagged("fetch('/api/x', {'method':'POST'});")
    assert _flagged('fetch("/api/x", {"method":"POST"});')


def test_computed_method_key_fails():
    assert _flagged("fetch('/api/x', {['method']:'POST'});")


def test_spread_only_options_fail():
    assert _flagged("fetch('/api/x', {...base});")


def test_unknown_key_without_method_fails_but_forge_hdr_spread_passes():
    assert _flagged("fetch('/api/x', {body: 'b'});")
    assert not _flagged("fetch('/api/x', {body: 'b', headers: {...FORGE_HDR}});")


def test_optional_call_fetch_fails():
    assert _flagged("fetch?.('/api/x', {method:'POST'});")


def test_url_earlier_on_line_does_not_hide_fetch():
    assert _flagged("const u='http://a'; fetch('/api/x',{method:'POST'});")


def test_slashes_in_string_do_not_hide_alias():
    assert _flagged("const s='a // b'; const f = fetch;")


def test_whole_line_comment_is_still_ignored():
    assert not _flagged("// fetch('/api/x', {method:'POST'}); const f = fetch;")


def test_real_ui_still_parses_eleven_calls():
    problems, n_calls, n_state = _parse(_real())
    assert problems == []
    assert n_calls == 11  # P3 resultXlsx added the 11th (carries FORGE_HDR)
