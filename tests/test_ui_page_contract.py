"""Characterization pins for the structure of docs/app-prototype.html (UI plan U1).

Pass on the current page; they fail when a view, id, stylesheet, script source or
external host changes without this file being updated on purpose.
"""
import re
from pathlib import Path

PAGE = Path(__file__).resolve().parent.parent / "docs" / "app-prototype.html"

VIEWS = {"dashboard", "bootstrap", "vault", "tools", "hunt", "query", "actions", "pim"}
INLINE_STYLE_BUDGET = 184  # measured count of `style="` today; may only shrink

# Ids created at run time (never in the static markup), each with its reason.
DYNAMIC_IDS = {
    "reset-modal": "overlay div built and removed by the reset-credentials dialog",
    "ro-modal": "overlay div built by the read-only unlock dialog",
    "ro-reload-modal": "overlay div built by the read-only reload prompt",
    "rw-modal": "overlay div built by the read-write unlock dialog",
    "update-banner": "banner div built when the server build id changes",
}

MONACO_LOADER = "https://cdn.jsdelivr.net/npm/monaco-editor@0.52.2/min/vs/loader.js"
ALLOWED_SCRIPT_SRC = {MONACO_LOADER, "./pim-config.js"}
ALLOWED_HOSTS = {"fonts.googleapis.com", "cdn.jsdelivr.net"}


def _page() -> str:
    return PAGE.read_text(encoding="utf-8")


def test_nav_items_and_views_match():
    t = _page()
    nav = set(re.findall(r'data-view="([a-z]+)"', t))  # letters only: skips the JS template form
    views = set(re.findall(r'\bid="view-([a-z]+)"', t))
    assert nav == views == VIEWS, f"nav={sorted(nav)} views={sorted(views)}"


def test_getelementbyid_literals_exist_in_markup():
    t = _page()
    lits = set(re.findall(r"getElementById\('([^'+]+)'\)", t))
    ids = set(re.findall(r'\bid="([^"]+)"', t))
    assert lits, "no getElementById literals found: the pattern no longer matches the page"
    missing = lits - ids - set(DYNAMIC_IDS)
    assert not missing, f"getElementById ids absent from markup: {sorted(missing)}"
    stale = set(DYNAMIC_IDS) & ids
    assert not stale, f"DYNAMIC_IDS entries now in static markup, drop them: {sorted(stale)}"


def test_inline_style_budget_never_grows():
    n = _page().count('style="')
    assert n <= INLINE_STYLE_BUDGET, f"inline style attributes: {n} > {INLINE_STYLE_BUDGET}"


def test_slice_markers_in_order_and_forge_hdr_inside():
    t = _page()
    a = t.index("let _pimSignInWarned = false;")
    b = t.index("const FORGE_HDR")
    c = t.index("let BUILD_AT_LOAD")
    assert a < b < c, f"marker order broken: {a} {b} {c}"


def test_one_stylesheet_and_no_new_external_script_or_host():
    t = _page()
    assert len(re.findall(r"<style[\s>]", t)) == 1, "page must keep exactly one <style> block"
    srcs = set(re.findall(r'<script[^>]*\ssrc="([^"]+)"', t))
    assert srcs <= ALLOWED_SCRIPT_SRC, f"new script src: {sorted(srcs - ALLOWED_SCRIPT_SRC)}"
    urls = re.findall(r'<(?:script|link)\b[^>]*\s(?:src|href)="(https?://[^"/]+)', t)
    urls += re.findall(r"url\(\s*['\"]?(https?://[^)'\"/]+)", t)
    hosts = {u.split("://", 1)[1] for u in urls}
    assert hosts, "no external hosts found: the pattern no longer matches the page"
    assert hosts <= ALLOWED_HOSTS, f"new external host: {sorted(hosts - ALLOWED_HOSTS)}"
