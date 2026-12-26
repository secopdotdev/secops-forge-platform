"""UI batch B (2026-10-28): accessibility, layout, navigation and operator-decided behaviour in docs/app-prototype.html.

Slices the REAL page functions and runs them under node (same pattern as tests/test_ui_batch_a.py).
Items: confirm dialog (Escape/backdrop/focus/Tab trap/swallowed shortcuts), identity menu, PIM sort headers and tab stops,
sidebar buttons, narrow layout, Launch Jupyter popup, hash routes, KQL schema, footer, justification 10..500, manual deactivate confirm.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SRC = (Path(__file__).resolve().parents[1] / "docs" / "app-prototype.html").read_text(encoding="utf-8")
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node not installed")


def _fn(name: str) -> str:
    m = re.search(r"^(?:async )?function %s\(" % re.escape(name), SRC, re.M)
    assert m, f"function {name} not found"
    nl = SRC.index("\n", m.start())
    first = SRC[m.start():nl]
    if first.count("{") == first.count("}") and first.count("{") > 0 and re.search(r"\}\s*(//.*)?$", first):
        return first                                   # one-line function
    return SRC[m.start():SRC.index("\n}\n", m.start()) + 3]


def _decl(name: str) -> str:
    m = re.search(r"^(?:let|const) %s\b[^\n]*" % re.escape(name), SRC, re.M)
    assert m, f"declaration {name} not found"
    return m.group(0)


def _keydown_handler() -> str:
    a = SRC.index("document.addEventListener('keydown',function(e){\n  // A confirm dialog is modal")
    return SRC[a:SRC.index("\n});\n", a) + 5]


DOM = r"""
const logs = [], timeouts = [], ivs = {}, cleared = new Set(); let ivId = 0;
global.setTimeout = (f, ms) => { timeouts.push({f, ms}); return timeouts.length; };
global.clearTimeout = () => {};
global.setInterval = (f) => { ivs[++ivId] = f; return ivId; };
global.clearInterval = (id) => { delete ivs[id]; cleared.add(id); };
const flush = () => { while (timeouts.length) timeouts.shift().f(); };
const tickIv = () => Object.values(ivs).forEach(f => f());
const addLog = (lvl, msg) => { logs.push(lvl + ':' + msg); };
const esc = (s) => String(s);
const els = {};
class El {
  constructor(id) { this.id = id; this.tagName = 'BUTTON'; this.cls = new Set(); this.attrs = {}; this.disabled = false; this.textContent = ''; this.value = ''; this.style = {};
    const self = this; this.classList = {add: c => self.cls.add(c), remove: c => self.cls.delete(c), contains: c => self.cls.has(c),
      toggle: c => { if (self.cls.has(c)) { self.cls.delete(c); return false; } self.cls.add(c); return true; }}; }
  setAttribute(k, v) { this.attrs[k] = String(v); } getAttribute(k) { return this.attrs[k]; } removeAttribute(k) { delete this.attrs[k]; }
  focus() { document.activeElement = this; } click() { if (this.onclick) this.onclick({target: this}); }
}
const mkEl = (id) => (els[id] = new El(id));
const bodyEl = new El('body'); bodyEl.tagName = 'BODY';
const document = {activeElement: bodyEl, body: bodyEl, listeners: {}, getElementById: (id) => els[id] || null,
  addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }, querySelectorAll: () => [], querySelector: () => null};
bodyEl.contains = () => true;
const press = (key, o) => { let prevented = false;
  const e = Object.assign({key, ctrlKey: false, metaKey: false, altKey: false, shiftKey: false, repeat: false, preventDefault() { prevented = true; }}, o || {});
  (document.listeners.keydown || []).forEach(f => f(e)); return prevented; };
"""

CONFIRM_DOM = r"""
mkEl('confirm-overlay'); mkEl('cp-overlay'); mkEl('ks-overlay');
const box = mkEl('confirm-box');
Object.defineProperty(box, 'innerHTML', {set(h) { this._h = h; const c = mkEl('confirm-cancel'), ok = mkEl('confirm-ok'); c.onclick = () => confirmCancel(); ok.onclick = () => confirmExecute();
  if (h.indexOf('confirm-type-inp') >= 0) mkEl('confirm-type-inp'); }, get() { return this._h; }});
box.querySelectorAll = () => [els['confirm-cancel'], els['confirm-ok']];
const calls = [];
let gSeq = false, gTimer = null, cpSel = 0, cpFilt = [];
const nav = (v) => calls.push('nav:' + v), runBS = () => calls.push('runBS');
const testAllTools = () => calls.push('testAll'), openPalette = () => calls.push('palette'), closePalette = () => {}, renderPalette = () => {}, execCPAction = () => {};
const openShortcuts = () => calls.push('help'), closeShortcuts = () => {};
"""
CONFIRM_FNS = ("confirmIsOpen", "_confirmRestoreFocus", "showConfirm", "confirmTrapTab", "validateConfirmType", "confirmCancel", "confirmExecute", "_clearAutoConfirm", "showAutoConfirm",
                "_idTrigger", "toggleIdMenu", "idMenuOpen", "closeIdMenu")
KEY_STUBS = "const pimQuickActivate = (n) => calls.push('quick:' + n), activateAllPIM_api = () => calls.push('activateAll');\n"
CONFIRM_STATE = "let _confirmFn=null,_confirmOpener=null; let _autoConfirmTimer=null,_autoConfirmSecs=0;"


def build(fns, body, pre="", decls=(), handler=False):
    code = "\n".join(_decl(d) for d in decls) + "\n" + "\n".join(_fn(n) for n in fns)
    return (DOM + pre + "\n" + code + ("\n" + _keydown_handler() if handler else "")
            + "\n(async () => {\n" + body + "\n})().catch(e => { console.log('ERR ' + e.stack); process.exit(3); });")


def run(fns, body, pre="", decls=(), handler=False):
    r = subprocess.run([NODE, "-e", build(fns, body, pre, decls, handler)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stdout + r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def confirm_run(body, extra_fns=(), pre="", stubs=True):
    return run(CONFIRM_FNS + tuple(extra_fns), body, pre=CONFIRM_DOM + CONFIRM_STATE + "\n" + (KEY_STUBS if stubs else "") + pre, handler=True)


# ------------------------------------------------------------------ 1. confirm dialog
def test_escape_cancels_the_dialog_and_stops_the_auto_submit_timer():
    out = confirm_run(r"""
let submitted = 0; const opener = mkEl('opener'); opener.focus();
showAutoConfirm({title: 'T', onConfirm: () => { submitted++; }, autoMs: 3000, confirmLabel: 'GO'});
const wasOpen = confirmIsOpen(), timerId = _autoConfirmTimer;
const prevented = press('Escape');
const timerNull = _autoConfirmTimer === null, wasCleared = cleared.has(timerId);       // read right after Escape, before any late tick could clear it
for (let i = 0; i < 6; i++) tickIv();
console.log(JSON.stringify({wasOpen, open: confirmIsOpen(), submitted, timerNull, cleared: wasCleared, prevented, focus: document.activeElement.id}));
""")
    assert out == {"wasOpen": True, "open": False, "submitted": 0, "timerNull": True, "cleared": True, "prevented": True, "focus": "opener"}


def test_cancel_button_gets_focus_on_open_and_the_opener_gets_it_back_on_close():
    out = confirm_run(r"""
const opener = mkEl('opener'); opener.focus();
showConfirm({title: 'T', onConfirm: () => {}});
const onOpen = document.activeElement.id; confirmCancel();
const afterCancel = document.activeElement.id;
opener.focus(); showConfirm({title: 'T', onConfirm: () => {}}); confirmExecute();
console.log(JSON.stringify({onOpen, afterCancel, afterExecute: document.activeElement.id}));
""")
    assert out["onOpen"] == "confirm-cancel" and out["afterCancel"] == "opener"
    assert out["afterExecute"] != "opener"          # M2: Confirm never refocuses the (enabled) Activate button


def test_a_repeated_confirm_does_not_run_twice_or_return_focus_to_the_opener():
    out = confirm_run(r"""
let ran = 0; const opener = mkEl('opener'); opener.focus();
showConfirm({title: 'T', onConfirm: () => { ran++; }});
confirmExecute(); const f1 = document.activeElement.id;
els['confirm-ok'].click(); confirmExecute();                       // key-repeat Enter: the dialog is already closed
console.log(JSON.stringify({ran, f1, f2: document.activeElement.id, open: confirmIsOpen()}));
""")
    assert out["ran"] == 1 and out["f1"] != "opener" and out["f2"] != "opener" and out["open"] is False


def test_tab_is_trapped_inside_the_dialog_in_both_directions():
    out = confirm_run(r"""
showConfirm({title: 'T', onConfirm: () => {}});
const seq = []; const p1 = press('Tab'); seq.push(document.activeElement.id);        // cancel -> confirm
const p2 = press('Tab'); seq.push(document.activeElement.id);                        // confirm -> wraps to cancel
const p3 = press('Tab', {shiftKey: true}); seq.push(document.activeElement.id);      // cancel -> wraps back to confirm
bodyEl.focus(); press('Tab'); seq.push(document.activeElement.id);                   // focus outside -> pulled in
console.log(JSON.stringify({seq, prevented: [p1, p2, p3]}));
""")
    assert out["seq"] == ["confirm-ok", "confirm-cancel", "confirm-ok", "confirm-cancel"]
    assert all(out["prevented"])


def test_while_the_dialog_is_open_other_shortcuts_are_swallowed_and_after_close_they_work_as_before():
    out = confirm_run(r"""
showConfirm({title: 'T', onConfirm: () => {}});
press('1', {ctrlKey: true}); press('4', {ctrlKey: true}); press('a'); press('r'); press('t'); press('k', {ctrlKey: true}); press('j'); press('3');
const swallowed = calls.slice(); const timers = timeouts.length; const stillOpen = confirmIsOpen();
confirmCancel();
press('1', {ctrlKey: true}); press('a'); flush();                       // D3: both unchanged once the dialog is closed
console.log(JSON.stringify({swallowed, timers, stillOpen, after: calls.slice()}));
""")
    assert out["swallowed"] == [] and out["timers"] == 0 and out["stillOpen"] is True
    assert out["after"] == ["nav:pim", "quick:1", "nav:pim", "activateAll"]


def test_backdrop_click_cancels_and_a_click_inside_the_box_does_not():
    attr = re.search(r'<div class="confirm-overlay" id="confirm-overlay" onclick="([^"]+)"', SRC)
    assert attr, "confirm overlay lost its onclick"
    out = confirm_run(r"""
const handler = new Function('event', 'confirmCancel', %s);
const overlay = els['confirm-overlay'];
showConfirm({title: 'T', onConfirm: () => {}});
handler.call(overlay, {target: box}, confirmCancel);          // click inside the dialog box
const afterInside = confirmIsOpen();
handler.call(overlay, {target: overlay}, confirmCancel);      // click on the backdrop itself
console.log(JSON.stringify({afterInside, afterBackdrop: confirmIsOpen()}));
""" % json.dumps(attr.group(1)))
    assert out == {"afterInside": True, "afterBackdrop": False}


def test_the_dialog_is_a_labelled_modal_dialog():
    assert re.search(r'id="confirm-box" role="dialog" aria-modal="true" aria-labelledby="confirm-ttl"', SRC)
    assert 'id="confirm-ttl"' in _fn("showConfirm") and 'id="confirm-cancel"' in _fn("showConfirm")


# ------------------------------------------------------------------ 2. identity menu
def test_escape_closes_the_identity_menu_returns_focus_and_keeps_aria_expanded_in_sync():
    out = confirm_run(r"""
const trigger = mkEl('trig'); const menu = mkEl('id-menu'); menu.previousElementSibling = trigger; menu.querySelector = () => null;
toggleIdMenu({stopPropagation() {}, detail: 1});
const opened = {open: idMenuOpen(), exp: trigger.getAttribute('aria-expanded')};
bodyEl.focus(); const prevented = press('Escape');
console.log(JSON.stringify({opened, open: idMenuOpen(), exp: trigger.getAttribute('aria-expanded'), focus: document.activeElement.id, prevented}));
""")
    assert out == {"opened": {"open": True, "exp": "true"}, "open": False, "exp": "false", "focus": "trig", "prevented": True}


def test_clicking_elsewhere_closes_the_menu_without_stealing_focus_and_both_triggers_declare_the_popup():
    out = confirm_run(r"""
const trigger = mkEl('trig'); const menu = mkEl('id-menu'); menu.previousElementSibling = trigger; menu.querySelector = () => null;
toggleIdMenu({stopPropagation() {}, detail: 1}); mkEl('other').focus(); closeIdMenu();
console.log(JSON.stringify({open: idMenuOpen(), exp: trigger.getAttribute('aria-expanded'), focus: document.activeElement.id}));
""")
    assert out == {"open": False, "exp": "false", "focus": "other"}
    assert _fn("renderIdentity").count('aria-haspopup="menu" aria-expanded="false"') == 2
    assert "document.addEventListener('click', function(){ closeIdMenu(); })" in SRC       # no event object leaks in as "return focus"


# ------------------------------------------------------------------ 3. PIM rows: sort headers and tab stops
ROW_PRE = r"""
let pimActiveMap = {}, pimSel = new Set(), _pimBusy = false, pimDurChoice = () => null;
const pimActKey = (r) => r.match_key + '|' + (r.tenant_id || ''), selKey = (r) => r.id + '|' + (r.tenant_id || '');
const fmtH = String, fmtDur = String, PIM_PLANE_LABEL = {entra: 'Role', arm: 'Resource'};
const stops = (html) => (html.match(/<(?:button|input|select|textarea|a)\b[^>]*>/g) || []).filter(t => !/\bdisabled\b/.test(t) && !/tabindex="-1"/.test(t)).length;
"""


def test_a_role_row_costs_at_most_four_tab_stops_and_25_rows_at_most_100():
    out = run(("roleRowHtml",), r"""
const mk = (i, max) => ({id: 'r' + i, match_key: 'm' + i, plane: i % 2 ? 'arm' : 'entra', display_name: 'Role ' + i, max_duration_hours: max, tenant_id: 't1', ir: false, excluded: false});
const perRow = [24, 8, 4, 1, null, 0.5].map((m, i) => stops(roleRowHtml(mk(i, m), i)));
let all = ''; for (let i = 0; i < 25; i++) all += roleRowHtml(mk(i, 24), i);
const html = roleRowHtml(mk(1, 24), 1);
const group = /<div class="dur-grp"[^>]*>(.*?)<\/div>/.exec(html)[1];
console.log(JSON.stringify({perRow, total: stops(all), zeros: (group.match(/tabindex="0"/g) || []).length, radios: (group.match(/role="radio"/g) || []).length,
  grp: /class="dur-grp" role="radiogroup" aria-label="Duration for Role 1"/.test(html), pressed: (html.match(/aria-pressed="false"/g) || []).length}));
""", pre=ROW_PRE)
    assert max(out["perRow"]) <= 5 and out["perRow"][0] == 4, out
    assert out["total"] <= 100, out                                   # was ~200 with 8 stops per row
    assert out["zeros"] == 1 and out["radios"] == 5 and out["grp"] and out["pressed"] == 2, out


def test_the_radio_group_stop_follows_the_chosen_duration_and_excluded_rows_have_no_duration_stop():
    out = run(("roleRowHtml",), r"""
pimDurChoice = () => 2;
const r = {id: 'r', match_key: 'm', plane: 'entra', display_name: 'R', max_duration_hours: 24, tenant_id: 't1', ir: false, excluded: false};
const html = roleRowHtml(r, 0);
const stop = /id="(dur-0-\d)"[^>]*tabindex="0"/.exec(html);
const ex = roleRowHtml(Object.assign({}, r, {excluded: true}), 0);
console.log(JSON.stringify({stop: stop && stop[1], checked: /id="dur-0-1"[^>]*aria-checked="true"/.test(html), exStops: stops(ex)}));
""", pre=ROW_PRE)
    assert out == {"stop": "dur-0-1", "checked": True, "exStops": 1}        # 2h is the second preset; only EXCL (the un-exclude control) stays


def test_arrow_keys_move_the_choice_and_focus_inside_the_duration_group():
    out = run(("pimDurKey",), r"""
const btns = [0, 1, 2].map(n => { const b = mkEl('dur-0-' + n); b.clicks = 0; b.onclick = () => { b.clicks++; }; return b; });
const group = {querySelectorAll: () => btns};
const key = (k) => { let prevented = false; pimDurKey({key: k, currentTarget: group, preventDefault() { prevented = true; }}); return prevented; };
btns[0].focus(); const seq = [];
key('ArrowRight'); seq.push(document.activeElement.id); key('ArrowRight'); seq.push(document.activeElement.id); key('ArrowRight'); seq.push(document.activeElement.id);
key('ArrowLeft'); seq.push(document.activeElement.id); const other = key('Home');
console.log(JSON.stringify({seq, clicks: btns.map(b => b.clicks), other}));
""")
    assert out["seq"] == ["dur-0-1", "dur-0-2", "dur-0-0", "dur-0-2"] and out["clicks"] == [1, 1, 2] and out["other"] is False


def test_sort_headers_are_buttons_whose_name_carries_the_sort_state_and_no_invalid_table_roles_remain():
    body = _fn("renderPimRoles")
    assert '<button type="button" class="pim-sort-btn" id="pim-sort-type" aria-label="' in body and 'id="pim-sort-name" aria-label="' in body
    assert "'Sort by '+name" in body and "sorted '+(pimSortState.asc?'ascending':'descending')" in body
    for bad in ('role="row"', 'role="columnheader"', "aria-sort"):
        assert bad not in body, bad                                       # the list is not a table: no row/columnheader/aria-sort without a table parent
    assert not re.search(r"<span[^>]*onclick=\"pimSortRoles", body)
    assert "wrap._focusWant" in body


def _focus_run(body):
    from tests.test_pim_panel_notes_ui import run as notes_run
    return notes_run(r"""
const roles = [0, 1, 2].map(i => Object.assign({}, role, {match_key: 'e' + i, id: 'e' + i, display_name: 'Role ' + i}));
pimEligible = roles; pimAuth = {authenticated: true, username: 'u'}; pimLoadState = 'loaded';
const bodyEl = {id: ''}; document.body = bodyEl; document.activeElement = bodyEl;
const ctl = {}, focusCalls = []; let modalOpen = false; global.confirmIsOpen = () => modalOpen;
const base = document.getElementById; document.getElementById = (id) => ctl[id] || base(id);
wrap.contains = (e) => !!e.inWrap;
const mkc = (id, o) => (ctl[id] = Object.assign({id, inWrap: true, disabled: false, focus(opt) { focusCalls.push([id, opt]); document.activeElement = this; }}, o || {}));
""" + body)


def test_repaint_restores_focus_to_the_same_control_without_scrolling():
    out = _focus_run(r"""
const c = mkc('dur-0-1'); document.activeElement = c; renderPimRoles();
console.log(JSON.stringify({calls: focusCalls, active: document.activeElement.id}));
""")
    assert out == {"calls": [["dur-0-1", {"preventScroll": True}]], "active": "dur-0-1"}


def test_focus_does_not_jump_to_another_role_after_the_list_changes():
    out = _focus_run(r"""
const c = mkc('rcb-1'); document.activeElement = c; delete ctl['rcb-1']; renderPimRoles();   // the control vanished in this paint
document.activeElement = bodyEl; mkc('rcb-1'); renderPimRoles(); renderPimRoles();           // the list grows later: a different role's box now has that id
console.log(JSON.stringify({calls: focusCalls.length}));
""")
    assert out == {"calls": 0}


def test_a_busy_disabled_control_gets_focus_back_once_after_the_write_and_never_again():
    out = _focus_run(r"""
const c = mkc('dur-0-0'); document.activeElement = c; _pimBusy = true; c.disabled = true; renderPimRoles();
const duringBusy = focusCalls.length; document.activeElement = bodyEl;
_pimBusy = false; c.disabled = false; renderPimRoles(); const afterWrite = focusCalls.length;
document.activeElement = bodyEl; renderPimRoles(); renderPimRoles();                           // operator clicked blank page: nothing pulls focus back
console.log(JSON.stringify({duringBusy, afterWrite, later: focusCalls.length}));
""")
    assert out == {"duringBusy": 0, "afterWrite": 1, "later": 1}


def test_a_repaint_never_moves_focus_behind_an_open_confirm_dialog():
    out = _focus_run(r"""
const c = mkc('rcb-0'); document.activeElement = c; modalOpen = true; renderPimRoles();   // dialog opened, focus then sat on body inside it
document.activeElement = bodyEl; renderPimRoles(); modalOpen = false; renderPimRoles();
console.log(JSON.stringify({calls: focusCalls.length}));
""")
    assert out == {"calls": 0}


# ------------------------------------------------------------------ 4. sidebar
def test_sidebar_items_are_buttons_in_a_labelled_nav_with_aria_current_and_a_focus_ring():
    nav = SRC[SRC.index('<nav class="sidebar"'):SRC.index("</nav>")]
    assert 'aria-label="Views"' in nav and "<div" not in nav.replace('<div class="nav-sep">', "")
    items = re.findall(r'<button type="button" class="nav(?: active)?" data-view="([a-z]+)" onclick="nav\(\'\1\'\)" onkeydown="navKey\(event\)"', nav)
    assert sorted(items) == sorted(["dashboard", "bootstrap", "vault", "tools", "hunt", "query", "actions", "pim"])
    assert nav.count('aria-current="page"') == 1 and '<button type="button" class="nav active" data-view="dashboard"' in nav
    assert nav.count("<svg aria-hidden=\"true\"") == 8
    assert ".nav:focus-visible" in SRC and ".nav:focus-visible .nav-tip" in SRC


NAV_PRE = r"""
const location = {hash: ''}, pushes = [];
const history = {pushState(st, t, url) { pushes.push(url); location.hash = url; }};
const views = {}; ['dashboard', 'bootstrap', 'vault', 'tools', 'hunt', 'query', 'actions', 'pim'].forEach(v => { const e = mkEl('view-' + v); e.cls.add(v === 'dashboard' ? 'active' : 'x'); e.cls.delete('x'); views[v] = e; });
const navs = Object.keys(views).map(v => { const e = new El('nav-' + v); e.dataset = {view: v}; if (v === 'dashboard') { e.cls.add('active'); e.setAttribute('aria-current', 'page'); } return e; });
document.querySelectorAll = (sel) => sel === '.view' ? Object.values(views) : sel === '.nav' ? navs : sel === '.sidebar .nav' ? navs : [];
document.querySelector = (sel) => { const m = /data-view="([a-z]+)"/.exec(sel); return m ? navs.find(n => n.dataset.view === m[1]) : null; };
const side = []; const refreshNotebooks = () => side.push('hunt'), pimInit = () => side.push('pim'), loadActions = () => side.push('actions'), initMonaco = () => {};
const loadArmStatus = () => {}, loadArmTemplate = () => {}, refreshVaultTierCards = () => {};
const activeView = () => Object.keys(views).filter(v => views[v].cls.has('active'));
"""
NAV_FNS = ("_clearJupLink", "_routeId", "_pushRoute", "_onRoute", "navKey", "nav")
NAV_DECLS = ("VIEW_IDS", "_curView")


def test_nav_marks_one_view_and_one_aria_current():
    out = run(NAV_FNS, r"""
nav('pim');
console.log(JSON.stringify({active: activeView(), cur: navs.filter(n => n.getAttribute('aria-current')).map(n => n.dataset.view), cls: navs.filter(n => n.cls.has('active')).map(n => n.dataset.view)}));
""", pre=NAV_PRE, decls=NAV_DECLS)
    assert out == {"active": ["pim"], "cur": ["pim"], "cls": ["pim"]}


def test_arrow_keys_move_focus_between_sidebar_items_and_wrap():
    out = run(NAV_FNS, r"""
navs[0].focus(); const seq = [];
const k = (key, cur) => { let p = false; navKey({key, currentTarget: cur, preventDefault() { p = true; }}); seq.push(document.activeElement.dataset.view); return p; };
k('ArrowDown', navs[0]); k('ArrowDown', navs[1]); k('ArrowUp', navs[0]); k('End', navs[0]); k('ArrowDown', navs[7]); const other = k('x', navs[0]); seq.pop();
console.log(JSON.stringify({seq, other}));
""", pre=NAV_PRE, decls=NAV_DECLS)
    assert out["seq"] == ["bootstrap", "vault", "pim", "pim", "dashboard"] and out["other"] is False, out


# ------------------------------------------------------------------ 5. narrow layout
def test_one_media_block_at_900px_covers_the_header_rows_and_tables():
    assert SRC.count("@media") == 1
    m = re.search(r"@media \(max-width: 900px\)\{(.*?)\n\}\n</style>", SRC, re.S)
    assert m, "the single @media (max-width: 900px) block is missing"
    blk = m.group(1)
    for sel in (".hdr{flex-wrap:wrap", ".hdr-inds{flex-wrap:wrap", ".role{flex-wrap:wrap", ".pim-list-hdr{flex-wrap:wrap", ".act-tablewrap,.qresults{max-width:100%;overflow-x:auto}",
                ".log{grid-row:3;grid-column:2", ".app{grid-template-columns:var(--sidebar-w) minmax(0,1fr)", "main.main{grid-column:2;min-width:0", ".sh{flex-wrap:wrap}"):
        assert sel in blk, sel
    assert "height:auto" in blk                                        # the header may grow past the fixed 48px


# ------------------------------------------------------------------ 6. Launch Jupyter popup
JUP_FNS = ("_clearJupLink", "_isHttpUrl", "_jupyterOrigin", "launchJupyterServer")
JUP_PRE = r"""
const jl = mkEl("jup-link");

let serverOnline = true, opened = [], blocked = false, apiRes = {url: 'http://127.0.0.1:8888/lab?token=x'}, apiErr = null, closed = 0;
const win = () => ({opener: 'self', location: '', close() { closed++; }});
global.window = {open: (u, t) => { opened.push([u, t, apiCallsAtOpen]); return blocked ? null : (global.lastWin = win()); }};
let apiCallsAtOpen = 0, apiCalls = 0;
const apiCall = async () => { apiCalls++; await null; if (apiErr) throw apiErr; return apiRes; };
"""


def test_the_tab_opens_synchronously_in_the_click_and_is_navigated_after_the_launch():
    out = run(JUP_FNS, r"""
const p = launchJupyterServer();
const beforeAwait = {opened: opened.length, calls: apiCalls, args: opened[0] && opened[0].slice(0, 2), loc: global.lastWin && global.lastWin.location};
await p;
console.log(JSON.stringify({beforeAwait, opener: global.lastWin.opener, loc: global.lastWin.location, closed, logs}));
""", pre=JUP_PRE)
    assert out["beforeAwait"] == {"opened": 1, "calls": 1, "args": ["", "_blank"], "loc": ""}      # opened before the launch request resolved
    assert out["opener"] is None and out["loc"] == "http://127.0.0.1:8888/lab?token=x" and out["closed"] == 0
    assert out["logs"] == ["info:[Hunt] Jupyter Lab: starting...", "ok:[Hunt] Jupyter Lab opening"]


def test_a_blocked_popup_logs_one_standard_line_naming_the_url():
    out = run(JUP_FNS, "blocked = true; await launchJupyterServer(); console.log(JSON.stringify({logs, opened: opened.length}));", pre=JUP_PRE)
    warn = [x for x in out["logs"] if x.startswith("warn:")]
    assert warn == ["warn:[Hunt] Jupyter opened but the browser blocked the tab: popups blocked. Fix: open the Jupyter link from the Hunt view (server http://127.0.0.1:8888)"]
    assert not any(x.startswith("ok:") for x in out["logs"]) and out["opened"] == 1


def test_the_access_token_never_reaches_any_log_line_on_any_path():
    url = "http://127.0.0.1:8888/lab?token=abc123#frag"
    seen = []
    for setup in ("blocked = true;", "", "apiErr = new Error('failed to start'); ", "apiRes = {url: 'javascript:alert(1)?token=abc123'};", "blocked = true; apiRes = {url: 'notaurl?token=abc123'};"):
        out = run(JUP_FNS, "apiRes = apiRes.url && !apiRes.url.startsWith('http://127') ? apiRes : {url: %s}; %s await launchJupyterServer(); console.log(JSON.stringify({logs, href: els['jup-link'].href || ''}));" % (json.dumps(url), setup), pre=JUP_PRE)
        seen.append(out)
        assert not any("abc123" in x or "token=" in x for x in out["logs"]), (setup, out)
    blocked = seen[0]
    assert blocked["href"] == url


def test_the_token_link_is_visible_only_after_a_blocked_popup_and_cleared_everywhere_else():
    out = run(JUP_FNS, r"""
const snap = () => ({hidden: jl.hidden === true, href: jl.attrs.href === undefined && !jl.href ? '' : (jl.href || jl.attrs.href)});
jl.removeAttribute = function (k) { delete this.attrs[k]; if (k === 'href') this.href = undefined; };
jl.hidden = true; blocked = true; await launchJupyterServer(); const blockedState = snap();
blocked = false; await launchJupyterServer(); const afterOk = snap();
blocked = true; await launchJupyterServer(); const again = snap();
blocked = true; apiErr = null; await launchJupyterServer(); serverOnline = false; await launchJupyterServer(); const afterOffline = snap(); serverOnline = true;   // a stale link must not survive a launch that never starts
blocked = false; apiErr = new Error('boom'); await launchJupyterServer(); const afterFail = snap();
console.log(JSON.stringify({blockedState, afterOk, again, afterFail, afterOffline}));
""", pre=JUP_PRE)
    assert out["blockedState"] == {"hidden": False, "href": "http://127.0.0.1:8888/lab?token=x"}
    assert out["again"]["hidden"] is False
    for k in ("afterOk", "afterFail", "afterOffline"):
        assert out[k] == {"hidden": True, "href": ""}, (k, out[k])


def test_leaving_the_hunt_view_clears_the_token_link():
    out = run(NAV_FNS, r"""
const jl = mkEl('jup-link'); jl.hidden = false; jl.href = 'http://127.0.0.1:8888/lab?token=x';
jl.removeAttribute = function (k) { if (k === 'href') this.href = undefined; };
nav('hunt'); const onHunt = {hidden: jl.hidden, href: jl.href};
nav('vault'); console.log(JSON.stringify({onHunt, left: {hidden: jl.hidden, href: jl.href === undefined ? '' : jl.href}}));
""", pre=NAV_PRE, decls=NAV_DECLS)
    assert out["onHunt"]["hidden"] is False and out["left"] == {"hidden": True, "href": ""}


def test_the_blank_tab_is_closed_when_the_launch_fails_or_returns_no_usable_url():
    for setup in ("apiErr = new Error('boom');", "apiRes = {};", "apiRes = {url: 'javascript:alert(1)'};"):
        out = run(JUP_FNS, setup + " await launchJupyterServer(); console.log(JSON.stringify({closed, loc: global.lastWin.location, logs}));", pre=JUP_PRE)
        assert out["closed"] == 1 and out["loc"] == "", (setup, out)
        assert sum(1 for x in out["logs"] if x.startswith("err:")) == 1 and "Launch failed" in out["logs"][-1], (setup, out)


# ------------------------------------------------------------------ 7. hash routes, Back/Forward
def test_navigation_pushes_one_history_entry_per_view_and_never_on_a_route_driven_switch():
    out = run(NAV_FNS, r"""
nav('pim'); nav('pim'); nav('vault'); nav('dashboard', {fromRoute: true});
console.log(JSON.stringify({pushes, hash: location.hash, active: activeView()}));
""", pre=NAV_PRE, decls=NAV_DECLS)
    assert out["pushes"] == ["#pim", "#vault"] and out["active"] == ["dashboard"]


def test_back_forward_and_pasted_links_switch_views_and_unknown_hashes_fall_back_silently():
    out = run(NAV_FNS, r"""
const stack = [''], res = {}; let idx = 0;
history.pushState = (st, t, url) => { stack.splice(idx + 1); stack.push(url); idx++; location.hash = url; pushes.push(url); };
const go = (d) => { idx += d; location.hash = stack[idx]; _onRoute(); };
nav('pim'); nav('vault'); nav('hunt');
go(-1); res.back1 = activeView()[0]; go(-1); res.back2 = activeView()[0]; go(+1); res.fwd = activeView()[0];
res.pushesAfterBackForward = pushes.length;
location.hash = '#nonsense'; _onRoute(); res.unknown = activeView()[0];
location.hash = '#PIM'; _onRoute(); res.upper = activeView()[0];
location.hash = '#/query'; _onRoute(); res.slash = activeView()[0];
location.hash = ''; _onRoute(); res.empty = activeView()[0];
res.logs = global.__logs || []; res.seen = side.slice();
console.log(JSON.stringify(res));
""", pre=NAV_PRE, decls=NAV_DECLS)
    assert (out["back1"], out["back2"], out["fwd"]) == ("vault", "pim", "vault"), out
    assert out["pushesAfterBackForward"] == 3 and out["unknown"] == "dashboard" and out["upper"] == "pim" and out["slash"] == "query" and out["empty"] == "dashboard"


def test_every_view_id_is_a_route_and_the_router_is_wired_at_the_end_of_the_script():
    ids = re.search(r"const VIEW_IDS = (\[[^\]]*\])", SRC).group(1)
    assert sorted(json.loads(ids.replace("'", '"'))) == sorted(re.findall(r'\bid="view-([a-z]+)"', SRC))
    tail = SRC[SRC.rindex("// Router start"):]
    assert "addEventListener('popstate', _onRoute)" in tail and "addEventListener('hashchange', _onRoute)" in tail
    assert "if (_routeId(location.hash)) _onRoute(); else _curView = 'dashboard';" in tail
    assert "window.location" not in _fn("_pushRoute") and "try {" in _fn("_pushRoute")


# ------------------------------------------------------------------ 8. KQL schema
KQL_PRE = r"""
let kqlEditor = {getModel: () => ({uri: 'u'})}, _qPlatform = 'sentinel', reqs = [], mode = 'fail', applied = 0;
const worker = {setSchemaFromShowSchema: async () => { applied++; }};
global.window = {monaco: {languages: {kusto: {getKustoWorker: async () => async () => worker}}}};
global.monaco = global.window.monaco;
const apiCall = async (m, path) => { reqs.push(path); if (mode === 'fail') { addLog('err', '[API] ' + path + ': boom'); throw new Error('boom'); } return {tables: [{name: 'T', columns: [{name: 'c', type: 'string'}]}]}; };
"""
KQL_FNS = ("_kqlCslType", "kqlSchemaToShowSchema", "_kqlDbNameFor", "applyKqlSchema", "refreshKqlSchema")
KQL_DECLS = ("_kqlSchemaCache", "_kqlSchemaFailed")


def test_a_rejected_schema_fetch_writes_one_line_and_is_not_retried_until_refresh():
    out = run(KQL_FNS, r"""
await applyKqlSchema('sentinel'); const first = {reqs: reqs.length, logs: logs.length};
await applyKqlSchema('sentinel'); await applyKqlSchema('sentinel'); const later = {reqs: reqs.length, logs: logs.length};
await applyKqlSchema('defender'); const other = reqs.length;                      // a different platform is its own attempt
mode = 'ok'; refreshKqlSchema(); for (let i = 0; i < 30; i++) await null;
console.log(JSON.stringify({first, later, other, reqs, applied, logs}));
""", pre=KQL_PRE, decls=KQL_DECLS)
    assert out["first"] == {"reqs": 1, "logs": 1}, out                       # the single line is apiCall's own; applyKqlSchema added none
    assert out["later"] == {"reqs": 1, "logs": 1}, out                       # tab switches do not re-request
    assert out["other"] == 2
    assert out["reqs"][-1] == "/api/hunt/kql-schema?platform=sentinel&refresh=1" and out["applied"] == 1, out


def test_a_successful_schema_is_cached_and_an_editor_side_failure_is_one_line_with_a_fix():
    out = run(KQL_FNS, r"""
mode = 'ok'; await applyKqlSchema('sentinel'); await applyKqlSchema('sentinel'); const cached = {reqs: reqs.length, applied};
worker.setSchemaFromShowSchema = async () => { throw new Error('worker gone'); };
await applyKqlSchema('defender'); await applyKqlSchema('defender');
console.log(JSON.stringify({cached, reqs: reqs.length, logs}));
""", pre=KQL_PRE, decls=KQL_DECLS)
    assert out["cached"] == {"reqs": 1, "applied": 2} and out["reqs"] == 2          # a cached schema is re-applied to the editor, never re-requested
    assert out["logs"] == ["warn:KQL schema could not be applied to the editor: worker gone. Fix: click Refresh schema"]


# ------------------------------------------------------------------ 9. footer
def test_the_footer_shows_python_and_runtime_from_health_and_keeps_the_dash_when_absent():
    from tests.test_ui_server_liveness import PRELUDE, _block
    prelude = PRELUDE.replace("_setText = () => {}", "_setText = (id, v) => { texts[id] = v; }")
    def go(payload):
        script = "const texts = {};\n" + _block() + "\n" + prelude + "\n" + _fn("checkServer") + r"""
(async () => { fetchImpl = async () => ({ok: true, json: async () => (%s)}); await checkServer(); console.log(JSON.stringify(texts)); })();""" % json.dumps(payload)
        r = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=20)
        assert r.returncode == 0, r.stdout + r.stderr
        return json.loads(r.stdout.strip().splitlines()[-1])
    both = go({"version": "1.2.3", "commit": "abcdef0123", "python": "3.12.4", "runtime": "installed"})
    assert both["ft-py"] == "3.12.4" and both["ft-venv"] == "installed" and both["ft-ver"] == "1.2.3"
    old = go({"version": "1.2.3"})
    assert "ft-py" not in old and "ft-venv" not in old                      # absent keys never overwrite the page's dash


# ------------------------------------------------------------------ 10. justification 10..500
JUST_FNS = ("pimJustCheck", "pimJustRender", "pimJust")
JUST_DECLS = ("PIM_JUST_MIN",)
JUST_PRE = r"""
const J = mkEl('pim-j'), MSG = mkEl('pim-j-msg'), CNT = mkEl('pim-j-cnt'); J.tagName = 'INPUT';
const setJ = (v) => { J.value = v; };
"""


def test_the_limits_are_ten_and_five_hundred_with_the_standard_form_messages():
    out = run(JUST_FNS, r"""
const r = {};
for (const n of [0, 9, 10, 500, 501]) r[n] = pimJustCheck('x'.repeat(n));
r.padded = pimJustCheck('   ' + 'x'.repeat(9) + '   '); r.padOk = pimJustCheck('  ' + 'x'.repeat(10) + '  ');
console.log(JSON.stringify(r));
""", pre=JUST_PRE, decls=JUST_DECLS)
    assert out["0"] == "Justification too short: 0 of 10 characters. Fix: describe the reason in at least 10 characters."
    assert out["9"] == "Justification too short: 9 of 10 characters. Fix: describe the reason in at least 10 characters."
    assert out["10"] == "" and out["500"] == ""
    assert out["501"] == "Justification too long: 501 of 500 characters. Fix: shorten it to 500 characters or fewer."
    assert out["padded"].startswith("Justification too short: 9 of 10") and out["padOk"] == ""


def test_pimjust_shows_one_inline_message_with_a_count_marks_the_input_invalid_and_returns_null():
    out = run(JUST_FNS, r"""
setJ('abc'); const bad = pimJust(); const shown = {msg: MSG.textContent, cnt: CNT.textContent, inv: J.getAttribute('aria-invalid'), focus: document.activeElement.id, cls: CNT.className};
setJ('x'.repeat(10)); const ok = pimJust(); const cleared = {msg: MSG.textContent, inv: J.getAttribute('aria-invalid'), cnt: CNT.textContent};
setJ('<img src=x onerror=alert(1)>'); const markup = pimJust(); const m2 = MSG.textContent;
console.log(JSON.stringify({bad, shown, ok, cleared, markup, m2}));
""", pre=JUST_PRE, decls=JUST_DECLS)
    assert out["bad"] is None and out["shown"]["msg"].startswith("Justification too short: 3 of 10") and out["shown"]["inv"] == "true"
    assert out["shown"]["focus"] == "pim-j" and out["shown"]["cnt"] == "3 of 500 (minimum 10)" and "bad" in out["shown"]["cls"]
    assert out["ok"] == "x" * 10 and out["cleared"] == {"msg": "", "inv": "false", "cnt": "10 of 500 (minimum 10)"}
    assert out["markup"] == "<img src=x onerror=alert(1)>" and out["m2"] == ""            # sent verbatim as JSON; never written as markup


def test_the_input_is_capped_counted_and_wired_for_live_feedback():
    m = re.search(r'<input class="form-inp" id="pim-j"[^>]*>', SRC)
    assert m and 'maxlength="500"' in m.group(0) and 'oninput="pimJustRender(false)"' in m.group(0) and "aria-describedby" in m.group(0)
    assert 'id="pim-j-msg" role="status" aria-live="polite"' in SRC and 'id="pim-j-cnt"' in SRC
    assert "msg.textContent = err" in _fn("pimJustRender") and "innerHTML" not in _fn("pimJustRender")


STAGE_FNS = ("pimJustCheck", "pimJustRender", "pimJust", "pimActivateMax", "pimActivateIR", "activateAllPIM_api", "pimQuickActivate", "selectAllEligible")
STAGE_PRE = JUST_PRE + r"""
const staged = []; const pimStageThenSubmit = async (path, dry, live, title, auto) => { staged.push({path, just: dry.justification, auto}); };
const pimStaleTenantGuard = () => true, renderPimRoles = () => {};
const R = {id: 'r1', match_key: 'm1', plane: 'entra', display_name: 'R1', tenant_id: 't1', ir: true, excluded: false};
let pimEligible = [R], pimSel = new Set(), pimSettings = {}; const selKey = (r) => r.id + '|' + r.tenant_id, pimDurChoice = () => null;
"""
STAGE_DECLS = ("PIM_JUST_MIN",)


def test_every_activation_path_validates_before_staging_including_the_shortcuts():
    out = run(STAGE_FNS, r"""
pimSel.add(selKey(R)); const res = {};
const paths = {
  button: () => pimActivateMax(), ir: () => pimActivateIR(), ctrl1: () => pimQuickActivate(1),
  aKey: async () => { activateAllPIM_api(); },
};
for (const [name, f] of Object.entries(paths)) {
  res[name] = {};
  for (const n of [9, 10, 500, 501]) { staged.length = 0; setJ('y'.repeat(n)); await f(); res[name][n] = staged.length; }
}
// the saved default is shorter than 10: the quick paths neither stage nor stay silent
setJ('daily'); staged.length = 0; MSG.textContent = ''; await pimQuickActivate(1); await activateAllPIM_api();
res.defaultShort = {staged: staged.length, msg: MSG.textContent};
console.log(JSON.stringify(res));
""", pre=STAGE_PRE, decls=STAGE_DECLS)
    for name in ("button", "ir", "ctrl1", "aKey"):
        assert out[name] == {"9": 0, "10": 1, "500": 1, "501": 0}, (name, out[name])
    assert out["defaultShort"]["staged"] == 0 and out["defaultShort"]["msg"].startswith("Justification too short: 5 of 10")


def test_the_real_key_handler_a_and_ctrl_1_do_not_stage_with_a_short_justification():
    stub = STAGE_PRE
    out = confirm_run(r"""
pimSel.add(selKey(R)); setJ('short');
press('a'); flush(); bodyEl.focus(); press('1', {ctrlKey: true}); flush(); bodyEl.focus();     // a failed check focuses the box, as it should
const shortStaged = staged.length, msg = MSG.textContent;
setJ('a justification that is long enough'); press('a'); flush(); press('1', {ctrlKey: true}); flush();
console.log(JSON.stringify({shortStaged, msg, okStaged: staged.length, auto: staged[0] && staged[0].auto}));
""", extra_fns=STAGE_FNS, pre=stub + "\n" + _decl("PIM_JUST_MIN"), stubs=False)
    assert out["shortStaged"] == 0 and out["msg"].startswith("Justification too short: 5 of 10")
    assert out["okStaged"] == 2 and out["auto"] is True                       # unchanged D3 behaviour: both quick paths still stage with the auto-submit dialog


def test_a_rejected_shortcut_leaves_the_operators_selection_untouched():
    out = run(STAGE_FNS, r"""
const R2 = {id: 'r2', match_key: 'm2', plane: 'arm', display_name: 'R2', tenant_id: 't1', ir: false, excluded: false}; pimEligible = [R, R2];
pimSel.add(selKey(R2)); setJ('short'); const before = [...pimSel];
pimQuickActivate(1); const afterQuick = [...pimSel]; activateAllPIM_api(); const afterAll = [...pimSel];
setJ('a justification that is long enough'); pimQuickActivate(1);
console.log(JSON.stringify({before, afterQuick, afterAll, ok: [...pimSel], staged: staged.length}));
""", pre=STAGE_PRE, decls=STAGE_DECLS)
    assert out["afterQuick"] == out["before"] == out["afterAll"] == ["r2|t1"]
    assert out["ok"] == ["r1|t1"] and out["staged"] == 1                        # valid: behaves exactly as before


# ------------------------------------------------------------------ 11. manual deactivate confirm
DEACT_PRE = r"""
const reqs = [];
const apiCall = async (m, p, b) => { reqs.push({m, p, b}); return {results: [{display_name: 'A', status: 'deactivated'}]}; };
const _pimSetBusy = () => {}, loadPimData = async () => {}, clearPimSel = () => {}, _pimFailLine = () => 'fail';
const tenantNameOrUnset = (n) => n || 'Unnamed tenant';
const selKey = (r) => r.id + '|' + (r.tenant_id || ''), pimActKey = (r) => r.match_key + '|' + (r.tenant_id || '');
const roles = [{id: 'a', match_key: 'ma', plane: 'entra', display_name: 'Global Reader', scope_type: 'Directory', tenant_id: 't1', tenant_name: 'Contoso'},
               {id: 'b', match_key: 'mb', plane: 'arm', display_name: 'Owner <b>', scope_target: 'sub-prod', tenant_id: 't2', tenant_name: 'Fabrikam'},
               {id: 'c', match_key: 'mc', plane: 'arm', display_name: 'Inactive', tenant_id: 't2', tenant_name: 'Fabrikam'}];
let pimEligible = roles, pimSel = new Set(roles.map(selKey)), pimActiveMap = {'ma|t1': {remaining_seconds: 9}, 'mb|t2': {remaining_seconds: 9}};
"""
DEACT_FNS = ("pimDeactivateSelected", "pimDeactivateRun")
EXPECT_BODY = {"selections": [{"id": "ma", "tenant_id": "t1"}, {"id": "mb", "tenant_id": "t2"}]}


def test_deactivate_selected_lists_role_scope_tenant_and_sends_nothing_until_confirm():
    out = run(DEACT_FNS, r"""
await pimDeactivateSelected();
const before = {reqs: reqs.length, confirms: confirms.length, auto: autoCalls, title: confirms[0].title, label: confirms[0].confirmLabel, items: confirms[0].items};
await confirms[0].onConfirm();
console.log(JSON.stringify({before, after: reqs}));
""", pre=DEACT_PRE + "const confirms = [], showConfirm = (o) => { confirms.push(o); }; let autoCalls = 0; const showAutoConfirm = () => { autoCalls++; };")
    assert out["before"]["reqs"] == 0 and out["before"]["confirms"] == 1 and out["before"]["auto"] == 0
    assert out["before"]["title"] == "Deactivate 2 roles?" and out["before"]["label"] == "DEACTIVATE"
    assert out["before"]["items"] == ["Global Reader — Directory — Contoso", "Owner <b> — sub-prod — Fabrikam"]      # role, scope, tenant; the inactive role is not listed
    assert out["after"] == [{"m": "POST", "p": "/api/pim/deactivate", "b": EXPECT_BODY}]


def test_with_the_real_dialog_escape_and_cancel_send_nothing_and_a_confirm_click_sends_one_request():
    out = confirm_run(r"""
const opener = mkEl('opener'); opener.focus();
await pimDeactivateSelected(); const opened = confirmIsOpen(), focus = document.activeElement.id, timers = Object.keys(ivs).length;
press('Escape'); for (let i = 0; i < 5; i++) tickIv(); const afterEsc = {open: confirmIsOpen(), reqs: reqs.length};
await pimDeactivateSelected(); els['confirm-cancel'].click(); await null; const afterCancel = {open: confirmIsOpen(), reqs: reqs.length};
await pimDeactivateSelected(); for (let i = 0; i < 5; i++) tickIv(); const stillWaiting = reqs.length;       // nothing ever fires on a timer
els['confirm-ok'].click(); await null; await null;
console.log(JSON.stringify({opened, focus, timers, afterEsc, afterCancel, stillWaiting, reqs}));
""", extra_fns=DEACT_FNS, pre=DEACT_PRE)
    assert out["opened"] is True and out["focus"] == "confirm-cancel" and out["timers"] == 0
    assert out["afterEsc"] == {"open": False, "reqs": 0} and out["afterCancel"] == {"open": False, "reqs": 0} and out["stillWaiting"] == 0
    assert out["reqs"] == [{"m": "POST", "p": "/api/pim/deactivate", "b": EXPECT_BODY}]
