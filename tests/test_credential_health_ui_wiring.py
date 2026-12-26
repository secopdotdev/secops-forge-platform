"""Static wiring guard for the health panel. Not shippable proof (run the live cycle separately).

The guard is written so that deliberate mutants of the page each fail a test.
Node-run tests cover the status maps and _statusClass.
The probe URL is located by its literal and its quoted fragments, and XHR, sendBeacon
and .open('POST') are forbidden. Quoted pieces of three or more characters of 'health-check' are
forbidden; shorter pieces, computed strings and computed handler names are not modelled; the authoritative proof that
no page code starts a probe on load is a live network log. Comments (whole-line and HTML) are stripped before the
quote checks; inline comments are not, so a quoted fragment inside one still fails.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

APP = (Path(__file__).resolve().parent.parent / "docs" / "app-prototype.html").read_text(encoding="utf-8")
PROBE_POST = re.compile(r"apiCall\(\s*'POST'\s*,\s*'/api/tools/health-check")
USER_GESTURE = ("onclick", "addEventListener('click'", "fn:()=>", "e.key===")
HANDLERS = ("testTool", "testAllTools")
# The health-panel code paths this task added or changed. The innerHTML guard is scoped to these names;
# the one pre-existing innerHTML line with a data field elsewhere on the page is pinned below.
HEALTH_PANEL_FUNCTIONS = ("refreshCredentialHealth", "refreshIntegrationHealth", "applyHealthView", "applyToolHealth",
                          "_reportRun", "_healthEl", "testTool", "testAllTools", "_statusClass", "_stateLine", "_viaLines",
                          "_userLines", "_o365Lines")
UPLOAD_STATUS_LINE = ("status.innerHTML = '<span style=\"color:var(--green)\">'+esc(d.detail||'Uploaded.')+'</span>';")
OLD_URL = re.compile(r"test-all|/api/tools/test\b|tools/['\"`]\s*\+\s*['\"`]test")
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
NODE = shutil.which("node")


def _code() -> str:
    """The page with comments removed: HTML comments, and whole-line // and /* */ comments. Inline comments stay."""
    s = re.sub(r"<!--.*?-->", "", APP, flags=re.S)
    s = re.sub(r"(?m)^[ \t]*//.*$", "", s)
    return re.sub(r"(?ms)^[ \t]*/\*.*?\*/[ \t]*$", "", s)


CODE = _code()
QUOTED_HEALTH = re.compile(r"(['\"`])([^'\"`\n]*health-check[^'\"`\n]*)\1")


def _span(name: str, src: str = None) -> tuple:
    src = APP if src is None else src
    m = re.search(r"(?:async\s+)?function\s+" + re.escape(name) + r"\s*\([^)]*\)\s*\{", src)
    assert m, f"{name} not found"
    i, depth = m.end(), 1
    while depth:
        depth += {"{": 1, "}": -1}.get(src[i], 0)
        i += 1
    return m.start(), i


def _body(name: str) -> str:
    s, e = _span(name)
    return APP[s:e]


class _Tree(HTMLParser):
    """Element ancestry and attributes by id (void elements are not pushed)."""

    def __init__(self):
        super().__init__()
        self.stack: list = []
        self.ids: dict = {}
        self.attrs: dict = {}
        self.elements: list = []

    def handle_starttag(self, tag, attrs):
        if tag in VOID:
            return
        a = dict(attrs)
        self.elements.append((tag, a))
        if a.get("id"):
            self.ids[a["id"]] = [x for x in self.stack if x]
            self.attrs[a["id"]] = a
        self.stack.append(a.get("id"))

    def handle_endtag(self, tag):
        if tag not in VOID and self.stack:
            self.stack.pop()


def _tree() -> _Tree:
    t = _Tree()
    t.feed(APP)
    return t


def _node(script: str) -> None:
    if not NODE:
        pytest.skip("node required")
    r = subprocess.run([NODE, "-e", script], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_passive_model_is_read_with_get():
    assert "apiCall('GET','/api/tools/credential-health'" in _body("refreshCredentialHealth").replace(" ", "")
    assert "apiCall('GET','/api/tools/health-check/last'" in _body("refreshIntegrationHealth").replace(" ", "")


def test_no_innerhtml_in_the_renderers():
    for fn in ("refreshCredentialHealth", "testTool", "testAllTools", "refreshIntegrationHealth"):
        assert "innerHTML" not in _body(fn), fn


def test_every_expiry_and_permission_state_is_rendered():
    body = _body("refreshCredentialHealth")
    for token in ("due-30", "due-14", "due-7", "expired", "invalid", "none", "label", "missing", "fix", "unverified", "kind"):
        assert token in body, token


def test_every_probe_status_is_rendered():
    body = _body("refreshIntegrationHealth") + _body("testTool") + _body("testAllTools") + _body("_statusClass")
    for state in ("ok", "missing-access", "auth_error", "expired", "transient", "error", "skipped", "unavailable", "ran"):
        assert state in body, state


def test_credential_cards_show_name_gaps_impact_and_locked_tiers():
    body = _body("refreshCredentialHealth")
    for token in ("credentials", "app_name", "app_name_note", "status_label", "missing", "unverified", "impact",
                  "tiers", "expiry"):
        assert token in body, token


def test_probe_posts_live_only_in_the_two_click_handlers():
    hits = [m.start() for m in PROBE_POST.finditer(APP)]
    assert len(hits) == 2
    assert PROBE_POST.search(_body("testTool")) and PROBE_POST.search(_body("testAllTools"))


def test_ui_never_calls_the_old_probe_urls():
    """The page never calls the old routes (deprecated)."""
    assert "/api/tools/test-all" not in APP and "'/api/tools/test'" not in APP and '"/api/tools/test"' not in APP


def test_no_old_probe_url_literal_or_plain_concatenation():
    """I6: the old route literals and the plain 'tools/' + 'test...' concatenation appear nowhere on the page.
    Computed URLs are not modelled here; the health-check location test covers the probe URL."""
    assert not OLD_URL.search(APP)


def test_every_status_word_is_mapped_and_names_are_text_only():
    """OD-22b vocabulary: each word has its own case in _statusClass; API names reach the page as text only."""
    body = _body("_statusClass")
    for word in ("ok", "missing-access", "auth_error", "expired", "transient", "error", "skipped", "unavailable"):
        assert f"'{word}'" in body or f'"{word}"' in body, word
    assert "tenant_name" in APP and "app_name" in APP
    for fn in HEALTH_PANEL_FUNCTIONS:
        assert "innerHTML" not in _body(fn), fn


def test_preexisting_upload_status_innerhtml_is_esc_wrapped():
    """Pin for the one pre-existing innerHTML line that interpolates a response field (outside the health panel,
    line ~1958): its exact text must stay on the page once, with the field esc()-wrapped. Removing the esc() call,
    or changing the line, fails here."""
    assert [l.strip() for l in APP.splitlines()].count(UPLOAD_STATUS_LINE) == 1, UPLOAD_STATUS_LINE


def test_dashboard_timer_is_kept_and_probe_free():
    """OD-20 = B: the 300 s timer stays for the non-probe cards."""
    timers = [l for l in APP.splitlines() if "setInterval" in l and "refreshDashboard" in l]
    assert len(timers) == 1 and "300000" in timers[0]
    assert "testTool" not in _body("refreshDashboard") and "testAllTools" not in _body("refreshDashboard")


def test_every_reference_to_a_probe_handler_is_a_user_gesture():
    """OD-19 and I6: testTool / testAllTools are referenced only from the eight gesture sites (four Test buttons,
    the Tools Run all button, the dashboard Run all button, the command palette entry and the t shortcut). The
    reference is a word match on the name, so a string literal naming them counts too. The count is pinned at eight;
    a change to it is reviewed through this test."""
    spans = [_span(h) for h in HANDLERS]
    outside = []
    for m in re.finditer(r"\b(testTool|testAllTools)\b", APP):
        if any(s <= m.start() < e for s, e in spans):
            continue
        outside.append(m)
        window = APP[max(0, m.start() - 120):m.start()]
        assert any(g in window for g in USER_GESTURE), APP[m.start() - 60:m.end() + 20]
    assert len(outside) == 8, len(outside)
    for fn in ("refreshIntegrationHealth", "refreshDashboard", "refreshCredentialHealth", "checkServer"):
        body = _body(fn)
        assert "testTool" not in body and "testAllTools" not in body, fn
    for line in APP.splitlines():
        if "setInterval" in line or "setTimeout" in line:
            assert "testTool" not in line and "testAllTools" not in line and "health-check'" not in line, line


def test_probe_post_sites_are_exactly_the_two_gesture_handlers():
    """Counts apiCall and fetch calls whose 220-character argument window holds POST and 'health' or 'test'. It does
    not see a method held in a variable: the quoted health-check location test covers the probe URL literal."""
    sites = []
    for m in re.finditer(r"\b(apiCall|fetch)\s*\(", APP):
        seg = APP[m.end():m.end() + 220]
        if "POST" in seg and re.search(r"health|test", seg):
            sites.append(m.start())
    spans = [_span(h) for h in HANDLERS]
    assert len(sites) == 2, [APP[s:s + 100] for s in sites]
    for s in sites:
        assert any(a <= s < b for a, b in spans), APP[s:s + 100]


def test_single_flight_checked_by_both_handlers_and_buttons_disabled():
    for h in HANDLERS:
        body = _body(h)
        assert "if (_healthBusy)" in body and "_setHealthBusy(true)" in body, h
    setbusy = _body("_setHealthBusy")
    assert "disabled = on" in setbusy
    assert "health-busy" in setbusy and "running" in setbusy


def test_settext_is_text_only_and_addlog_keeps_esc():
    assert "innerHTML" not in _body("_setText") and "textContent" in _body("_setText")
    assert "esc(msg)" in _body("addLog")


def test_statusclass_defaults_to_err_and_only_ok_is_ok():
    body = _body("_statusClass")
    assert "return 'err';" in body.splitlines()[-2], body
    assert body.count("return 'ok'") == 1


def test_status_maps_are_null_prototype_and_unknown_words_fall_back():
    """M1: 'constructor', '__proto__' and 'toString' reach the Unknown-status fallback, never an inherited value."""
    for name in ("_STATUS_LABEL", "_KIND_LABEL", "_TRIGGER_LABEL"):
        assert re.search(r"const " + name + r" = Object\.assign\(Object\.create\(null\)", APP), name


def test_status_labels_and_classes_under_node():
    stmt = re.search(r"const _STATUS_LABEL = Object\.assign\(Object\.create\(null\), \{.*?\}\);\n", APP, re.S).group()
    script = ("const assert = require('node:assert/strict');\n" + stmt + "\n" + _body("_statusLabel") + "\n"
              + _body("_statusClass") + """
for (const w of ['constructor', '__proto__', 'toString', 'hasOwnProperty', 'valueOf']) {
  assert.equal(_statusLabel(w), 'Unknown status: ' + w, w);
}
assert.equal(_statusLabel('ok'), 'Working');
assert.equal(_statusLabel('locked'), 'Locked: unlock to test');
const expect = {ok: 'ok', transient: 'warn', 'not-checkable': 'warn', skipped: 'idle', unavailable: 'idle',
  locked: 'idle', 'missing-access': 'err', auth_error: 'err', expired: 'err', error: 'err'};
for (const [w, c] of Object.entries(expect)) assert.equal(_statusClass(w), c, w);
for (const w of ['zzz', 'constructor', '__proto__', 'ok ']) assert.equal(_statusClass(w), 'err', w);
console.log('ok');
""")
    _node(script)


def test_health_check_quoted_literals_only_in_the_two_handlers_and_the_passive_read():
    """x00/x01/y03b: a quoted literal containing 'health-check' (code only, comments stripped) may sit only inside
    testTool or testAllTools (the POST URL), or inside refreshIntegrationHealth as the passive
    '/api/tools/health-check/last' read. Any other quoted literal fails, whether or not a variable holds it."""
    allowed = {h: _span(h, CODE) for h in HANDLERS}
    last = _span("refreshIntegrationHealth", CODE)
    found = list(QUOTED_HEALTH.finditer(CODE))
    for h, (a, b) in allowed.items():
        assert any(a <= m.start() < b for m in found), f"{h} has no quoted probe literal"
    for m in found:
        pos = m.start()
        if any(a <= pos < b for a, b in allowed.values()):
            continue
        assert last[0] <= pos < last[1] and m.group(2) == "/api/tools/health-check/last", m.group(0)


TARGET = "health-check"


def test_no_quoted_piece_of_the_probe_path_of_three_or_more_characters():
    """Fragment guard: every substring of 'health-check' of three or more characters, quoted with ', " or `, may not
    appear in the code (comments stripped). Shorter pieces and computed strings are not modelled."""
    for i in range(len(TARGET)):
        for j in range(i + 3, len(TARGET) + 1):
            frag = TARGET[i:j]
            for q in ("'", '"', "`"):
                assert (q + frag + q) not in CODE, q + frag + q


def test_no_xhr_beacon_or_post_open_anywhere():
    """x08: XMLHttpRequest, navigator.sendBeacon and .open('POST') are not used anywhere on the page."""
    assert "XMLHttpRequest" not in APP
    assert "sendBeacon" not in APP
    assert not re.search(r"\.open\(\s*['\"`]POST", APP)


def test_unknown_status_fallback_text_is_pinned_statically():
    """N3: the 'Unknown status' fallback is pinned by a static check, so it is guarded even when node is absent."""
    assert "_STATUS_LABEL[st] || ('Unknown status: ' + st)" in _body("_statusLabel")
    assert "('Unknown status: ' + c.status)" in _body("refreshCredentialHealth")


def test_panel_lives_inside_view_tools():
    t = _tree()
    assert "view-tools" in t.ids["cred-health"]
    assert "view-hunt" not in t.ids["cred-health"]


def test_each_platform_card_has_a_visible_row_per_result():
    """I2: one visible line per result row, built with textContent; the display:none raw block is not the only output."""
    t = _tree()
    for p in ("sentinel", "crowdstrike", "defender", "graph"):
        assert "view-tools" in t.ids[f"rows-{p}"], p
    body = _body("applyHealthView")
    for token in ("'rows-' + t", "_healthEl(", "x.credential", "x.detail", "_statusLabel(x.status)", "x.verified === false"):
        assert token in body, token


def test_unverified_result_is_labelled_and_status_is_qualified():
    """I3: a probe whose verified flag is false says so, and its status label is qualified."""
    body = _body("refreshCredentialHealth")
    assert "c.verified === false" in body
    assert "probe UNVERIFIED: the names below are not a result" in body
    assert "(probe UNVERIFIED)" in body
    assert "(probe UNVERIFIED)" in _body("applyHealthView")


def test_one_view_level_last_run_label_and_no_per_tile_checked_time():
    """I4: one 'Last run' label for the view; no per-tile 'checked <time>' spans or writes."""
    body = _body("applyHealthView")
    assert "ping-" not in body and "checked " not in body
    assert "'health-last'" in body and "Last run" in body
    assert 'id="ping-' not in APP


def test_t_shortcut_ignores_auto_repeat_and_guards_inputs():
    """I5: auto-repeat of t is ignored; the focus guard covers INPUT, TEXTAREA, SELECT and contenteditable."""
    m = re.search(r"document\.addEventListener\('keydown',function\(e\)\{", APP)
    assert m, "keydown handler not found"
    handler = APP[m.start():APP.index("\n});", m.start())]
    guard = "if(document.activeElement.tagName==='INPUT'||document.activeElement.tagName==='TEXTAREA')return;"
    assert handler.count(guard) == 1
    assert "SELECT" in handler and "isContentEditable" in handler
    assert handler.index(guard) < handler.index("e.key==='t'")
    assert re.search(r"e\.key==='t'\)\{if\(e\.repeat\)return;nav\('tools'\);showConfirm\(\{onConfirm:testAllTools,[^}]*\}\);return;\}", handler)


def _t_handler() -> str:
    m = re.search(r"if\(e\.key==='t'\)\{.*?\}\);return;\}", APP)
    assert m, "t handler not found"
    return m.group(0)


def test_t_shortcut_confirms_before_running():
    """M-7: the bare t key opens the confirm dialog; testAllTools runs only as its onConfirm."""
    h = _t_handler()
    assert "showConfirm(" in h and "onConfirm:testAllTools" in h
    assert "testAllTools();" not in h


def test_t_shortcut_runs_nothing_until_confirmed_under_node():
    h = _t_handler()
    script = ("const assert = require('node:assert/strict');\n"
              "const calls = {confirm: 0, run: 0, nav: 0}; let opts = null;\n"
              "function nav(){calls.nav++;} function showConfirm(o){calls.confirm++; opts = o;}\n"
              "function testAllTools(){calls.run++;}\n"
              "function handle(e){" + h + "}\n"
              "handle({key: 't', repeat: true}); assert.equal(calls.confirm, 0);\n"
              "handle({key: 't', repeat: false});\n"
              "assert.equal(calls.confirm, 1); assert.equal(calls.run, 0); assert.equal(calls.nav, 1);\n"
              "assert.equal(opts.onConfirm, testAllTools); opts.onConfirm(); assert.equal(calls.run, 1);\n")
    _node(script)


def test_cancel_never_runs_the_pending_confirm_under_node():
    """M-7: Cancel clears the pending callback, so a later confirmExecute() cannot run the health check."""
    cancel = re.search(r"function confirmCancel\(\)\{.*?\}\n", APP).group(0)
    execute = re.search(r"function confirmExecute\(\)\{.*?\}\n", APP).group(0)
    script = ("const assert = require('node:assert/strict');\n"
              "let _confirmFn = null, ran = 0; function _clearAutoConfirm(){} function _confirmRestoreFocus(){} function confirmIsOpen(){return true;} let _confirmOpener = null;\n"
              "const document = {getElementById(){ return {classList: {remove(){}}}; }};\n"
              + cancel + execute +
              "_confirmFn = () => { ran++; }; confirmCancel(); confirmExecute(); assert.equal(ran, 0);\n"
              "_confirmFn = () => { ran++; }; confirmExecute(); confirmExecute(); assert.equal(ran, 1);\n")
    _node(script)


def test_live_regions_and_per_platform_labels_and_busy_text():
    """M2: live regions for the panel, tiles and last run; per-platform aria-labels on the Test buttons; a text
    cue (not opacity alone) while a run is in flight."""
    t = _tree()
    for region in ("health-last", "health-grid", "health-busy"):
        assert t.attrs[region].get("aria-live") == "polite", region
    assert "aria-live" not in t.attrs["cred-health"]     # N1: the panel container is not a live region
    names = {"sentinel": "Microsoft Sentinel", "crowdstrike": "CrowdStrike Falcon", "defender": "Defender XDR",
             "graph": "Microsoft Graph"}
    for p, label in names.items():
        buttons = [a for tag, a in t.elements if tag == "button" and a.get("onclick") == f"testTool('{p}')"]
        assert buttons and all(b.get("aria-label") == f"Test {label}" for b in buttons), p
    assert "health-busy" in _body("_setHealthBusy")


# --- Parity checks -------------------------------------------------
from shared.platform.health_probes import SEVERITY  # noqa: E402  (the status words the Activity levels must cover)

def _stmt(pattern: str, flags: int = 0) -> str:
    m = re.search(pattern, APP, flags)
    return m.group() if m else ""       # an absent declaration fails the test that uses it, not collection


_STATUS_STMT = _stmt(r"const _STATUS_LABEL = Object\.assign\(Object\.create\(null\), \{.*?\}\);\n", re.S)
_HEADER_STMT = _stmt(r"^const _HEADER_DOT = .*?;$", re.M)
_TILES_STMT = _stmt(r"^const _HEALTH_TILES = .*?;$", re.M)
_LOG_STMT = _stmt(r"const _LOG_LEVEL = Object\.assign\(Object\.create\(null\), \{.*?\}\);\n", re.S)
_SEVERITY_JS = "[" + ",".join(f"'{w}'" for w in SEVERITY) + "]"


def test_activity_levels_under_node():
    """5a-2: _logLevel gives ok, err, warn or info for every SEVERITY word; an unknown word is err (never ok)."""
    expect = ("{ok:'ok', 'missing-access':'err', auth_error:'err', expired:'err', error:'err', transient:'warn', "
              "'not-checkable':'warn', skipped:'info', unavailable:'info'}")
    script = ("const assert = require('node:assert/strict');\n" + _LOG_STMT + "\n" + _body("_logLevel") + "\n"
              + "const expect = " + expect + ";\n"
              + f"for (const w of {_SEVERITY_JS}) assert.equal(_logLevel(w), expect[w], w);\n"
              + "for (const w of ['zzz', 'constructor', '__proto__']) assert.equal(_logLevel(w), 'err', w);\n"
              + "console.log('ok');\n")
    _node(script)


def test_reportrun_writes_one_line_per_platform_under_node():
    """5a-2 behaviour: one count line, then one line per platform in tile order, then any other summary platform."""
    script = ("const assert = require('node:assert/strict');\n" + _STATUS_STMT + "\n" + _body("_statusLabel") + "\n"
              + _LOG_STMT + "\n" + _body("_logLevel") + "\n" + _TILES_STMT + "\n"
              + "const calls = [];\nfunction addLog(lvl, msg){ calls.push([lvl, msg]); }\n"
              + "function refreshIntegrationHealth(){}\nfunction refreshCredentialHealth(){}\n"
              + _body("_reportRun") + "\n"
              + "_reportRun({ran: true, results: [{}], summary: {sentinel: {status: 'missing-access', detail: 'x. Fix: y.'},"
              + " graph: {status: 'ok', detail: ''}, sentinel_data_lake: {status: 'unavailable', detail: 'no'}}}, 'Run all');\n"
              + "assert.deepEqual(calls, [['info', '[Test] Run all: 1 result(s) recorded.'],"
              + " ['err', '[Test] sentinel: Missing permission: x. Fix: y.'],"
              + " ['ok', '[Test] graph: Working'],"
              + " ['info', '[Test] sentinel_data_lake: Not set up: no']]);\n"
              + "console.log('ok');\n")
    _node(script)


def test_tile_latency_badge_is_written_from_summary():
    """P38 (5a-3): applyToolHealth writes the lat-<tool> badge (also on the offline path), with the tile ids in markup."""
    body = _body("applyToolHealth")
    assert "_setText('lat-' + tool, lat)" in body
    for p in ("sentinel", "defender", "crowdstrike", "graph"):
        assert f'id="lat-{p}"' in APP, p


def test_tile_latency_badge_is_written_under_node():
    script = ("const assert = require('node:assert/strict');\n" + _STATUS_STMT + "\n" + _body("_statusLabel") + "\n"
              + _HEADER_STMT + "\n" + _body("_statusClass") + "\n" + _body("_setText") + "\n" + _body("_setDot") + "\n"
              + "const els = {};\n"
              + "global.document = {getElementById(id){ if(!els[id]) els[id] = {textContent: '', className: ''}; return els[id]; }};\n"
              + _body("applyToolHealth") + "\n"
              + "applyToolHealth('sentinel', {status: 'missing-access', latency_ms: 123, detail: 'x'});\n"
              + "assert.equal(els['lat-sentinel'].textContent, '123 ms');\n"
              + "applyToolHealth('graph', {status: 'skipped', detail: 'server offline'});\n"
              + "assert.equal(els['lat-graph'].textContent, '—');\n"
              + "console.log('ok');\n")
    _node(script)


# ---- Via lines, untested lines, the O365 section and the signed-in user card (text only) ----------------
_T38_FUNCTIONS = ("_stateLine", "_viaLines", "_userLines", "_o365Lines")
_T38_CLASSES = {"tc-row", "ch-via", "ch-ok", "ch-warn", "ch-err", "ch-idle"}
GRAPH = "https://graph.microsoft.com"


def _lines(call: str) -> list:
    """Run a renderer under node with a text-only DOM stub; returns [{cls, text}] and fails on any non-text write."""
    if not NODE:
        pytest.skip("node required")
    script = ("const els = [];\nglobal.document = {createElement(tag){ const e = {tag, className: '', textContent: ''};"
              " Object.defineProperty(e, 'innerHTML', {set(){ throw new Error('innerHTML written'); }}); return e; }};\n"
              + _stmt(r"^const _STATE_CLASS = .*?;$", re.M) + "\n" + _body("_healthEl") + "\n" + _body("_statusClass") + "\n"
              + "\n".join(_body(f) for f in _T38_FUNCTIONS) + "\n"
              + f"console.log(JSON.stringify(({call}).map(e => ({{cls: e.className, text: e.textContent}}))));\n")
    r = subprocess.run([NODE, "-e", script], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def _via(permission, key="GRAPH_RO", audience_label="Microsoft Graph", audience=GRAPH, also_missing=False, flow="app"):
    return {"permission": permission, "key": key, "audience": audience, "audience_label": audience_label,
            "also_missing": also_missing, "flow": flow}


def _card(**over):
    return {"credential": "GRAPH_RO", "bundle": "ro", "status": "ok", "via": [], "untested": [], "unverified": [],
            "app_name": "SOC Graph", "detail": "", **over}


def test_via_line_is_built_with_healthEl_text_only():
    for fn in _T38_FUNCTIONS:
        body = _body(fn)
        assert "_healthEl(" in body or "_stateLine(" in body, fn
        for banned in ("innerHTML", "insertAdjacentHTML", "outerHTML", ".style", "style=", "cssText", "createElement"):
            assert banned not in body, (fn, banned)
    assert "_viaLines(c)" in _body("refreshCredentialHealth")


def test_no_innerHTML_added():
    """The renderers add no innerHTML; every class they use is an existing row class plus the one new ch-via."""
    for fn in (*_T38_FUNCTIONS, "refreshCredentialHealth", "_healthEl"):
        assert "innerHTML" not in _body(fn), fn
    used = set()
    for fn in _T38_FUNCTIONS:
        used |= set(re.findall(r"'((?:tc-row|ch-)[a-z -]*)'", _body(fn)))
    assert {c for u in used for c in u.split()} <= _T38_CLASSES, used
    assert len(re.findall(r"^\.ch-via\{", APP, re.M)) == 1
    rule = re.search(r"^\.ch-via\{([^}]*)\}", APP, re.M).group(1)
    for decl in ("font-size:10px", "line-height:1.5", "overflow-wrap:anywhere"):
        assert decl in rule, decl
    assert "text-overflow" not in rule and "white-space:nowrap" not in rule


def test_via_line_format_matches_permission_via_key_audience():
    out = _lines("_viaLines(" + json.dumps(_card(via=[_via("Mail.Send", "MAIL_CLIENT_ID", "Microsoft Graph")])) + ")")
    assert [(l["cls"], l["text"]) for l in out] == [("tc-row ch-via ch-ok", "Mail.Send via MAIL_CLIENT_ID (Microsoft Graph) [held]")]
    partial = _lines("_viaLines(" + json.dumps(_card(via=[_via("User.Read", also_missing=True)])) + ")")
    assert partial[0]["cls"] == "tc-row ch-via ch-warn" and partial[0]["text"].endswith("[held in some tenants]")
    many = _lines("_viaLines(" + json.dumps(_card(via=[_via(f"P.{i}") for i in range(4)] + [_via("X.One", "OTHER_KEY")])) + ")")
    assert [l["text"] for l in many] == ["P.0, P.1, P.2, P.3 via GRAPH_RO (Microsoft Graph) [held]",
                                         "X.One via OTHER_KEY (Microsoft Graph) [held]"]


def test_unknown_audience_label_renders_text():
    evil = "<img src=x onerror=alert(1)>"
    out = _lines("_viaLines(" + json.dumps(_card(via=[_via("Mail.Send", audience_label="", audience=evil)])) + ")")
    assert out[0]["text"] == f"Mail.Send via GRAPH_RO ({evil}) [held]"      # a text node: the markup is never parsed


def test_untested_line_present_and_not_styled_as_error():
    card = _card(status="skipped", untested=[{"permission": "Mail.ReadWrite", "kind": "scp", "reason": "needs a signed-in user"},
                                             {"permission": "Mail.ReadWrite", "kind": "scp", "reason": "dup"},
                                             {"permission": "A | B", "kind": "role", "reason": "no application role held"}],
                 unverified=["A | B"])
    out = _lines("_viaLines(" + json.dumps(card) + ")")
    assert [(l["cls"], l["text"]) for l in out] == [
        ("tc-row ch-via ch-idle", "Mail.ReadWrite: not tested, needs a signed-in user [not tested]")]   # de-duped against unverified
    for l in out:
        assert "ch-err" not in l["cls"] and "ch-warn" not in l["cls"]


def _o365(**over):
    f = lambda p, d, a: {"feature": p, "permission": p, "delegated": d, "application": a, "application_key": "MAIL_CLIENT_ID",
                         "line": f"{p} via delegated: signed-in user token (SOC Sign-in App) | application: MAIL_CLIENT_ID"}
    base = {"delegated": {"state": "observed", "reason": "", "app_label": "SOC Sign-in App", "at": "t"},
            "features": [f("Mail.Send", "held", "absent"), f("Files.ReadWrite.All", "absent", "not-tested"),
                         f("User.Read", "not-tested", "not-tested")],
            "mail_app": {"application_permissions": "none-granted", "delegated_grants": ["Mail.Send"],
                         "line": 'MAIL app "Mail Sender" (home tenant): no application permission granted; delegated grants: Mail.Send.'},
            "flow_used": "delegated", "flow_note": "Mail.Send is held by the signed-in user token; the send itself is decided at send time by the call result"}
    return {**base, **over}


def test_o365_feature_line_and_flow_used_are_rendered_as_text():
    out = _lines("_o365Lines(" + json.dumps(_o365()) + ")")
    texts = [l["text"] for l in out]
    assert texts[0].startswith('MAIL app "Mail Sender"') and texts[0].endswith("[absent]") and out[0]["cls"].endswith("ch-warn")
    assert texts[1].startswith("sender will use: delegated") and "decided at send time by the call result" in texts[1]
    assert out[1]["cls"].endswith("ch-ok") and texts[1].endswith("[held]")
    assert texts[2].endswith("-> delegated [held], application [absent]") and out[2]["cls"].endswith("ch-ok")
    assert texts[3].endswith("-> delegated [absent], application [not tested]") and out[3]["cls"].endswith("ch-err")
    assert texts[4].endswith("-> delegated [not tested], application [not tested]") and out[4]["cls"].endswith("ch-idle")
    assert len(out) == 5 and all(l["cls"].startswith("tc-row ch-via ") for l in out)
    assert "no application permission" not in _body("_o365Lines"), "that sentence comes from the probe row only"


def test_application_partial_reads_held_in_some_tenants_in_amber_never_idle():
    """The MAIL application state "partial" (held by some tenants only) is worded like the via rule."""
    f = lambda p, d, a: {"feature": p, "permission": p, "delegated": d, "application": a, "application_key": "MAIL_CLIENT_ID",
                         "line": f"{p} via delegated: signed-in user token (SOC Sign-in App) | application: MAIL_CLIENT_ID"}
    feats = [f("Mail.Send", "not-tested", "partial"), f("Mail.Read", "absent", "partial"), f("User.Read", "held", "partial"),
             f("Files.Read", "not-tested", "not-tested")]
    out = _lines("_o365Lines(" + json.dumps(_o365(features=feats)) + ")")
    rows = {l["text"].split(" via ")[0]: l for l in out if "application [" in l["text"]}
    assert rows["Mail.Send"]["text"].endswith("-> delegated [not tested], application [held in some tenants]")
    assert rows["Mail.Send"]["cls"].endswith("ch-warn") and "ch-idle" not in rows["Mail.Send"]["cls"]
    assert rows["Mail.Read"]["text"].endswith("-> delegated [absent], application [held in some tenants]")
    assert rows["Mail.Read"]["cls"].endswith("ch-warn")             # partly held is not the red of an observed total absence
    assert rows["User.Read"]["cls"].endswith("ch-ok")               # a held delegated token still decides green
    assert rows["Files.Read"]["text"].endswith("application [not tested]") and rows["Files.Read"]["cls"].endswith("ch-idle")
    assert "[partial]" not in " ".join(l["text"] for l in out)


def test_signed_out_shows_not_tested_sign_in_to_forge():
    o = _o365(delegated={"state": "not-tested", "reason": "sign in to FORGE", "app_label": "FORGE sign-in app", "at": ""},
              flow_used="none", flow_note="Mail.Send was not observed: sign in to FORGE, then run the health check; the send itself is decided at send time by the call result",
              mail_app={"application_permissions": "not-tested", "delegated_grants": None, "line": "MAIL app: delegated grants not tested."},
              features=[{"feature": "Mail send", "permission": "Mail.Send", "delegated": "not-tested", "application": "not-tested",
                         "application_key": "MAIL_CLIENT_ID", "line": "Mail.Send via delegated: signed-in user token (FORGE sign-in app) | application: MAIL_CLIENT_ID"}])
    out = _lines("_o365Lines(" + json.dumps(o) + ")")
    assert [l["text"] for l in out][-1] == "not tested: sign in to FORGE [not tested]"
    assert out[-1]["cls"] == "tc-row ch-via ch-idle"
    assert out[0]["cls"].endswith("ch-idle") and out[1]["cls"].endswith("ch-idle")       # nothing is styled as a failure
    assert not any("ch-err" in l["cls"] or "ch-warn" in l["cls"] for l in out)
    observed = _lines("_o365Lines(" + json.dumps(_o365()) + ")")
    assert not any(l["text"].startswith("not tested:") for l in observed)


def test_signed_in_user_card_lines_are_text_only_and_show_each_observed_outcome():
    outcomes = {
        "ok": ("Microsoft Graph via signed-in user (SOC Sign-in App): silent sign-in succeeded; 3 permission names in the token.", "ch-ok", "[held]"),
        "missing-access": ("not consented: Mail.Send on SOC Sign-in App. Fix: ask an admin to consent it", "ch-err", "[absent]"),
        "auth_error": ("Microsoft Graph via signed-in user: sign-in expired (Conditional Access sign-in frequency). Fix: sign in to FORGE again", "ch-err", "[absent]"),
        "skipped": ("not tested: no cached sign-in for the signed-in user. Fix: sign in to FORGE", "ch-idle", "[not tested]"),
        "error": ("Microsoft Graph via signed-in user: silent sign-in failed (no AADSTS code). Fix: sign in to FORGE again, then rerun the check", "ch-err", "[absent]")}
    for status, (detail, cls, mark) in outcomes.items():
        via = [_via("User.Read", "SIGNED_IN_USER", "Microsoft Graph", flow="user"),
               _via("Mail.Send", "SIGNED_IN_USER", "Microsoft Graph", flow="user"),
               _via("Files.Read", "SIGNED_IN_USER", "<b>Odd</b>", flow="user")] if status == "ok" else []
        card = _card(credential="SIGNED_IN_USER", bundle="user", status=status, via=via, app_name="SOC Sign-in App", detail=detail)
        out = _lines("_viaLines(" + json.dumps(card) + ")")
        assert (out[-1]["cls"], out[-1]["text"]) == (f"tc-row ch-via {cls}", f"{detail} {mark}"), status
        if status == "ok":
            assert [l["text"] for l in out[:-1]] == ["Microsoft Graph via signed-in user (SOC Sign-in App) [held]",
                                                     "<b>Odd</b> via signed-in user (SOC Sign-in App) [held]"]
        else:
            assert len(out) == 1
    assert "ch-card-detail" in _body("refreshCredentialHealth")


# ---- refreshCredentialHealth end to end under a text-only DOM stub ------------------------------
GUID = "11111111-2222-3333-4444-555555555555"


def _render(model: dict) -> list:
    """Run refreshCredentialHealth with a stubbed apiCall and DOM; returns the .ch-cards children as
    [{cls, text, kids: [{cls, text}]}]. Any innerHTML, outerHTML, style or setAttribute write throws."""
    if not NODE:
        pytest.skip("node required")
    fns = ("_healthEl", "_statusClass", "_stateLine", "_userLines", "_viaLines", "_o365Lines", "refreshCredentialHealth")
    script = (
        "class El { constructor(tag){ this.tag = tag; this.className = ''; this._t = ''; this.childNodes = [];\n"
        "  for (const p of ['innerHTML', 'outerHTML', 'style']) Object.defineProperty(this, p, {get(){ throw new Error(p + ' read'); },"
        " set(){ throw new Error(p + ' written'); }}); }\n"
        "  set textContent(v){ this._t = String(v); if (v === '') this.childNodes = []; } get textContent(){ return this._t; }\n"
        "  appendChild(c){ this.childNodes.push(c); return c; } setAttribute(){ throw new Error('setAttribute'); } }\n"
        "const host = new El('div');\n"
        "global.document = {createElement: t => new El(t), createTextNode: t => ({textContent: t, childNodes: []}),\n"
        "  getElementById: id => id === 'cred-health' ? host : null};\n"
        "const serverOnline = true;\nasync function apiCall(){ return " + json.dumps(model) + "; }\n"
        + _stmt(r"^const _STATE_CLASS = .*?;$", re.M) + "\n"
        + _stmt(r"const _KIND_LABEL = Object\.assign\(Object\.create\(null\), \{.*?\}\);\n", re.S) + "\n"
        + "\n".join(_body(f) for f in fns) + "\n"
        + "const dump = e => ({cls: e.className, text: e.textContent, kids: e.childNodes.map(dump)});\n"
        "refreshCredentialHealth().then(() => { const cards = host.childNodes.find(c => c.className === 'ch-cards');\n"
        "  console.log(JSON.stringify(cards.childNodes.map(dump))); });\n")
    r = subprocess.run([NODE, "-e", script], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def _texts(card: dict) -> list:
    return [k["text"] for k in card["kids"]]


def _model(cards, o365=None):
    return {"tiers": {}, "credentials": cards, "expiry": [], "platforms": [], "o365": o365 if o365 is not None else _o365()}


def _mcard(credential, **over):
    return {**_card(credential=credential, product="graph", missing=[], impact="none", expiry=None), **over}


def test_o365_section_renders_once_and_only_on_the_mail_card():
    out = _render(_model([_mcard("GRAPH_RO"), _mcard("MAIL", bundle="ro"), _mcard("SENTINEL_RO")]))
    assert len(out) == 3
    with_o365 = [i for i, c in enumerate(out) if any(t.startswith("sender will use:") for t in _texts(c))]
    assert with_o365 == [1]
    assert sum(t.startswith("sender will use:") for c in out for t in _texts(c)) == 1
    assert not any("O365 sender" in c["kids"][0]["text"] for c in out if c["kids"])      # no fallback card beside it


def test_o365_section_falls_back_to_its_own_card_when_there_is_no_mail_card():
    out = _render(_model([_mcard("GRAPH_RO")]))
    assert len(out) == 2 and out[1]["cls"] == "ch-card ch-idle"
    assert out[1]["kids"][0] == {"cls": "ch-card-app", "text": "O365 sender (MAIL app, signed-in user)", "kids": []}
    texts = _texts(out[1])[1:]
    assert texts[0].startswith('MAIL app "Mail Sender"') and texts[1].startswith("sender will use: delegated")
    assert not any(t.startswith("sender will use:") for t in _texts(out[0]))
    signed_out = _o365(delegated={"state": "not-tested", "reason": "sign in to FORGE", "app_label": "x", "at": ""})
    out = _render(_model([], signed_out))        # nothing tested at all: the empty-state note and the fallback card
    assert _texts(out[-1])[-1] == "not tested: sign in to FORGE [not tested]"
    assert _render(_model([_mcard("MAIL")], {})) [0]["kids"], "an empty o365 object must not crash the page"


def test_user_card_has_no_generic_detail_line_and_other_cards_keep_theirs():
    user = _mcard("SIGNED_IN_USER", bundle="user", detail="OUTCOME-LINE", status="skipped", app_name="SOC Sign-in App")
    out = _render(_model([user, _mcard("GRAPH_RO", detail="GENERIC-DETAIL")]))
    assert [k["cls"] for k in out[0]["kids"] if k["cls"] == "ch-card-detail"] == []
    assert any(k["text"].startswith("OUTCOME-LINE") for k in out[0]["kids"])
    assert [k["text"] for k in out[1]["kids"] if k["cls"] == "ch-card-detail"] == ["GENERIC-DETAIL"]


def test_no_client_id_is_printed_and_unknown_audience_has_fallback_text():
    o = _o365()
    o["delegated"]["client_id"] = GUID
    via = [{**_via("Mail.Send", audience_label="", audience=""), "client_id": GUID},
           {**_via("User.Read", audience_label="", audience=GRAPH), "client_id": GUID}]
    out = _render(_model([_mcard("MAIL", via=via, client_id=GUID)], o))
    assert GUID not in json.dumps(out)
    assert "Mail.Send via GRAPH_RO (unknown audience) [held]" in _texts(out[0])
    assert f"User.Read via GRAPH_RO ({GRAPH}) [held]" in _texts(out[0])


def test_collapse_threshold_three_names_stay_separate_and_four_collapse():
    three = _render(_model([_mcard("GRAPH_RO", via=[_via(f"P.{i}") for i in range(3)])], {}))
    assert [t for t in _texts(three[0]) if " via GRAPH_RO" in t] == [f"P.{i} via GRAPH_RO (Microsoft Graph) [held]" for i in range(3)]
    four = _render(_model([_mcard("GRAPH_RO", via=[_via(f"P.{i}") for i in range(4)])], {}))
    assert [t for t in _texts(four[0]) if " via GRAPH_RO" in t] == ["P.0, P.1, P.2, P.3 via GRAPH_RO (Microsoft Graph) [held]"]


def test_an_unknown_state_is_never_rendered_as_held_or_green():
    out = _lines("[_stateLine('weird', 'x'), _stateLine(undefined, 'y'), _stateLine('__proto__', 'z')]")
    assert [(l["cls"], l["text"]) for l in out] == [("tc-row ch-via ch-idle", f"{t} [not tested]") for t in "xyz"]
    odd = _o365(delegated={"state": "weird", "reason": "", "app_label": "x", "at": ""}, flow_used="zzz", features=[
        {"feature": "f", "permission": "F.One", "delegated": "weird", "application": "weird", "application_key": "K", "line": "F.One via x"}],
        mail_app={"application_permissions": "zzz", "delegated_grants": None, "line": "MAIL app: odd"})
    lines = _lines("_o365Lines(" + json.dumps(odd) + ")")
    assert lines and not any("ch-ok" in l["cls"] or "ch-err" in l["cls"] for l in lines), lines


# ---- B1: no tenant id, workspace id or 8-char prefix in any visible text -----------------------------------
_UNSET = "tenant name not set"
_ID_FALLBACKS = re.compile(
    r"(?:\.name|tenant_name\)?)\s*\|\|\s*(?:\w+\.)?(?:tenant_id|tid|key|t)\b")   # any `<name> || <id-ish>`, whitespace tolerant


def test_no_tenant_id_fallback_remains_in_visible_text_expressions():
    hit = _ID_FALLBACKS.search(APP)
    assert not hit, f"id fallback still in the page: {hit.group(0)}"
    assert not re.search(r"\[x\.tenant_name, x\.tenant_id, x\.workspace_id\]", APP)
    assert "tenantNameOrUnset(" in APP


def test_tenant_name_or_unset_under_node():
    script = ("const assert = require('node:assert/strict');\n" + _body("tenantNameOrUnset") + "\n"
              + "assert.equal(tenantNameOrUnset('Contoso'), 'Contoso');\n"
              + f"for (const v of [undefined, null, '']) assert.equal(tenantNameOrUnset(v), '{_UNSET}');\n"
              + "console.log('ok');\n")
    _node(script)


def _health_rows_script(rows_js: str, tail: str) -> str:
    return ("const assert = require('node:assert/strict');\nconst crypto = require('node:crypto');\n"
            + "const tid = crypto.randomUUID(), wid = crypto.randomUUID();\n"
            + _STATUS_STMT + "\n" + _body("_statusLabel") + "\n" + _HEADER_STMT + "\n" + _body("_statusClass") + "\n"
            + _body("_healthEl") + "\n" + _body("_setText") + "\n" + _body("tenantNameOrUnset") + "\n"
            + _stmt(r"^const _STATE_CLASS = .*?;$", re.M) + "\n"
            + "const els = {'rows-defender': {textContent: '', children: [], appendChild(c){ this.children.push(c); }},"
              " 'resp-defender': {textContent: ''}};\n"
            + "global.document = {getElementById(id){ return els[id] || null; },"
              " createElement(tag){ return {tag, className: '', textContent: ''}; }};\n"
            + "const _HEALTH_TILES = ['defender'];\nfunction applyToolHealth(){}\n"
            + _body("applyHealthView") + "\n"
            + f"const rows = {rows_js};\n"
            + "applyHealthView({summary: {}, results: rows});\n" + tail + "console.log('ok');\n")


def test_health_rows_and_raw_json_show_names_never_ids_under_node():
    rows = ("[{product: 'defender', credential: 'DEFENDER_RO', status: 'ok', tenant_name: 'Contoso', tenant_id: tid,"
            " workspace_id: wid, detail: 'fine'},"
            " {product: 'defender', credential: 'DEFENDER_RO', status: 'ok', tenant_id: tid, workspace_id: wid, detail: 'x'}]")
    tail = ("const texts = els['rows-defender'].children.map(c => c.textContent);\n"
            "const all = texts.join('\\n') + els['resp-defender'].textContent;\n"
            "for (const bad of [tid, wid, tid.slice(0, 8), wid.slice(0, 8)]) assert.ok(!all.includes(bad), 'id shown: ' + bad);\n"
            "assert.ok(texts[0].includes('Contoso'), texts[0]);\n"
            f"assert.ok(texts[1].includes('{_UNSET}'), texts[1]);\n")
    _node(_health_rows_script(rows, tail))


def test_pim_log_menu_and_reset_expressions_use_the_unset_wording():
    for needle in ("'PIM: sign-in FAILED for tenant '+esc(tenantNameOrUnset(t.name))",
                   "'PIM: tenant '+esc(tenantNameOrUnset(t.name?t.name:t.tenant_name))+' — Azure resource",
                   "'PIM: tenant '+esc(tenantNameOrUnset(n.tenant_name))+' skipped during activation",
                   "Re-authenticate '+esc(tenantNameOrUnset(t.tenant_name))",
                   "openAuthResetModal('pim-tenant:'+t.tenant_id, tenantNameOrUnset(t.tenant_name))",
                   "esc(tenantNameOrUnset(t.tenant_name))+'</div>'"):
        assert needle in APP, needle
    assert APP.count("tenantNameOrUnset(n.tenant_name)") >= 3   # active-stale names + two activation notes
