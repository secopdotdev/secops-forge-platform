"""The server ring is the ONLY source of PIM/ARM Activity Log lines (docs/app-prototype.html).

The page must not write its own PIM/ARM lines: with a 15 minute reconcile a browser line would repeat
forever on top of the ring's one line and one reminder. A token/phrase scan is bypassed by any new
wording, so the scan here is STRUCTURAL: a string/comment/regex/template-aware parser finds every
`addLog(` call, the named function(s) around it and its message expression; a call inside a periodic
PIM function whose message expression is not on an explicit allow-list FAILS, whatever its wording.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

INNERHTML_BASELINE = 97   # `innerHTML` occurrences on the page at the baseline; may only shrink
SRC = (Path(__file__).resolve().parents[1] / "docs" / "app-prototype.html").read_text(encoding="utf-8")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node not installed")

# ------------------------------------------------------------------ allow-lists (exact, whitespace-normalised)
PERIODIC_FUNCS = {"loadPimData", "refreshActive", "apiCall", "refreshPimAuth", "pimInit", "startPimTickers",
                  "schedulePimReconcile", "pimTickOnce", "checkServer", "refreshPimScheduleStatus"}   # plus every `pimPoll*`
# One-hop call-graph check: a non-periodic helper that calls addLog and is CALLED from a periodic function fails the scan
# unless its message is allow-listed. checkServer (30 s server probe) is scanned for its own lines but its callees are
# non-PIM dashboard/notebook/vault refreshers (their lines are not PIM lines); its PIM callee refreshPimAuth is periodic itself.
HOP_SKIP = {"checkServer"}
# Operator-triggered failure lines: ONE `_pimFailLine(...)` addLog per site, allowed by function name (not wording) even
# inside a pimPoll* function: the activation job ends with a visible result line when its status poll fails.
FAIL_LINE_SITES = {"pimPollActivateJob": 1}
FAIL_LINE_FUNCS = {"pimSignOut", "pimSignIn", "pimPollActivateJob", "pimDeactivateRun", "pimDryRun", "onPimScheduleToggle", "pimCommitSettings"}
PERIODIC_ALLOW = {
    "'PIM sign-in required'": "literal, guarded once per session by _pimSignInWarned",
    "res.announce.msg": "UI-only fact, announced once per liveness change by makeServerLiveness",
}
API_GENERIC_ALLOW = {
    "'[API] ' + path + ': ' + e.message": "generic route error; must sit behind !_isPimPath(path)",
    "'[API] ' + _frontendErrorCopy(path, e)": "generic fetch-layer error; must sit behind !_isPimPath(path)",
}
JOB_ALLOW = {   # pimPollActivateJob only: bounded by the job the operator started, not a recurring timer
    "'PIM: activating… '+status.done+'/'+status.total+' role(s)'": "job progress, one line per change of count",
    "'PIM: activation job failed — '+safeTenantNote(status.error||'unknown error')":
        "job failure, ends the job; server text goes through safeTenantNote",
    "'PIM '+esc(r.display_name)+': '+r.status+(r.hours?' ('+r.hours+'h)':'')": "per-role result of the operator's job",
    "'PIM: tenant '+esc(tenantNameOrUnset(n.tenant_name))+' skipped during activation: '+esc(safeTenantNote(n.note))":
        "per-tenant activation note of the operator's job, through safeTenantNote",
}
HANDLER_ALLOW = {   # (function, expression): an event handler REGISTERED inside a periodic function, fires only on operator input
}
SENSITIVE = re.compile(r"\bARM\b|AADSTS|tenant_notes|Trace ID|\.note\b")
OPERATOR_ALLOW = {   # sensitive-looking messages written once per operator click (no tenant text)
    "'PIM: tenant '+esc(tenantNameOrUnset(t.name?t.name:t.tenant_name))+' — Azure resource (ARM) sign-in failed; "
    "Azure resource roles unavailable'": "ARM sign-in failed right after the operator's login click; fixed words, no tenant text",
    "'PIM: Entra='+(pimSettings.request_entra?'on':'off')+' ARM='+(pimSettings.request_arm?'on':'off')":
        "settings toggle echo on the operator's click",
}


# ------------------------------------------------------------------ structural parser
_REGEX_AFTER_WORD = {"return", "typeof", "case", "do", "else", "in", "of", "void", "delete", "throw", "new",
                     "instanceof", "yield", "await"}


def _norm(expr: str) -> str:
    return re.sub(r"\s+", " ", expr).strip()


def _mask_js(s: str):
    """Return (mask, comments): `mask` is `s` with string/regex interiors and comments blanked (same length,
    newlines kept, `${...}` expressions of template literals kept as code); `comments` = [(pos, text)]."""
    n, out, comments = len(s), list(s), []

    def blank(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    def code(i: int, in_tpl: bool) -> int:
        """Tokenise code from i; if in_tpl, stop at the `}` that closes the `${`. Returns the index reached."""
        depth, last_sig, last_word = 0, "", ""
        while i < n:
            c = s[i]
            if s.startswith("//", i):
                j = s.find("\n", i)
                j = n if j < 0 else j
                comments.append((i, s[i:j])); blank(i, j); i = j; continue
            if s.startswith("/*", i):
                j = s.find("*/", i + 2)
                j = n if j < 0 else j + 2
                comments.append((i, s[i:j])); blank(i, j); i = j; continue
            if c in "'\"":
                j = i + 1
                while j < n and s[j] != c:
                    j += 2 if s[j] == "\\" else 1
                blank(i + 1, j); i = j + 1; last_sig, last_word = c, ""; continue
            if c == "`":
                j = i + 1
                while j < n and s[j] != "`":
                    if s[j] == "\\":
                        blank(j, j + 2); j += 2; continue
                    if s.startswith("${", j):
                        j = code(j + 2, True) + 1; continue
                    blank(j, j + 1); j += 1
                i = j + 1; last_sig, last_word = "`", ""; continue
            if c == "/" and (last_sig == "" or last_sig in "(,=:[!&|?{};+-*%<>~^" or last_word in _REGEX_AFTER_WORD):
                j, in_class = i + 1, False
                while j < n and (in_class or s[j] != "/") and s[j] != "\n":
                    if s[j] == "\\":
                        j += 2; continue
                    in_class = (s[j] == "[") or (in_class and s[j] != "]")
                    j += 1
                blank(i + 1, j); i = j + 1
                while i < n and s[i].isalpha():
                    i += 1
                last_sig, last_word = "/", ""; continue
            if in_tpl:
                if c == "{":
                    depth += 1
                elif c == "}":
                    if depth == 0:
                        return i
                    depth -= 1
            if c.isalnum() or c in "_$":
                j = i
                while j < n and (s[j].isalnum() or s[j] in "_$"):
                    j += 1
                last_word, last_sig, i = s[i:j], "a", j; continue
            if not c.isspace():
                last_sig, last_word = c, ""
            i += 1
        return i

    code(0, False)
    return "".join(out), comments


def _page_mask(html: str):
    """Mask every <script> body; everything outside <script> is blanked (markup is not JavaScript)."""
    mask, comments = [" " if ch != "\n" else "\n" for ch in html], []
    for m in re.finditer(r"<script\b[^>]*>(.*?)</script>", html, re.S | re.I):
        sm, cm = _mask_js(m.group(1))
        mask[m.start(1):m.end(1)] = list(sm)
        comments += [(m.start(1) + p, t) for p, t in cm]
    return "".join(mask), comments


def _match(mask: str, open_pos: int, split_commas: bool = False):
    """From the opening bracket at open_pos return (close_pos, [top-level comma positions])."""
    depth, commas, i = 0, [], open_pos
    while i < len(mask):
        c = mask[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i, commas
        elif c == "," and depth == 1:
            commas.append(i)
        i += 1
    raise AssertionError("unbalanced bracket in page script. Fix: check the script near offset %d" % open_pos)


_FUNC_DECLS = (
    re.compile(r"\bfunction\s*\*?\s*(\w+)\s*\("),
    re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?function\s*\*?\s*\w*\s*\("),
    re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:\([^()]*\)|\w+)\s*=>\s*\{"),
)


def _function_spans(mask: str):
    spans = []   # (name, body_start, body_end)
    for rx in _FUNC_DECLS:
        for m in rx.finditer(mask):
            i = m.end() - 1
            if mask[i] == "(":
                i, _ = _match(mask, i)
                i = mask.index("{", i)
            b, _ = _match(mask, i)
            spans.append((m.group(1), i, b))
    return spans


def parse_addlog_calls(html: str):
    """-> (calls, comment_mentions). calls = [(line, function, level_expr, message_expr, chain)]; function is the
    innermost named enclosing function (or '<top>'), chain every named enclosing function innermost first."""
    mask, comments = _page_mask(html)
    spans, calls = _function_spans(mask), []
    for m in re.finditer(r"(?<![\w$])addLog\s*\(", mask):
        if re.search(r"function\s*\*?\s*$", mask[max(0, m.start() - 24):m.start()]):
            continue   # the definition
        op = m.end() - 1
        close, commas = _match(mask, op)
        cuts = [op] + commas + [close]
        args = [html[cuts[k] + 1:cuts[k + 1]] for k in range(len(cuts) - 1)]
        chain = [nm for nm, a, b in sorted(spans, key=lambda t: t[2] - t[1]) if a < m.start() < b]
        calls.append((html.count("\n", 0, m.start()) + 1, chain[0] if chain else "<top>",
                      _norm(args[0]) if args else "", _norm(args[1]) if len(args) > 1 else "", chain))
    mentions = sum(len(re.findall(r"(?<![\w$])addLog\s*\(", t)) for _, t in comments)
    # non-JS comments (CSS `/* */` in <style>, HTML `<!-- -->`) may mention addLog( harmlessly; an `addLog(` anywhere else
    # outside <script> (a markup attribute such as onclick) is NOT counted, so the guard test sees the mismatch.
    for m in re.finditer(r"<style\b[^>]*>(.*?)</style>", html, re.S | re.I):
        mentions += sum(len(re.findall(r"(?<![\w$])addLog\s*\(", c)) for c in re.findall(r"/\*.*?\*/", m.group(1), re.S))
    mentions += sum(len(re.findall(r"(?<![\w$])addLog\s*\(", c)) for c in re.findall(r"<!--.*?-->", html, re.S))
    return calls, mentions


def _periodic(chain) -> bool:
    return any(f in PERIODIC_FUNCS or f.startswith("pimPoll") for f in chain)


def _allowed(fn: str, msg: str) -> bool:
    return (msg in PERIODIC_ALLOW or msg in API_GENERIC_ALLOW or (fn == "pimPollActivateJob" and msg in JOB_ALLOW)
            or (fn, msg) in HANDLER_ALLOW)


def scan_periodic(html: str):
    """Violations: a call in (or nested in) a periodic PIM function, or in a helper such a function calls (one hop),
    whose message is not on an allow-list."""
    calls = parse_addlog_calls(html)[0]
    bad, fail_seen = [], {}
    for line, fn, _lvl, msg, chain in calls:
        if not _periodic(chain):
            continue
        if msg.startswith("_pimFailLine(") and fn in FAIL_LINE_SITES:
            fail_seen[fn] = fail_seen.get(fn, 0) + 1
            if fail_seen[fn] <= FAIL_LINE_SITES[fn]:
                continue
        if _allowed(fn, msg):
            continue
        bad.append(f"line {line} in {'>'.join(reversed(chain))}: addLog(..., {msg})")
    mask, _ = _page_mask(html)
    logging = {}
    for line, fn, _lvl, msg, chain in calls:
        if fn != "<top>" and not _periodic(chain):
            logging.setdefault(fn, []).append((line, msg))
    for name, a, b in _function_spans(mask):
        if not _periodic([name]) or name in HOP_SKIP:
            continue
        body = mask[a:b]
        for helper, lines in logging.items():
            if helper != name and re.search(r"(?<![\w$.])%s\s*\(" % re.escape(helper), body):
                bad += [f"line {ln}: helper {helper} (called from periodic {name}) logs {msg}" for ln, msg in lines
                        if not _allowed(helper, msg)]
    return bad


def scan_sensitive(html: str):
    """Violations: an ARM/AADSTS/tenant-note message anywhere that is neither safeTenantNote(...) nor operator-allowed."""
    bad = []
    for line, fn, _lvl, msg, _chain in parse_addlog_calls(html)[0]:
        if SENSITIVE.search(msg) and "safeTenantNote(" not in msg and msg not in OPERATOR_ALLOW:
            bad.append(f"line {line} in {fn}: addLog(..., {msg})")
    return bad


# ------------------------------------------------------------------ structural scan on the real page
def test_structural_scan_every_addlog_in_a_periodic_pim_function_is_on_the_allow_list():
    bad = scan_periodic(SRC)
    assert not bad, ("the page writes its own PIM Activity Log line from a periodic function: " + "; ".join(bad)
                     + ". Fix: remove it (the server ring owns PIM/ARM lines) or, for an operator-started job, add it to JOB_ALLOW")


def test_structural_scan_sensitive_messages_use_safe_tenant_note_or_are_operator_allowed():
    bad = scan_sensitive(SRC)
    assert not bad, ("ARM/AADSTS/tenant-note text reaches the Activity Log unguarded: " + "; ".join(bad)
                     + ". Fix: wrap the note in safeTenantNote(...) or list the operator-click line in OPERATOR_ALLOW")


def test_generic_api_lines_sit_behind_the_pim_path_guard():
    calls, _ = parse_addlog_calls(SRC)
    generic = [c for c in calls if c[3] in API_GENERIC_ALLOW]
    assert len(generic) == 2, f"expected both generic [API] lines in apiCall, found {len(generic)}. Fix: keep them in apiCall"
    for line, fn, _l, msg, _c in generic:
        assert fn == "apiCall"
        pos = SRC.index(f"addLog(", sum(len(x) + 1 for x in SRC.split("\n")[:line - 1]))
        assert "!_isPimPath(path)" in SRC[max(0, pos - 400):pos], f"line {line}: generic [API] line is not behind !_isPimPath(path). Fix: guard it"


def test_scan_guard_finds_every_pim_function_and_the_parsed_call_count_matches_the_raw_count():
    mask, _ = _page_mask(SRC)
    declared = {nm for nm, _a, _b in _function_spans(mask)}
    missing = (PERIODIC_FUNCS | FAIL_LINE_FUNCS | {"pimPollActivateJob"}) - declared
    assert not missing, f"periodic functions not found as declared functions: {sorted(missing)}. Fix: update PERIODIC_FUNCS to the renamed function"
    calls, mentions = parse_addlog_calls(SRC)
    raw = len(re.findall(r"\baddLog\s*\(", SRC))
    assert len(calls) + mentions + 1 == raw, (f"parser saw {len(calls)} calls + {mentions} comment mentions + 1 definition but the page has {raw} "
                                              "raw `addLog(` occurrences. Fix: an addLog call sits where the parser cannot see it (markup attribute, template)")
    assert len(re.findall(r"function\s+addLog\s*\(", SRC)) == 1


def test_addlog_is_never_aliased_wrapped_or_reached_by_name():
    mask, _ = _page_mask(SRC)
    bare = [m.start() for m in re.finditer(r"(?<![\w$])addLog\b(?!\s*\()", mask)]
    assert not bare, f"addLog used without a direct call at line(s) {[SRC.count(chr(10), 0, p) + 1 for p in bare]}. Fix: call addLog(...) directly so the scan sees it"
    assert not re.search(r"""['"`]addLog['"`]""", SRC), "addLog reached by string name (window['addLog']). Fix: call addLog(...) directly"


# ------------------------------------------------------------------ the scan must itself catch the bypasses
def _page(body: str) -> str:
    return f"<html><body><script>\n{body}\n</script></body></html>"


def test_scan_reports_a_new_arm_addlog_with_different_wording_in_a_synthetic_page():
    bad_page = _page("async function loadPimData(){ addLog('warn','PIM: ARM down'); }")
    assert scan_periodic(bad_page) and scan_sensitive(bad_page)
    reworded = _page("async function loadPimData(){ addLog('warn','PIM: Azure resource roles are down'); }")
    assert scan_periodic(reworded), "a new wording in a periodic function must fail whatever it says"
    safe = _page("function pimActivate(){ addLog('warn','PIM: '+safeTenantNote(n.note)); }")
    assert scan_periodic(safe) == [] and scan_sensitive(safe) == []
    comment = _page("// addLog('warn','PIM: ARM down')\n/* addLog('warn', n.note) */\nfunction loadPimData(){ return 1; }")
    calls, mentions = parse_addlog_calls(comment)
    assert calls == [] and mentions == 2 and scan_periodic(comment) == [] and scan_sensitive(comment) == []
    unsafe_op = _page("function pimActivate(){ addLog('warn','PIM: '+n.note); }")
    assert scan_sensitive(unsafe_op), "an unguarded .note in an operator handler must fail the sensitive scan"


@pytest.mark.parametrize("body", [
    "async function loadPimData(){ const m = 'x'; addLog('warn', m); }",                                   # renamed variable
    "async function loadPimData(){ addLog('warn', `PIM: ${(n.note)} down`); }",                           # template string
    "async function loadPimData(){ addLog('warn', 'PIM: AR' + 'M down'); }",                              # concatenation
    "async function loadPimData(){ addLog('warn', `a ${ f(')') } b`); addLog('warn', 'second'); }",       # ')' inside ${}
    "async function pimPollSomething(){ addLog('warn', 'PIM: new poller line'); }",                       # new pimPoll* function
    "function schedulePimReconcile(){ setTimeout(() => { addLog('warn', 'again'); }, 1); }",              # arrow callback
    "async function loadPimData(){ function helper(){ addLog('warn', 'nested'); } helper(); }",           # nested helper
    "async function loadPimData(){ const h = () => { addLog('warn', 'arrow'); }; h(); }",                 # arrow inside
    "const refreshActive = async () => { addLog('warn', 'arrow-assigned'); };",                           # arrow-assigned periodic fn
    "async function refreshActive(){ const r = /['\"]/; addLog('warn', 'after regex'); }",                # regex with quotes
    "async function refreshActive(){ x = 'it\\'s'; addLog('warn', \"a // not a comment\"); }",            # strings with comment marks
])
def test_scan_catches_bypass_attempts_in_a_periodic_function(body):
    assert scan_periodic(_page(body)), f"bypass not detected: {body}"


def test_scan_does_not_flag_operator_handlers_or_job_allow_lines_in_the_right_function():
    ok = _page("function pimToggleExclude(){ addLog('warn','PIM: excluded'); }\n"
               "async function pimPollActivateJob(){ addLog('info','PIM: activating… '+status.done+'/'+status.total+' role(s)'); }")
    assert scan_periodic(ok) == []
    wrong_fn = _page("async function loadPimData(){ addLog('info','PIM: activating… '+status.done+'/'+status.total+' role(s)'); }")
    assert scan_periodic(wrong_fn), "a JOB_ALLOW line is only allowed inside pimPollActivateJob"


# ------------------------------------------------------------------ node harness (real page functions)
def _fn(name: str) -> str:
    m = re.search(r"^(?:async )?function %s\(" % re.escape(name), SRC, re.M)
    assert m, f"function {name} not found"
    return SRC[m.start():SRC.index("\n}\n", m.start()) + 3]


HARNESS = r"""
let clock = 1000000;
Date.now = () => clock;
const logs = [];
const addLog = (lvl, msg) => { logs.push(lvl + ':' + msg); };
const esc = (s) => String(s);
let serverOnline = true, SERVER_URL = '', pimLoadedAt = 0, pimTickTimer = null;
let pimAuth = {authenticated: true, username: 'u'}, pimEligible = [], pimArmLoading = false, pimArmFailed = false;
let pimLoadState = 'idle', pimActiveMap = {}, pimActiveStaleTenants = [], pimActiveStaleNames = [], pimActiveInFlight = false;
let pimEligibleNotes = [], pimEntraFailed = false, pimActiveFailed = false, pimSel = new Set(), pimDurOverride = {}, pimSortState = {field: null};
const pimDurLocal = {};
let _pimSchedBootstrapReminded = false, _pimSettingsOk = true, _pimLoadGen = 0, _pimBusy = false, _pimBusyPainted = false, pimSettingsEpoch = 0, _pimRefusalSeen = {}, rwState = {unlocked: true}, pimSettings = {};
const refreshRwStatus = () => {}, refreshPimScheduleStatus = () => {};
const PIM_PLANE_LABEL = {entra: 'Role', arm: 'Resource'}, PIM_ACTIVATE_POLL_MS = 1;
// wrap models the DOM: assigning innerHTML replaces the children; appendChild adds a node whose text is textContent.
const wrap = {_h: '', kids: [], get innerHTML() { return this._h; }, set innerHTML(v) { this._h = v; this.kids = []; },
              appendChild(k) { this.kids.push(k); return k; }}, jBox = {value: ' why '};
const document = {getElementById: (id) => id === 'pim-roles' ? wrap : id === 'pim-j' ? jBox : null,
                  createElement: () => ({className: '', textContent: ''})};
const selKey = (r) => r.match_key, pimSortIco = () => '', fmtH = String, fmtDur = String, updatePimSelBar = () => {};
const pimSetEligCount = () => {}, _pimSetBusy = () => {};
const updatePimSummary = () => {}, populateArmTenantSelect = () => {}, startPimTickers = () => {};
const renderIdentity = () => {}, renderPimAuth = () => {}, isBenignTenantNote = () => false;
let resyncs = 0;
async function refreshPimAuth() { resyncs++; }
let fetchImpl = async () => ({ok: true, json: async () => ({})});
global.fetch = (url, opts) => fetchImpl(url, opts);
const okJson = (body) => ({ok: true, status: 200, json: async () => body});
const failJson = (status, detail) => ({ok: false, status, statusText: 'x', json: async () => ({detail})});
"""


def _code() -> str:
    api = SRC[SRC.index("let _pimSignInWarned = false;"):SRC.index("let BUILD_AT_LOAD")]
    names = ["tenantNameOrUnset", "safeTenantNote", "_pimCleanText", "_pimTenantLabel", "_pimNoteText", "pimAddPanelNote", "pimAppendNotes", "pimStageThenSubmit", "loadPimData", "refreshActive", "renderPimRoles", "roleRowHtml", "pimSignOut", "pimSignIn",
             "pimPollActivateJob", "pimDeactivateSelected", "pimDeactivateRun", "pimJustRender", "pimDryRun", "onPimScheduleToggle",
             "pimActKey", "pimLoadSettings", "pimSyncPlaneToggles", "pimWriteOk", "pimCommitSettings", "pimPaintSettingsUi", "pimSafePaint", "pimSetBusyAttr", "pimRefuse", "pimReflectCommittedFlags", "pimDurChoice"]
    return "\n".join([_fn("_frontendErrorCopy"), api] + [_fn(n) for n in names])


def run_node(body: str):
    script = HARNESS + _code() + "\n(async () => {\n" + body + "\n})().catch(e => { console.log('ERR ' + e.stack); process.exit(3); });"
    r = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_generic_api_line_is_skipped_for_pim_routes_and_kept_for_others():
    out = run_node(r"""
fetchImpl = async () => failJson(500, 'boom happened');
for (const p of ['/api/pim/eligible', '/api/pim/active?fresh=1', '/api/pim/activate/status/j1']) {
  try { await apiCall('GET', p); } catch (e) {}
}
const afterPim = logs.length;
try { await apiCall('GET', '/api/hunt/run'); } catch (e) {}
fetchImpl = async () => { throw new TypeError('Failed to fetch'); };
try { await apiCall('GET', '/api/pim/eligible'); } catch (e) {}
const afterPimNet = logs.length;
try { await apiCall('GET', '/api/hunt/run'); } catch (e) {}
console.log(JSON.stringify({afterPim, afterPimNet, logs}));
""")
    assert out["afterPim"] == 0, out
    assert out["afterPimNet"] == 1 and out["logs"][0] == "err:[API] /api/hunt/run: boom happened", out
    assert out["logs"][1].startswith("err:[API] /api/hunt/run failed"), out


@needs_node
def test_pim_panel_still_receives_the_degraded_state_without_a_log_line():
    out = run_node(r"""
const note = {tenant_id: 't1', tenant_name: 'T1', note: 'ARM (Azure Resource Manager) sign-in unavailable (AADSTS70043 Trace ID: x)'};
fetchImpl = async (url) => okJson(url.includes('/api/pim/active')
  ? {active: [], tenant_notes: [note]}
  : {eligible: [], arm_available: !url.includes('planes=arm'), arm_error: note.note, tenant_discovery_degraded: true,
     tenant_notes: [note]});
await loadPimData({fresh: false});
console.log(JSON.stringify({armFailed: pimArmFailed, state: pimLoadState, stale: pimActiveStaleTenants, logs}));
""")
    assert out["armFailed"] is True and out["stale"] == ["t1"], out
    assert out["state"] == "loaded", out
    assert out["logs"] == [], out


@needs_node
def test_three_hours_of_loadpimdata_with_arm_unavailable_adds_no_browser_originated_log_line():
    out = run_node(r"""
const note = {tenant_id: 't1', tenant_name: 'T1', note: 'ARM sign-in unavailable. Fix: sign in again'};
fetchImpl = async (url) => okJson(url.includes('/api/pim/active')
  ? {active: [], tenant_notes: [note]}
  : {eligible: url.includes('planes=entra') ? [{plane: 'entra', match_key: 'e1', display_name: 'R'}] : [],
     arm_available: false, arm_error: note.note, tenant_notes: [note]});
let loads = 0;
for (let t = 0; t <= 180; t += 15) { await loadPimData({fresh: false}); loads++; clock += 15 * 60000; }
console.log(JSON.stringify({loads, armFailed: pimArmFailed, logs}));
""")
    assert out["loads"] == 13 and out["armFailed"] is True, out
    assert out["logs"] == [], f"browser wrote PIM Activity Log lines: {out['logs']}"


@needs_node
def test_three_hours_with_apicall_throwing_typeerror_timeout_and_401_add_no_pim_addlog_except_sign_in_required_once():
    out = run_node(r"""
const phases = [
  async () => { throw new TypeError('Failed to fetch'); },
  async () => { const e = new Error('The operation was aborted due to timeout'); e.name = 'TimeoutError'; throw e; },
  async () => failJson(401, {auth_state: 'unauthenticated', message: 'sign in'}),
];
let loads = 0;
for (let t = 0; t < 180; t += 15) {
  fetchImpl = phases[Math.floor(t / 60)];
  await loadPimData({fresh: false}); loads++; clock += 15 * 60000;
}
console.log(JSON.stringify({loads, logs}));
""")
    assert out["loads"] == 12, out
    assert out["logs"] == ["warn:PIM sign-in required"], out["logs"]


@needs_node
def test_safe_tenant_note_arm_vs_non_arm_sentences():
    out = run_node(r"""
const ARM = 'Azure resource (ARM) sign-in is unavailable. Fix: sign in to FORGE again';
const OTHER = 'Sign-in problem for this tenant; see the server log';
const r = {
  arm_aadsts: safeTenantNote('ARM sign-in unavailable (AADSTS70043: token expired)'),
  arm_trace: safeTenantNote('ARM failed. Trace ID: 123'),
  arm_corr: safeTenantNote('ARM failed. Correlation ID: 123'),
  arm_ts: safeTenantNote('ARM failed. Timestamp: 2026-10-22'),
  graph_aadsts: safeTenantNote('Graph token failed AADSTS50058 Trace ID: 1'),
  graph_ts: safeTenantNote('Graph said Timestamp: 2026'),
  clean_arm: safeTenantNote('ARM sign-in unavailable. Fix: sign in again'),
  clean: safeTenantNote('tenant skipped'),
  empty: safeTenantNote(''),
  none: safeTenantNote(null),
};
console.log(JSON.stringify({r, ARM, OTHER}));
""")
    r, arm, other = out["r"], out["ARM"], out["OTHER"]
    assert r["arm_aadsts"] == r["arm_trace"] == r["arm_corr"] == r["arm_ts"] == arm
    assert r["graph_aadsts"] == r["graph_ts"] == other
    assert r["clean_arm"] == "ARM sign-in unavailable. Fix: sign in again" and r["clean"] == "tenant skipped"
    assert r["empty"] == "" and r["none"] is None
    assert arm.count("\n") == 0 and other.count("\n") == 0


def test_every_allow_list_entry_is_still_used_by_the_page():
    calls, _ = parse_addlog_calls(SRC)
    seen = {(fn, msg) for _l, fn, _lv, msg, _c in calls}
    msgs = {m for _f, m in seen}
    stale = ([m for m in PERIODIC_ALLOW if m not in msgs] + [m for m in API_GENERIC_ALLOW if m not in msgs]
             + [m for m in OPERATOR_ALLOW if m not in msgs] + [m for m in JOB_ALLOW if ("pimPollActivateJob", m) not in seen]
             + [k for k in HANDLER_ALLOW if k not in seen])
    assert not stale, f"allow-list entries no longer in the page: {stale}. Fix: delete them so a future line cannot reuse the exemption"


# ------------------------------------------------------------------ F3/F4/F5 scan hardening (review of 1897e2e8 + e09fe84c)
def _mutate(old: str, new: str) -> str:
    assert SRC.count(old) == 1, f"mutation anchor not unique: {old!r}"
    return SRC.replace(old, new)


def test_real_page_mutation_addlog_with_a_space_before_the_paren_is_still_caught():
    m = _mutate("  pimArmFailed = false;\n  pimEntraFailed = false;\n",
                "  pimArmFailed = false;\n  pimEntraFailed = false;\n  addLog ('warn', 'PIM: x');\n")
    assert scan_periodic(m), "`addLog (` (space) in loadPimData slipped past the structural scan"
    calls, mentions = parse_addlog_calls(m)
    assert len(calls) + mentions + 1 == len(re.findall(r"\baddLog\s*\(", m))
    assert not re.search(r"(?<![\w$])addLog\b(?!\s*\()", _page_mask(m)[0]), "a spaced call must not look like an alias"


def test_real_page_mutation_helper_called_from_a_periodic_function_is_caught():
    helper = "function logIt(m){ addLog('warn', m); }\n"
    m = _mutate("async function loadPimData(opts){", helper + "async function loadPimData(opts){\n  logIt('PIM down');")
    bad = scan_periodic(m)
    assert any("helper logIt" in b for b in bad), bad
    assert scan_periodic(_mutate("async function loadPimData(opts){", helper + "async function loadPimData(opts){")) == [], \
        "a helper that no periodic function calls must stay allowed (operator handlers use helpers)"


@pytest.mark.parametrize("fn", ["pimTickOnce", "checkServer", "refreshPimScheduleStatus"])
def test_real_page_mutation_innocuous_addlog_in_newly_listed_periodic_functions_is_caught(fn):
    m = re.sub(r"((?:async )?function %s\([^)]*\)\s*\{)" % fn, r"\1 addLog('info', 'tick');", SRC, count=1)
    assert m != SRC and scan_periodic(m), f"{fn} is not treated as periodic"


def test_periodic_fail_line_allowance_is_one_per_site_and_only_in_pimpollactivatejob():
    two = _mutate("addLog('err', _pimFailLine('activation status check'",
                  "addLog('err', _pimFailLine('again', e, 'x')); addLog('err', _pimFailLine('activation status check'")
    assert scan_periodic(two), "a second _pimFailLine line in pimPollActivateJob must fail"
    elsewhere = _mutate("async function loadPimData(opts){", "async function loadPimData(opts){\n  addLog('err', _pimFailLine('x', null, 'y'));")
    assert scan_periodic(elsewhere), "_pimFailLine is not allowed in other periodic functions"


def test_operator_failure_lines_exist_in_exactly_the_seven_operator_triggered_catches():
    calls, _ = parse_addlog_calls(SRC)
    where = sorted(fn for _l, fn, _lv, msg, _c in calls if msg.startswith("_pimFailLine("))
    assert where == sorted(FAIL_LINE_FUNCS), f"_pimFailLine lines in {where}. Fix: each operator-triggered PIM catch writes exactly one"
    for name in sorted(FAIL_LINE_FUNCS):
        assert "apiCall logged" not in _fn(name), f"{name}: stale comment claiming apiCall logged a PIM failure. Fix: reword it"
    assert "loadPimData() logs a warning" not in SRC


@needs_node
def test_is_pim_path_requires_the_trailing_slash():
    out = run_node(r"""
fetchImpl = async () => failJson(500, 'boom');
try { await apiCall('GET', '/api/pimx/foo'); } catch (e) {}
console.log(JSON.stringify({a: _isPimPath('/api/pim/eligible?x=1'), b: _isPimPath('/api/pimx'), c: _isPimPath('/api/pim'),
  d: _isPimPath('/api/hunt/x'), logs}));
""")
    assert out["a"] is True and out["b"] is False and out["c"] is False and out["d"] is False, out
    assert out["logs"] == ["err:[API] /api/pimx/foo: boom"], out


@needs_node
def test_pim_fail_line_format_cap_control_chars_and_raw_msal_text():
    out = run_node(r"""
const r = {
  plain: _pimFailLine('dry-run', new Error('boom happened'), 'retry'),
  ctl: _pimFailLine('dry-run', new Error('a\u0007b\nc\u202ed'), 'retry'),
  long: _pimFailLine('dry-run', new Error('x'.repeat(500)), 'retry'),
  msal: _pimFailLine('sign-in', new Error('AADSTS70043 Trace ID: 1 Correlation ID: 2'), 'retry'),
  none: _pimFailLine('sign-in', null, 'retry'),
};
console.log(JSON.stringify(r));
""")
    assert out["plain"] == "PIM: dry-run failed: boom happened. Fix: retry"
    assert out["ctl"] == "PIM: dry-run failed: a b c d. Fix: retry"
    assert out["long"] == "PIM: dry-run failed: " + "x" * 120 + ". Fix: retry"
    assert "AADSTS" not in out["msal"] and "Trace ID" not in out["msal"] and out["msal"].endswith(". Fix: retry")
    assert out["none"] == "PIM: sign-in failed: unknown error. Fix: retry"


@needs_node
def test_each_operator_triggered_pim_failure_writes_one_fixed_line_and_the_job_poll_ends_with_it():
    out = run_node(r"""
fetchImpl = async () => failJson(500, 'boom\u0007 happened');
const res = {};
for (const [name, fn] of Object.entries({signOut: pimSignOut, signIn: pimSignIn, job: () => pimPollActivateJob('j1'),
    deactivate: () => pimDeactivateRun([{id: 'k1', tenant_id: null}]), dryRun: pimDryRun, schedule: onPimScheduleToggle, settings: () => pimCommitSettings('x', d => { d.default_duration_hours = 1; })})) {
  logs.length = 0; _pimSignInWarned = false; pimAuth = {authenticated: true, username: 'u'};
  pimSel.add('k1'); pimEligible = [{match_key: 'k1', plane: 'entra', id: 'k1', display_name: 'R'}]; pimActiveMap = {'k1|': {remaining_seconds: 5}};   // keyed by pimActKey (match_key|tenant_id)
  await fn();
  res[name] = logs.filter(l => l.startsWith('err:'));
}
console.log(JSON.stringify(res));
""")
    pat = re.compile(r"^err:PIM: [a-z -]+ failed: boom happened\. Fix: .{5,}$")
    for name, lines in out.items():
        assert len(lines) == 1 and pat.match(lines[0]), f"{name}: {lines}"
        assert "\x07" not in lines[0] and len(lines[0]) <= 220, f"{name}: {lines}"


# ------------------------------------------------------------------ F1: the panel itself must RENDER the failure
NOTICE_RUN = r"""
const role = {plane: 'entra', match_key: 'e1', display_name: 'Global Reader', tenant_id: 't1', tenant_name: 'T1'};
const okActive = (url) => url.includes('/api/pim/active') ? okJson({active: [], tenant_notes: []}) : null;
const out = () => ({html: wrap.innerHTML, logs: logs.slice(), armFailed: pimArmFailed, entraFailed: pimEntraFailed, activeFailed: pimActiveFailed});
"""


@needs_node
def test_panel_renders_an_arm_failure_notice_while_entra_roles_are_present():
    out = run_node(NOTICE_RUN + r"""
fetchImpl = async (url) => okActive(url) || okJson({eligible: url.includes('planes=entra') ? [role] : [], arm_available: false,
                                                    arm_error: 'ARM sign-in unavailable', tenant_notes: []});
await loadPimData({fresh: false});
console.log(JSON.stringify(out()));
""")
    assert "Global Reader" in out["html"] and "ARM load failed" in out["html"] and "Retry" in out["html"], out["html"]
    assert out["logs"] == [], out


@needs_node
def test_panel_renders_an_arm_timeout_notice_while_entra_roles_are_present():
    out = run_node(NOTICE_RUN + r"""
fetchImpl = async (url) => {
  if (url.includes('planes=arm')) { const e = new Error('timed out'); e.name = 'TimeoutError'; throw e; }
  return okActive(url) || okJson({eligible: [role], arm_available: true, tenant_notes: []});
};
await loadPimData({fresh: false});
console.log(JSON.stringify(out()));
""")
    assert out["armFailed"] is True and "Global Reader" in out["html"], out
    assert "ARM load failed" in out["html"] and "Retry" in out["html"], out["html"]
    assert out["logs"] == [], out


@needs_node
def test_panel_renders_an_entra_phase_failure_notice_when_cached_roles_are_shown():
    out = run_node(NOTICE_RUN + r"""
pimEligible = [role];
fetchImpl = async (url) => {
  if (url.includes('planes=entra')) throw new TypeError('Failed to fetch');
  return okActive(url) || okJson({eligible: [], arm_available: true, tenant_notes: []});
};
await loadPimData({fresh: false});
console.log(JSON.stringify(out()));
""")
    assert out["entraFailed"] is True and "Global Reader" in out["html"], out
    assert "Entra refresh failed" in out["html"] and "Retry" in out["html"], out["html"]
    assert out["logs"] == [], out


@needs_node
def test_panel_renders_a_refresh_active_failure_notice_and_clears_it_on_success():
    out = run_node(NOTICE_RUN + r"""
pimEligible = [role]; pimLoadState = 'loaded';
fetchImpl = async () => { throw new TypeError('Failed to fetch'); };
await refreshActive(true);
const failed = out();
fetchImpl = async () => okJson({active: [], tenant_notes: []});
await refreshActive(true);
console.log(JSON.stringify({failed, healed: out()}));
""")
    assert out["failed"]["activeFailed"] is True and "Active-role check failed" in out["failed"]["html"], out["failed"]
    assert "Global Reader" in out["failed"]["html"] and "Retry" in out["failed"]["html"]
    assert out["failed"]["logs"] == [] and out["healed"]["logs"] == []
    assert "Active-role check failed" not in out["healed"]["html"], out["healed"]["html"]


@needs_node
def test_panel_shows_no_failure_notice_when_everything_succeeds():
    out = run_node(NOTICE_RUN + r"""
fetchImpl = async (url) => okActive(url) || okJson({eligible: [role], arm_available: true, tenant_notes: []});
await loadPimData({fresh: false});
console.log(JSON.stringify(out()));
""")
    assert "Global Reader" in out["html"] and "failed" not in out["html"] and out["logs"] == [], out


# ------------------------------------------------------------------ Panel text is safe by construction
def _renderpim_body() -> str:
    return _fn("renderPimRoles")


@needs_node
def test_safe_tenant_note_replaces_raw_aadsts_text_with_the_friendly_sentence():
    out = run_node(r"""
const raw = [
  'Graph token failed AADSTS50058: session expired. Trace ID: 0a1b Correlation ID: 9f8e Timestamp: 2026-10-24 10:00:00Z',
  'ARM sign-in unavailable (AADSTS70043: token expired) Trace ID: 77',
  'Correlation ID: 1 only', 'Timestamp: 2026-10-24 only',
];
console.log(JSON.stringify(raw.map(safeTenantNote)));
""")
    assert len(out) == 4
    for shown in out:
        assert not re.search(r"AADSTS|Trace ID|Correlation ID|Timestamp:", shown), shown
        assert "Fix:" in shown or "see the server log" in shown, f"friendly sentence names no next step: {shown}"
    assert out[1].startswith("Azure resource (ARM) sign-in is unavailable") and out[0].startswith("Sign-in problem")


@needs_node
def test_safe_tenant_note_passes_a_plain_note_through_unchanged():
    out = run_node(r"""
const plain = ['tenant skipped', 'ARM sign-in unavailable. Fix: sign in again', 'a'.repeat(300), 'T\u00e9nant \u2013 caf\u00e9', ''];
console.log(JSON.stringify({plain, shown: plain.map(safeTenantNote)}));
""")
    assert out["shown"] == out["plain"]


def test_panel_notes_are_rendered_with_textcontent_through_safe_tenant_note():
    body = _renderpim_body()
    lines = [ln for ln in body.splitlines() if "pimActiveStaleNames" in ln or "Active roles could not be confirmed" in ln]
    assert lines, "renderPimRoles renders no active-state-unknown indicator. Fix: add it (Task 37c)"
    assert "_pimTenantLabel(" in "\n".join(lines) and ".textContent" in "\n".join(lines), lines
    assert "safeTenantNote(" in _fn("_pimTenantLabel") and "_pimCleanText(" in _fn("_pimTenantLabel"), "the label helper must use the shared cleaner and the marker classifier"
    assert "_pimCleanText(" in _fn("_pimFailLine"), "_pimFailLine and the indicator must share ONE cleaner. Fix: call _pimCleanText from both"
    assert "createElement" in body and "appendChild" in body
    assert not any("innerHTML" in ln and "Active roles could not be confirmed" in ln for ln in body.splitlines()), \
        "the indicator is built with innerHTML. Fix: build it with textContent"
    assert SRC.count("safeTenantNote(n.note)") == 2, "both activation tenant-note sites use safeTenantNote(n.note)"


def test_no_innerHTML_added():
    assert SRC.count("innerHTML") <= INNERHTML_BASELINE, \
        f"innerHTML occurrences grew to {SRC.count('innerHTML')} (baseline {INNERHTML_BASELINE}). Fix: build new panel text with textContent"
    assert SRC.count("style=\"") <= 184, "inline style budget grew. Fix: reuse a class"


STALE_RUN = NOTICE_RUN + r"""
const text = () => wrap.innerHTML.replace(/<[^>]*>/g, ' ') + ' ' + wrap.kids.map(k => k.textContent).join(' ');
const staleNote = {tenant_id: 't2', tenant_name: 'Contoso West', note: 'Graph token failed AADSTS50058 Trace ID: 0a1b Correlation ID: 9f Timestamp: 2026'};
"""


@needs_node
def test_the_removed_log_lines_each_have_a_panel_indicator():
    out = run_node(STALE_RUN + r"""
const res = {};
// 1. ARM reports itself unavailable
fetchImpl = async (url) => okActive(url) || okJson({eligible: url.includes('planes=entra') ? [role] : [], arm_available: false, tenant_notes: []});
logs.length = 0; await loadPimData({fresh: false}); res.armUnavailable = {text: text(), logs: logs.slice()};
// 2. ARM fetch times out
fetchImpl = async (url) => { if (url.includes('planes=arm')) { const e = new Error('t'); e.name = 'TimeoutError'; throw e; }
  return okActive(url) || okJson({eligible: [role], arm_available: true, tenant_notes: []}); };
logs.length = 0; await loadPimData({fresh: false}); res.armTimeout = {text: text(), logs: logs.slice()};
// 3. active state UNKNOWN: a tenant's enumeration failed
fetchImpl = async (url) => url.includes('/api/pim/active') ? okJson({active: [], tenant_notes: [staleNote]})
  : okJson({eligible: [role], arm_available: true, tenant_notes: []});
logs.length = 0; await loadPimData({fresh: false}); res.activeUnknown = {text: text(), logs: logs.slice()};
// 4. healed: a clean refresh clears the indicator
fetchImpl = async (url) => okActive(url) || okJson({eligible: [role], arm_available: true, tenant_notes: []});
logs.length = 0; await loadPimData({fresh: false}); res.healed = {text: text(), logs: logs.slice()};
console.log(JSON.stringify(res));
""")
    for k in ("armUnavailable", "armTimeout", "activeUnknown", "healed"):
        assert out[k]["logs"] == [], f"{k}: the page wrote an Activity Log line {out[k]['logs']}"
    assert "Azure resource roles could not be loaded" in out["armUnavailable"]["text"], out["armUnavailable"]
    assert "Azure resource roles could not be loaded" in out["armTimeout"]["text"], out["armTimeout"]
    unknown = out["activeUnknown"]["text"]
    assert "Active roles could not be confirmed for Contoso West" in unknown, unknown
    assert "not confirmed inactive" in unknown, "the indicator must say what it means in words"
    assert "could not be confirmed" not in out["healed"]["text"], out["healed"]["text"]


@needs_node
def test_active_unknown_indicator_lists_each_tenant_and_uses_a_dom_node_with_the_amber_class():
    out = run_node(STALE_RUN + r"""
const notes = [staleNote, {tenant_id: 't3', note: 'cache_miss'}, {tenant_id: 't4', tenant_name: '<b>x</b>', note: ''}];
fetchImpl = async (url) => url.includes('/api/pim/active') ? okJson({active: [], tenant_notes: notes})
  : okJson({eligible: [role], arm_available: true, tenant_notes: []});
await loadPimData({fresh: false});
console.log(JSON.stringify({kids: wrap.kids, html: wrap.innerHTML}));
""")
    texts = [k["textContent"] for k in out["kids"]]
    assert len(texts) == 3 and all("Active roles could not be confirmed for" in t for t in texts), texts
    assert any("confirmed for tenant name not set:" in t for t in texts) and any("confirmed for <b>x</b>:" in t for t in texts), texts
    assert all(k["className"] == "act-warn" for k in out["kids"]), out["kids"]
    assert "<b>x</b>" not in out["html"] and "Active roles could not" not in out["html"]


@needs_node
def test_activation_tenant_notes_pass_through_safe_tenant_note():
    out = run_node(r"""
const raw = 'Graph token failed AADSTS50058 Trace ID: 0a1b Correlation ID: 9f Timestamp: 2026';
fetchImpl = async (url) => url.includes('/activate/status/') ? okJson({status: 'complete', results: [], tenant_notes: [{tenant_id: 't1', tenant_name: 'T1', note: raw}]})
  : okJson({eligible: [], arm_available: true, active: [], tenant_notes: []});
await pimPollActivateJob('j1');
const done = logs.slice(); logs.length = 0;
fetchImpl = async () => okJson({status: 'error', error: raw});
await pimPollActivateJob('j2');
console.log(JSON.stringify({done, failed: logs.slice()}));
""")
    assert len(out["done"]) == 1 and out["done"][0].startswith("warn:PIM: tenant T1 skipped during activation: Sign-in problem"), out
    assert len(out["failed"]) == 1 and out["failed"][0].startswith("err:PIM: activation job failed") and "Sign-in problem" in out["failed"][0], out
    for line in out["done"] + out["failed"]:
        assert not re.search(r"AADSTS|Trace ID|Correlation ID|Timestamp:", line), line


@needs_node
def test_indicator_text_contains_no_aadsts_or_trace_id():
    out = run_node(STALE_RUN + r"""
const nasty = 'Contoso AADSTS70043 Trace ID: 1 Correlation ID: 2 Timestamp: 3';
fetchImpl = async (url) => url.includes('/api/pim/active')
  ? okJson({active: [], tenant_notes: [staleNote, {tenant_id: 't9', tenant_name: nasty, note: nasty}]})
  : okJson({eligible: url.includes('planes=entra') ? [role] : [], arm_available: false, arm_error: nasty, tenant_notes: [staleNote]});
await loadPimData({fresh: false});
console.log(JSON.stringify({text: text(), kids: wrap.kids.map(k => k.textContent)}));
""")
    stale = [k for k in out["kids"] if "Active roles could not be confirmed" in k]
    assert len(stale) == 2, out   # the eligible-phase skipped note adds its own panel line (B6-F3), tested in test_pim_panel_notes_ui.py
    assert not re.search(r"AADSTS|Trace ID|Correlation ID|Timestamp:", out["text"]), out["text"]


# ------------------------------------------------------------------ Follow-up checks
def _label_run(names_js: str) -> list:
    return run_node(STALE_RUN + f"""
const names = {names_js};
fetchImpl = async (url) => url.includes('/api/pim/active') ? okJson({{active: [], tenant_notes: names.map((n, i) => ({{tenant_id: 'tid' + i, tenant_name: n, note: ''}}))}})
  : okJson({{eligible: [role], arm_available: true, tenant_notes: []}});
await loadPimData({{fresh: false}});
console.log(JSON.stringify(wrap.kids.map(k => k.textContent)));
""")


PREFIX = "\u26A0 Active roles could not be confirmed for "
SUFFIX = ": timers and status may be stale, not confirmed inactive"
MARKER = re.compile(r"aadsts|trace\s*id|correlation\s*id|timestamp\s*:|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


@needs_node
def test_indicator_name_keeps_the_readable_tenant_name_and_strips_marker_text_case_insensitively():
    cases = {   # hostile name -> the readable part that must survive
        "Contoso aadsts50058": "Contoso",
        "Contoso AADS\u200bTS50058": "Contoso",
        "Contoso Trace\u00a0ID: 0a1b2c3d": "Contoso",
        "Contoso correlation   id: 9f8e7d6c": "Contoso",
        "Contoso Timestamp: 2026-10-24": "Contoso 2026-10-24",
        "Contoso 1a2b3c4d-1111-2222-3333-444455556666": "Contoso",
    }
    out = _label_run(json.dumps(list(cases)))
    assert len(out) == len(cases), out
    for text, keep in zip(out, cases.values()):
        assert text == PREFIX + keep + SUFFIX, f"{text!r} != readable name {keep!r}"
        assert not MARKER.search(text.replace("\u200b", "")), text


@needs_node
def test_indicator_name_is_capped_stripped_of_bidi_and_never_markup_or_a_non_string():
    out = _label_run(r"""['x'.repeat(5000), 'Fab\u202erikam', '<img src=x onerror=alert(1)>', {a: 1}, 'Ct\u0007r\nl\ttenant', null, '   ']""")
    assert len(out) == 7, out
    name = out[0][len(PREFIX):-len(SUFFIX)]
    assert name == "x" * 120, f"name not capped at 120: {len(name)}"
    assert out[1] == PREFIX + "Fab rikam" + SUFFIX and "\u202e" not in "".join(out)
    assert out[2] == PREFIX + "<img src=x onerror=alert(1)>" + SUFFIX, "markup stays literal text in a textContent node"
    assert out[3].startswith(PREFIX) and out[3].endswith(SUFFIX)
    assert out[4] == PREFIX + "Ct r l tenant" + SUFFIX
    assert out[5] == PREFIX + "tenant name not set" + SUFFIX, "no tenant_name reads as unset, never as the tenant id"
    assert out[6] == PREFIX + "a tenant" + SUFFIX, "a blank name falls back to 'a tenant'"
    assert all(re.sub(r"[ -~\u26A0]", "", t) == "" for t in out[:1] + out[4:]), "only printable text and the warning sign"


@needs_node
def test_pim_fail_line_and_the_indicator_share_one_cleaner():
    out = run_node(r"""
console.log(JSON.stringify({a: _pimCleanText('a\u200bb\u0007c\u202ed  \u00a0 e'), b: _pimCleanText('x'.repeat(300), 120).length,
  c: _pimFailLine('dry-run', new Error('AADS\u200bTS1 Trace ID: 1'), 'retry'), d: _pimFailLine('dry-run', new Error('a\u200bb'), 'retry')}));
""")
    assert out["a"] == "ab c d e" and out["b"] == 120
    assert "AADSTS" not in out["c"] and "sign-in problem" in out["c"], "a zero-width split marker must not slip through _pimFailLine either"
    assert out["d"] == "PIM: dry-run failed: ab. Fix: retry"


@needs_node
def test_indicator_has_one_line_per_stale_tenant_even_when_the_server_repeats_a_note():
    out = _label_run(r"""['Contoso', 'Contoso', 'Fabrikam', 'Contoso']""")
    assert out == [PREFIX + "Contoso" + SUFFIX, PREFIX + "Fabrikam" + SUFFIX], out


@needs_node
def test_sign_out_and_a_new_sign_in_clear_the_stale_active_state_indicator():
    out = run_node(STALE_RUN + r"""
const stale = async () => { fetchImpl = async (url) => url.includes('/api/pim/active') ? okJson({active: [], tenant_notes: [staleNote]})
  : okJson({eligible: [role], arm_available: true, tenant_notes: []}); pimAuth = {authenticated: true, username: 'old'}; pimEligible = []; await loadPimData({fresh: false}); };
const res = {};
await stale(); res.before = wrap.kids.length;
fetchImpl = async () => okJson({authenticated: false});
await pimSignOut();
pimAuth = {authenticated: true, username: 'new'}; pimEligible = [role]; pimLoadState = 'loaded'; renderPimRoles();
res.afterSignOut = {kids: wrap.kids.length, tenants: pimActiveStaleTenants.slice(), names: pimActiveStaleNames.slice()};
await stale(); res.again = wrap.kids.length;
fetchImpl = async (url) => url.includes('/auth/login') ? okJson({username: 'new', tenants: []}) : url.includes('/auth/status') ? okJson({authenticated: true, username: 'new'})
  : url.includes('/api/pim/active') ? new Promise(() => {}) : okJson({eligible: [role], arm_available: true});
pimSignIn();
for (let i = 0; i < 20; i++) await Promise.resolve();
res.afterSignIn = {tenants: pimActiveStaleTenants.slice(), names: pimActiveStaleNames.slice()};
console.log(JSON.stringify(res));
""")
    assert out["before"] == 1 and out["again"] == 1, out
    assert out["afterSignOut"] == {"kids": 0, "tenants": [], "names": []}, out
    assert out["afterSignIn"] == {"tenants": [], "names": []}, out


@needs_node
def test_the_aadsts_marker_alone_and_the_trace_id_marker_alone_are_each_replaced():
    out = run_node(r"""console.log(JSON.stringify([safeTenantNote('failed AADSTS50058 only'), safeTenantNote('failed. Trace ID: 0a1b only')]))""")
    for shown in out:
        assert shown == "Sign-in problem for this tenant; see the server log", shown


@needs_node
def test_the_pim_activate_submit_handler_passes_tenant_notes_through_safe_tenant_note():
    out = run_node(r"""
const raw = 'Graph token failed AADSTS50058 Trace ID: 0a1b Correlation ID: 9f Timestamp: 2026';
pimAuth = {authenticated: true, username: 'u'};
let pending; globalThis.showConfirm = (o) => { pending = o.onConfirm(); }; globalThis.showAutoConfirm = globalThis.showConfirm;
fetchImpl = async (url, opts) => {
  if (url.includes('/api/pim/activate')) { const body = JSON.parse(opts.body);
    return okJson(body.confirm ? {results: [], tenant_notes: [{tenant_id: 't1', tenant_name: 'T1', note: raw}]} : {results: [{display_name: 'R', status: 'staged', plane: 'entra'}]}); }
  return okJson({eligible: [], arm_available: true, active: [], tenant_notes: []});
};
await pimStageThenSubmit('/api/pim/activate', {confirm: false}, {confirm: true}, 'Activate', false);
await pending;
console.log(JSON.stringify(logs));
""")
    skipped = [l for l in out if "skipped during activation" in l]
    assert len(skipped) == 1 and skipped[0] == "warn:PIM: tenant T1 skipped during activation: Sign-in problem for this tenant; see the server log", out
    assert not any(re.search(r"AADSTS|Trace ID|Correlation ID|Timestamp:", l) for l in out), out


# ------------------------------------------------------------------ B1: no id or 8-char prefix in visible tenant text
_ID_HARNESS = r"""
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const tid = crypto.randomUUID(), tid2 = crypto.randomUUID();
const shown = (s) => String(s);
function noId(text, label) { for (const id of [tid, tid2]) for (const bad of [id, id.slice(0, 8)])
  assert.ok(!String(text).includes(bad), label + ' shows ' + bad + ': ' + text); }
const logs = [], calls = [];
const addLog = (lvl, msg) => { logs.push(lvl + ':' + msg); };
const _page_esc = %s;
const esc = _page_esc;
"""


def _id_run(fns, body: str, pre: str = ""):
    if not NODE:
        pytest.skip("node required")
    esc_src = re.search(r"^function esc\(s\)\{.*?\}$", SRC, re.M).group(0)
    script = (_ID_HARNESS % "((s) => String(s))" + esc_src.replace("function esc(", "function esc2(") + "\n" + pre + "\n"
              + "\n".join(_fn(n) for n in fns) + "\n(async () => {\n" + body + "\nconsole.log('ok');\n})().catch(e => { console.log('ERR ' + e.stack); process.exit(3); });")
    r = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr


@needs_node
def test_reset_submit_logs_the_tenant_name_never_the_id_and_posts_the_id():
    _id_run(["tenantNameOrUnset", "resetModalClose"], r"""
for (const [name, want] of [[undefined, 'tenant name not set'], ['Contoso', 'Contoso']]) {
  logs.length = 0; calls.length = 0;
  _resetModalScope = 'pim-tenant:' + tid; _resetModalName = name;
  await authResetModalSubmit();
  assert.equal(calls[0].body.scope, 'pim-tenant:' + tid, 'API payload keeps the id');
  assert.equal(logs.length, 1);
  noId(logs[0], 'reset log'); assert.ok(logs[0].includes(want), logs[0]);
}
logs.length = 0; _resetModalScope = 'ro'; _resetModalName = null; await authResetModalSubmit();
assert.equal(logs[0], 'ok:[Reset] cleared: ro');
""", pre=r"""
let _resetModalScope = null, _resetModalName = null;
const document = {getElementById: () => ({textContent: ''}), };
async function apiCall(m, path, body) { calls.push({m, path, body}); return {}; }
function refreshPimAuth() {} function refreshRoStatus() {} function refreshRwStatus() {} function refreshVaultTierCards() {}
""")


@needs_node
def test_unnamed_tenants_show_no_id_in_group_header_counts_arm_select_and_identity_menu():
    _id_run(["tenantNameOrUnset", "renderPimRoles", "pimAppendNotes", "actPerTenantCounts", "populateArmTenantSelect", "renderIdentity"], r"""
// group header
pimEligible = [{id: 'a', match_key: 'a', plane: 'entra', display_name: 'R1', tenant_id: tid},
               {id: 'b', match_key: 'b', plane: 'entra', display_name: 'R2', tenant_id: tid2}];
pimAuth = {authenticated: true, username: 'u'}; renderPimRoles(); noId(wrap.innerHTML, 'group header'); assert.ok(wrap.innerHTML.includes('tenant name not set'));
// per-tenant counts
const counts = actPerTenantCounts({rows: [{tenant_id: tid}, {tenant_id: tid2, tenant_name: 'Fabrikam'}], row_count: 2});
noId(counts, 'counts'); assert.ok(counts.includes('tenant name not set') && counts.includes('Fabrikam'));
// ARM select (option value stays the id, visible text must not)
populateArmTenantSelect();
const visible = armSel.innerHTML.replace(/value="[^"]*"/g, '');
noId(visible, 'arm select'); assert.ok(visible.includes('tenant name not set'));
// identity menu
pimAuth = {client_id_set: true, authenticated: true, username: 'u', tenants: [{is_home: false, class: 'x', tenant_id: tid, message: 'm'}]};
renderIdentity(); noId(idEl.innerHTML, 'identity menu'); assert.ok(idEl.innerHTML.includes('Re-authenticate tenant name not set'));
""", pre=r"""
let serverOnline = true, pimArmLoading = false, pimArmFailed = false, pimLoadState = 'loaded', pimActiveStaleTenants = [], pimActiveStaleNames = [];
let pimEntraFailed = false, pimActiveFailed = false, pimSel = new Set(), pimDurOverride = {}, pimSortState = {field: null}, pimEligible = [], _pimBusy = false, _pimBusyPainted = false;
let pimAuth = {}, _degradedTenants = [], pimEligibleNotes = [];
const PIM_PLANE_LABEL = {entra: 'Role', arm: 'Resource'};
const wrap = {innerHTML: '', _kids: [], appendChild(k) { return k; }};
const armSel = {innerHTML: '', value: ''}, idEl = {innerHTML: '', textContent: '', appendChild() {}};
const document = {getElementById: (id) => id === 'pim-roles' ? wrap : id === 'arm-tenant' ? armSel : id === 'identity' ? idEl : null,
                  createElement: () => ({className: '', textContent: ''})};
const selKey = (r) => r.match_key, pimSortIco = () => '', fmtH = String, fmtDur = String, roleRowHtml = () => '', armValidate = () => {};
const pimSetEligCount = () => {}, updatePimSummary = () => {}, startPimTickers = () => {}, updatePimSelBar = () => {}, _pimTenantLabel = String;
const _healthEl = () => ({}), pimSignIn = () => {};
""")
