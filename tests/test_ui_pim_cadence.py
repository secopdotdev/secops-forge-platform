"""PIM frontend cadence (docs/app-prototype.html): 15 min timers, no reload inside 15 min, `fresh` only on operator actions.

Static scans of the page plus a node harness (fake clock + fake timers + a recording apiCall, same style as
tests/test_ui_core_poller.py) that evals the real PIM functions extracted from the page.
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
needs_node = pytest.mark.skipif(NODE is None, reason="node not installed")
MIN_PERIOD = 900000

# Timers that legitimately stay fast (key = enclosing top-level function, or the callback for top-level calls).
# pimPollActivateJob / watchRestart / _jobPoll: short job pollers that end on a terminal state, not PIM state polls.
# startPimTickers: the 1 s tick is local-only (pimTickOnce counts down; its 00:00 confirm is a one-shot).
# loadPimPrefs, activateAllPIM_api, pimActivateIR, pimDryRun: one-shot start-up / palette deferrals (200-500 ms).
# checkServer: only calls refreshPimAuth on the offline->online transition, not on every 30 s probe.
FAST_ALLOW = {"pimPollActivateJob", "watchRestart", "_jobPoll", "startPimTickers", "loadPimPrefs",
              "activateAllPIM_api", "pimActivateIR", "pimDryRun", "checkServer"}
PIM_REACH = re.compile(r"/api/pim|refreshActive|loadPimData|refreshPimAuth|pimInit|loadPimPrefs|schedulePimReconcile"
                       r"|refreshPimScheduleStatus|pimTickOnce|activateAllPIM_api|pimActivateIR|pimDryRun|checkServer")


def _fn(name: str) -> str:
    m = re.search(r"^(?:async )?function %s\(" % re.escape(name), SRC, re.M)
    assert m, f"function {name} not found"
    return SRC[m.start():SRC.index("\n}\n", m.start()) + 3]


def _scan_args(start: int):
    """Top-level args text of the call whose '(' ends at `start` (skips strings/comments); returns (args, end)."""
    depth, i, args, cur = 1, start, [], start
    while i < len(SRC):
        c = SRC[i]
        if SRC.startswith("//", i):
            i = SRC.index("\n", i); continue
        if SRC.startswith("/*", i):
            i = SRC.index("*/", i) + 2; continue
        if c in "'\"`":
            i += 1
            while SRC[i] != c:
                i += 2 if SRC[i] == "\\" else 1
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                args.append(SRC[cur:i]); return args, i
        elif c == "," and depth == 1:
            args.append(SRC[cur:i]); cur = i + 1
        i += 1
    raise AssertionError("unbalanced call")


def _enclosing(pos: int) -> str:
    ms = list(re.finditer(r"^(?:async )?function (\w+)\(", SRC[:pos], re.M))
    return ms[-1].group(1) if ms else ""


def _period(tok: str):
    tok = tok.strip()
    if tok == "pimReconcileDelay":  # starts at the base and only ever grows under backoff
        tok = "PIM_RECONCILE_BASE"
    if re.fullmatch(r"\d+", tok):
        return int(tok)
    m = re.search(r"\b(?:const|let|var)\s+%s\s*=\s*(\d+)" % re.escape(tok), SRC) if re.fullmatch(r"\w+", tok) else None
    return int(m.group(1)) if m else None


def _timers():
    for m in re.finditer(r"\b(setInterval|setTimeout)\(", SRC):
        args, _ = _scan_args(m.end())
        cb, per = args[0].strip(), (args[1] if len(args) > 1 else "")
        body = cb
        if re.fullmatch(r"\w+", cb):
            fm = re.search(r"^(?:async )?function %s\(" % re.escape(cb), SRC, re.M)
            if fm:
                body = SRC[fm.start():SRC.index("\n}\n", fm.start())]
        yield {"fn": _enclosing(m.start()), "cb": cb, "body": body, "period": _period(per), "per": per.strip(),
               "line": SRC.count("\n", 0, m.start()) + 1}


# ---------------------------------------------------------------- node harness
HARNESS = r"""
let clock = 1000000, timers = [], nid = 1;
Date.now = () => clock;
globalThis.setTimeout = (f, ms) => { const t = {id: nid++, f, ms, at: clock + ms, rep: false}; timers.push(t); return t.id; };
globalThis.setInterval = (f, ms) => { const t = {id: nid++, f, ms, at: clock + ms, rep: true}; timers.push(t); return t.id; };
globalThis.clearTimeout = globalThis.clearInterval = (id) => { timers = timers.filter(t => t.id !== id); };
const tick = () => new Promise(r => setImmediate(r));
async function settle() { for (let i = 0; i < 6; i++) await tick(); }
async function advance(ms) {
  const end = clock + ms;
  for (;;) {
    const due = timers.filter(t => t.at <= end).sort((a, b) => a.at - b.at || a.id - b.id)[0];
    if (!due) break;
    clock = due.at; if (due.rep) due.at += due.ms; else timers = timers.filter(t => t !== due);
    due.f(); await settle();
  }
  clock = end;
}
const calls = [];
let respond = (path) => ({});
async function apiCall(method, path) { calls.push(path); return respond(path); }
const live = (notes) => ({active: [{match_key: 'k', remaining_seconds: 10000000, display_name: 'x'}], tenant_notes: notes || []});
let serverOnline = true, _pimPollPaused = false, _pimSignInWarned = false, _pimAuthSeen = false;
let pimAuth = {authenticated: true, username: 'u'}, pimEligible = [], pimArmLoading = false, pimArmFailed = false;
let pimLoadState = 'idle', pimActiveMap = {}, pimActiveStaleTenants = [], pimActiveStaleNames = [], pimSettings = {}, pimTickTimer = null, pimPollTimer = null;
let pimActiveInFlight = false, _pimSettingsOk = false, _pimLoadGen = 0, _pimBusy = false, _pimBusyPainted = false, pimSettingsEpoch = 0, _pimRefusalSeen = {}, rwState = {unlocked: false};
const document = {getElementById: () => null};
const addLog = () => {}, esc = (s) => String(s), isBenignTenantNote = () => false, isUiConceptDuplicate = () => false;
const renderPimRoles = () => {}, updatePimSummary = () => {}, populateArmTenantSelect = () => {}, renderPimAuth = () => {};
const renderIdentity = () => {}, fmtDur = String, checkServer = async () => {};
const refreshPimScheduleStatus = () => apiCall('GET', '/api/pim/schedule');
const nav = (id) => id === 'pim' ? pimInit() : undefined;
respond = (p) => p.startsWith('/api/pim/auth/status') ? {authenticated: true, username: 'u'}
  : p.startsWith('/api/pim/eligible') ? {eligible: [], arm_available: true} : p.startsWith('/api/pim/active') ? live() : {};
"""


def _code() -> str:
    consts = SRC[SRC.index("const PIM_RECONCILE_BASE"):SRC.index("function startPimTickers")]
    names = ["startPimTickers", "pimHasLiveActivation", "schedulePimReconcile", "pimTickOnce", "pimInit",
             "refreshPimAuth", "loadPimData", "refreshActive", "pimLoadSettings", "pimSyncPlaneToggles", "pimActKey", "pimJustRender", "pimBindJustBlur", "pimCommitSettings", "pimPaintSettingsUi", "pimSafePaint", "pimSetBusyAttr", "pimRefuse", "pimReflectCommittedFlags"]
    return consts + "\n" + "\n".join(_fn(n) for n in names)


def run_node(body: str):
    script = HARNESS + _code() + "\n(async () => {\n" + body + "\n})().catch(e => { console.log('ERR ' + e.stack); process.exit(3); });"
    r = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


# ---------------------------------------------------------------- tests
def test_reconcile_base_is_at_least_900000():
    base = int(re.search(r"const PIM_RECONCILE_BASE\s*=\s*(\d+)", SRC).group(1))
    assert base >= MIN_PERIOD, f"PIM_RECONCILE_BASE={base}: PIM reconcile base below 15 min. Fix: set it to 900000"


def test_every_pim_polling_timer_period_is_at_least_900000_except_the_allow_list():
    seen = [t for t in _timers() if PIM_REACH.search(t["body"])]
    assert any(t["fn"] == "schedulePimReconcile" for t in seen), "scanner lost the PIM reconcile timer"
    bad = [f"line {t['line']} in {t['fn'] or t['cb']}: period {t['per']!r}={t['period']}" for t in seen
           if t["fn"] not in FAST_ALLOW and t["cb"] not in FAST_ALLOW and not (t["period"] and t["period"] >= MIN_PERIOD)]
    assert not bad, "PIM-reaching timer under 15 min: " + "; ".join(bad) + ". Fix: use PIM_RECONCILE_BASE or add to FAST_ALLOW with a reason"
    hard = [t for t in seen if t["fn"] == "startPimTickers" and t["cb"] != "pimTickOnce"]
    assert hard and all(t["period"] >= MIN_PERIOD for t in hard), "hard reconcile timer must stay >= 15 min"


@needs_node
def test_nav_pim_twice_within_15_min_loads_once():
    assert re.search(r"if \(id === 'pim'\) pimInit\(\);", SRC), "nav('pim') must call pimInit() with no force"
    out = run_node("""
      const entra = () => calls.filter(c => c === '/api/pim/eligible?planes=entra').length;
      await nav('pim'); const first = entra();
      await advance(600000); const before = calls.length;
      await nav('pim'); const secondNew = calls.slice(before).filter(c => c.startsWith('/api/pim'));
      await advance(300001); await nav('pim');
      console.log(JSON.stringify({first, secondNew, third: entra()}));
    """)
    assert out["first"] == 1
    assert out["secondNew"] == [], "nav inside 15 min issued /api/pim calls"
    assert out["third"] == 2, "nav after 15 min must reload once"


@needs_node
def test_degraded_active_counts_as_failure_for_backoff():
    out = run_node("""
      const delay = () => timers.find(t => t.id === pimPollTimer).ms;
      respond = (p) => live([{tenant_id: 't', note: 'enumeration failed'}]);
      pimActiveMap = {k: {remaining_seconds: 10000000}}; startPimTickers();
      const seq = [delay()];
      await advance(900000); seq.push(delay());
      await advance(1800000); seq.push(delay());
      await advance(3600000); seq.push(delay());
      respond = (p) => live([]); await advance(3600000); seq.push(delay());
      console.log(JSON.stringify(seq));
    """)
    assert out == [900000, 1800000, 3600000, 3600000, 900000]


@needs_node
def test_operator_actions_use_fresh_and_timers_do_not():
    out = run_node("""
      pimActiveMap = {k: {remaining_seconds: 10000000}}; startPimTickers();
      await advance(900000); const timerCalls = calls.splice(0);
      pimActiveMap = {k: {remaining_seconds: 2}}; await advance(2000); const expiry = calls.splice(0);
      await refreshActive(false, {fresh: true}); const op = calls.splice(0);
      await refreshActive(false); const plain = calls.splice(0);
      console.log(JSON.stringify({timerCalls, expiry, op, plain}));
    """)
    assert out["timerCalls"] and set(out["timerCalls"]) == {"/api/pim/active"}
    assert out["expiry"] == ["/api/pim/active?fresh=1"], "00:00 expiry confirm is operator-visible state: fresh"
    assert out["op"] == ["/api/pim/active?fresh=1"] and out["plain"] == ["/api/pim/active"]


@needs_node
def test_start_pim_tickers_does_not_restart_the_hard_reconcile_timer():
    out = run_node("""
      startPimTickers(); const ids1 = timers.map(t => t.id).sort(); await advance(600000);
      startPimTickers(); startPimTickers();
      const ids2 = timers.map(t => t.id).sort(); calls.length = 0;
      await advance(300000);
      console.log(JSON.stringify({same: JSON.stringify(ids1) === JSON.stringify(ids2), n: ids2.length, active: calls.filter(c => c.startsWith('/api/pim/active')).length}));
    """)
    assert out["same"] and out["n"] == 3, "startPimTickers re-created a running timer"
    assert out["active"] >= 1, "hard 15 min reconcile did not fire on schedule (it was restarted)"


@needs_node
def test_401_resync_uses_auth_status_fresh():
    assert re.search(r"await refreshPimAuth\(\{fresh:\s*true\}\)", SRC[SRC.index("let _pimSignInWarned"):SRC.index("let BUILD_AT_LOAD")]), \
        "apiCall 401 resync must call refreshPimAuth({fresh:true})"
    api = SRC[SRC.index("let _pimSignInWarned = false;"):SRC.index("let BUILD_AT_LOAD")]
    script = r"""
const addLog = () => {}, renderPimRoles = () => {}, renderIdentity = () => {}, renderPimAuth = () => {}, updatePimSummary = () => {};
const isBenignTenantNote = () => false;
let serverOnline = true, SERVER_URL = '';
let pimAuth = {authenticated: true, username: 'u'};
const urls = [];
global.fetch = async (url) => { urls.push(url);
  if (url.includes('/api/pim/auth/status')) return {ok: true, json: async () => ({authenticated: true, username: 'u'})};
  return {ok: false, status: 401, statusText: 'x', json: async () => ({detail: {auth_state: 'unauthenticated', message: 'm'}})}; };
""" + _fn("refreshPimAuth") + "\n" + api + r"""
(async () => { try { await apiCall('GET', '/api/pim/eligible'); } catch (_) {} console.log(JSON.stringify({urls, paused: _pimPollPaused})); })();
"""
    r = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stdout + r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["urls"] == ["/api/pim/eligible", "/api/pim/auth/status?fresh=1"], out["urls"]
    assert out["paused"] is True, "the fresh auth/status resync must not clear the 401 poll pause"


def test_every_retry_and_reauth_button_calls_loadpimdata_with_fresh():
    onclicks = re.findall(r'onclick="loadPimData\(([^)]*)\)', SRC)
    assert len(onclicks) >= 2 and all(a == "{fresh:true}" for a in onclicks), f"Retry buttons: {onclicks}. Fix: onclick=\"loadPimData({{fresh:true}})\""
    # refreshPimAuth: its one 15 min re-check timer after state "unknown" is a timer, so it never passes fresh
    bare_ok = {"pimInit", "startPimTickers", "schedulePimReconcile", "refreshPimAuth"}
    bad = []
    for m in re.finditer(r"(?<!function )(?<![\w.])loadPimData\(", SRC):
        if "//" in SRC[SRC.rfind("\n", 0, m.start()):m.start()]:
            continue  # mention inside a line comment
        fn = _enclosing(m.start())
        args, _ = _scan_args(m.end())
        a = args[0].strip().replace(" ", "")
        if fn == "loadPimData":
            continue
        if fn in bare_ok:
            if a:
                bad.append((fn, a))
        elif a != "{fresh:true}":
            bad.append((fn, a))
    assert not bad, f"loadPimData callers without fresh: {bad}"
    for name in ("pimSignIn", "pimDeactivateRun", "pimPollActivateJob", "pimStageThenSubmit"):
        assert "loadPimData({fresh:true})" in _fn(name), f"{name} must reload with fresh"
    assert "refreshPimAuth({fresh:true})" in _fn("pimSignIn")


@needs_node
def test_retry_buttons_send_fresh_on_both_eligible_calls_and_timers_do_not():
    clicks = json.dumps(re.findall(r'onclick="(loadPimData\([^)]*\))"', SRC))
    out = run_node("const clicks = %s;" % clicks + """
      const perClick = [];
      for (const c of clicks) { calls.length = 0; await eval(c); await settle(); perClick.push(calls.slice()); }
      calls.length = 0;
      await advance(900000); await advance(900000); await nav('pim'); await advance(900000); await nav('pim');
      console.log(JSON.stringify({perClick, rest: calls.slice(), n: clicks.length}));
    """)
    want = ["/api/pim/eligible?planes=entra&fresh=1", "/api/pim/eligible?planes=arm&fresh=1", "/api/pim/active?fresh=1"]
    assert out["n"] >= 2
    for rec in out["perClick"]:
        assert all(w in rec for w in want), rec
    assert out["rest"], "no timer/nav traffic recorded"
    assert not [c for c in out["rest"] if "fresh" in c], [c for c in out["rest"] if "fresh" in c]
    assert {"/api/pim/eligible?planes=entra", "/api/pim/eligible?planes=arm", "/api/pim/active"} <= set(out["rest"])
