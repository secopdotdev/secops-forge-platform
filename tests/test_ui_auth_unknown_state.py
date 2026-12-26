"""The page honours `state:"unknown"` from GET /api/pim/auth/status.

A transient failure (the server could not build the sign-in app, or the request itself failed) must never read as
"signed out". While unknown the page keeps the last known sign-in state, or, with none, says "Checking sign-in..."
(text only, existing idle class) and asks again at the next normal 15 minute poll. Node harness (fake clock and timers,
same style as tests/test_ui_pim_cadence.py) running the real functions extracted from docs/app-prototype.html.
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
WORDS = "Checking sign-in..."


def _fn(name: str) -> str:
    """The text of function `name`, found by matching braces (strings and template literals are skipped)."""
    m = re.search(r"^(?:async )?function %s\(" % re.escape(name), SRC, re.M)
    assert m, f"function {name} not found"
    i = SRC.index("{", SRC.index(")", m.start()))
    depth = 0
    while True:
        c = SRC[i]
        if c in "'\"`":
            q = c
            i += 1
            while SRC[i] != q:
                i += 2 if SRC[i] == "\\" else 1
        elif SRC.startswith("//", i):
            i = SRC.index("\n", i)
            continue
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return SRC[m.start():i + 1]
        i += 1


HARNESS = r"""
let clock = 1000000, timers = [], nid = 1;
Date.now = () => clock;
globalThis.setTimeout = (f, ms) => { const t = {id: nid++, f, ms, at: clock + ms}; timers.push(t); return t.id; };
globalThis.clearTimeout = (id) => { timers = timers.filter(t => t.id !== id); };
const tick = () => new Promise(r => setImmediate(r));
async function settle() { for (let i = 0; i < 6; i++) await tick(); }
async function advance(ms) {
  const end = clock + ms;
  for (;;) {
    const due = timers.filter(t => t.at <= end).sort((a, b) => a.at - b.at || a.id - b.id)[0];
    if (!due) break;
    clock = due.at; timers = timers.filter(t => t !== due); due.f(); await settle();
  }
  clock = end;
}
let allowOldHtml = false;   // only the pre-existing known-state branches may write innerHTML, and only when a test opts in
class El { constructor(tag){ this.tag = tag; this.className = ''; this._t = ''; this._h = ''; this.childNodes = []; this.onclick = null;
    for (const p of ['outerHTML', 'style']) Object.defineProperty(this, p, {get(){ throw new Error(p + ' read'); },
      set(){ throw new Error(p + ' written'); }});
    Object.defineProperty(this, 'innerHTML', {get(){ throw new Error('innerHTML read'); },
      set(v){ if (!allowOldHtml) throw new Error('innerHTML written'); this._h = String(v); }}); }
  set textContent(v){ this._t = String(v); if (v === '') this.childNodes = []; } get textContent(){ return this._t; }
  appendChild(c){ this.childNodes.push(c); return c; } setAttribute(){ throw new Error('setAttribute'); } }
const els = {};
const document = {createElement: t => new El(t), getElementById: id => els[id] || (els[id] = new El('div'))};
const dump = e => ({cls: e.className, text: e.textContent, kids: e.childNodes.map(dump)});
const calls = [];
let respond = () => ({});
async function apiCall(method, path) { calls.push(path); const r = respond(path); if (r instanceof Error) throw r; return r; }
let serverOnline = true;
let pimAuth = {authenticated: false, username: null, client_id_set: true};
let _pimAuthRecheck = null, pimActiveMap = {}, pimEligible = [], loads = 0, roleRenders = 0, pimLoadedAt = 0;
const PIM_RECONCILE_BASE = 900000;
const esc = (s) => String(s), fmtDur = String, pimSignIn = function pimSignIn() {}, _setDot = () => {};
const renderIdentity = () => {}, renderPimAuth = () => {}, updatePimSummary = () => {}, pimSetEligCount = () => {};
const loadPimData = async () => { loads++; };
const renderPimRoles = () => { roleRenders++; };
function _healthEl(tag, cls, text){ const e = document.createElement(tag); if(cls) e.className = cls; if(text != null) e.textContent = String(text); return e; }
"""


def run_node(body: str, names=("refreshPimAuth",), pre: str = "") -> dict:
    code = "\n".join(_fn(n) for n in names)
    script = HARNESS + pre + code + "\n(async () => {\n" + body + "\n})().catch(e => { console.log('ERR ' + e.stack); process.exit(3); });"
    r = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


UNKNOWN = "{authenticated: false, state: 'unknown', username: null, client_id_set: true, tenants: []}"


@needs_node
def test_unknown_with_no_prior_state_is_unknown_not_signed_out_and_asks_again_in_15_minutes():
    out = run_node("""
respond = () => (%s);
await refreshPimAuth(); await refreshPimAuth();
const first = {state: pimAuth.state, authenticated: pimAuth.authenticated, timers: timers.map(t => t.ms)};
respond = () => ({authenticated: true, state: 'authenticated', username: 'u', client_id_set: true, tenants: []});
await advance(899999); const early = calls.length;
await advance(1);
console.log(JSON.stringify({first, early, calls, after: pimAuth.state, loads, timers: timers.length}));
""" % UNKNOWN)
    assert out["first"] == {"state": "unknown", "authenticated": False, "timers": [900000]}, out   # one timer, never faster
    assert out["early"] == 2 and out["calls"] == ["/api/pim/auth/status"] * 3, out                # the re-check is a plain poll, no fresh=1
    assert out["after"] == "authenticated" and out["loads"] == 1 and out["timers"] == 0, out      # signed in: roles load, no more timers


@needs_node
@pytest.mark.parametrize("prior", [
    "{authenticated: true, state: 'authenticated', username: 'u@x.test', client_id_set: true, tenants: []}",
    "{authenticated: false, state: 'unauthenticated', username: null, client_id_set: true, tenants: []}",
    "{authenticated: true, username: 'old', client_id_set: true}",     # a response from before the state field existed
])
def test_unknown_keeps_the_previously_known_sign_in_state(prior):
    out = run_node("""
pimAuth = %s; const before = JSON.stringify(pimAuth);
respond = () => (%s);
await refreshPimAuth();
console.log(JSON.stringify({same: JSON.stringify(pimAuth) === before, timers: timers.map(t => t.ms)}));
""" % (prior, UNKNOWN))
    assert out == {"same": True, "timers": [900000]}, out


@needs_node
def test_a_failed_request_is_treated_like_unknown_in_both_directions():
    out = run_node("""
respond = () => new Error('HTTP 500');
await refreshPimAuth();
const none = {state: pimAuth.state, auth: pimAuth.authenticated};
pimAuth = {authenticated: true, state: 'authenticated', username: 'u'};
await refreshPimAuth();
console.log(JSON.stringify({none, kept: pimAuth.authenticated, username: pimAuth.username}));
""")
    assert out == {"none": {"state": "unknown", "auth": False}, "kept": True, "username": "u"}, out


@needs_node
def test_a_definite_answer_replaces_the_state_and_schedules_nothing():
    out = run_node("""
pimAuth = {authenticated: true, state: 'authenticated', username: 'u'};
respond = () => ({authenticated: false, state: 'unauthenticated', username: null, client_id_set: true, tenants: []});
await refreshPimAuth();
console.log(JSON.stringify({auth: pimAuth.authenticated, state: pimAuth.state, timers: timers.length}));
""")
    assert out == {"auth": False, "state": "unauthenticated", "timers": 0}, out


@needs_node
def test_a_second_unknown_while_a_recheck_is_pending_adds_no_timer_and_the_fresh_flag_is_kept():
    out = run_node("""
respond = () => (%s);
await refreshPimAuth({fresh: true}); await refreshPimAuth(); await refreshPimAuth();
console.log(JSON.stringify({calls, timers: timers.length}));
""" % UNKNOWN)
    assert out == {"calls": ["/api/pim/auth/status?fresh=1", "/api/pim/auth/status", "/api/pim/auth/status"], "timers": 1}, out


RENDER_NAMES = ("renderIdentity", "renderPimAuth", "updatePimSummary", "renderPimRoles")
RENDER_PRE = """
const _degradedTenants = [];
function closeIdMenu(){} function toggleIdMenu(){} function openAuthResetModal(){}
let pimLoadState = 'idle', pimArmLoading = false, _pimBusy = false, _pimBusyPainted = false;
"""


def _render(body: str) -> dict:
    # the harness stubs of the renderers are replaced by the real ones for these tests
    pre = HARNESS.replace(
        "const renderIdentity = () => {}, renderPimAuth = () => {}, updatePimSummary = () => {}, pimSetEligCount = () => {};\n"
        "const loadPimData = async () => { loads++; };\nconst renderPimRoles = () => { roleRenders++; };\n",
        "const pimSetEligCount = () => {};\n")
    code = "\n".join(_fn(n) for n in RENDER_NAMES)
    script = pre + RENDER_PRE + code + "\n(async () => {\n" + body + "\n})().catch(e => { console.log('ERR ' + e.stack); process.exit(3); });"
    r = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_every_surface_says_checking_and_never_signed_out_while_unknown():
    out = _render("""
pimAuth = %s;
renderIdentity(); renderPimAuth(); updatePimSummary(); renderPimRoles();
console.log(JSON.stringify({identity: dump(els['identity']), panel: dump(els['pim-auth']), summary: dump(els['pim-sum-auth']),
                            roles: dump(els['pim-roles'])}));
""" % UNKNOWN)
    for key in ("identity", "panel", "roles"):
        kid = out[key]["kids"][0]
        assert kid["text"] == WORDS and ("ch-idle" in kid["cls"] or "pim-empty" in kid["cls"]), (key, out[key])
    assert [k["text"] for k in out["identity"]["kids"]] == [WORDS, "Sign in with Microsoft"]   # the way to sign in stays
    assert [k["text"] for k in out["panel"]["kids"]] == [WORDS, "Sign in with Microsoft"]
    assert out["summary"]["text"] == "CHECKING" and "SIGNED OUT" not in json.dumps(out)
    assert "Sign in to load your eligible roles" not in json.dumps(out)


@needs_node
@pytest.mark.parametrize("auth,summary", [
    ("{authenticated: false, state: 'unauthenticated', username: null, client_id_set: true}", "SIGNED OUT"),
    ("{authenticated: true, state: 'authenticated', username: 'u', client_id_set: true}", "SIGNED IN"),
])
def test_a_known_state_is_unchanged_by_the_unknown_branch(auth, summary):
    out = _render("""
allowOldHtml = true;
pimAuth = %s;
updatePimSummary(); renderPimRoles();
console.log(JSON.stringify({summary: dump(els['pim-sum-auth']).text, roles: els['pim-roles']._h, kids: els['pim-roles'].childNodes.length}));
""" % auth)
    assert out["summary"] == summary and WORDS not in json.dumps(out) and out["kids"] == 0


def test_each_surface_handles_unknown_and_refresh_writes_no_markup():
    """The renderers' unknown branches are exercised under a stub that throws on any innerHTML/style/setAttribute write
    (test above); here: every consumer names the state, and the refresh function itself has no markup at all."""
    for name in ("refreshPimAuth", "renderIdentity", "renderPimAuth", "renderPimRoles", "updatePimSummary"):
        assert re.search(r"state\s*===\s*'unknown'", _fn(name)), f"{name} does not handle the unknown state"
    body = _fn("refreshPimAuth")
    assert "innerHTML" not in body and "style" not in body


def test_the_recheck_timer_is_the_15_minute_poll_and_nothing_faster():
    assert re.search(r"_pimAuthRecheck\s*=\s*setTimeout\(.*\},\s*PIM_RECONCILE_BASE\s*\)", _fn("refreshPimAuth"), re.S), \
        "the unknown state re-checks at the normal poll cadence only"
