"""UI batch A (2026-10-28): correctness/state fixes in docs/app-prototype.html.

Slices the REAL page functions and runs them under node (same pattern as tests/test_ui_pim_activity_log.py).
Items: R2 (see tests/test_ui_server_liveness.py), R4, R7b, R7c, P1, P2, P4 and the walk's smaller "unexpected" items.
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
    return SRC[m.start():SRC.index("\n}\n", m.start()) + 3]


CORE = r"""
const logs = [], calls = [], toasts = [];
let serverOnline = true, rwState = {unlocked: false}, roState = {unlocked: false};
const pimDurLocal = {};
let pimSettings = {}, pimSel = new Set(), pimEligible = [], pimActiveMap = {};
let pimAuth = {authenticated: true}, pimArmLoading = false, pimLoadState = 'loaded', _pimSettingsOk = true, _pimLoadGen = 0, _pimBusy = false, _pimBusyPainted = false, pimSettingsEpoch = 0, _pimRefusalSeen = {}, paints = 0;
let _pimSchedBootstrapReminded = false, _pimPollPaused = false, pimLoadedAt = 0, schedResyncs = 0, rwResyncs = 0;
let pimActiveStaleTenants = [], pimActiveStaleNames = [], pimEligibleNotes = [], _pimAuthRecheck = null, _pimAuthSeen = false;
const PIM_RECONCILE_BASE = 900000;
const els = {};
let paintHook = null;
const mk = (id, extra) => (els[id] = Object.assign({id, value: '', checked: true, textContent: '', className: '', style: {}, attrs: {},
   listeners: {}, addEventListener(t, f) { this.listeners[t] = f; }, setAttribute(k, v) { this.attrs[k] = v; }, removeAttribute(k) { delete this.attrs[k]; }}, extra || {}));
const document = {getElementById: (id) => els[id] || null};
let respond = (method, path) => ({});
async function apiCall(method, path, body) { calls.push(method + ' ' + path + (body ? ' ' + JSON.stringify(body) : '')); return respond(method, path, body); }
const putCalls = () => calls.filter(c => c.startsWith('PUT '));
const conflict = () => { const e = new Error('RW is locked'); e.status = 409; return e; };
const _row = () => ({id: 'r1', match_key: 'entra|r1|/', display_name: 'Role', tenant_id: 't1', ir: false, excluded: false});
"""
# Stubs for page functions the sliced code calls; a stub is dropped when the test slices the real function of that name.
STUBS = {
    "addLog": "const addLog = (lvl, msg) => { logs.push(lvl + ':' + msg); };",
    "esc": "const esc = (s) => String(s);",
    "roleByIdx": "const roleByIdx = (i) => pimEligible[i];",
    "renderPimRoles": "const renderPimRoles = () => { paints++; if (typeof paintHook === 'function') paintHook(); };",
    "fmtDur": "const fmtDur = String;",
    "_setDot": "const _setDot = () => {};",
    "refreshPimScheduleStatus": "const refreshPimScheduleStatus = () => { schedResyncs++; };",
    "refreshRwStatus": "const refreshRwStatus = () => { rwResyncs++; };",
    "renderIdentity": "const renderIdentity = () => {};",
    "renderPimAuth": "const renderPimAuth = () => {};",
    "updatePimSummary": "const updatePimSummary = () => {};",
    "_pimCleanText": "const _pimCleanText = (t) => String(t);",
    "safeTenantNote": "const safeTenantNote = (t) => t;",
    "checkServer": "const checkServer = async () => {};",
    "refreshPimAuth": "const refreshPimAuth = async () => {};",
    "loadPimData": "const loadPimData = async () => {};",
    "renderPimSelBar": "",
}


def build(names, body, extra_pre=""):
    stubs = "\n".join(v for k, v in STUBS.items() if k not in names)
    code = "\n".join(_fn(n) for n in names)
    return (CORE + stubs + "\n" + extra_pre + "\n" + code
            + "\n(async () => {\n" + body + "\n})().catch(e => { console.log('ERR ' + e.stack); process.exit(3); });")


def run_node(body: str, *names: str, pre: str = ""):
    r = subprocess.run([NODE, "-e", build(names, body, pre)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stdout + r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


GATE_FNS = ("selKey", "pimWriteOk", "pimSyncPlaneToggles", "pimPaintSettingsUi", "pimSafePaint", "pimSetBusyAttr", "pimRefuse", "pimCommitSettings", "_pimFailLine", "toggleIR", "toggleExclude",
            "pimSetDur", "pimDurChoice", "setRoleDur", "clearRoleDur", "onPimPlaneToggle", "pimBindJustBlur", "onPimScheduleToggle", "pimLoadSettings")


def _gate(body: str):
    return run_node(body, *GATE_FNS)


# ------------------------------------------------------------------ P1
def test_pim_act_key_separates_tenants_and_all_four_sites_use_it():
    out = run_node("""
      const a = {match_key: 'entra|g|/', tenant_id: 'T1'}, b = {match_key: 'entra|g|/', tenant_id: 'T2'};
      console.log(JSON.stringify({ka: pimActKey(a), kb: pimActKey(b), none: pimActKey({match_key: 'k'})}));
    """, "pimActKey")
    assert out["ka"] != out["kb"] and out["none"] == "k|"
    assert SRC.count("pimActiveMap[pimActKey(") == 4      # write + three readers (row, tick, deactivate guard)
    assert "pimActiveMap[a.match_key]" not in SRC and "pimActiveMap[r.match_key]" not in SRC


def test_two_tenants_holding_the_same_role_keep_their_own_countdown():
    out = run_node("""
      pimEligible = [{match_key: 'm', tenant_id: 'T1'}, {match_key: 'm', tenant_id: 'T2'}];
      pimActiveMap = {}; [{match_key: 'm', tenant_id: 'T1', remaining_seconds: 100}, {match_key: 'm', tenant_id: 'T2', remaining_seconds: 5000}]
        .forEach(a => { pimActiveMap[pimActKey(a)] = a; });
      const rt = {}; for (let i = 0; i < 2; i++) els['rt-' + i] = rt[i] = {textContent: ''};
      pimTickOnce();
      console.log(JSON.stringify({keys: Object.keys(pimActiveMap).length, t0: rt[0].textContent, t1: rt[1].textContent}));
    """, "pimActKey", "pimTickOnce")
    assert out == {"keys": 2, "t0": "99", "t1": "4999"}


# ------------------------------------------------------------------ P2 / P4
# ------------------------------------------------------------------ R4
def test_signed_out_summary_has_no_stale_roles_and_eligible_shows_a_loading_marker():
    out = run_node(r"""
      for (const id of ['pim-sum-active', 'pim-sum-next', 'pim-sum-elig', 'pim-sum-auth']) mk(id);
      pimActiveMap = {a: {remaining_seconds: 900}, b: {remaining_seconds: 60}}; pimEligible = [1, 2, 3];
      updatePimSummary(); const inn = ['pim-sum-active', 'pim-sum-next', 'pim-sum-elig'].map(i => String(els[i].textContent));
      pimArmLoading = true; updatePimSummary(); const loading = String(els['pim-sum-elig'].textContent); pimArmLoading = false;
      pimAuth = {authenticated: false}; updatePimSummary();
      console.log(JSON.stringify({inn, loading, out: ['pim-sum-active', 'pim-sum-next', 'pim-sum-auth'].map(i => String(els[i].textContent))}));
    """, "updatePimSummary")
    assert out["inn"] == ["2", "60", "3"] and out["loading"] == "3…"
    assert out["out"] == ["0", "--:--:--", "SIGNED OUT"]


def test_sign_out_and_a_definitive_signed_out_status_clear_the_active_map():
    out = run_node(r"""
      let pimActiveStaleTenants = [], pimActiveStaleNames = [], pimEligibleNotes = [], _pimAuthRecheck = null;
      const PIM_RECONCILE_BASE2 = 1;
      pimActiveMap = {a: {remaining_seconds: 5}};
      respond = () => ({authenticated: false, state: 'signed-out'});
      await refreshPimAuth();
      const afterStatus = Object.keys(pimActiveMap).length;
      pimActiveMap = {a: {remaining_seconds: 5}}; respond = () => ({authenticated: true});
      pimAuth = {authenticated: true};
      await pimSignOut();
      console.log(JSON.stringify({afterStatus, afterSignOut: Object.keys(pimActiveMap).length}));
    """.replace("let pimActiveStaleTenants", "var pimActiveStaleTenants"), "refreshPimAuth", "pimSignOut")
    assert out == {"afterStatus": 0, "afterSignOut": 0}


def test_unlock_state_change_refreshes_health_once_per_transition():
    out = run_node(r"""
      const r = [];
      _noteUnlockState('ro', false); r.push(hits.length);      // first observation: nothing to compare
      _noteUnlockState('ro', false); r.push(hits.length);      // unchanged
      _noteUnlockState('ro', true); r.push(hits.length);       // unlock
      _noteUnlockState('rw', true); r.push(hits.length);       // other tier first seen
      _noteUnlockState('ro', false); r.push(hits.length);      // lock
      console.log(JSON.stringify(r));
    """, "_noteUnlockState", pre="const _unlockSeen = {ro:null, rw:null}; const hits = [];\n"
        "const refreshIntegrationHealth = () => hits.push('i'), refreshCredentialHealth = () => hits.push('c'), refreshDashboardCounts = () => hits.push('d');")
    assert out == [0, 0, 3, 3, 6]
    assert "const _unlockSeen = {ro:null, rw:null};" in SRC
    assert "_noteUnlockState('ro', roState.unlocked)" in _fn("refreshRoStatus") and "_noteUnlockState('rw', rwState.unlocked)" in _fn("refreshRwStatus")
    assert "_noteUnlockState" not in _fn("renderRoChip") + _fn("renderRwChip")     # placeholder renders must not record state


# ------------------------------------------------------------------ R7b
RUN_PRE = r"""
const _HEALTH_TILES = ['defender', 'sentinel', 'crowdstrike', 'graph'];
const _logLevel = (s) => s === 'ok' ? 'ok' : (s === 'error' ? 'err' : 'warn'), _statusLabel = String;
const refreshIntegrationHealth = () => {}, refreshCredentialHealth = () => {}, fmtTime = () => 't';
let lc = 0; const rows = [];
const toast = (lvl, msg) => toasts.push(lvl + ':' + msg);
els.lb = {prepend: (e) => rows.push(e)}; els.lc = {textContent: ''};
document.createElement = () => ({dataset: {}, set innerHTML(v) { this.h = v; }});
"""


def _run_addlog(body: str):
    return run_node(body, "addLog", "_reportRun", pre=RUN_PRE)


def test_run_all_emits_one_summary_toast_not_one_per_platform():
    out = _run_addlog(r"""
      const summary = {defender: {status: 'ok'}, sentinel: {status: 'error', detail: 'x'}, crowdstrike: {status: 'ok'}, graph: {status: 'transient'}};
      for (let i = 0; i < 7; i++) summary['extra' + i] = {status: 'ok'};
      _reportRun({ran: true, results: new Array(11).fill(1), summary}, 'Run all');
      console.log(JSON.stringify({toasts, rows: rows.length}));
    """)
    assert out["rows"] == 12 and len(out["toasts"]) == 1, out         # 1 header row + 11 platform rows, ONE toast
    assert out["toasts"][0].startswith("err:Run all done: 2 of 11 need attention"), out


def test_addlog_toast_false_skips_the_toast_and_default_still_toasts():
    out = _run_addlog(r"""
      addLog('info', 'quiet', {toast: false}); const a = toasts.length; addLog('warn', 'loud');
      console.log(JSON.stringify({a, b: toasts.length}));
    """)
    assert out == {"a": 0, "b": 1}


def test_per_product_test_logs_only_that_products_result():
    out = _run_addlog(r"""
      const summary = {defender: {status: 'ok'}, sentinel: {status: 'error', detail: 'x'}, crowdstrike: {status: 'ok'}, graph: {status: 'ok'}};
      _reportRun({ran: true, results: [1, 2, 3, 4], summary}, 'sentinel', 'sentinel');
      console.log(JSON.stringify({rows: rows.length, toasts}));
    """)
    assert out["rows"] == 2, out        # the header row + sentinel only
    assert "tool, tool);" in _fn("testTool")


# ------------------------------------------------------------------ R7c
def test_unlock_tooltips_follow_the_armed_mechanism():
    out = run_node(r"""
      console.log(JSON.stringify({rg: unlockTip('rw', 'group'), rp: unlockTip('rw', 'password'), og: unlockTip('ro', 'group'),
        ok: unlockTip('ro', 'keyvault'), op: unlockTip('ro', 'password'), ou: unlockTip('ro', undefined)}));
    """, "unlockTip")
    assert "Entra group" in out["rg"] and "prompts for passphrase" not in out["rg"]
    assert "prompts for passphrase" in out["rp"]
    assert "device-code" in out["og"] and "device-code" in out["ok"] and "passphrase" not in out["og"].replace("no passphrase", "")
    assert "passphrase" in out["op"] and "device-code" not in out["op"]
    assert "choose" not in out["og"] + out["ok"] + out["op"]
    card = _fn("renderVaultTierCard")
    assert "prompts for passphrase" not in card and "choose Entra device-code or passphrase" not in card
    assert "unlockTip('rw'" in card and "unlockTip('ro'" in card and "unlockTip('ro', roState.mechanism)" in _fn("renderRoChip")
    assert "(state.mechanism === 'group') ? 'Entra-group protected' : 'passphrase-protected'" in card


# ------------------------------------------------------------------ walk items
def test_reset_token_noop_logs_info_not_warn():
    out = run_node(r"""
      respond = () => ({status: 'noop', detail: 'no cached token to reset'}); await resetToken('graph');
      respond = () => ({status: 'reset', detail: '2 cached token(s) cleared'}); await resetToken('graph');
      console.log(JSON.stringify(logs));
    """, "resetToken")
    assert out[0].startswith("info:") and out[1].startswith("warn:"), out


def test_vault_verify_ro_uses_the_cards_count():
    out = run_node(r"""
      respond = (m, p) => p === '/api/vault/verify' ? {status: 'ok', loaded: 2, total: 2, session_unlocked: true, session_keys: 40}
                                                    : {loaded: 40, count: 40};
      await vaultVerify('ro');
      console.log(JSON.stringify(logs));
    """, "vaultVerify")
    assert out == ["ok:Vault [RO]: 40/40 credentials loaded (ok)"], out


def test_session_toggles_are_labelled_view_only_and_the_page_has_one_version_source():
    assert SRC.count("Session Active (view only)") == 4 and "does not enable or disable the platform" in SRC
    assert "(view only: the platform is unaffected)" in _fn("toggleSession")
    chk = _fn("checkServer")
    assert "_setText('ft-ver', h.version)" in chk and "_setText('hdr-ver'" in chk and "document.title" in chk
    assert 'id="hdr-ver"' in SRC and "<title>SECOPS FORGE</title>" in SRC and "SECOPS FORGE v1.0" not in SRC


def test_shortcut_help_lists_all_eight_views_and_j_does_not_claim_to_start_jupyter():
    row = re.search(r'<span class="ks-desc"[^>]*>(Views 1-6[^<]*)</span>', SRC).group(1)
    for view in ("Dashboard", "PIM", "Bootstrap", "Vault", "Tools", "Hunt", "Query", "Actions"):
        assert view in row, (view, row)
    jline = re.search(r"if\(e\.key==='j'\)\{[^\n]*", SRC).group(0)
    assert "starting" not in jline and "launchJupyterServer" not in jline
    assert "Launch Jupyter</span><div class=\"ks-keys\"><span class=\"kb-key\">J" not in SRC


# ------------------------------------------------------------------ round 2 (review findings B1-B4 + minors)
LOAD_PRE = ("let pimEntraFailed=false,pimArmFailed=false; const startPimTickers=()=>{},populateArmTenantSelect=()=>{},"
            "pimAddPanelNote=()=>{},refreshActive=async()=>{};")


def _tile(entra_ok: bool, arm_ok: bool, cached: bool):
    return run_node(r"""
      for (const id of ['pim-sum-active','pim-sum-next','pim-sum-elig','pim-sum-auth']) mk(id);
      pimEligible = %s;
      respond = (m, p) => {
        const plane = p.includes('planes=entra');
        if (plane ? !%s : !%s) throw new Error('down');
        return {eligible: plane ? [{id: 'a', plane: 'entra', match_key: 'm', tenant_id: 't'}] : [{id: 'b', plane: 'arm'}], arm_available: true};
      };
      await loadPimData(); updatePimSummary();
      console.log(JSON.stringify({state: pimLoadState, armLoading: pimArmLoading, tile: String(els['pim-sum-elig'].textContent)}));
    """ % ("[{id:'a',plane:'entra',match_key:'m',tenant_id:'t'},{id:'b',plane:'arm'}]" if cached else "[]",
           "true" if entra_ok else "false", "true" if arm_ok else "false"),
        "updatePimSummary", "loadPimData", "pimReflectCommittedFlags", pre=LOAD_PRE)


@pytest.mark.parametrize("entra_ok,arm_ok,cached", [(False, False, True), (True, False, True), (False, True, True), (True, True, True),
                                                    (True, False, False), (False, False, False)])
def test_b2_loading_marker_never_outlives_a_terminal_path(entra_ok, arm_ok, cached):
    out = _tile(entra_ok, arm_ok, cached)
    assert out["state"] != "loading" and out["armLoading"] is False, out
    assert "…" not in out["tile"], out


UNLOCK_PRE = ("const _unlockSeen={ro:null,rw:null}; const hits=[];"
              "const refreshIntegrationHealth=()=>hits.push('h'),refreshCredentialHealth=()=>hits.push('c'),refreshDashboardCounts=()=>hits.push('d');"
              "els['ro-chip']={innerHTML:''}; els['rwchip']={innerHTML:''}; const rwModalClose=()=>{}, _refreshExportBtn=()=>{}, _refreshSubmitBtn=()=>{};"
              "let _rwGroupAbortController=null;")
UNLOCK_FNS = ("_noteUnlockState", "renderRoChip", "refreshRoStatus", "unlockTip", "renderRwChip", "refreshRwStatus", "lockRo", "lockRw")


def test_b3_load_with_ro_unlocked_causes_no_extra_refreshes():
    out = run_node(r"""
      serverOnline = false; await refreshRoStatus(); await refreshRwStatus();      // load-time offline calls
      serverOnline = true; renderRoChip(); renderRwChip();                          // checkServer renders the placeholder default
      respond = (m, p) => p.includes('ro-status') ? {unlocked: true, locks_in_s: 100, mechanism: 'group'} : {unlocked: false, mechanism: 'group'};
      await refreshRoStatus(); await refreshRwStatus();
      console.log(JSON.stringify(hits));
    """, *UNLOCK_FNS, pre=UNLOCK_PRE)
    assert out == [], out


def test_b3_real_lock_to_unlock_change_refreshes_exactly_once_and_timeouts_do_not_refire():
    out = run_node(r"""
      let ro = {unlocked: false}; respond = () => ro;
      await refreshRoStatus();                                  // first real answer: records only
      ro = {unlocked: true, locks_in_s: 5}; await refreshRoStatus(); const afterUnlock = hits.length;
      await refreshRoStatus(); const afterSame = hits.length;   // identical answer
      respond = () => { throw new Error('timeout'); }; await refreshRoStatus();
      respond = () => ro; await refreshRoStatus();              // good identical answer after a blip
      console.log(JSON.stringify({afterUnlock, afterSame, final: hits.length}));
    """, *UNLOCK_FNS, pre=UNLOCK_PRE)
    assert out == {"afterUnlock": 3, "afterSame": 3, "final": 3}, out


def test_b3_explicit_lock_is_a_confirmed_change():
    out = run_node(r"""
      respond = () => ({unlocked: true}); await refreshRoStatus();
      respond = () => ({unlocked: false}); await lockRo();
      console.log(JSON.stringify(hits.length));
    """, *UNLOCK_FNS, pre=UNLOCK_PRE)
    assert out == 3


def _help_keys():
    grp = re.search(r'<div class="ks-body">(.*?)\n    </div>\n  </div>\n</div>', SRC, re.S).group(1)
    keys = set()
    for row in re.findall(r'<div class="ks-row">(.*?)</div></div>', grp, re.S):
        ks = re.findall(r'<span class="kb-key">([^<]+)</span>', row)
        if not ks or any(k in ("Ctrl", "Alt", "Cmd") for k in ks):
            continue
        desc = re.search(r'ks-desc"[^>]*>([^<]*)<', row).group(1)
        if ks == ["1", "-", "6"]:
            keys |= {str(i) for i in range(1, 7)}
        elif len(ks) == 2 and ks[0] == "G":
            keys.add("G " + ks[1])
        else:
            assert len(ks) == 1, (desc, ks)
            keys.add({"Esc": "Escape"}.get(ks[0], ks[0]))
    return keys, grp


def _handler_keys():
    h = SRC[SRC.index("document.addEventListener('keydown',function(e){"):]
    h = h[:h.index("\n});")]
    h = h[h.index("// Skip if typing in input"):]          # global bindings only (palette/modal-internal keys are not shortcuts)
    keys = {"G " + k.upper() for k in re.findall(r"(\w):'(?:dashboard|pim|bootstrap|vault|tools|hunt)'", h)}
    for k in re.findall(r"if\(e\.key==='([^']+)'\)\{", h):
        if k == "g":
            continue
        keys.add(k.upper() if len(k) == 1 and k.isalpha() else k)
    keys |= {str(i) for i in range(1, 7)}
    return keys


def test_b4_shortcut_help_matches_the_real_handler_exactly_and_lists_ctrl_k_once():
    help_keys, grp = _help_keys()
    handler = _handler_keys() - {"1", "2", "3", "4", "5", "6"} | {str(i) for i in range(1, 7)}
    assert help_keys == handler, (sorted(help_keys - handler), sorted(handler - help_keys))
    assert len(re.findall(r'<span class="kb-key">Ctrl</span><span class="kb-key">K</span>', grp)) == 1


def test_minor_reset_rerenders_roles_and_failed_signout_keeps_the_active_map():
    assert "renderPimRoles()" in _fn("authResetModalSubmit")
    out = run_node(r"""
      pimActiveMap = {a: {remaining_seconds: 5}}; pimAuth = {authenticated: true};
      respond = () => { throw new Error('down'); }; await pimSignOut();
      console.log(JSON.stringify({kept: Object.keys(pimActiveMap).length, auth: pimAuth.authenticated}));
    """, "pimSignOut", "_pimFailLine")
    assert out == {"kept": 1, "auth": True}, out


# ------------------------------------------------------------------ round 3 (overlap, concurrent loads, blur body)
SAVE_PRE = r"""
const defer = () => { let res, rej; const p = new Promise((a, b) => { res = a; rej = b; }); return {p, res, rej}; };
const tick = () => new Promise(r => setImmediate(r));
const puts = [];
respond = (m, p, b) => { if (m === 'PUT') { const d = defer(); puts.push({d, body: b}); return d.p; } return {}; };
const fail = (d) => { const e = new Error('boom'); e.status = 500; d.rej(e); };
const ok = (q) => q.d.res(Object.assign({}, q.body));
const two = () => [_row(), Object.assign(_row(), {id: 'r2', match_key: 'entra|r2|/'})];
"""


def _overlap(body: str):
    return _gate(SAVE_PRE + "rwState = {unlocked: true};\n" + body)


def _two_loads(script: str, pre_extra: str = ""):
    return run_node(r"""
      for (const id of ['pim-sum-active','pim-sum-next','pim-sum-elig','pim-sum-auth']) mk(id);
      const defer = () => { let res, rej; const p = new Promise((a, b) => { res = a; rej = b; }); return {p, res, rej}; };
      const tick = () => new Promise(r => setImmediate(r));
      const role = (pl) => ({id: pl, plane: pl, match_key: 'm' + pl, tenant_id: 't'});
      const gate = {}; const n = {e: 0, a: 0};
      respond = (m, p) => { const k = p.includes('planes=entra') ? 'e' : 'a'; n[k]++; const g = gate[k + n[k]];
        const body = {eligible: [role(k === 'e' ? 'entra' : 'arm')], arm_available: true};
        return g ? g.p : body; };
      const tile = () => { updatePimSummary(); return String(els['pim-sum-elig'].textContent); };
      """ + script, "updatePimSummary", "loadPimData", "pimReflectCommittedFlags", pre=LOAD_PRE + pre_extra)


def test_r3_b2_an_older_arm_phase_finishing_late_does_not_overwrite_a_newer_loads_loading_state():
    out = _two_loads(r"""
      gate.a1 = defer(); gate.e2 = defer();
      const A = loadPimData();
      await tick(); await tick();                      // A: entra done, ARM pending
      const B = loadPimData({fresh: true}); await tick();
      const mid = {state: pimLoadState, tile: tile()};
      gate.a1.res({eligible: [role('arm')], arm_available: true}); await A;
      const afterA = {state: pimLoadState, tile: tile()};
      gate.e2.res({eligible: [role('entra')], arm_available: true}); await B;
      console.log(JSON.stringify({mid, afterA, end: {state: pimLoadState, tile: tile(), arming: pimArmLoading}}));
    """)
    assert out["mid"]["state"] == "loading" and out["afterA"]["state"] == "loading" and "…" in out["afterA"]["tile"], out
    assert out["end"]["state"] == "loaded" and "…" not in out["end"]["tile"] and out["end"]["arming"] is False, out


def test_r3_b2_an_older_arm_failure_finishing_late_does_not_overwrite_either():
    out = _two_loads(r"""
      gate.a1 = defer(); gate.e2 = defer();
      const A = loadPimData(); await tick(); await tick();
      const B = loadPimData({fresh: true}); await tick();
      gate.a1.rej(new Error('down')); await A;
      console.log(JSON.stringify({state: pimLoadState, arming: pimArmLoading}));
      gate.e2.res({eligible: [], arm_available: true}); await B;
    """)
    assert out["state"] == "loading", out


def test_r3_b2_an_exception_between_the_phases_still_leaves_a_terminal_state():
    out = run_node(r"""
      for (const id of ['pim-sum-active','pim-sum-next','pim-sum-elig','pim-sum-auth']) mk(id);
      pimEligible = [{id: 'a', plane: 'entra', match_key: 'm', tenant_id: 't'}, {id: 'b', plane: 'arm'}];
      respond = () => { throw new Error('down'); };
      let thrown = false; try { await loadPimData(); } catch (e) { thrown = true; }
      updatePimSummary();
      console.log(JSON.stringify({thrown, state: pimLoadState, arming: pimArmLoading, tile: String(els['pim-sum-elig'].textContent)}));
    """, "updatePimSummary", "loadPimData", "pimReflectCommittedFlags",
        pre=LOAD_PRE.replace("startPimTickers=()=>{}", "startPimTickers=()=>{throw new Error('tick')}"))
    assert out["thrown"] is True and out["state"] != "loading" and out["arming"] is False and "…" not in out["tile"], out


def test_r3_palette_does_not_advertise_j_as_a_launch_key():
    row = re.search(r"\{g:'Hunt',lbl:'Launch Jupyter Server'[^\n]*", SRC).group(0)
    assert "key:'J'" not in row


# ------------------------------------------------------------------ round 4 (queue-only mutations, one reconcile, generation-guarded flags)
def _stale_flags(phase: str):
    return _two_loads(r"""
      gate.%s1 = defer();
      const A = loadPimData(); await tick(); await tick();
      const B = loadPimData({fresh: true}); await B;                 // newer load completes cleanly
      gate.%s1.rej(new Error('timed out')); await A.catch(() => {});
      console.log(JSON.stringify({entra: pimEntraFailed, arm: pimArmFailed, state: pimLoadState, arming: pimArmLoading}));
    """ % (phase, phase))


def test_r4_an_older_arm_timeout_after_a_newer_load_completed_leaves_no_failure_banner_flag():
    out = _stale_flags("a")
    assert out["arm"] is False and out["entra"] is False and out["state"] == "loaded" and out["arming"] is False, out


def test_r4_an_older_entra_timeout_after_a_newer_load_completed_leaves_no_failure_banner_flag():
    out = _stale_flags("e")
    assert out["entra"] is False and out["arm"] is False and out["state"] == "loaded", out


# ---- class-level guards: future edits cannot reintroduce an unguarded write
def test_r4_every_load_flag_write_in_loadpimdata_is_generation_guarded():
    body = _fn("loadPimData")
    pat = re.compile(r"\b(pimEntraFailed|pimArmFailed|pimLoadState|pimArmLoading)\s*=(?!=)")
    guarded, sync_preamble, bad = False, True, []
    for ln in body.splitlines():
        code = ln.split("//")[0]
        if re.search(r"\bawait\b", code):
            sync_preamble, guarded = False, False
        if re.search(r"catch\s*\(|finally\s*\{", code):
            guarded = False
        if "if(!cur()) return" in code or "if(cur()){" in code:
            guarded = True
        for m in pat.finditer(code):
            if sync_preamble or guarded or "cur()" in code:
                continue
            bad.append(ln.strip()[:100])
    assert not bad, f"load flag written without a generation guard: {bad}"




# ================================================================== round 5: SINGLE-FLIGHT settings writes
SF_PRE = r"""
const defer = () => { let res, rej; const p = new Promise((a, b) => { res = a; rej = b; }); return {p, res, rej}; };
const tick = () => new Promise(r => setImmediate(r));
const reqs = [];
respond = (m, p, b) => { const d = defer(); reqs.push({m, p, body: b, d}); return d.p; };
const fail = (q, status) => { const e = new Error('boom'); e.status = status || 500; q.d.rej(e); };
const ok = (q) => q.d.res(Object.assign({}, q.body));
const two = () => [_row(), Object.assign(_row(), {id: 'r2', match_key: 'entra|r2|/'})];
const base = () => ({ir_roles: [], excluded_roles: [], per_role_durations: {}, default_duration_hours: 0, ir_duration_hours: 4,
                     default_justification: 'J0', request_entra: true, request_arm: true});
const puts = () => reqs.filter(q => q.m === 'PUT');
"""


def _sf(body: str):
    return _gate(SF_PRE + "rwState = {unlocked: true};\n" + body)


def test_sf_a_click_while_a_write_is_pending_is_ignored_not_queued_and_controls_are_disabled():
    out = _sf(r"""
      pimEligible = two(); pimSettings = base(); const E = mk('pim-toggle-entra'), A = mk('pim-toggle-arm');
      const a = toggleIR(0); await tick();
      const busy = {E: E.disabled, A: A.disabled};
      const b = toggleIR(1); A.checked = false; const c = onPimPlaneToggle(); setRoleDur(0, 4); await tick();
      const mid = {n: reqs.length, boxA: A.checked};
      ok(reqs[0]); await a; await b; await c; await tick();
      console.log(JSON.stringify({busy, mid, n: reqs.length, ir: pimSettings.ir_roles, rows: pimEligible.map(r => r.ir), boxes: [E.checked, A.checked, E.disabled],
        dur: pimSettings.per_role_durations}));
    """)
    assert out["busy"] == {"E": True, "A": True}
    assert out["mid"] == {"n": 1, "boxA": True}, out                   # one request only; the ignored plane click was repainted back
    assert out["n"] == 1 and out["ir"] == ["r1"] and out["rows"] == [True, False] and out["boxes"] == [True, True, False] and out["dur"] == {}, out


def test_sf_a_failed_write_leaves_committed_state_untouched_and_logs_one_line_for_every_failure_kind():
    out = _sf(r"""
      const res = {};
      for (const [name, f] of Object.entries({e500: (q) => fail(q, 500), net: (q) => q.d.rej(new TypeError('Failed to fetch')),
          abort: (q) => { const e = new Error('t'); e.name = 'TimeoutError'; q.d.rej(e); }})) {
        pimEligible = two(); pimSettings = base(); logs.length = 0; reqs.length = 0;
        const a = toggleIR(0); await tick(); f(reqs[0]); await a;
        res[name] = {ir: pimSettings.ir_roles, row: pimEligible[0].ir, logs: logs.slice(), busy: _pimBusy};
      }
      console.log(JSON.stringify(res));
    """)
    for k, v in out.items():
        assert v["ir"] == [] and v["row"] is False and v["busy"] is False and len(v["logs"]) == 1 and v["logs"][0].startswith("err:") and "Fix:" in v["logs"][0], (k, v)


def test_sf_409_rereads_server_truth_with_or_without_a_successful_reget():
    out = _sf(r"""
      pimEligible = two(); pimSettings = base();
      let a = toggleIR(0); await tick(); fail(reqs[0], 409); await tick();
      reqs[1].d.res(Object.assign(base(), {ir_roles: ['srv']})); await a;
      const withReread = {mem: pimSettings.ir_roles, rows: pimEligible.map(r => r.ir), logs: logs.slice()};
      pimEligible = two(); pimSettings = base(); logs.length = 0; reqs.length = 0;
      a = toggleIR(0); await tick(); fail(reqs[0], 409); await tick(); fail(reqs[1]); await a;
      console.log(JSON.stringify({withReread, failed: {mem: pimSettings.ir_roles, row: pimEligible[0].ir, logs: logs.slice(), rw: rwResyncs}}));
    """)
    assert out["withReread"]["mem"] == ["srv"] and out["withReread"]["rows"] == [False, False]
    assert len(out["withReread"]["logs"]) == 1 and "Unlock RW" in out["withReread"]["logs"][0]
    assert out["failed"]["mem"] == [] and out["failed"]["row"] is False and len(out["failed"]["logs"]) == 1 and out["failed"]["rw"] == 2


def test_sf_locked_or_unloaded_settings_refuse_with_one_standard_line_and_no_request():
    out = _gate(SF_PRE + r"""
      pimEligible = two(); pimSettings = base(); mk('pim-toggle-entra'); mk('pim-toggle-arm');
      rwState = {unlocked: false}; await toggleIR(0); await onPimPlaneToggle();
      const locked = {logs: logs.slice(), n: reqs.length}; logs.length = 0;
      rwState = {unlocked: true}; _pimSettingsOk = false; await toggleIR(0); await toggleExclude(0);
      console.log(JSON.stringify({locked, unloaded: {logs: logs.slice(), n: reqs.length}, ir: pimSettings.ir_roles, dur: pimSettings.per_role_durations}));
    """)
    assert out["locked"]["n"] == 0 and len(out["locked"]["logs"]) == 2 and all("Unlock RW" in x and x.startswith("warn:") for x in out["locked"]["logs"])
    assert out["unloaded"]["n"] == 0 and len(out["unloaded"]["logs"]) == 2 and all("Fix: reload the page" in x for x in out["unloaded"]["logs"])
    assert out["ir"] == [] and out["dur"] == {}


def test_sf_an_excluded_role_cannot_be_tagged_and_a_successful_exclusion_deselects_it():
    out = _sf(r"""
      pimEligible = two(); pimEligible[0].excluded = true; pimSettings = base();
      await toggleIR(0); const refused = reqs.length;
      pimEligible = two(); pimSel.add(selKey(pimEligible[0]));
      const a = toggleExclude(0); await tick(); ok(reqs[0]); await a;
      pimEligible[1].excluded = false; pimSel.add(selKey(pimEligible[1]));
      const b = toggleExclude(1); await tick(); fail(reqs[1]); await b;
      console.log(JSON.stringify({refused, sel: [...pimSel], ex: pimSettings.excluded_roles, rows: pimEligible.map(r => r.excluded)}));
    """)
    assert out["refused"] == 0 and out["ex"] == ["r1"] and out["rows"] == [True, False] and out["sel"] == ["r2|t1"], out


def test_sf_plane_toggle_changes_what_the_boxes_show_and_failure_reverts_both_boxes():
    out = _sf(r"""
      pimSettings = base(); const E = mk('pim-toggle-entra'), A = mk('pim-toggle-arm');
      E.checked = false; let a = onPimPlaneToggle(); await tick(); fail(reqs[0]); await a;
      const failed = {mem: [pimSettings.request_entra, pimSettings.request_arm], boxes: [E.checked, A.checked]};
      reqs.length = 0; A.checked = false; a = onPimPlaneToggle(); await tick(); ok(reqs[0]); await a;
      console.log(JSON.stringify({failed, body: reqs[0].body, mem: [pimSettings.request_entra, pimSettings.request_arm], boxes: [E.checked, A.checked]}));
    """)
    assert out["failed"] == {"mem": [True, True], "boxes": [True, True]}
    assert out["body"]["request_entra"] is True and out["body"]["request_arm"] is False and out["mem"] == [True, False] == out["boxes"]


def test_sf_durations_commit_through_the_same_path_and_activation_reads_the_committed_choice():
    out = _sf(r"""
      pimEligible = two(); pimSettings = base();
      const a = setRoleDur(1, 2); await tick(); const body = reqs[0].body; ok(reqs[0]); await a;
      const set = JSON.stringify(pimSettings.per_role_durations);
      const b = clearRoleDur(1); await tick(); ok(reqs[1]); await b;
      console.log(JSON.stringify({body: body.per_role_durations, set, cleared: pimSettings.per_role_durations}));
    """)
    assert out == {"body": {"r2|t1": 2}, "set": '{"r2|t1":2}', "cleared": {}}, out
    assert "per_role_durations||{})[sk]" in SRC and "pimDurOverride" not in SRC      # activation body hours come from committed settings


def test_sf_blur_compares_with_committed_text_sends_only_its_key_and_is_ignored_while_pending():
    out = _sf(r"""
      pimSettings = base(); const j = mk('pim-j', {value: 'J1'}); pimBindJustBlur(j);
      j.listeners.blur(); await tick(); const body1 = reqs[0].body; ok(reqs[0]); await tick();
      j.value = 'J0'; j.listeners.blur(); await tick(); const second = reqs.length;          // J0 differs from COMMITTED J1 -> a request
      j.value = 'J2'; j.listeners.blur(); await tick(); const ignored = reqs.length;         // pending: ignored
      ok(reqs[1]); await tick();
      j.value = 'J0'; j.listeners.blur(); await tick();                                       // now equal to committed J0: silent skip
      console.log(JSON.stringify({body1, second, ignored, end: reqs.length, committed: pimSettings.default_justification}));
    """)
    assert out == {"body1": {"default_justification": "J1"}, "second": 2, "ignored": 2, "end": 2, "committed": "J0"}, out


def test_sf_settings_get_runs_only_without_a_pending_write_and_a_stale_answer_is_discarded():
    out = _sf(r"""
      mk('pim-j'); _pimSettingsOk = false; pimEligible = two(); pimSettings = base();
      const g = pimLoadSettings(); await tick();                              // GET issued
      _pimSettingsOk = true;                                                  // (a write needs the settings loaded)
      const t = toggleIR(0); await tick();                                    // a write starts AFTER the GET was issued
      reqs[0].d.res(Object.assign(base(), {ir_roles: ['stale']})); const applied = await g;
      ok(reqs[1]); await t;
      const blocked = pimLoadSettings(); const n0 = reqs.length;
      const t2 = toggleIR(1); await tick(); const refusedWhilePending = await pimLoadSettings(); ok(reqs[reqs.length - 1]); await t2;
      console.log(JSON.stringify({applied, mem: pimSettings.ir_roles, refusedWhilePending, n0}));
    """)
    assert out["applied"] is False and out["mem"] == ["r1", "r2"] and out["refusedWhilePending"] is False, out


def test_sf_first_settings_get_applies_when_nothing_else_happened_and_prefills_the_box():
    out = _sf(r"""
      const j = mk('pim-j'); _pimSettingsOk = false; pimSettings = {};
      const g = pimLoadSettings(); await tick(); reqs[0].d.res(Object.assign(base(), {default_justification: 'daily'})); const applied = await g;
      console.log(JSON.stringify({applied, ok: _pimSettingsOk, box: j.value}));
    """)
    assert out == {"applied": True, "ok": True, "box": "daily"}


# ---- class guard, true by construction: only two functions may write pimSettings; ONE settings PUT exists
def _mask_js(src: str) -> str:
    """src with string / template / regex literal interiors and comments blanked (same length, newlines kept)."""
    out, i, n = list(src), 0, len(src)
    prev_sig = ""

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i); j = n if j < 0 else j; blank(i, j); i = j; continue
        if src.startswith("/*", i):
            j = src.find("*/", i); j = n if j < 0 else j + 2; blank(i, j); i = j; continue
        if c in "'\"":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            blank(i + 1, j); i = j + 1; prev_sig = c; continue
        if c == "`":
            j = i + 1
            while j < n and src[j] != "`":
                if src.startswith("${", j):
                    d, j = 1, j + 2
                    while j < n and d:
                        d += {"{": 1, "}": -1}.get(src[j], 0); j += 1
                    continue
                j += 2 if src[j] == "\\" else 1
            blank(i + 1, j); i = j + 1; prev_sig = c; continue
        if c == "/" and (prev_sig == "" or prev_sig in "(,=:[!&|?{};+-*%<>~^" or re.search(r"(return|typeof|case)$", "".join(out[max(0, i - 7):i]).rstrip())):
            j, cls = i + 1, False
            while j < n and (src[j] != "/" or cls) and src[j] != "\n":
                cls = (src[j] == "[") or (cls and src[j] != "]")
                j += 2 if src[j] == "\\" else 1
            blank(i + 1, j); i = j + 1; prev_sig = "/"; continue
        if not c.isspace():
            prev_sig = c
        i += 1
    return "".join(out)


MASKED = _mask_js(SRC)


def _body_span(name: str, masked: str = None):
    m = masked or MASKED
    mt = re.search(r"^(?:async )?function %s\(" % re.escape(name), m, re.M)
    assert mt, name
    o = m.index("{", m.index(")", mt.end()))
    d, i = 0, o
    while i < len(m):
        d += {"{": 1, "}": -1}.get(m[i], 0)
        if d == 0:
            return mt.start(), i
        i += 1
    raise AssertionError("unbalanced " + name)


WRITE_PATTERNS = [
    r"(?<![\w.$])pimSettings\s*=(?!=)",                                       # whole replacement
    r"(?<![\w.$])pimSettings\s*(?:\.\w+|\[[^\]\n]*\])(?:\s*(?:\.\w+|\[[^\]\n]*\]))*\s*(?:=(?!=)|\+=|-=|\|\|=|\+\+|--)",   # property / bracket write
    r"Object\.assign\(\s*pimSettings\b", r"delete\s+pimSettings\b",
    r"(?<![\w.$])pimSettings(?:\s*\.\w+|\s*\[[^\]\n]*\])*\s*\.(?:push|splice|pop|shift|unshift|sort|reverse|fill|copyWithin)\(",
    r"(?<![=!<>])=\s*pimSettings\s*(?:[;,)]|$)",                              # bare alias: const s = pimSettings
    r"(?<![=!<>])=\s*pimSettings\.(?:ir_roles|excluded_roles|per_role_durations)\s*(?:[;,)]|$)",   # nested alias
]


def _settings_write_violations(masked: str):
    allowed = [_body_span(n, masked) for n in ("pimCommitSettings", "pimLoadSettings")]
    bad = []
    for pat in WRITE_PATTERNS:
        for m in re.finditer(pat, masked, re.M):
            line = masked[masked.rfind("\n", 0, m.start()) + 1:masked.index("\n", m.start())]
            if re.match(r"\s*let pimSettings\b", line):
                continue
            if any(a <= m.start() <= b for a, b in allowed):
                continue
            bad.append((masked.count("\n", 0, m.start()) + 1, line.strip()[:90]))
    return bad


def test_sf_class_guard_only_commit_and_reload_write_pimsettings_and_there_is_one_settings_put():
    assert _settings_write_violations(MASKED) == []
    assert len(re.findall(r"apiCall\(\s*'PUT'\s*,\s*'/api/pim/settings'", SRC)) == 1
    a, b = _body_span("pimCommitSettings")
    assert "apiCall('PUT','/api/pim/settings'" in SRC[a:b].replace(" ", "") or "apiCall('PUT', '/api/pim/settings'" in SRC[a:b]
    for gone in ("pimQueueSave", "savePimSettings", "pimDurOverride", "_pimSaveQueue", "pimReconcileSettingsUi", "pimPersistDur"):
        assert gone not in SRC, gone
    assert "_pimBusy" in SRC[slice(*_body_span("roleRowHtml"))]                  # the rows disable their buttons while a write is pending


@pytest.mark.parametrize("name,inject", [
    ("stray property write", ("pimPaintSettingsUi", "  pimSettings.x = 1;\n")),
    ("whole replacement", ("pimPaintSettingsUi", "  pimSettings = {};\n")),
    ("Object.assign", ("pimPaintSettingsUi", "  Object.assign(pimSettings, {a: 1});\n")),
    ("alias then write", ("pimPaintSettingsUi", "  const s = pimSettings; s.ir_roles = [];\n")),
    ("nested alias", ("pimPaintSettingsUi", "  const l = pimSettings.ir_roles;\n")),
    ("bracket write", ("pimPaintSettingsUi", "  pimSettings['ir_roles'] = [];\n")),
    ("push", ("pimPaintSettingsUi", "  pimSettings.ir_roles.push('x');\n")),
    ("delete", ("pimPaintSettingsUi", "  delete pimSettings.ir_roles;\n")),
    ("apostrophe comment before the write", ("toggleIR", "  // this turn's snapshot\n  pimSettings.x = 1;\n")),
    ("write in a function far from the commit", ("pimSortRoles", "  pimSettings.x = 1;\n")),
])
def test_sf_class_guard_bites_on_scratch_copy_mutants(name, inject):
    fn, code = inject
    m = re.search(r"^(?:async )?function %s\([^\n]*\{\n" % fn, SRC, re.M)
    assert m, fn
    mutated = SRC[:m.end()] + code + SRC[m.end():]
    assert _settings_write_violations(_mask_js(mutated)), f"guard did not bite: {name}"


def test_sf_class_guard_masks_strings_comments_and_regexes_but_not_code():
    src = "function pimCommitSettings(a){\n}\nfunction pimLoadSettings(){\n}\n// pimSettings.x = 1 isn't code\nconst s = 'pimSettings = 1'; const r = /pimSettings = 2/; const t = `pimSettings = 3 ${1}`;\n"
    assert _settings_write_violations(_mask_js(src)) == []
    assert _settings_write_violations(_mask_js(src + "pimSettings.y = 2;\n"))


from tests.test_ui_pim_activity_log import run_node as _al_run, NOTICE_RUN as _AL_NOTICE   # noqa: E402  (the real panel renderer harness)


@pytest.mark.parametrize("cached", [True, False])
def test_sf_panel_never_keeps_the_loading_placeholder_when_both_phases_fail(cached):
    out = _al_run(_AL_NOTICE + r"""
pimEligible = %s;
fetchImpl = async (url) => okActive(url) || failJson(500, 'boom');
await loadPimData({fresh: false});
console.log(JSON.stringify({html: wrap.innerHTML, state: pimLoadState}));
""" % ("[role]" if cached else "[]"))
    assert "Loading eligible roles" not in out["html"] and out["state"] != "loading", out
    if cached:
        assert "Global Reader" in out["html"] and "Entra refresh failed" in out["html"] and "ARM load failed" in out["html"], out["html"]
    else:
        assert "Eligible roles unavailable" in out["html"] and "Fix: use Retry" in out["html"], out["html"]


# ---- round 6: a duration choice must NOT need RW (session-local first, persisted only when RW is unlocked)
def test_r6_locked_rw_duration_click_is_local_no_request_no_log_and_activation_reads_it():
    out = _gate(SF_PRE + r"""
      rwState = {unlocked: false}; pimEligible = two(); pimSettings = base();
      await setRoleDur(1, 2);
      const afterSet = {reqs: reqs.length, logs: logs.slice(), choice: pimDurChoice('r2|t1'), committed: pimSettings.per_role_durations};
      await clearRoleDur(0);
      console.log(JSON.stringify({afterSet, clearedKeyChoice: pimDurChoice('r1|t1'), reqs: reqs.length, logs}));
    """)
    assert out["afterSet"] == {"reqs": 0, "logs": [], "choice": 2, "committed": {}}, out
    assert out["clearedKeyChoice"] is None and out["reqs"] == 0 and out["logs"] == [], out
    row = SRC[SRC.index("function roleRowHtml"):]
    assert "pimDurChoice(sk)" in row[:row.index("\n}\n")]                 # the buttons repaint from the local choice
    act = SRC[SRC.index("async function pimActivateMax"):]
    assert "hours: pimDurChoice(sk)!=null?pimDurChoice(sk):null" in act[:act.index("\n}\n")]   # activation reads local first


def test_r6_unlocked_rw_persists_the_duration_and_it_is_used():
    out = _sf(r"""
      pimEligible = two(); pimSettings = base();
      const a = setRoleDur(1, 4); await tick(); const body = reqs[0].body; ok(reqs[0]); await a;
      console.log(JSON.stringify({body: body.per_role_durations, committed: pimSettings.per_role_durations, choice: pimDurChoice('r2|t1')}));
    """)
    assert out == {"body": {"r2|t1": 4}, "committed": {"r2|t1": 4}, "choice": 4}, out


def test_r6_a_failed_persist_keeps_the_local_choice_and_logs_one_line():
    out = _sf(r"""
      pimEligible = two(); pimSettings = base();
      const a = setRoleDur(1, 4); await tick(); fail(reqs[0]); await a;
      console.log(JSON.stringify({choice: pimDurChoice('r2|t1'), committed: pimSettings.per_role_durations, logs}));
    """)
    assert out["choice"] == 4 and out["committed"] == {} and len(out["logs"]) == 1 and out["logs"][0].startswith("err:") and "Fix:" in out["logs"][0], out


def test_r6_local_choice_is_not_persisted_and_is_not_part_of_pimsettings():
    out = _gate(SF_PRE + r"""
      rwState = {unlocked: false}; pimEligible = two(); pimSettings = base();
      await setRoleDur(0, 8);
      // "reload": the page's session-local map is gone, the committed settings are what the server holds
      console.log(JSON.stringify({before: pimDurChoice('r1|t1'), committed: pimSettings.per_role_durations, reqs: reqs.length}));
    """)
    assert out == {"before": 8, "committed": {}, "reqs": 0}, out
    assert "pimDurLocal" not in "".join(SRC[a:b] for a, b in [_body_span("pimCommitSettings"), _body_span("pimLoadSettings")])
    assert re.search(r"^const pimDurLocal = \{\};", SRC, re.M)               # plain in-memory map: lost on reload by construction


def test_r6_unloaded_settings_keep_the_duration_local_without_a_log_line():
    out = _gate(SF_PRE + r"""
      rwState = {unlocked: true}; _pimSettingsOk = false; pimEligible = two(); pimSettings = base();
      await setRoleDur(0, 2);
      console.log(JSON.stringify({choice: pimDurChoice('r1|t1'), reqs: reqs.length, logs}));
    """)
    assert out == {"choice": 2, "reqs": 0, "logs": []}, out


# ================================================================== round 7: final polish
def test_r7_a_throwing_renderer_can_never_leave_the_commit_pending():
    out = _sf(r"""
      pimEligible = two(); pimSettings = base(); const E = mk('pim-toggle-entra'), v = mk('view-pim');
      let n = 0; paintHook = () => { n++; throw new Error('render boom'); };            // every paint throws
      const a = toggleIR(0); await tick(); const mid = {busy: _pimBusy, aria: (v.attrs['aria-busy'] ?? null), reqs: reqs.length};
      ok(reqs[0]); await a.catch(() => {});
      const after = {busy: _pimBusy, aria: (v.attrs['aria-busy'] ?? null), ir: pimSettings.ir_roles};
      paintHook = null; const b = toggleIR(1); await tick(); const next = reqs.length; ok(reqs[1]); await b;
      console.log(JSON.stringify({mid, after, next, ir: pimSettings.ir_roles, planeDisabled: !!E.disabled}));
    """)
    assert out["mid"] == {"busy": True, "aria": "true", "reqs": 1}, out
    assert out["after"] == {"busy": False, "aria": None, "ir": ["r1"]} and out["next"] == 2 and out["ir"] == ["r1", "r2"], out


def test_r7_busy_and_aria_busy_are_set_and_cleared_inside_the_try_with_the_finally():
    body = _fn("pimCommitSettings")
    t = body.index("  try {\n")
    assert body.index("_pimBusy = true") > t and "pimSetBusyAttr(true)" in body[t:]
    assert "_pimBusy = false" in body[body.index("finally"):] and "pimSetBusyAttr(false)" in body[body.index("finally"):]


def test_r7_rapid_refused_clicks_log_one_line_per_action_kind_per_window_and_never_request():
    out = _gate(SF_PRE + r"""
      rwState = {unlocked: false}; pimEligible = two(); pimSettings = base(); mk('pim-toggle-entra'); mk('pim-toggle-arm');
      let now = 1000000; Date.now = () => now;
      for (let i = 0; i < 10; i++) { await toggleIR(0); await toggleExclude(0); await onPimPlaneToggle(); await setRoleDur(0, 2); }
      const first = {logs: logs.slice(), reqs: reqs.length};
      now += 10001; await toggleIR(0);
      console.log(JSON.stringify({first, later: logs.length}));
    """)
    assert len(out["first"]["logs"]) == 3 and out["first"]["reqs"] == 0, out         # IR, exclusion, plane: one line each; durations silent
    assert out["later"] == 4, out                                                   # a new window logs again


def test_r7_a_throwing_after_hook_after_a_successful_put_does_not_say_not_saved():
    out = _sf(r"""
      pimEligible = two(); pimSettings = base();
      const a = pimCommitSettings('thing', d => { d.ir_roles = ['r1']; }, {after: () => { throw new Error('row boom'); }});
      await tick(); ok(reqs[0]); const res = await a;
      console.log(JSON.stringify({res, logs, committed: pimSettings.ir_roles, busy: _pimBusy}));
    """)
    assert out["res"] is True and out["committed"] == ["r1"] and out["busy"] is False, out
    assert len(out["logs"]) == 1 and "not saved" not in out["logs"][0] and "saved" in out["logs"][0] and "Fix:" in out["logs"][0], out


def test_r7_an_unchanged_or_ignored_blur_is_a_pure_noop_and_a_changed_blur_is_light():
    out = _sf(r"""
      pimSettings = base(); const j = mk('pim-j', {value: 'J0'}); const E = mk('pim-toggle-entra'), v = mk('view-pim'); pimBindJustBlur(j);
      const p0 = paints; j.listeners.blur(); await tick();
      const unchanged = {reqs: reqs.length, paints: paints - p0, busy: _pimBusy, dis: !!E.disabled, aria: (v.attrs['aria-busy'] ?? null)};
      j.value = 'J1'; const p1 = paints; j.listeners.blur(); await tick();
      const during = {reqs: reqs.length, paints: paints - p1, busy: _pimBusy, dis: !!E.disabled, body: reqs[0].body};
      ok(reqs[0]); await tick(); await tick();
      console.log(JSON.stringify({unchanged, during, afterPaints: paints - p1, committed: pimSettings.default_justification}));
    """)
    assert out["unchanged"] == {"reqs": 0, "paints": 0, "busy": False, "dis": False, "aria": None}, out
    assert out["during"]["reqs"] == 1 and out["during"]["paints"] == 0 and out["during"]["dis"] is False and out["during"]["body"] == {"default_justification": "J1"}, out
    assert out["afterPaints"] == 0 and out["committed"] == "J1", out                 # no repaint at all on a successful blur


@pytest.mark.parametrize("phase", ["entra", "arm"])
def test_r7_a_role_list_fetched_across_a_write_reapplies_the_committed_tags(phase):
    out = run_node(r"""
      pimSettings = {ir_roles: ['x1'], excluded_roles: ['x2']};
      const defer = () => { let res, rej; const p = new Promise((a, b) => { res = a; rej = b; }); return {p, res, rej}; };
      const tick = () => new Promise(r => setImmediate(r));
      const g = defer();
      respond = (m, p) => { const arm = p.includes('planes=arm'); const k = arm ? 'arm' : 'entra';
        if (k === '%s') return g.p;
        return {eligible: [], arm_available: true}; };
      const L = loadPimData(); await tick(); await tick();
      pimSettingsEpoch++;                                                    // a settings write ended while this role list was in flight
      g.res({eligible: [{id: 'x1', plane: '%s', match_key: 'm1', tenant_id: 't', ir: false, excluded: false},
                        {id: 'x2', plane: '%s', match_key: 'm2', tenant_id: 't', ir: false, excluded: false}], arm_available: true});
      await L;
      console.log(JSON.stringify(pimEligible.map(r => [r.id, r.ir, r.excluded])));
    """ % (phase, phase, phase), "updatePimSummary", "loadPimData", "pimReflectCommittedFlags", pre=LOAD_PRE)
    assert out == [["x1", True, False], ["x2", False, True]], out


def test_r7_removing_the_reflect_calls_is_caught_by_a_pytest_test():
    assert _fn("loadPimData").count("pimReflectCommittedFlags()") == 2


# ---- class guard, round 7 gaps
SETTINGS_URL_FORMS = [
    r"fetch\([^)]*pim/settings",                      # a second PUT written as fetch(...)
    r"['\"`]/?api/pim/?['\"`]\s*\+",                  # '/api/pim/' + 'settings'
    r"\+\s*['\"`]/?settings['\"`]",
    r"\}/settings\b",                                 # template literal path
    r"XMLHttpRequest|sendBeacon",
    r"Object\.defineProperty\(\s*pimSettings", r"Object\.setPrototypeOf\(\s*pimSettings", r"Reflect\.(?:set|defineProperty|deleteProperty)\(\s*pimSettings",
]
READ_ONLY_CONTEXT = re.compile(r"(?:JSON\.stringify|Object\.keys|Object\.entries|Object\.values|structuredClone)\(\s*$|Object\.assign\(\s*\{\s*\}\s*,\s*$|let\s+$")


def _settings_channel_violations(src: str):
    """Second settings channels: other PUT forms / url shapes, defineProperty, and the bare identifier handed to a helper."""
    bad = []
    masked = _mask_js(src)
    for pat in SETTINGS_URL_FORMS:
        for m in re.finditer(pat, src):
            bad.append(("form", pat[:30], src.count("\n", 0, m.start()) + 1))
    # every URL string that names the settings route: exactly the three known sites, and only ONE of them is a PUT
    urls = [m for m in re.finditer(r"['\"`][^'\"`\n]*pim/settings[^'\"`\n]*['\"`]", src)]
    if len(urls) != 3:
        bad.append(("settings-url-count", len(urls), 0))
    allowed = [_body_span(n, masked) for n in ("pimCommitSettings", "pimLoadSettings")]
    for m in re.finditer(r"(?<![\w.$])pimSettings\b(?!\s*[.\[])", masked):
        before = masked[max(0, m.start() - 60):m.start()]
        after = masked[m.end():m.end() + 6]
        if any(a <= m.start() <= b for a, b in allowed) or READ_ONLY_CONTEXT.search(before) or re.match(r"\s*=(?!=)", after):
            continue
        bad.append(("bare-identifier", masked[max(0, m.start() - 30):m.end() + 10].strip(), masked.count("\n", 0, m.start()) + 1))
    return bad


def test_r7_class_guard_second_channels_are_clean_on_the_real_page():
    assert _settings_channel_violations(SRC) == []


@pytest.mark.parametrize("name,anchor,code", [
    ("fetch PUT", "function pimSyncPlaneToggles", "function zz(){ fetch(SERVER_URL + '/api/pim/settings', {method:'PUT'}); }\n"),
    ("double quoted apiCall", "function pimSyncPlaneToggles", "function zz(){ apiCall(\"PUT\",\"/api/pim/settings\",{}); }\n"),
    ("template url", "function pimSyncPlaneToggles", "function zz(b){ apiCall('PUT', `${b}/settings`, {}); }\n"),
    ("concatenated url", "function pimSyncPlaneToggles", "function zz(){ apiCall('PUT', '/api/pim/' + 'settings', {}); }\n"),
    ("defineProperty", "function pimSyncPlaneToggles", "function zz(){ Object.defineProperty(pimSettings, 'x', {value: 1}); }\n"),
    ("helper mutates", "function pimSyncPlaneToggles", "function zz(){ mutateIt(pimSettings); }\n"),
    ("alias variable", "function pimSyncPlaneToggles", "function zz(){ const o = pimSettings; o.x = 1; }\n"),
    ("variable url", "function pimSyncPlaneToggles", "function zz(){ const u = '/api/pim/settings'; apiCall('PUT', u, {}); }\n"),
])
def test_r7_class_guard_bites_on_second_channel_mutants(name, anchor, code):
    i = SRC.index(anchor)
    mutated = SRC[:i] + code + SRC[i:]
    bad = _settings_channel_violations(mutated) + _settings_write_violations(_mask_js(mutated))
    assert bad, f"guard did not bite: {name}"


def test_r7_a_click_ignored_during_a_light_blur_commit_leaves_no_control_disabled_afterwards():
    out = _sf(r"""
      pimEligible = two(); pimSettings = base(); const E = mk('pim-toggle-entra'); mk('pim-toggle-arm'); const j = mk('pim-j', {value: 'J1'}); pimBindJustBlur(j);
      j.listeners.blur(); await tick();
      const t = toggleIR(0); await t;                      // ignored while the blur PUT is pending: its repaint disables the controls
      const during = !!E.disabled;
      ok(reqs[0]); await tick(); await tick();
      console.log(JSON.stringify({during, after: !!E.disabled, busy: _pimBusy, reqs: reqs.length}));
    """)
    assert out == {"during": True, "after": False, "busy": False, "reqs": 1}, out


def test_r7_rows_rendered_while_a_write_is_pending_mark_the_ui_for_a_repaint_at_the_end():
    assert "if(_pimBusy) _pimBusyPainted = true;" in _fn("renderPimRoles")
    assert "_pimBusyPainted) pimSafePaint()" in _fn("pimCommitSettings")
