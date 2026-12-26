"""Server liveness: the page says "not reachable" only after two missed, single-flight health checks, and says when it recovers.

Runs the real page code (marker block `// <ui-core:server-liveness>`, `checkServer`, `apiCall`) under node.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.test_ui_pim_activity_log import _fn, run_node as pim_run_node

PAGE = Path(__file__).resolve().parents[1] / "docs" / "app-prototype.html"
SRC = PAGE.read_text(encoding="utf-8")
START, END = "// <ui-core:server-liveness>", "// </ui-core:server-liveness>"
NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(NODE is None, reason="node not installed")

PRELUDE = r"""
const _timers = []; global.setTimeout = (f, ms) => { _timers.push(ms); return _timers.length; };
global.clearTimeout = () => {}; global.setInterval = () => 0;
const logs = [];
const addLog = (lvl, msg) => { logs.push(lvl + ':' + msg); };
let serverOnline = false, SERVER_URL = '', BUILD_AT_LOAD = null;
const _liveness = makeServerLiveness(); let _livenessTimer = null; let _checkInFlight = null;
const refreshes = []; let cameOnline = 0;
const refreshDashboard = () => { cameOnline++; refreshes.push('d'); }, refreshNotebooks = () => {}, refreshPimAuth = () => {}, refreshRwStatus = () => { refreshes.push('rw'); }, refreshRoStatus = () => { refreshes.push('ro'); };
const renderIdentity = () => {}, renderRwChip = () => {}, renderRoChip = () => {}, markIntegrationsOffline = () => {};
const loadActions = () => {}, showUpdateBanner = () => {}, _setText = () => {};
const dot = {className: '', title: ''};
const document = {getElementById: (id) => id === 'server-dot' ? dot : null};
let fetchImpl = async () => ({ok: true, json: async () => ({})}); let fetchCalls = 0;
global.fetch = (u, o) => { fetchCalls++; return fetchImpl(u, o); };
const okRes = () => ({ok: true, json: async () => ({})});
"""


def _block() -> str:
    assert SRC.count(START) == 1 and SRC.count(END) == 1, "server-liveness block markers missing"
    a, b = SRC.index(START), SRC.index(END)
    assert a < b
    return SRC[a:b + len(END)]


def run_node(body: str, with_check: bool = False):
    script = _block() + "\n" + PRELUDE + "\n" + (_fn("checkServer") if with_check else "")
    script += "\n(async () => {\n" + body + "\n})().catch(e => { console.log('ERR ' + e.stack); process.exit(3); });"
    r = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=20)
    assert r.returncode == 0, r.stdout + r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def test_cold_page_first_miss_is_busy_but_not_online():
    out = run_node("const r = _liveness.record('timeout'); console.log(JSON.stringify(r)); process.exit(0);")
    assert out["state"] == "busy" and out["online"] is False and out["announce"] is None and out["recheckMs"] == 5000


def test_online_then_one_timeout_is_busy_and_still_online():
    out = run_node("_liveness.record('ok'); const r = _liveness.record('timeout'); console.log(JSON.stringify(r)); process.exit(0);")
    assert out["state"] == "busy" and out["online"] is True and out["announce"] is None


def test_two_timeouts_announce_busy_warning():
    out = run_node("""_liveness.record('timeout'); const r = _liveness.record('timeout');
      console.log(JSON.stringify({r, busy: LIVENESS_COPY.busy})); process.exit(0);""")
    assert out["r"]["state"] == "offline" and out["r"]["online"] is False and out["r"]["changed"] is True
    assert out["r"]["announce"] == {"lvl": "warn", "msg": out["busy"]}
    assert out["busy"].startswith("Server not responding (it may be busy)")


def test_two_network_errors_announce_unreachable_error():
    out = run_node("""_liveness.record('network'); const r = _liveness.record('network');
      console.log(JSON.stringify({r, un: LIVENESS_COPY.unreachable})); process.exit(0);""")
    assert out["r"]["announce"] == {"lvl": "err", "msg": out["un"]}
    assert out["un"].startswith("Server not reachable: two health checks")


def test_miss_then_ok_is_silent():
    out = run_node("""_liveness.record('network'); const r = _liveness.record('ok');
      console.log(JSON.stringify(r)); process.exit(0);""")
    assert out["state"] == "online" and out["online"] is True and out["announce"] is None and out["recheckMs"] is None


def test_offline_then_ok_announces_recovery_once():
    out = run_node("""_liveness.record('network'); _liveness.record('network');
      const a = _liveness.record('ok'); const b = _liveness.record('ok');
      console.log(JSON.stringify({a, b})); process.exit(0);""")
    assert out["a"]["announce"] == {"lvl": "ok", "msg": "Server is responding again."}
    assert out["a"]["state"] == "online" and out["a"]["changed"] is True
    assert out["b"]["announce"] is None and out["b"]["changed"] is False


def test_offline_misses_do_not_repeat_the_announcement():
    out = run_node("""_liveness.record('network'); _liveness.record('network');
      const c = _liveness.record('network'); const d = _liveness.record('timeout');
      console.log(JSON.stringify({c, d})); process.exit(0);""")
    for k in ("c", "d"):
        assert out[k]["announce"] is None and out[k]["state"] == "offline" and out[k]["recheckMs"] == 5000


def test_recovery_after_offline_runs_the_came_online_refreshes_once():
    out = run_node("""
      let n = 0;
      fetchImpl = async () => { n++; if (n <= 2) throw new TypeError('Failed to fetch'); return okRes(); };
      await checkServer(); await checkServer();
      const before = cameOnline;
      await checkServer();
      console.log(JSON.stringify({before, after: cameOnline, logs})); process.exit(0);
    """, with_check=True)
    assert out["before"] == 0 and out["after"] == 1
    assert [x.split(":")[0] for x in out["logs"]] == ["err", "ok"]
    assert out["logs"][0].startswith("err:Server not reachable") and out["logs"][1] == "ok:Server is responding again."


def test_two_simultaneous_checks_count_as_one_miss():
    out = run_node("""
      fetchImpl = async () => { throw new TypeError('Failed to fetch'); };
      await Promise.all([checkServer(), checkServer()]);
      console.log(JSON.stringify({state: _liveness.state(), fetchCalls, timers: _timers, logs})); process.exit(0);
    """, with_check=True)
    assert out["state"] == "busy" and out["fetchCalls"] == 1 and out["timers"] == [5000] and out["logs"] == []


def test_busy_tooltip_is_cleared_on_recovery():
    out = run_node("""
      fetchImpl = async () => { throw new TypeError('Failed to fetch'); };
      await checkServer();
      const miss = {title: dot.title, cls: dot.className, first: LIVENESS_COPY.firstMissTitle};
      fetchImpl = async () => okRes();
      await checkServer();
      console.log(JSON.stringify({miss, title: dot.title, cls: dot.className})); process.exit(0);
    """, with_check=True)
    assert out["miss"]["title"] == out["miss"]["first"] == "Server slow to answer; checking again"
    assert out["miss"]["cls"] == "dot warn"
    assert out["title"] == "" and out["cls"] == "dot"


def test_apiCall_while_offline_logs_nothing():
    out = pim_run_node(r"""
serverOnline = false;
fetchImpl = async () => { throw new TypeError('Failed to fetch'); };
await apiCall('GET', '/api/hunt/x').catch(() => {});
console.log(JSON.stringify({n: logs.length, logs})); process.exit(0);
""")
    assert out["n"] == 0, out


def test_apiCall_still_runs_the_else_if_chain_when_online():
    out = pim_run_node(r"""
serverOnline = true;
fetchImpl = async () => ({ok: false, status: 500, statusText: 'x', json: async () => ({detail: 'boom'})});
await apiCall('GET', '/api/hunt/x').catch(() => {});
console.log(JSON.stringify({logs})); process.exit(0);
""")
    assert len(out["logs"]) == 1 and out["logs"][0].startswith("err:[API] /api/hunt/x: boom"), out


def test_page_script_parses(tmp_path):
    scripts = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", SRC, re.S)
    assert scripts, "no inline script found"
    f = tmp_path / "page.js"
    f.write_text("\n;\n".join(scripts), encoding="utf-8")
    r = subprocess.run([NODE, "--check", str(f)], capture_output=True, text=True, timeout=20)
    assert r.returncode == 0, r.stderr


def test_page_has_no_python_server_py_or_server_offline_text():
    sites = [i + 1 for i, ln in enumerate(SRC.splitlines()) if "python server.py" in ln or "SERVER OFFLINE" in ln]
    assert not sites, f"stale advice at lines {sites}. Fix: use the 'Server not reachable. Fix: start SECOPS FORGE from the Start Menu' wording"


def test_liveness_block_sits_between_result_block_and_kqlEditor():
    assert SRC.count("// </ui-core:result>\n// <ui-core:server-liveness>") == 1
    assert SRC.count("// </ui-core:server-liveness>\nlet kqlEditor = null;") == 1


def test_first_check_survives_a_synchronous_fetch_throw_before_the_copy_object_exists():
    """The page calls checkServer() at load, BEFORE the `const LIVENESS_COPY` line is evaluated. A fetch/AbortSignal
    that throws synchronously never reaches an `await`, so the first-miss tooltip would read LIVENESS_COPY inside its
    temporal dead zone (an unhandled ReferenceError that drops the first miss)."""
    script = PRELUDE + "\n" + _fn("checkServer") + r"""
const rejected = [];
process.on('unhandledRejection', (e) => rejected.push(e.name + ': ' + e.message));
global.fetch = () => { throw new TypeError('sync throw (no AbortSignal.timeout)'); };
checkServer();                     // as the page does: before the liveness block below is evaluated
""" + _block() + r"""
setImmediate(() => setImmediate(() => {
  console.log(JSON.stringify({rejected, title: dot.title, cls: dot.className, state: _liveness.state()}));
  process.exit(0);
}));
"""
    r = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=20)
    assert r.returncode == 0, r.stdout + r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["rejected"] == [], out
    assert out["state"] == "busy" and out["cls"] == "dot warn" and out["title"] == "Server slow to answer; checking again"


def _css_rule(selector: str) -> str:
    m = re.search(r"(?m)^%s\{([^}]*)\}" % re.escape(selector), SRC)
    assert m, f"CSS rule {selector} not found"
    return m.group(1)


def test_faster_pulse_is_scoped_to_the_server_dot_only():
    """`.dot.warn` is shared by the header tool dots (`_setDot('hdot-pim','dot','warn')`): only #server-dot pulses fast."""
    assert "animation-duration" not in _css_rule(".dot.warn")
    assert "animation-duration:1.1s" in _css_rule("#server-dot.warn").replace(" ", "")


def test_coming_online_refreshes_the_ro_chip_like_the_rw_chip():
    """R2: the page-load refreshRoStatus runs while offline (stores locked); the came-online branch must re-read it."""
    out = run_node("""
      await checkServer();
      console.log(JSON.stringify({refreshes})); process.exit(0);
    """, with_check=True)
    assert "ro" in out["refreshes"] and "rw" in out["refreshes"], out
