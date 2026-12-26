"""UI core: makePoller (docs/app-prototype.html, block `// <ui-core:poller>`), run under node with injected timers."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

PAGE = Path(__file__).resolve().parents[1] / "docs" / "app-prototype.html"
START, END = "// <ui-core:poller>", "// </ui-core:poller>"
NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(NODE is None, reason="node not installed")

HARNESS = r"""
const timers = []; let nextId = 1;
const setT = (f, ms) => { const t = {id: nextId++, f, ms}; timers.push(t); return t.id; };
const clearT = (id) => { const i = timers.findIndex(t => t.id === id); if (i >= 0) timers.splice(i, 1); };
const fire = () => { const t = timers.shift(); if (t) t.f(); return !!t; };
const tick = () => new Promise(r => setImmediate(r));
const deferred = () => { let res, rej; const p = new Promise((a, b) => { res = a; rej = b; }); return {p, res, rej}; };
let hidden = false;
const mk = (o) => makePoller(Object.assign({setT, clearT, isHidden: () => hidden, everyMs: 100}, o));
"""


def _block() -> str:
    html = PAGE.read_text(encoding="utf-8")
    assert html.count(START) == 1 and html.count(END) == 1, "poller block markers missing"
    a, b = html.index(START), html.index(END)
    assert a < b
    return html[a:b + len(END)]


def run_node(body: str):
    script = _block() + "\n" + HARNESS + "\n(async () => {\n" + body + "\n})().catch(e => { console.log('ERR ' + e.message); process.exit(3); });"
    r = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stdout + r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def test_single_flight_skips_overlapping_tick():
    out = run_node("""
      let calls = 0; const d = deferred();
      const p = mk({fn: () => { calls++; return d.p; }});
      p.start(); await tick();
      p.tickNow(); p.tickNow(); fire(); await tick();
      const during = {calls, inFlight: p.state().inFlight};
      d.res(); await tick();
      console.log(JSON.stringify({during, after: calls, inFlight: p.state().inFlight, timers: timers.length}));
    """)
    assert out["during"] == {"calls": 1, "inFlight": True}
    assert out["after"] == 1 and out["inFlight"] is False and out["timers"] == 1


def test_backoff_doubles_to_cap_and_resets():
    out = run_node("""
      let fail = true; const ms = [];
      const p = mk({fn: async () => { if (fail) throw new Error('boom'); }, backoffMax: 4});
      p.start(); await tick();
      ms.push(timers[0].ms);
      for (let i = 0; i < 4; i++) { fire(); await tick(); ms.push(timers[0].ms); }
      const failures = p.state().failures;
      fail = false; fire(); await tick();
      console.log(JSON.stringify({ms, failures, after: timers[0].ms, now: p.state().failures, err: p.state().lastErr, ok: p.state().lastOkAt !== null}));
    """)
    assert out["ms"] == [200, 400, 400, 400, 400]
    assert out["failures"] == 5
    assert out["after"] == 100 and out["now"] == 0 and out["err"] is None and out["ok"] is True


def test_hidden_pauses_and_visible_tickNow_resumes():
    out = run_node("""
      let calls = 0; const p = mk({fn: async () => { calls++; }});
      p.start(); await tick();
      hidden = true; fire(); await tick();
      const pausedTimers = timers.length, pausedCalls = calls;
      p.tickNow(); await tick();
      const stillCalls = calls;
      hidden = false; p.tickNow(); await tick();
      console.log(JSON.stringify({pausedTimers, pausedCalls, stillCalls, calls, timers: timers.length}));
    """)
    assert out == {"pausedTimers": 0, "pausedCalls": 1, "stillCalls": 1, "calls": 2, "timers": 1}


def test_stop_cancels_timer_and_ignores_late_result():
    out = run_node("""
      const d = deferred(); let calls = 0;
      const p = mk({fn: () => { calls++; return d.p; }});
      p.start(); await tick();
      p.stop(); const afterStop = {timers: timers.length, running: p.state().running};
      d.res(); await tick();
      const s = p.state();
      p.tickNow(); await tick();
      console.log(JSON.stringify({afterStop, timers: timers.length, lastOkAt: s.lastOkAt, calls}));
    """)
    assert out["afterStop"] == {"timers": 0, "running": False}
    assert out["timers"] == 0 and out["lastOkAt"] is None and out["calls"] == 1


def test_min_interval_enforced():
    out = run_node("""
      let msg = null;
      try { mk({fn: async () => {}, everyMs: 10, minMs: 30}); } catch (e) { msg = e.message; }
      const ok = mk({fn: async () => {}, everyMs: 30, minMs: 30});
      console.log(JSON.stringify({msg, ok: typeof ok.start}));
    """)
    assert out == {"msg": "poller: everyMs below minMs", "ok": "function"}


def test_fn_exception_never_escapes():
    out = run_node("""
      let n = 0; process.on('unhandledRejection', () => { console.log('ERR unhandled'); process.exit(4); });
      const p = mk({fn: () => { n++; if (n === 1) throw new Error('sync'); return Promise.reject(new Error('async')); }});
      p.start(); await tick();
      const first = p.state().lastErr; fire(); await tick();
      console.log(JSON.stringify({first, second: p.state().lastErr, failures: p.state().failures, running: p.state().running}));
    """)
    assert out == {"first": "sync", "second": "async", "failures": 2, "running": True}


def test_block_is_outside_the_pinned_slice():
    html = PAGE.read_text(encoding="utf-8")
    assert html.index(START) > html.index("let BUILD_AT_LOAD")
    assert html.index(END) < html.index("let kqlEditor = null;")
    tail = html[html.index(END) + len(END):].lstrip()
    while tail.startswith("// <ui-core:"):  # sibling ui-core blocks may follow the poller block
        name = tail[len("// <ui-core:"):tail.index(">")]
        close = f"// </ui-core:{name}>"
        tail = tail[tail.index(close) + len(close):].lstrip()
    assert tail.startswith("let kqlEditor = null;")
