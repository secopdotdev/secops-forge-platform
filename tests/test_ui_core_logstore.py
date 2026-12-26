"""UI core: makeLogStore and helpers (docs/app-prototype.html, block `// <ui-core:logstore>`), run under node with an injected clock."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

PAGE = Path(__file__).resolve().parents[1] / "docs" / "app-prototype.html"
START, END = "// <ui-core:logstore>", "// </ui-core:logstore>"
NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(NODE is None, reason="node not installed")

HARNESS = r"""
let T = 1000000;
const clock = () => T;
const mk = (o) => makeLogStore(Object.assign({now: clock}, o));
const GUID_A = '3f2504e0-4f89-41d3-9a0c-0305e82c3301', GUID_B = '9b2f0c11-aaaa-4bbb-8ccc-0123456789ab';
"""


def _block() -> str:
    html = PAGE.read_text(encoding="utf-8")
    assert html.count(START) == 1 and html.count(END) == 1, "logstore block markers missing"
    a, b = html.index(START), html.index(END)
    assert a < b
    return html[a:b + len(END)]


def run_node(body: str):
    script = _block() + "\n" + HARNESS + "\n(async () => {\n" + body + "\n})().catch(e => { console.log('ERR ' + e.message); process.exit(3); });"
    r = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stdout + r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def test_block_sits_directly_under_the_poller_block():
    html = PAGE.read_text(encoding="utf-8")
    assert html.count("// </ui-core:poller>\n// <ui-core:logstore>") == 1
    assert html.index("// </ui-core:poller>") < html.index(START)


def test_split_fix():
    out = run_node("""
      console.log(JSON.stringify([
        logSplitFix('Sentinel query failed: HTTP 429. Fix: wait a minute and retry'),
        logSplitFix('plain message'),
        logSplitFix('a. Fix: one. Fix: two'),
        logSplitFix('a. Fix: '),
        logSplitFix(null),
      ]));
    """)
    assert out[0] == {"what": "Sentinel query failed: HTTP 429.", "fix": "wait a minute and retry"}
    assert out[1] == {"what": "plain message", "fix": None}
    assert out[2] == {"what": "a.", "fix": "one. Fix: two"}
    assert out[3] == {"what": "a.", "fix": None}
    assert out[4] == {"what": "", "fix": None}


def test_status_words_and_shapes():
    out = run_node("""
      const r = {};
      ['ok', 'info', 'warn', 'err', 'error', 'run', 'ERR', 'weird', undefined].forEach(l => { r[String(l)] = logStatus(l); });
      console.log(JSON.stringify(r));
    """)
    assert out["ok"] == {"word": "OK", "shape": "tick"}
    assert out["info"] == {"word": "INFO", "shape": "dot"}
    assert out["warn"] == {"word": "WARN", "shape": "triangle"}
    assert out["err"] == out["error"] == out["ERR"] == {"word": "FAIL", "shape": "cross"}
    assert out["run"] == {"word": "RUN", "shape": "spinner"}
    assert out["weird"] == out["undefined"] == {"word": "INFO", "shape": "dot"}


def test_key_ignores_guids_and_digits():
    out = run_node("""
      const a = logKey('err', 'Tenant ' + GUID_A + ' failed: HTTP 429 after 12 tries');
      const b = logKey('err', 'Tenant ' + GUID_B.toUpperCase() + ' failed: HTTP 503 after 7 tries');
      const c = logKey('err', 'Tenant ' + GUID_A + ' succeeded');
      const d = logKey('warn', 'Tenant ' + GUID_A + ' failed: HTTP 429 after 12 tries');
      const long = logKey('err', 'x'.repeat(500));
      console.log(JSON.stringify({a, b, c, d, eq: a === b, ne: a !== c, lvl: a !== d, len: long.length}));
    """)
    assert out["eq"] and out["ne"] and out["lvl"]
    assert "<id>" in out["a"] and "#" in out["a"] and out["a"] == out["a"].lower()
    assert out["len"] == 120


def test_collapse_within_window_counts_and_moves_to_top():
    out = run_node("""
      const s = mk({});
      s.add({lvl: 'err', msg: 'A failed: 1'});
      s.add({lvl: 'info', msg: 'other'});
      T += 5000;
      const r = s.add({lvl: 'err', msg: 'A failed: 2'});
      const v = s.view({});
      console.log(JSON.stringify({n: v.length, top: v[0].what, count: v[0].count, ts: v[0].ts, first: v[0].firstTs, second: v[1].what, ret: r.count}));
    """)
    assert out == {"n": 2, "top": "A failed: 1", "count": 2, "ts": 1005000, "first": 1000000, "second": "other", "ret": 2}


def test_collapse_not_only_adjacent():
    out = run_node("""
      const s = mk({});
      s.add({lvl: 'err', msg: 'A failed'});
      s.add({lvl: 'warn', msg: 'B'});
      s.add({lvl: 'info', msg: 'C'});
      s.add({lvl: 'ok', msg: 'D'});
      s.add({lvl: 'err', msg: 'A failed'});
      const v = s.view({});
      console.log(JSON.stringify(v.map(r => [r.what, r.count])));
    """)
    assert out == [["A failed", 2], ["D", 1], ["C", 1], ["B", 1]]


def test_same_text_other_level_is_a_distinct_row():
    out = run_node("""
      const s = mk({});
      s.add({lvl: 'warn', msg: 'same text'});
      s.add({lvl: 'err', msg: 'same text'});
      console.log(JSON.stringify(s.view({}).map(r => [r.status.word, r.count])));
    """)
    assert out == [["FAIL", 1], ["WARN", 1]]


def test_outside_window_is_a_new_row():
    out = run_node("""
      const s = mk({windowMs: 1000});
      s.add({lvl: 'err', msg: 'A failed'});
      T += 1000;
      s.add({lvl: 'err', msg: 'A failed'});
      T += 1001;
      s.add({lvl: 'err', msg: 'A failed'});
      console.log(JSON.stringify(s.view({}).map(r => r.count)));
    """)
    assert out == [1, 2]


def test_seq_seen_is_ignored():
    out = run_node("""
      const s = mk({});
      const a = s.add({lvl: 'info', msg: 'first', seq: 7});
      const b = s.add({lvl: 'info', msg: 'first', seq: 7});
      const c = s.add({lvl: 'info', msg: 'other text', seq: 7});
      const d = s.add({lvl: 'info', msg: 'first', seq: 8});
      s.clear();
      const e = s.add({lvl: 'info', msg: 'first', seq: 7});
      const f = s.add({lvl: 'info', msg: 'zero', seq: 0});
      const g = s.add({lvl: 'info', msg: 'zero again', seq: 0});
      console.log(JSON.stringify({a: !!a, b, c, d: d.count, e, f: !!f, g, n: s.view({}).length, counts: s.counts()}));
    """)
    assert out["a"] is True and out["b"] is None and out["c"] is None
    assert out["d"] == 2  # a new seq with the same key still collapses
    assert out["e"] is None  # a cleared store does not resurrect an already seen event
    assert out["f"] is True and out["g"] is None
    assert out["n"] == 1


def test_what_is_cut_at_90_with_full_kept():
    out = run_node("""
      const s = mk({});
      const long = 'x'.repeat(200) + ' Fix: restart the service';
      const exact = 'y'.repeat(90);
      s.add({lvl: 'err', msg: long});
      s.add({lvl: 'err', msg: exact});
      s.add({lvl: 'err', msg: 'multi\\nline   text'});
      const v = s.view({});
      console.log(JSON.stringify({longWhat: v[2].what, longFull: v[2].full, fix: v[2].fixText, exact: v[1].what, exactCut: v[1].what === exact, ml: v[0].what}));
    """)
    assert len(out["longWhat"]) == 90 and out["longWhat"].endswith("…") and out["longWhat"][:89] == "x" * 89
    assert out["longFull"] == "x" * 200 + " Fix: restart the service"
    assert out["fix"] == "restart the service"
    assert out["exactCut"] is True
    assert out["ml"] == "multi line text"


def test_view_cap_keep_and_clear():
    out = run_node("""
      const s = mk({cap: 5, keep: 8});
      for (let i = 0; i < 20; i++) s.add({lvl: 'info', msg: 'event ' + String.fromCharCode(97 + i)});
      const v = s.view({});
      const all = s.counts();
      const big = mk({});
      for (let i = 0; i < 300; i++) big.add({lvl: 'info', msg: 'event ' + String.fromCharCode(65 + (i % 26)) + String.fromCharCode(97 + Math.floor(i / 26))});
      s.clear();
      console.log(JSON.stringify({n: v.length, top: v[0].what, last: v[4].what, held: all.all, bigView: big.view({}).length, after: s.view({}), counts: s.counts()}));
    """)
    assert out["n"] == 5 and out["top"] == "event t" and out["last"] == "event p"
    assert out["held"] == 8
    assert out["bigView"] == 100
    assert out["after"] == [] and out["counts"]["all"] == 0 and out["counts"]["issues"] == 0


def test_issues_filter_and_text_filter():
    out = run_node("""
      const s = mk({});
      s.add({lvl: 'ok', msg: 'Alpha done'});
      s.add({lvl: 'warn', msg: 'Beta slow'});
      s.add({lvl: 'err', msg: 'Gamma failed. Fix: retry ' + 'z'.repeat(120)});
      s.add({lvl: 'info', msg: 'Delta note'});
      s.add({lvl: 'run', msg: 'Epsilon running'});
      const w = (o) => s.view(o).map(r => r.what.slice(0, 5));
      console.log(JSON.stringify({all: w({}), issues: w({filter: 'issues'}), q: w({q: 'BETA'}), both: w({filter: 'issues', q: 'a'}), fullOnly: w({q: 'zzzz'}), none: w({q: 'nomatch'}), counts: s.counts()}));
    """)
    assert out["all"] == ["Epsil", "Delta", "Gamma", "Beta ", "Alpha"]
    assert out["issues"] == ["Gamma", "Beta "]
    assert out["q"] == ["Beta "]
    assert out["both"] == ["Gamma", "Beta "]
    assert out["fullOnly"] == ["Gamma"]  # q also searches the full text, not only the cut `what`
    assert out["none"] == []
    c = out["counts"]
    assert (c["all"], c["issues"], c["warn"], c["fail"], c["ok"], c["info"], c["run"]) == (5, 2, 1, 1, 1, 1, 1)


def test_filter_hides_all_returns_empty_list():
    out = run_node("""
      const s = mk({});
      s.add({lvl: 'ok', msg: 'fine'});
      s.add({lvl: 'info', msg: 'note'});
      const v = s.view({filter: 'issues'});
      console.log(JSON.stringify({isArray: Array.isArray(v), v, empty: Array.isArray(mk({}).view())}));
    """)
    assert out == {"isArray": True, "v": [], "empty": True}


def test_missing_ts_uses_now():
    out = run_node("""
      const s = mk({});
      s.add({lvl: 'info', msg: 'no ts'});
      s.add({lvl: 'info', msg: 'future', ts: T + 999999});
      s.add({lvl: 'info', msg: 'past', ts: T - 5000});
      s.add({lvl: 'info', msg: 'iso', ts: new Date(T - 2000).toISOString()});
      s.add({lvl: 'info', msg: 'junk', ts: 'not a date'});
      const by = {};
      s.view({}).forEach(r => { by[r.what] = [r.ts, r.firstTs]; });
      console.log(JSON.stringify(by));
    """)
    assert out["no ts"] == [1000000, 1000000]
    assert out["future"] == [1000000, 1000000]
    assert out["past"] == [995000, 995000]
    assert out["iso"] == [998000, 998000]
    assert out["junk"] == [1000000, 1000000]


def test_html_message_stays_raw_string():
    out = run_node("""
      const s = mk({});
      const evil = '<img src=x onerror=alert(1)> & "q" failed. Fix: <b>retry</b>';
      s.add({lvl: 'err', msg: evil});
      const r = s.view({})[0];
      console.log(JSON.stringify({what: r.what, full: r.full, fix: r.fixText, types: [typeof r.what, typeof r.full, typeof r.fixText, typeof r.key]}));
    """)
    assert out["what"] == '<img src=x onerror=alert(1)> & "q" failed.'
    assert out["full"] == '<img src=x onerror=alert(1)> & "q" failed. Fix: <b>retry</b>'
    assert out["fix"] == "<b>retry</b>"
    assert out["types"] == ["string"] * 4


def test_500_identical_events_make_one_row_count_500():
    out = run_node("""
      const s = mk({});
      for (let i = 0; i < 500; i++) { s.add({lvl: 'err', msg: 'Sentinel failed: HTTP 429'}); T += 10; }
      const v = s.view({});
      console.log(JSON.stringify({n: v.length, count: v[0].count, counts: s.counts()}));
    """)
    assert out["n"] == 1 and out["count"] == 500
    assert out["counts"]["all"] == 1 and out["counts"]["events"] == 500


def test_fix_action_is_kept_and_ids_are_unique():
    out = run_node("""
      const run = () => 1;
      const s = mk({});
      s.add({lvl: 'err', msg: 'A failed', fix: {label: 'Retry', run}});
      s.add({lvl: 'err', msg: 'B failed'});
      s.add({lvl: 'err', msg: 'A failed'});
      const v = s.view({});
      const a = v[0], b = v[1];
      console.log(JSON.stringify({label: a.action && a.action.label, same: a.action.run === run, noAction: b.action, ids: a.id !== b.id}));
    """)
    assert out == {"label": "Retry", "same": True, "noAction": None, "ids": True}


def test_view_returns_copies_so_callers_cannot_corrupt_the_store():
    out = run_node("""
      const s = mk({});
      s.add({lvl: 'err', msg: 'A failed'});
      const v = s.view({});
      v[0].count = 999; v[0].what = 'tampered';
      v[0].status.word = 'OK'; v[0].status.shape = 'HACK'; v.length = 0;
      const again = s.view({})[0];
      console.log(JSON.stringify({count: again.count, what: again.what, word: again.status.word, shape: again.status.shape, counts: s.counts()}));
    """)
    assert out["count"] == 1 and out["what"] == "A failed"
    assert out["word"] == "FAIL" and out["shape"] == "cross"  # nested status is copied too
    assert out["counts"]["fail"] == 1 and out["counts"]["ok"] == 0 and out["counts"]["issues"] == 1


def test_add_return_value_is_a_copy():
    out = run_node("""
      const s = mk({});
      const r = s.add({lvl: 'err', msg: 'A failed'});
      r.count = 999; r.what = 'tampered'; r.status.word = 'OK';
      const h = s.add({lvl: 'err', msg: 'A failed'});  // collapse path returns a copy too
      h.count = 777; h.status.word = 'OK';
      const v = s.view({})[0];
      console.log(JSON.stringify({count: v.count, what: v.what, word: v.status.word, counts: s.counts()}));
    """)
    assert out["count"] == 2 and out["what"] == "A failed" and out["word"] == "FAIL"
    assert out["counts"]["fail"] == 1 and out["counts"]["ok"] == 0


def test_seen_seq_set_is_bounded_and_evicts_the_oldest():
    out = run_node("""
      const s = mk({});
      for (let i = 0; i <= 5000; i++) s.add({lvl: 'info', msg: 'e' + String.fromCharCode(97 + i % 26) + 'x'.repeat(i % 7) + '-' + (i % 3), seq: i});
      const old = s.add({lvl: 'info', msg: 'again', seq: 0});
      const recent = s.add({lvl: 'info', msg: 'again too', seq: 5000});
      console.log(JSON.stringify({old: !!old, recent}));
    """)
    assert out == {"old": True, "recent": None}


def test_what_cut_never_leaves_a_lone_surrogate():
    out = run_node("""
      const s = mk({});
      s.add({lvl: 'info', msg: 'a'.repeat(88) + '\\u{1F600}' + 'tail'});
      const w = s.view({})[0].what;
      let threw = false;
      try { encodeURIComponent(w); } catch (e) { threw = true; }
      console.log(JSON.stringify({threw, len: w.length, end: w.endsWith('\\u2026'), head: w.slice(0, 88) === 'a'.repeat(88)}));
    """)
    assert out["threw"] is False and out["end"] is True and out["head"] is True and out["len"] <= 90
