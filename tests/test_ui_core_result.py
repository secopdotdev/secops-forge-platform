"""UI core: result model, exports, saved queries (docs/app-prototype.html, block `// <ui-core:result>`), run under node with stubs."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

PAGE = Path(__file__).resolve().parents[1] / "docs" / "app-prototype.html"
START, END = "// <ui-core:result>", "// </ui-core:result>"
NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(NODE is None, reason="node not installed")

# Golden values: output of the pre-P3 copyKqlResults / _kqlResultsToCsvText run under node
# (sample with commas, quotes, newlines, CR, tab, null, undefined, missing key).
GOLDEN_TSV = "a\tb,c\td\"q\te\nx,y\tline1\nline2\the said \"hi\"\t\nplain\tcr\rx\t0\t\nt\tab\t\t\tok"
GOLDEN_CSV = "a,\"b,c\",\"d\"\"q\",e\n\"x,y\",\"line1\nline2\",\"he said \"\"hi\"\"\",\nplain,\"cr\rx\",0,\nt\tab,,,ok"

HARNESS = r"""
const SERVER_URL = 'http://srv';
const FORGE_HDR = {'X-Forge-Request': '1'};
const SAMPLE_COLS = ['a', 'b,c', 'd"q', 'e'];
const SAMPLE_ROWS = [
  {a: 'x,y', 'b,c': 'line1\nline2', 'd"q': 'he said "hi"', e: null},
  {a: 'plain', 'b,c': 'cr\rx', 'd"q': 0, e: undefined},
  {a: 't\tab', 'b,c': '', e: 'ok'},
];
class MemStore {
  constructor() { this.m = {}; }
  getItem(k) { return k in this.m ? this.m[k] : null; }
  setItem(k, v) { this.m[k] = String(v); }
  removeItem(k) { delete this.m[k]; }
}
const THROWING = {
  getItem() { throw new Error('denied'); },
  setItem() { throw new Error('denied'); },
  removeItem() { throw new Error('denied'); },
};
"""


def _block() -> str:
    html = PAGE.read_text(encoding="utf-8")
    assert html.count(START) == 1 and html.count(END) == 1, "result block markers missing"
    a, b = html.index(START), html.index(END)
    assert a < b
    return html[a:b + len(END)]


def run_node(body: str, timeout: int = 30):
    script = HARNESS + "\n" + _block() + "\n(async () => {\n" + body + "\n})().catch(e => { console.log('ERR ' + e.message); process.exit(3); });"
    r = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=timeout)
    assert r.returncode == 0, r.stdout + r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def test_block_sits_directly_under_the_logstore_block():
    html = PAGE.read_text(encoding="utf-8")
    assert html.count("// </ui-core:logstore>\n// <ui-core:result>") == 1


def test_tsv_and_csv_equal_golden_literals():
    out = run_node("""
      const m = resultModel(SAMPLE_COLS, SAMPLE_ROWS);
      console.log(JSON.stringify({tsv: resultTsv(m), csv: resultCsv(m)}));
    """)
    assert out["tsv"] == GOLDEN_TSV
    assert out["csv"] == GOLDEN_CSV


def test_model_renames_blank_and_duplicate_columns():
    out = run_node("""
      const m = resultModel(['a', '', 'a', '  ', 'b'], [{a: 1}]);
      const d = resultModel(null, [{x: 1, y: 2}]);
      console.log(JSON.stringify({cols: m.cols, def: d.cols, total: m.total, trunc: m.truncated}));
    """)
    assert out["cols"] == ["a", "col2", "col3", "col4", "b"]
    assert out["def"] == ["x", "y"]
    assert out["total"] == 1 and out["trunc"] is False


def test_model_truncates_over_max_and_flags():
    out = run_node("""
      const rows = Array.from({length: 100001}, (_, i) => ({n: i}));
      const m = resultModel(['n'], rows);
      const s = resultModel(['n'], rows.slice(0, 5), {maxRows: 3});
      const e = resultModel(['n'], rows.slice(0, 3), {maxRows: 3});
      console.log(JSON.stringify({len: m.rows.length, total: m.total, t: m.truncated,
        slen: s.rows.length, st: s.total, stt: s.truncated, et: e.truncated, elen: e.rows.length}));
    """)
    assert out == {"len": 100000, "total": 100001, "t": True, "slen": 3, "st": 5, "stt": True, "et": False, "elen": 3}


def test_xlsx_posts_header_and_body_shape():
    out = run_node("""
      let call = null;
      globalThis.fetch = async (url, init) => { call = {url, init}; return {ok: true, status: 200, blob: async () => 'BLOB'}; };
      const m = resultModel(['a', 'b'], [{a: 1, b: 'x'}]);
      const blob = await resultXlsx(m, {name: 'my-hunt', coerce: true});
      console.log(JSON.stringify({blob, url: call.url, method: call.init.method, headers: call.init.headers,
        body: JSON.parse(call.init.body)}));
    """)
    assert out["blob"] == "BLOB"
    assert out["url"] == "http://srv/api/results/xlsx"
    assert out["method"] == "POST"
    assert out["headers"]["X-Forge-Request"] == "1"
    assert out["headers"]["Content-Type"] == "application/json"
    assert set(out["body"]) == {"columns", "rows", "name", "coerce_numbers"}
    assert out["body"]["columns"] == ["a", "b"]
    assert out["body"]["name"] == "my-hunt" and out["body"]["coerce_numbers"] is True
    assert out["body"]["rows"] == [{"a": 1, "b": "x"}]


def test_xlsx_defaults_name_and_coerce():
    out = run_node("""
      let body = null;
      globalThis.fetch = async (url, init) => { body = JSON.parse(init.body); return {ok: true, status: 200, blob: async () => 'B'}; };
      await resultXlsx(resultModel(['a'], [{a: 1}]));
      console.log(JSON.stringify(body));
    """)
    assert out["name"] == "forge-results" and out["coerce_numbers"] is False
    assert out["rows"] == [{"a": 1}]


def test_renamed_columns_carry_into_rows():
    out = run_node("""
      const m = resultModel(['a', 'a'], [{a: 'v'}]);
      console.log(JSON.stringify(m.rows));
    """)
    assert out == [{"a": "v", "col2": "v"}]


def test_xlsx_error_is_one_line():
    out = run_node("""
      globalThis.fetch = async () => ({ok: false, status: 413, json: async () => ({detail: 'too many rows' + String.fromCharCode(10) + 'second line'})});
      let msg1 = null, msg2 = null;
      try { await resultXlsx(resultModel(['a'], [{a: 1}])); } catch (e) { msg1 = e.message; }
      globalThis.fetch = async () => ({ok: false, status: 500, json: async () => { throw new Error('not json'); }});
      try { await resultXlsx(resultModel(['a'], [{a: 1}])); } catch (e) { msg2 = e.message; }
      console.log(JSON.stringify([msg1, msg2]));
    """)
    for msg in out:
        assert msg and "\n" not in msg and "\r" not in msg
    assert "too many rows" in out[0] and out[0].startswith("export failed: ")
    assert "500" in out[1] and out[1].startswith("export failed: ")


def test_model_terminates_and_stays_unique_on_name_collisions():
    # F1: the old dedupe loop alternated between 'col3' and 'col3_' forever (main-thread freeze).
    out = run_node("""
      const a = resultModel(['col3', 'col3_', ''], [[1, 2, 3]]);
      const b = resultModel(['col3', 'col3_', 'col3'], [[1, 2, 3]]);
      const c = resultModel(['x', 'x', 'x', 'x_2'], [[1, 2, 3, 4]]);
      console.log(JSON.stringify({a: a.cols, b: b.cols, c: c.cols, arow: a.rows[0]}));
    """, timeout=5)
    for cols in (out["a"], out["b"], out["c"]):
        assert len(set(cols)) == len(cols) and all(cols)
    assert out["a"][:2] == ["col3", "col3_"] and out["b"][:2] == ["col3", "col3_"]
    assert sorted(out["arow"].values()) == [1, 2, 3]


def test_proto_named_column_keeps_its_cell():
    # F5: assigning o['__proto__'] used to set the prototype and drop the cell.
    out = run_node("""
      const m = resultModel(['__proto__', 'x'], [['a', 'b']]);
      console.log(JSON.stringify({tsv: resultTsv(m), csv: resultCsv(m), cols: m.cols}));
    """)
    assert out["tsv"] == "__proto__\tx\na\tb"
    assert out["csv"] == "__proto__,x\na,b"


def test_xlsx_backend_detail_with_fix_passes_through_unchanged_and_others_are_wrapped():
    # F3: the real backend sends 'xlsx export failed: ... Fix: ...'; wrapping it again made two Fix: clauses.
    out = run_node("""
      const backend = 'xlsx export failed: row 3 is not an object. Fix: send a list of objects';
      const run = async detail => {
        globalThis.fetch = async () => ({ok: false, status: 400, json: async () => ({detail})});
        try { await resultXlsx(resultModel(['a'], [{a: 1}])); } catch (e) { return e.message; }
      };
      console.log(JSON.stringify([await run(backend), await run('too many rows'), await run('export failed: x. Fix: y')]));
    """)
    assert out[0] == "xlsx export failed: row 3 is not an object. Fix: send a list of objects"
    assert out[1] == "export failed: too many rows. Fix: retry, or export CSV"
    assert out[2] == "export failed: x. Fix: y"
    for msg in out:
        assert msg.count("Fix:") == 1


def test_xlsx_error_detail_is_bounded_to_200_chars_on_one_line():
    # F6: a 5000-char server detail used to become a 5000-char "one line" error.
    out = run_node("""
      globalThis.fetch = async () => ({ok: false, status: 500, json: async () => ({detail: 'boom '.repeat(1000) + String.fromCharCode(10) + 'tail'})});
      let msg = null;
      try { await resultXlsx(resultModel(['a'], [{a: 1}])); } catch (e) { msg = e.message; }
      console.log(JSON.stringify(msg));
    """)
    pre, suf = "export failed: ", ". Fix: retry, or export CSV"
    assert out.startswith(pre) and out.endswith(suf) and "\n" not in out
    detail = out[len(pre):-len(suf)]
    assert 0 < len(detail) <= 200 and detail.endswith("\u2026")


def test_xlsx_unserialisable_cell_is_not_reported_as_server_unreachable():
    # F7: JSON.stringify of a BigInt cell threw inside the fetch try and read 'server not reachable'.
    out = run_node("""
      let fetched = false;
      globalThis.fetch = async () => { fetched = true; return {ok: true, status: 200, blob: async () => 'B'}; };
      let msg = null;
      try { await resultXlsx(resultModel(['a'], [{a: 10n}])); } catch (e) { msg = e.message; }
      globalThis.fetch = async () => { throw new TypeError('fetch failed'); };
      let down = null;
      try { await resultXlsx(resultModel(['a'], [{a: 1}])); } catch (e) { down = e.message; }
      console.log(JSON.stringify({msg, fetched, down}));
    """)
    assert out["fetched"] is False
    assert out["msg"].startswith("export failed: cell values are not serialisable. Fix: ")
    assert "\n" not in out["msg"] and "not reachable" not in out["msg"]
    assert out["down"].startswith("export failed: server not reachable. Fix: ")


def test_saved_queries_cap_50_and_roundtrip():
    out = run_node("""
      const st = new MemStore();
      const sq = savedQueries(st);
      sq.save('q0', 'defender', 'T | take 1');
      const first = sq.list();
      for (let i = 1; i < 55; i++) sq.save('q' + i, 'sentinel', 'T | take ' + i);
      const l = sq.list();
      sq.save('q54', 'defender', 'changed');
      const l2 = sq.list();
      sq.remove('q54');
      const again = savedQueries(st).list();
      console.log(JSON.stringify({first, n: l.length, names0: l[0].name, last: l[l.length - 1].name,
        n2: l2.length, kql54: l2.find(x => x.name === 'q54').kql, after: again.length, gone: !again.some(x => x.name === 'q54'),
        key: Object.keys(st.m)}));
    """)
    assert out["first"] == [{"name": "q0", "platform": "defender", "kql": "T | take 1"}]
    assert out["n"] == 50
    assert out["names0"] == "q5" and out["last"] == "q54"
    assert out["n2"] == 50 and out["kql54"] == "changed"
    assert out["after"] == 49 and out["gone"] is True
    assert out["key"] == ["forge.savedQueries"]


def test_saved_queries_survive_throwing_storage():
    out = run_node("""
      const sq = savedQueries(THROWING);
      sq.save('a', 'defender', 'K1');
      sq.save('b', 'sentinel', 'K2');
      sq.remove('a');
      console.log(JSON.stringify(sq.list()));
    """)
    assert out == [{"name": "b", "platform": "sentinel", "kql": "K2"}]


def test_saved_queries_keep_the_in_memory_list_when_only_setitem_throws():
    # F2: quota exceeded / legacy private mode: getItem works (null), setItem throws; read() used to wipe mem.
    out = run_node("""
      const quota = {getItem() { return null; }, setItem() { throw new Error('quota'); }, removeItem() {}};
      const sq = savedQueries(quota);
      sq.save('a', 'defender', 'K1');
      sq.save('b', 'sentinel', 'K2');
      const both = sq.list();
      sq.remove('a');
      console.log(JSON.stringify({both, after: sq.list()}));
    """)
    assert [q["name"] for q in out["both"]] == ["a", "b"]
    assert [q["name"] for q in out["after"]] == ["b"]


def test_saved_queries_ignore_non_object_stored_entries():
    # F4: a stored array containing null made save() throw TypeError.
    out = run_node("""
      const st = new MemStore();
      st.setItem('forge.savedQueries', JSON.stringify([null, 1, 'x', [], {name: 'ok', platform: 'p', kql: 'k'}]));
      const sq = savedQueries(st);
      sq.save('new', 'defender', 'K');
      console.log(JSON.stringify(sq.list().map(q => q.name)));
    """)
    assert out == ["ok", "new"]


def test_every_state_changing_fetch_still_has_forge_hdr():
    r = subprocess.run([sys.executable, "-m", "pytest", str(Path(__file__).with_name("test_ui_request_header.py")), "-q", "-p", "no:cacheprovider"],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
