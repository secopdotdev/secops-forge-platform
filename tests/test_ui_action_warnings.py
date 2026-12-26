"""Partial per-tenant failures (d.warnings) render above the result table and reach the Activity Log."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SRC = (Path(__file__).resolve().parents[1] / "docs/app-prototype.html").read_text()


def _fn(name, prefix="function "):
    m = re.search(prefix + name + r"\([^\n]*\{[^\n]*\}\n", SRC) if name == "esc" else None
    m = m or re.search(prefix + name + r"\([^\n]*\{[\s\S]*?\n\}", SRC)
    return m.group() if m else ""


HARNESS = r"""
const assert = require('node:assert/strict');
const logs = [];
function addLog(l, m){ logs.push(l + '|' + m); }
function fmtBytes(n){ return String(n); }
function actCsvTable(d){ return '<table></table>'; }
function actChainButtons(){ return ''; }
function actPerTenantCounts(){ return ''; }
let serverOnline = true;
const els = {};
global.document = {getElementById: (id) => els[id] || (els[id] = {innerHTML: ''})};
const _actions = [{id: 'a1', title: 'T'}];
function collectActParams(){ return {}; }
let PAYLOAD;
async function apiCall(){ return PAYLOAD; }
%s
async function run(d){ PAYLOAD = d; logs.length = 0; await runAction('a1'); return els['actres-a1'].innerHTML; }
const base = {output: 'csv', row_count: 1, rows: [{a: 1}], csv_text: 'a\n1'};
(async () => {
  %s
})().catch(e => { console.error(e); process.exit(1); });
"""


def _run(body):
    code = HARNESS % ("\n".join([_fn("esc"), _fn("renderActionResult"), _fn("actWarnBlock"), _fn("runAction", "async function ")]), body)
    r = subprocess.run(["node", "-e", code], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@pytest.mark.skipif(not shutil.which("node"), reason="node required")
def test_warnings_block_above_table_and_logged():
    _run(r"""
const h = await run({...base, warnings: ['A: failed. Fix: x', 'B: failed. Fix: y']});
assert.ok(h.includes('role="status"'));
assert.ok(h.includes('2 tenant(s) had problems'));
assert.equal((h.match(/class="act-warn-line"/g) || []).length, 2);
assert.ok(h.indexOf('A: failed. Fix: x') < h.indexOf('<table>'));
assert.equal(logs.filter(l => l.startsWith('warn|[Actions] T: ')).length, 2);
const h1 = await run({...base, warnings: ['only', 'only']});
assert.ok(h1.includes('1 tenant(s) had problems') && logs.filter(l => l.startsWith('warn|')).length === 1);
""")


@pytest.mark.skipif(not shutil.which("node"), reason="node required")
def test_no_warnings_no_block_no_extra_logs():
    _run(r"""
const h = await run(base);
assert.ok(!h.includes('role="status"') && !h.includes('had problems'));
assert.deepEqual(logs.filter(l => l.startsWith('warn|')), []);
""")


@pytest.mark.skipif(not shutil.which("node"), reason="node required")
def test_non_array_or_empty_warnings_ignored():
    _run(r"""
for (const w of ['oops', {a: 1}, 5, null, []]) {
  const h = await run({...base, warnings: w});
  assert.ok(!h.includes('had problems'));
  assert.deepEqual(logs.filter(l => l.startsWith('warn|')), []);
}
""")


@pytest.mark.skipif(not shutil.which("node"), reason="node required")
def test_warning_text_is_escaped():
    _run(r"""
const h = await run({...base, warnings: ['<img src=x onerror=alert(1)>"']});
assert.ok(!h.includes('<img'));
assert.ok(h.includes('&lt;img'));
""")
