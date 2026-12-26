"""Static handoff guards complement server receipt validation; no live browser claim."""
from pathlib import Path


def test_stage_receipt_handoff_and_invalidation():
    source = (Path(__file__).resolve().parents[1] / "docs/app-prototype.html").read_text()
    assert "const _stageTokens = {};" in source
    assert "!p.hidden && !ACT_RUN_OVERRIDE_PARAM_NAMES.has(p.name)" in source
    assert "document.getElementById('actinput-'+id).value = d.frozen_input_text;" in source
    assert "_stageTokens[id] = d.stage_token;" in source
    assert "body.params.stage_token = _stageTokens[id];" in source
    assert "oninput=\"_invalidateStage(" in source and "onchange=\"_invalidateStage(" in source
    assert "delete _stageTokens[id];" in source
    stage = source[source.index("async function _doStage("):source.index("function _refreshSubmitBtn(")]
    assert stage.index("_invalidateStage(id)") < stage.index("await apiCall")
    assert stage.index("renderActionResult(res, d, id)") < stage.index("_refreshSubmitBtn(id)", stage.index("renderActionResult"))
    assert "id === 'close-incidents' || _stageTokens[id]" in source


def test_stage_response_is_discarded_after_form_changes_or_new_stage():
    source = (Path(__file__).resolve().parents[1] / "docs/app-prototype.html").read_text()
    assert "const _stageVersions = {};" in source
    assert "_stageVersions[id] = (_stageVersions[id] || 0) + 1;" in source
    assert "const stageVersion = _stageVersions[id];" in source
    assert "if (_stageVersions[id] !== stageVersion) return;" in source


def test_filter_structure_mutations_invalidate_stage():
    import re
    import subprocess
    import shutil
    import pytest
    if not shutil.which("node"):
        pytest.skip("Node is required to execute structural mutation handlers")
    source = (Path(__file__).resolve().parents[1] / "docs/app-prototype.html").read_text()
    names = ("filterTreeAddLeaf", "filterTreeAddGroup", "filterTreeRemove")
    handlers = "\n".join(re.search(r"function " + name + r"\([^\n]*\)\{[\s\S]*?\n\}", source).group() for name in names)
    script = handlers + "\n" + r"""
const assert = require('node:assert/strict');
let node, staged, token, version;
function _ftLocate(){ return {node}; }
function filterTreeRender(){}
function _invalidateStage(){ staged = false; token = null; version++; }
for (const name of ['filterTreeAddLeaf', 'filterTreeAddGroup', 'filterTreeRemove']) {
  node = {op:'and', children:[{}, {}]}; staged = true; token = 'receipt'; version = 1;
  const frozenVersion = version;
  if (name === 'filterTreeRemove') filterTreeRemove('close-incidents', '[0]');
  else if (name === 'filterTreeAddGroup') filterTreeAddGroup('close-incidents', '[]', 'and');
  else filterTreeAddLeaf('close-incidents', '[]');
  assert.equal(staged, false, name);
  assert.equal(token, null, name);
  assert.notEqual(version, frozenVersion, name + ' must reject in-flight Stage');
}
node = {op:'not', children:[{}]}; staged = true; version = 1;
filterTreeAddLeaf('close-incidents', '[]');
filterTreeAddGroup('close-incidents', '[]', 'and');
filterTreeRemove('close-incidents', '[0]');
assert.equal(staged, true, 'rejected structural operations must preserve Stage');
assert.equal(version, 1);
"""
    result = subprocess.run(['node', '-e', script], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_zero_eligible_preview_keeps_submit_unavailable():
    import re
    import shutil
    import subprocess
    import pytest
    if not shutil.which('node'):
        pytest.skip('Node is required for Stage handler')
    source = (Path(__file__).resolve().parents[1] / 'docs/app-prototype.html').read_text()
    handler = re.search(r'async function _doStage\([^\n]*\)\{[\s\S]*?\n\}', source).group()
    script = handler + r'''
const assert = require('node:assert/strict');
const _actions = [{id:'upload', title:'Upload'}];
const _stageVersions = {}, _stageTokens = {}, _staged = {};
const input = {value:''}, result = {};
const document = {getElementById: id => id.startsWith('actinput') ? input : result};
function _invalidateStage(id){ _stageVersions[id] = (_stageVersions[id] || 0) + 1; _staged[id] = false; delete _stageTokens[id]; }
function rwModalClose(){}
function _actBody(){ return {}; }
function addLog(){}
function _refreshSubmitBtn(){}
let rendered;
function renderActionResult(_, d){ rendered = d; }
let preview;
async function apiCall(){ return preview; }
(async () => {
  preview = {eligible_count:1, stage_token:'receipt', frozen_input_text:'source_rule_id\nguid\n'};
  await _doStage('upload', false);
  assert.equal(_staged.upload, true);
  preview = {eligible_count:0, stage_token:null, frozen_input_text:'source_rule_id\n', rows:[{outcome:'unvalidated_query'}]};
  await _doStage('upload', false);
  assert.equal(_staged.upload, false);
  assert.equal(_stageTokens.upload, undefined);
  assert.equal(rendered.rows[0].outcome, 'unvalidated_query');
})().catch(e => {console.error(e); process.exitCode=1;});
'''
    result = subprocess.run(['node', '-e', script], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
