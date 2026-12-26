"""apiCall error normalization (one clear line, never [object Object]) and PIM sign-in warn dedupe."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SRC = (Path(__file__).resolve().parents[1] / "docs/app-prototype.html").read_text()


def _run(body):
    api = SRC[SRC.index("let _pimSignInWarned = false;"):SRC.index("let BUILD_AT_LOAD")]
    refresh = re.search(r"async function refreshPimAuth\([^)]*\)\{[\s\S]*?\n\}", SRC).group()
    script = api + "\n" + refresh + r"""
const assert = require('node:assert/strict');
const logs = [];
function addLog(l, m){ logs.push(l + ':' + m); }
let serverOnline = true, SERVER_URL = '', pimAuth = {authenticated: true};
function renderPimRoles(){} function renderIdentity(){} function renderPimAuth(){} function updatePimSummary(){}
let responses = {};
global.fetch = async (url) => {
  const r = responses[url] || responses[url.split("?")[0]] || {ok: true, json: async () => ({})};
  return r;
};
const fail = (status, detail) => ({ok: false, status, statusText: 'x', json: async () => ({detail})});
""" + body
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@pytest.mark.skipif(not shutil.which("node"), reason="node required")
def test_error_detail_shapes_render_one_clear_line():
    _run(r"""
(async () => {
  const msg = async (detail) => {
    responses['/api/x'] = fail(422, detail);
    try { await apiCall('POST', '/api/x', {}); } catch (e) { return e.message; }
  };
  assert.equal(await msg([{loc: ['body', 'value'], msg: 'Field required', type: 'missing'}, {loc: ['body', 'b'], msg: 'm', type: 't'}]), 'value: Field required (+1 more)');
  assert.equal(await msg([{loc: ['body', 'value'], msg: 'Field required'}]), 'value: Field required');
  assert.equal(await msg('  Vault locked: no key. Fix: unlock RO.  '), 'Vault locked: no key. Fix: unlock RO.');
  assert.equal(await msg({message: 'ARM failed: cache. Fix: sign in.'}), 'ARM failed: cache. Fix: sign in.');
  assert.equal(await msg({error: 'boom'}), 'boom');
  const big = await msg({a: 'word '.repeat(80)});
  assert.ok(big.length <= 161 && !big.includes('[object Object]'), big);
  assert.ok(!(await msg({a: {b: 1}})).includes('[object Object]'));
  assert.ok(!(await msg([])).includes('[object Object]'));
  assert.ok(!logs.some(l => l.includes('[object Object]') || l.includes('path:') ), logs.join('|'));
})().catch(e => { console.error(e); process.exit(1); });
""")


@pytest.mark.skipif(not shutil.which("node"), reason="node required")
def test_signin_warn_once_when_eligible_ok_but_active_keeps_401():
    _run(r"""
responses['/api/pim/auth/status'] = {ok: true, json: async () => ({authenticated: true, username: 'u'})};
responses['/api/pim/active'] = fail(401, {auth_state: 'unauthenticated', message: 'm'});
responses['/api/pim/eligible'] = {ok: true, json: async () => ({})};
(async () => {
  await assert.rejects(apiCall('GET', '/api/pim/active'));
  await apiCall('GET', '/api/pim/eligible');
  assert.equal(_pimPollPaused, false);
  await assert.rejects(apiCall('GET', '/api/pim/active'));
  await apiCall('GET', '/api/pim/eligible');
  await assert.rejects(apiCall('GET', '/api/pim/active'));
  assert.equal(logs.filter(l => l.includes('PIM sign-in required')).length, 1, logs.join('|'));
  // recovery: authenticated + successful /active re-arms
  responses['/api/pim/active'] = {ok: true, json: async () => ({})};
  await apiCall('GET', '/api/pim/active');
  responses['/api/pim/active'] = fail(401, {auth_state: 'unauthenticated', message: 'm'});
  await assert.rejects(apiCall('GET', '/api/pim/active'));
  assert.equal(logs.filter(l => l.includes('PIM sign-in required')).length, 2, logs.join('|'));
})().catch(e => { console.error(e); process.exit(1); });
""")
