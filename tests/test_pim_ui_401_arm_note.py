"""Regression: ARM sign-in note is never benign; PIM 401 pauses polling without mutating pimAuth."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SRC = (Path(__file__).resolve().parents[1] / "docs/app-prototype.html").read_text()


@pytest.mark.skipif(not shutil.which("node"), reason="node required")
def test_arm_note_not_benign_and_401_does_not_mutate_pimauth():
    benign = re.search(r"function isBenignTenantNote\([^\n]*\{[\s\S]*?\n\}", SRC).group()
    start = SRC.index("let _pimSignInWarned = false;")
    end = SRC.index("let BUILD_AT_LOAD")
    api = SRC[start:end]
    script = benign + "\n" + api + r"""
const assert = require('node:assert/strict');
assert.equal(isBenignTenantNote('ARM (Azure Resource Manager) sign-in unavailable — re-authenticate (cause: Silent acquisition failed: cache_miss)'), false);
assert.equal(isBenignTenantNote('x _AuthRequired cache_miss'), true);
assert.equal(isBenignTenantNote('Silent acquisition failed'), true);
const logs = [];
function addLog(l, m){ logs.push(l + ':' + m); }
let serverOnline = true, SERVER_URL = '', renders = 0, statusCalls = 0;
let pimAuth = {authenticated: true, username: 'u'};
function renderPimRoles(){ renders++; }
function renderIdentity(){} function renderPimAuth(){} function updatePimSummary(){}
global.fetch = async (url) => {
  if (url.split("?")[0].endsWith('/api/pim/auth/status')) { statusCalls++; return {ok: true, json: async () => ({authenticated: true, username: 'u'})}; }
  return {ok: false, status: 401, statusText: 'x', json: async () => ({detail: {auth_state: 'unauthenticated', message: 'm'}})};
};
const refreshSrc = REFRESH;
eval(refreshSrc);
(async () => {
  await assert.rejects(apiCall('GET', '/api/pim/eligible'));
  assert.equal(pimAuth.authenticated, true);
  assert.equal(_pimPollPaused, true);
  assert.equal(statusCalls, 1);
  assert.equal(logs.filter(l => l.includes('PIM sign-in required')).length, 1);
})().catch(e => { console.error(e); process.exit(1); });
""".replace("REFRESH", repr(re.search(r"async function refreshPimAuth\([^)]*\)\{[\s\S]*?\n\}", SRC).group().replace("function refreshPimAuth", "function refreshPimAuth") + "\nglobalThis.refreshPimAuth=refreshPimAuth;"))
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
