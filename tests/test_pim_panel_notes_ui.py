"""B6-F3: skipped-tenant notes and a partial ARM failure are visible in the PIM panel (docs/app-prototype.html).

Every test runs the REAL loadPimData / renderPimRoles / pimSignOut (and their note helpers) extracted from the page
under node. The panel deliberately does NOT apply isBenignTenantNote: the harness stubs it to hide everything, so any
call to it would make these tests fail.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.test_ui_pim_activity_log import HARNESS, NOTICE_RUN

PAGE = Path(os.environ.get("PIM_NOTES_PAGE") or Path(__file__).resolve().parents[1] / "docs" / "app-prototype.html")
SRC = PAGE.read_text(encoding="utf-8")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node not installed")


def _fn(name: str) -> str:
    m = re.search(r"^(?:async )?function %s\(" % re.escape(name), SRC, re.M)
    assert m, f"function {name} not found. Fix: restore it in docs/app-prototype.html"
    return SRC[m.start():SRC.index("\n}\n", m.start()) + 3]


_NAMES = ["pimDurChoice", "tenantNameOrUnset", "safeTenantNote", "_pimCleanText", "_pimTenantLabel", "_pimNoteText", "pimAddPanelNote",
          "pimAppendNotes", "loadPimData", "refreshActive", "renderPimRoles", "roleRowHtml", "pimSignOut", "pimSignIn"]


def _code() -> str:
    api = SRC[SRC.index("let _pimSignInWarned = false;"):SRC.index("let BUILD_AT_LOAD")]
    defs = [_fn(n) for n in _NAMES if re.search(r"^(?:async )?function %s\(" % re.escape(n), SRC, re.M)]
    act_key = re.search(r"^function pimActKey\(.*$", SRC, re.M)   # a one-line function: _fn would run on into its neighbours
    assert act_key, "function pimActKey not found. Fix: restore it in docs/app-prototype.html"
    return "\n".join([_fn("_frontendErrorCopy"), api, act_key.group(0)] + defs)


def run(body: str):
    pre = HARNESS.replace("isBenignTenantNote = () => false", "isBenignTenantNote = () => true")   # a call would hide the note
    script = pre + _code() + "\n(async () => {\n" + NOTICE_RUN + body + "\n})().catch(e => { console.log('ERR ' + e.stack); process.exit(3); });"
    r = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


LOAD = r"""
const kidsOf = () => wrap.kids.map(k => ({cls: k.className, text: k.textContent}));
const serve = (entra, arm) => async (url) => okActive(url) || (url.includes('planes=entra') ? okJson(entra) : okJson(arm));
"""


@needs_node
def test_skipped_tenant_notes_from_both_phases_render_one_line_each_with_the_tenant_name():
    out = run(LOAD + r"""
fetchImpl = serve({eligible: [role], tenant_notes: [{tenant_id: 'x', tenant_name: 'Alpha', note: 'Graph sign-in skipped'}]},
                  {eligible: [], arm_available: true, tenant_notes: [{tenant_id: 'y', tenant_name: 'Beta', note: 'ARM: no subscriptions'}]});
await loadPimData({fresh: false});
console.log(JSON.stringify({kids: kidsOf(), html: wrap.innerHTML, logs}));
""")
    assert [k["text"] for k in out["kids"]] == ["tenant Alpha: Graph sign-in skipped", "tenant Beta: ARM: no subscriptions"], out
    assert all(k["cls"] == "act-warn" for k in out["kids"]) and "Global Reader" in out["html"], out
    assert "Graph sign-in skipped" not in out["html"], "notes are DOM nodes, never innerHTML"
    assert out["logs"] == []


@needs_node
def test_arm_note_has_its_own_label_and_no_tenant_only_when_arm_is_available():
    out = run(LOAD + r"""
fetchImpl = serve({eligible: [role]}, {eligible: [], arm_available: true, arm_note: 'one subscription list failed'});
await loadPimData({fresh: false});
const a = kidsOf();
fetchImpl = serve({eligible: [role]}, {eligible: [], arm_available: false, arm_note: 'ARM sign-in unavailable'});
await loadPimData({fresh: false});
console.log(JSON.stringify({a, b: kidsOf(), html: wrap.innerHTML}));
""")
    assert [k["text"] for k in out["a"]] == ["Azure resources: one subscription list failed"], out
    assert out["b"] == [] and "ARM load failed" in out["html"], "a full outage shows the existing notice, not a second line"


@needs_node
def test_duplicates_collapse_and_nothing_renders_when_there_are_no_notes():
    out = run(LOAD + r"""
const n = {tenant_name: 'Alpha', note: 'skipped'};
fetchImpl = serve({eligible: [role], tenant_notes: [n, n, {tenant_name: 'Alpha', note: ' skipped '}, {tenant_name: 'Beta', note: 'skipped'}]},
                  {eligible: [], arm_available: true, tenant_notes: [n], arm_note: 'x', });
await loadPimData({fresh: false});
const dup = kidsOf().map(k => k.text);
fetchImpl = serve({eligible: [role], tenant_notes: [{tenant_name: 'A', note: ''}, {tenant_name: 'A', note: '  '}]}, {eligible: [], arm_available: true, arm_note: ''});
await loadPimData({fresh: false});
console.log(JSON.stringify({dup, none: kidsOf()}));
""")
    assert out["dup"] == ["tenant Alpha: skipped", "tenant Beta: skipped", "Azure resources: x"], out
    assert out["none"] == [], out


@needs_node
def test_unnamed_tenant_reads_tenant_name_not_set_and_no_id_ever_renders():
    out = run(LOAD + r"""
const g = [8, 4, 4, 4, 12].map(n => require('node:crypto').randomBytes(n / 2).toString('hex')).join('-');
fetchImpl = serve({eligible: [role], tenant_notes: [{tenant_id: g, note: 'skipped'}, {tenant_id: g, tenant_name: g, note: 'also ' + g}]},
                  {eligible: [], arm_available: true});
await loadPimData({fresh: false});
console.log(JSON.stringify({g, texts: kidsOf().map(k => k.text)}));
""")
    assert out["texts"][0] == "A tenant (name not set): skipped", out
    assert all(out["g"] not in t for t in out["texts"]), out


@needs_node
def test_guid_aadsts_and_trace_id_text_never_render_and_notes_are_capped():
    out = run(LOAD + r"""
const g = [8, 4, 4, 4, 12].map(n => require('node:crypto').randomBytes(n / 2).toString('hex')).join('-');
const raw = 'Graph failed AADSTS50058 Trace ID: 0a1b2c3d Correlation ID: ' + g + ' Timestamp: 2026';
fetchImpl = serve({eligible: [role], tenant_notes: [{tenant_name: 'Alpha', note: raw}, {tenant_name: 'Beta', note: 'lower aadsts7 trace id: abcdef12 ok ' + g},
                   {tenant_name: 'Gamma', note: 'x'.repeat(400)}]},
                  {eligible: [], arm_available: true, arm_note: raw});
await loadPimData({fresh: false});
console.log(JSON.stringify({g, texts: kidsOf().map(k => k.text)}));
""")
    joined = " ".join(out["texts"])
    assert not re.search(r"aadsts|trace\s*id|correlation\s*id|timestamp\s*:", joined, re.I) and out["g"] not in joined, out
    assert len(out["texts"]) == 4 and "tenant Beta: lower" in out["texts"][1], out
    assert len(out["texts"][2]) <= len("tenant Gamma: ") + 160, out


@needs_node
def test_notes_clear_on_the_next_load_and_on_sign_out_and_show_without_roles():
    out = run(LOAD + r"""
fetchImpl = serve({eligible: [role], tenant_notes: [{tenant_name: 'Alpha', note: 'skipped'}]}, {eligible: [], arm_available: true});
await loadPimData({fresh: false});
const first = kidsOf().length;
fetchImpl = serve({eligible: [role]}, {eligible: [], arm_available: true});
await loadPimData({fresh: false});
const second = kidsOf().length;
fetchImpl = serve({eligible: [], tenant_notes: [{tenant_name: 'Alpha', note: 'skipped'}]}, {eligible: [], arm_available: true});
await loadPimData({fresh: false});
const empty = {state: pimLoadState, texts: kidsOf().map(k => k.text)};
fetchImpl = async () => okJson({authenticated: false});
await pimSignOut();
console.log(JSON.stringify({first, second, empty, notes: pimEligibleNotes.length}));
""")
    assert out["first"] == 1 and out["second"] == 0 and out["notes"] == 0, out
    assert out["empty"] == {"state": "empty", "texts": ["tenant Alpha: skipped"]}, out


def test_panel_note_code_adds_no_innerhtml_inline_style_or_benign_filter():
    code = "\n".join(_fn(n) for n in ("_pimNoteText", "pimAddPanelNote", "pimAppendNotes"))
    assert "innerHTML" not in code and 'style="' not in code and "isBenignTenantNote" not in code, code
    assert "textContent" in _fn("pimAppendNotes") and "act-warn" in _fn("pimAppendNotes")


@needs_node
def test_sign_in_arm_line_names_the_tenant_from_the_server_record_never_the_id():
    out = run(LOAD + r"""
const g = [8, 4, 4, 4, 12].map(n => require('node:crypto').randomBytes(n / 2).toString('hex')).join('-');
fetchImpl = async (url) => url.includes('/auth/login')
  ? okJson({username: 'u', tenants: [{tenant_id: g, name: 'Fabrikam', arm: false}, {tenant_id: g, arm: false}, {tenant_id: g, name: g, arm: false}]})
  : url.includes('/auth/status') ? okJson({authenticated: true, username: 'u'}) : (okActive(url) || okJson({eligible: [], arm_available: true}));
await pimSignIn();
console.log(JSON.stringify({g, lines: logs.filter(l => l.includes('Azure resource (ARM) sign-in failed'))}));
""")
    assert len(out["lines"]) == 3 and "tenant Fabrikam " in out["lines"][0], out
    assert all("tenant name not set" in l for l in out["lines"][1:]) and all(out["g"] not in l for l in out["lines"]), out


@needs_node
def test_tenant_name_or_unset_treats_a_guid_shaped_name_as_unset():
    out = run(r"""
const g = [8, 4, 4, 4, 12].map(n => require('node:crypto').randomBytes(n / 2).toString('hex')).join('-');
console.log(JSON.stringify([tenantNameOrUnset(g), tenantNameOrUnset(' ' + g.toUpperCase() + ' '), tenantNameOrUnset('Contoso'),
  tenantNameOrUnset('Team ' + g), tenantNameOrUnset(''), tenantNameOrUnset(undefined), g]));
""")
    unset = "tenant name not set"
    assert out[:2] == [unset, unset] and out[2] == "Contoso" and out[3].startswith("Team ") and out[4:6] == [unset, unset], out
