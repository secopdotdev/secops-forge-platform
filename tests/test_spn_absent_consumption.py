"""Absent (client, tenant) pairs: client_for refuses with one line; the workspace fan-out drops them
BEFORE any sign-in, with ONE INFO line and no per-call warning."""
from __future__ import annotations

import logging
import re

import pytest

from shared.addons.context import AddonContext
from shared.addons.dispatch import AddonExecutionError, call_addon
from shared.addons.spec import AddonSpec
from shared.config import AppConfig
from shared.platform import spn_discovery as sd
from shared.platform import tenancy

LINE = re.compile(r"^[^\n]+: [^\n]+(\.|…) Fix: [^\n]+$")
TA = "aaaaaaaa-0000-4000-8000-000000000001"
TB = "bbbbbbbb-0000-4000-8000-000000000002"
WA = "a1a1a1a1-0000-4000-8000-0000000000a1"
WB = "b2b2b2b2-0000-4000-8000-0000000000b2"
CID = "the-client-id"


class _App:
    def __init__(self, tenant, cid, secret):
        self.tenant, self.cid, self.secret = tenant, cid, secret


@pytest.fixture
def conf_calls(monkeypatch):
    calls: list[tuple] = []

    def fake(tenant, cid, secret, cfg=None):
        calls.append((tenant, cid, secret))
        return _App(tenant, cid, secret)

    monkeypatch.setattr("shared.addons.context.get_confidential_app", fake)
    return calls


def _env(workspaces: str = "", **extra) -> dict:
    env = {"SENTINEL_RO_CLIENT_ID": CID, "SENTINEL_RO_CLIENT_SECRET": "ssecret",
           "DEFENDER_TENANT_ID": TA, "AZURE_TENANT_IDS": f"{TA},{TB}"}
    if workspaces:
        env["SENTINEL_WORKSPACES"] = workspaces
    env.update(extra)
    return env


async def _ctx(env: dict, **kw) -> AddonContext:
    return await AddonContext.from_env(AppConfig(), env=env, platforms=("sentinel",), **kw)


def _spec() -> AddonSpec:
    async def run(ctx):
        return [{"Name": f"row-{ctx.workspace.workspace_id[:2]}", "N": 1}]
    return AddonSpec(id="t-absent", title="T", category="hunt", run=run, summary="s", fan_out="workspace")


def _absent(*tenants):
    return lambda client_id, tenant_id, path=None: tenant_id in tenants


# ── the error ────────────────────────────────────────────────────────────────

LONG = "x" * 150 + " Ltd"  # 154 chars: a long tenant NAME (the id is never shown)
FIX = "Fix: an admin installs it; the absence lasts until the SPN state file is reset."


def test_a_named_tenant_is_shown_by_name_whole_and_the_line_is_one_clean_line():
    msg = str(tenancy.SpnNotInTenantError(TB, tenant_name="Contoso Ltd"))
    assert msg == f"tenant Contoso Ltd: app not in this tenant (recorded at discovery). {FIX}"
    assert LINE.match(msg) and len(msg) <= 200 and "\n" not in msg
    assert isinstance(tenancy.SpnNotInTenantError(TB), tenancy.TenancyError)


def test_an_unnamed_tenant_is_never_shown_by_id():
    msg = str(tenancy.SpnNotInTenantError(TB))
    assert msg == f"one tenant: app not in this tenant (recorded at discovery). {FIX}"
    assert TB not in msg and TB[:8] not in msg and LINE.match(msg)
    assert str(tenancy.SpnNotInTenantError(TB, tenant_name=TB)) == msg      # an id passed as the name is no name


def test_a_154_char_tenant_name_is_cut_to_60_and_the_fix_survives():
    assert len(LONG) == 154
    msg = str(tenancy.SpnNotInTenantError(TB, tenant_name=LONG))
    assert LONG not in msg and LONG[:60] + "..." in msg and msg.endswith(FIX)
    assert LINE.match(msg) and len(msg) <= 200


@pytest.mark.parametrize("name", ["Contoso Ltd", LONG, None])
@pytest.mark.parametrize("more", [1, 9, 12])
def test_the_all_skipped_suffix_keeps_the_line_within_200_and_the_fix(name, more):
    msg = str(tenancy.SpnNotInTenantError(TB, more=more, tenant_name=name))
    assert msg.endswith(f"{FIX} (+{more} more)") and len(msg) <= 200
    assert LINE.match(msg) and "\n" not in msg
    if name == "Contoso Ltd":
        assert "Contoso Ltd" in msg  # a name that fits is never cut
    assert TB not in msg


def test_the_error_never_promises_a_retry_or_mentions_forget():
    for name in (None, "Contoso Ltd", LONG):
        low = str(tenancy.SpnNotInTenantError(TB, more=2, tenant_name=name)).lower()
        assert "retry" not in low and "forget" not in low


def test_the_single_path_describe_keeps_the_whole_fix_within_200():
    text = tenancy.describe("workspace", error=tenancy.SpnNotInTenantError(TB, tenant_name=LONG))
    assert len(text) <= 200 and "…" not in text and text.endswith(FIX)


# ── client_for ───────────────────────────────────────────────────────────────

async def test_client_for_refuses_an_absent_pair_before_any_app_exists(conf_calls, monkeypatch):
    seen = []
    monkeypatch.setattr(sd, "is_absent", lambda c, t, path=None: seen.append((c, t)) or t == TB)
    ctx = await _ctx(_env())
    conf_calls.clear()
    with pytest.raises(tenancy.SpnNotInTenantError) as ei:
        ctx.client_for("sentinel", TB)
    assert str(ei.value) == str(tenancy.SpnNotInTenantError(TB)) and seen == [(CID, TB)]
    assert conf_calls == []                                        # no app was built for the absent pair
    assert ctx.client_for("sentinel", TA).app.tenant == TA          # another tenant is unaffected


async def test_a_lighthouse_path_keeps_its_own_error_and_never_asks_discovery(conf_calls, monkeypatch):
    monkeypatch.setattr(sd, "is_absent", lambda *a, **k: pytest.fail("discovery consulted"))
    ctx = await _ctx(_env(TENANT_ACCESS=f"{TB}=lighthouse@{TA}"))
    with pytest.raises(tenancy.LighthouseAppOnlyError):
        ctx.client_for("sentinel", TB)


async def test_interactive_mode_never_asks_discovery(monkeypatch):
    monkeypatch.setattr(sd, "is_absent", lambda *a, **k: pytest.fail("discovery consulted"))
    monkeypatch.setattr("shared.addons.context.get_public_app", lambda tenant, cid, cfg: _App(tenant, cid, ""))
    ctx = await AddonContext.from_env(AppConfig(), env={"AZURE_CLIENT_ID": "pub", "AZURE_TENANT_ID": TA},
                                      auth_mode="interactive", platforms=())
    assert ctx.client_for("sentinel", TB).app.tenant == TB
    assert ctx._absent_pair("sentinel", TB) is None


async def test_absent_pair_reports_the_pair_and_ignores_non_msal_platforms(conf_calls, monkeypatch):
    monkeypatch.setattr(sd, "is_absent", _absent(TB))
    ctx = await _ctx(_env())
    assert ctx._absent_pair("sentinel", TB) == (CID, TB) and ctx._absent_pair("sentinel", TA) is None
    assert ctx._absent_pair("falcon", TB) is None

# ── fan-out pre-skip ─────────────────────────────────────────────────────────

async def test_fan_out_skips_an_absent_pair_before_any_sign_in_with_one_info_line(conf_calls, monkeypatch, caplog):
    monkeypatch.setattr(sd, "is_absent", _absent(TB))
    ctx = await _ctx(_env(f"{TA}={WA};{TB}={WB}"))
    conf_calls.clear()
    with caplog.at_level(logging.INFO, logger="addons"):
        out = await call_addon(_spec(), ctx, params=None)
    assert out == [{"Tenant": TA, "Workspace": WA, "Name": "row-a1", "N": 1}]
    assert ctx.warnings == []                                       # no per-call warning
    assert {c[0] for c in conf_calls} == {TA}                       # no app, so no sign-in, for TB
    infos = [r.getMessage() for r in caplog.records if r.name == "addons" and "skipped" in r.getMessage()]
    assert len(infos) == 1 and "t-absent: skipped 1 workspace(s)" in infos[0] \
        and "not in their tenant: tenant name not set." in infos[0] and "the-clie" not in infos[0] and TB[:8] not in infos[0]
    # fix 3: the pre-skip INFO promises no retry (the absence persists until the state file is reset)
    assert "Fix: an admin installs the app there; the absence lasts until the SPN state file is reset." in infos[0]
    assert "retry" not in infos[0].lower()


async def test_fan_out_without_an_absent_pair_is_unchanged(conf_calls, monkeypatch, caplog):
    monkeypatch.setattr(sd, "is_absent", _absent())
    ctx = await _ctx(_env(f"{TA}={WA};{TB}={WB}"))
    with caplog.at_level(logging.INFO, logger="addons"):
        out = await call_addon(_spec(), ctx, params=None)
    assert [r["Tenant"] for r in out] == [TA, TB] and ctx.warnings == []
    assert not [r for r in caplog.records if "skipped" in r.getMessage()]


async def test_fan_out_with_every_workspace_absent_fails_with_one_line(conf_calls, monkeypatch):
    monkeypatch.setattr(sd, "is_absent", _absent(TA, TB))
    ctx = await _ctx(_env(f"{TA}={WA};{TB}={WB}"))
    with pytest.raises(AddonExecutionError) as ei:
        await call_addon(_spec(), ctx, params=None)
    msg = str(ei.value)
    assert LINE.match(msg) and "(+1 more)" in msg and "not in this tenant" in msg and ctx.warnings == []


async def test_a_single_absent_workspace_fails_with_one_line(conf_calls, monkeypatch):
    monkeypatch.setattr(sd, "is_absent", _absent(TB))
    ctx = await _ctx(_env(f"{TB}={WB}"))
    with pytest.raises(AddonExecutionError) as ei:
        await call_addon(_spec(), ctx, params=None)
    assert "not in this tenant" in str(ei.value) and "\n" not in str(ei.value)


# ── Further checks ────────────────────────────────────────────────────

def test_the_public_absent_pair_name_is_gone():
    # I2: addon code must not see the SPN map through a public method on the context.
    assert not hasattr(AddonContext, "absent_pair") and callable(getattr(AddonContext, "_absent_pair"))


async def test_the_skip_info_line_reaches_the_ui_ring(conf_calls, monkeypatch, caplog):
    # C1: the ring drops records that carry no ui_status; the one skip line must be admitted.
    from shared.log_ring import RingBufferHandler
    monkeypatch.setattr(sd, "is_absent", _absent(TB))
    ctx = await _ctx(_env(f"{TA}={WA};{TB}={WB}"))
    ring = RingBufferHandler()
    addons = logging.getLogger("addons")
    addons.addHandler(ring)
    try:
        with caplog.at_level(logging.INFO, logger="addons"):
            await call_addon(_spec(), ctx, params=None)
    finally:
        addons.removeHandler(ring)
    assert len([r for r in caplog.records if r.name == "addons" and "skipped" in r.getMessage()]) == 1
    shown = [e for e in ring.since(0) if "skipped" in e["message"]]
    assert len(shown) == 1 and shown[0]["ui_status"] == "warn" and ctx.warnings == []


async def test_the_skip_info_line_names_at_most_three_pairs(conf_calls, monkeypatch, caplog):
    # M2: twelve absent tenants: ONE INFO line that names three tenant labels (by name, never by id) and "+9 more".
    tenants = [f"{i:08x}-0000-4000-8000-000000000001" for i in range(1, 13)]
    wss = [f"{i:08x}-0000-4000-8000-0000000000a1" for i in range(1, 13)]
    monkeypatch.setattr(sd, "is_absent", _absent(*tenants))
    names = {k: v for i, t in enumerate(tenants, 1)
             for k, v in ((f"AZURE_TENANT_ID_MATCHER_{i}", t), (f"AZURE_TENANT_ID_MATCHER_{i}_NAME", f"Name{i:02d}"))}
    ctx = await _ctx(_env(";".join(f"{t}={w}" for t, w in zip(tenants, wss)), AZURE_TENANT_IDS=",".join(tenants), **names))
    with caplog.at_level(logging.INFO, logger="addons"), pytest.raises(AddonExecutionError):
        await call_addon(_spec(), ctx, params=None)
    infos = [r.getMessage() for r in caplog.records if r.name == "addons" and "skipped" in r.getMessage()]
    assert len(infos) == 1 and "skipped 12 workspace(s)" in infos[0] and "+9 more" in infos[0]
    assert "Name01, Name02, Name03" in infos[0] and "Name04" not in infos[0]
    assert not any(t in infos[0] or t[:8] in infos[0] for t in tenants)


async def test_fan_out_skips_a_workspace_whose_arm_pair_is_absent(conf_calls, monkeypatch, caplog):
    # I4 (ARM mirror): tier=rw picks DEFENDER_RW for the Sentinel pair and SENTINEL_RO for the ARM pair,
    # so only the ARM pair (CID@TB) is recorded absent; the mirror must still skip TB before any sign-in.
    monkeypatch.setattr(sd, "is_absent", lambda c, t, path=None: (c, t) == (CID, TB))
    env = _env(f"{TA}={WA};{TB}={WB}", DEFENDER_RW_CLIENT_ID="rw-client", DEFENDER_RW_CLIENT_SECRET="rwsecret")
    ctx = await AddonContext.from_env(AppConfig(), env=env, platforms=("sentinel", "sentinel_arm"), tier="rw")
    assert ctx.sentinel_arm is not None
    conf_calls.clear()
    with caplog.at_level(logging.INFO, logger="addons"):
        out = await call_addon(_spec(), ctx, params=None)
    assert out == [{"Tenant": TA, "Workspace": WA, "Name": "row-a1", "N": 1}]
    assert ctx.warnings == [] and {c[0] for c in conf_calls} == {TA}
    infos = [r.getMessage() for r in caplog.records if r.name == "addons" and "skipped" in r.getMessage()]
    assert len(infos) == 1 and "not in their tenant: tenant name not set." in infos[0]
    assert TB not in infos[0] and TB[:8] not in infos[0] and CID[:8] not in infos[0]


async def test_absent_pair_ignores_a_record_for_the_managing_tenant_of_a_lighthouse_path(conf_calls, monkeypatch):
    # I4 (Lighthouse): TB is reached through TA; a record for TA must not make TB look absent.
    monkeypatch.setattr(sd, "is_absent", _absent(TA))
    ctx = await _ctx(_env(TENANT_ACCESS=f"{TB}=lighthouse@{TA}"))
    assert ctx._absent_pair("sentinel", TB) is None
    assert ctx._absent_pair("sentinel", TA) == (CID, TA)


async def test_interactive_run_with_a_confidential_pair_loaded_keeps_every_workspace(conf_calls, monkeypatch, caplog):
    # I4 (interactive): a confidential pair is loaded and TB is recorded absent for it; an interactive
    # (public-client) run never consults discovery, so both rows are kept and no skip is logged.
    monkeypatch.setattr(sd, "is_absent", _absent(TB))
    monkeypatch.setattr("shared.addons.context.get_public_app", lambda tenant, cid, cfg: _App(tenant, cid, ""))
    ctx = await AddonContext.from_env(AppConfig(), env=_env(f"{TA}={WA};{TB}={WB}", AZURE_CLIENT_ID="pub"),
                                      auth_mode="interactive", platforms=())
    conf_calls.clear()
    with caplog.at_level(logging.INFO, logger="addons"):
        out = await call_addon(_spec(), ctx, params=None)
    assert [r["Tenant"] for r in out] == [TA, TB] and ctx.warnings == []
    assert conf_calls == []
    assert not [r for r in caplog.records if "skipped" in r.getMessage()]


async def test_an_all_skipped_run_of_twelve_fails_with_one_line_and_the_fix(conf_calls, monkeypatch):
    # fix 2: the (+11 more) suffix on the all-skipped path keeps the whole line within 200 chars.
    tenants = [f"{i:08x}-0000-4000-8000-000000000001" for i in range(1, 13)]
    wss = [f"{i:08x}-0000-4000-8000-0000000000a1" for i in range(1, 13)]
    monkeypatch.setattr(sd, "is_absent", _absent(*tenants))
    ctx = await _ctx(_env(";".join(f"{t}={w}" for t, w in zip(tenants, wss)), AZURE_TENANT_IDS=",".join(tenants)))
    with pytest.raises(AddonExecutionError) as ei:
        await call_addon(_spec(), ctx, params=None)
    msg = str(ei.value)
    assert msg.endswith(f"{FIX} (+11 more)") and msg.startswith("one tenant: ") and len(msg) <= 200 and LINE.match(msg)
    assert not any(t in msg or t[:8] in msg for t in tenants)


async def test_a_single_absent_domain_tenant_fails_with_one_line_and_the_fix(conf_calls, monkeypatch):
    # fix 2, single path: the describe() pass-through keeps the Fix clause for a long domain tenant.
    domain = "x" * 150 + ".onmicrosoft.com"
    monkeypatch.setattr(sd, "is_absent", _absent(domain))
    ctx = await _ctx(_env(f"{domain}={WB}", AZURE_TENANT_IDS=domain))
    with pytest.raises(AddonExecutionError) as ei:
        await call_addon(_spec(), ctx, params=None)
    msg = str(ei.value)
    assert msg.endswith(FIX) and len(msg) <= 200 and "\n" not in msg and domain not in msg
