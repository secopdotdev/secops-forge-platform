"""Hermetic tests for api.pim (Entra + ARM PIM routes).

Mocks the MSAL app and the WebPIMActivator engine so no network, no auth, and no
real DPAPI cache are touched. Covers the 401 contract, eligible/active shapes,
the STAGE->PAUSE->SUBMIT activation gate, IR filtering, exclusions, settings,
and the persistent disk cache (stale-while-revalidate).
"""
from __future__ import annotations

import json
from datetime import datetime, timezone, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, call, patch

import pytest
from httpx import ASGITransport, AsyncClient

import api.pim as pim
from server import app
from tests.forge_client import forge_headers


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as c:
        yield c


@pytest.fixture(autouse=True)
def tmp_settings(tmp_path, monkeypatch):
    """Redirect the PIM settings file and disk cache to tmp paths; clear in-memory cache.

    Also stubs rw_is_unlocked() to True so existing settings-write tests pass
    without unlocking credentials.  Tests that verify the RW gate explicitly
    override this with patch.object(sec, "rw_is_unlocked", return_value=False).
    """
    import api.secrets as _sec
    path = tmp_path / "pim-settings.json"
    monkeypatch.setattr("shared.config.pim_settings_path", lambda: path)
    # Redirect the disk cache so live-enumeration tests don't pollute each other
    # via the real ~/.secops-forge/pim-eligible-cache.json file.
    monkeypatch.setattr(pim, "_DISK_CACHE_PATH", tmp_path / "pim-eligible-cache.json")
    monkeypatch.setattr(_sec, "rw_is_unlocked", lambda: True)
    for var in ("PIM_IR_ROLES", "PIM_EXCLUDED_ROLES",
                "PIM_DEFAULT_DURATION_HOURS", "PIM_IR_DURATION_HOURS",
                "PIM_REQUEST_ENTRA", "PIM_REQUEST_ARM"):
        monkeypatch.delenv(var, raising=False)
    pim._ELIGIBLE_CACHE.clear()
    yield path
    pim._ELIGIBLE_CACHE.clear()


def _fake_eligible():
    return [
        {"plane": "entra", "role_definition_id": "rdef-secrdr", "display_name": "Security Reader",
         "scope": "/", "scope_label": "Directory", "max_duration_hours": 8.0, "eligibility_end": None},
        {"plane": "arm", "role_definition_id": "rdef-la", "display_name": "Log Analytics Contributor",
         "scope": "/subscriptions/sub1/resourceGroups/sentinel-rg", "scope_label": "Resource group: sentinel-rg",
         "max_duration_hours": 4.0, "eligibility_end": None},
    ]


def _fake_act(eligible=None, active=None):
    act = MagicMock()
    act.me = {"userPrincipalName": "user@example.com"}
    act.arm_error = None
    act.arm_incomplete = None
    # gap-070: explicit default so a plain MagicMock attribute access (which
    # auto-vivifies a truthy Mock) never masquerades as an ARM-plane failure.
    act.active_arm_error = None
    act.list_eligible = AsyncMock(return_value=eligible if eligible is not None else _fake_eligible())
    act.list_active = AsyncMock(return_value=active or [])
    act.activate_one = AsyncMock(return_value={"status": "activated"})
    act.deactivate_one = AsyncMock(return_value={"status": "cancelled"})
    act.cancel_all_roles = AsyncMock(return_value=[{"role": "Security Reader", "status": "cancelled"}])
    return act


# --- auth contract ----------------------------------------------------------

async def test_eligible_unauthenticated_returns_401(client):
    with patch.object(pim, "_activator", AsyncMock(side_effect=pim._AuthRequired("no account"))):
        r = await client.get("/api/pim/eligible")
    assert r.status_code == 401
    assert r.json()["detail"]["auth_state"] == "unauthenticated"


async def test_active_cache_miss_returns_401_reauth_required(client):
    from shared.auth import AuthError
    with patch.object(pim, "_activator", AsyncMock(side_effect=AuthError("Silent acquisition failed: cache_miss"))):
        r = await client.get("/api/pim/active")
    assert r.status_code == 401
    assert r.json()["detail"]["auth_state"] == "reauth_required"


async def test_auth_status_no_account(client):
    fake_app = MagicMock()
    fake_app.get_accounts.return_value = []
    with patch.object(pim, "_build_app", return_value=fake_app):
        r = await client.get("/api/pim/auth/status")
    assert r.status_code == 200
    assert r.json()["authenticated"] is False


async def test_auth_status_degrades_on_bad_tenant(client):
    """An invalid AZURE_TENANT_ID (MSAL authority-discovery ValueError) must not 500 the chip."""
    with patch.object(pim, "_build_app", side_effect=ValueError("Unable to get authority configuration")), \
         patch.object(pim, "has_cached_account", return_value=True):   # a signed-in account makes the app build run
        r = await client.get("/api/pim/auth/status")
    assert r.status_code == 200
    body = r.json()
    assert body["authenticated"] is False
    assert "client_id_set" in body


async def test_auth_logout_removes_cached_accounts(client):
    acct = {"username": "user@example.com"}
    fake_app = MagicMock()
    fake_app.get_accounts.return_value = [acct]
    with patch.object(pim, "_build_app", return_value=fake_app):
        r = await client.post("/api/pim/auth/logout")
    assert r.status_code == 200
    assert r.json()["authenticated"] is False
    fake_app.remove_account.assert_called_once_with(acct)


async def test_auth_logout_idempotent_when_signed_out(client):
    fake_app = MagicMock()
    fake_app.get_accounts.return_value = []
    with patch.object(pim, "_build_app", return_value=fake_app):
        r = await client.post("/api/pim/auth/logout")
    assert r.status_code == 200
    assert r.json()["authenticated"] is False
    fake_app.remove_account.assert_not_called()


# --- eligible / active ------------------------------------------------------

async def test_eligible_lists_entra_and_arm(client):
    with patch.object(pim, "_activator", AsyncMock(return_value=_fake_act())):
        r = await client.get("/api/pim/eligible")
    body = r.json()
    assert body["count"] == 2
    # ARM enumerated cleanly -> available with no partial-failure note.
    assert body["arm_available"] is True
    assert body["arm_note"] is None
    planes = {e["plane"] for e in body["eligible"]}
    assert planes == {"entra", "arm"}
    entra = next(e for e in body["eligible"] if e["plane"] == "entra")
    assert entra["max_duration_hours"] == 8.0  # policy max preserved, not hardcoded 4
    assert all("id" in e and "ir" in e and "excluded" in e for e in body["eligible"])


async def test_eligible_partial_arm_failure_stays_available_with_note(client):
    """A subscription that couldn't be enumerated sets arm_incomplete: ARM is still
    available (arm_error None) and the partial-failure note is surfaced in arm_note."""
    fake = _fake_act()
    fake.arm_incomplete = "1 of 20 Azure subscription(s) could not be enumerated."
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.get("/api/pim/eligible")
    body = r.json()
    assert body["arm_available"] is True  # per-sub failure != ARM unavailable
    assert body["arm_note"] == "1 of 20 Azure subscription(s) could not be enumerated."


async def test_active_computes_remaining_seconds(client):
    active = [{"plane": "entra", "role_definition_id": "r1", "display_name": "Security Reader",
               "scope": "/", "scope_label": "Directory",
               "end_date_time": "2099-01-01T00:00:00Z"}]
    with patch.object(pim, "_activator", AsyncMock(return_value=_fake_act(active=active))):
        r = await client.get("/api/pim/active")
    a = r.json()["active"][0]
    assert a["remaining_seconds"] > 0


# --- activation gate (STAGE -> PAUSE -> SUBMIT) -----------------------------

async def test_activate_requires_justification(client):
    r = await client.post("/api/pim/activate", json={"justification": "  ", "roles": []})
    assert r.status_code == 422


async def test_activate_dry_run_does_not_submit(client):
    fake = _fake_act()
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)) as mock_act:
        r = await client.post("/api/pim/activate", json={
            "justification": "test", "roles": [{"id": "entra|rdef-secrdr|/"}],
            "confirm": False})
    body = r.json()
    assert body["dry_run"] is True
    assert mock_act.await_args.kwargs["dry_run"] is True  # engine built dry-run


async def test_activate_confirm_submits(client):
    fake = _fake_act()
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.post("/api/pim/activate", json={
            "justification": "test", "roles": [{"id": "entra|rdef-secrdr|/"}],
            "confirm": True})
    # gap-035: confirm=true SUBMIT is now async 202+job_id+poll.
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    status = await client.get(f"/api/pim/activate/status/{job_id}")
    assert status.json()["dry_run"] is False
    fake.activate_one.assert_awaited_once()
    args = fake.activate_one.await_args.args
    assert args[0] == "entra" and args[1] == "rdef-secrdr"


async def test_activate_caps_to_policy_max(client):
    fake = _fake_act()
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.post("/api/pim/activate", json={
            "justification": "t",
            "roles": [{"id": "arm|rdef-la|/subscriptions/sub1/resourceGroups/sentinel-rg", "hours": 99}],
            "confirm": True})
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    await client.get(f"/api/pim/activate/status/{job_id}")
    assert fake.activate_one.await_args.args[3] == 4.0  # 99h capped to 4h policy max


# --- IR filtering + exclusions ----------------------------------------------

async def test_activate_ir_only_targets_tagged(client, tmp_settings):
    tmp_settings.write_text(json.dumps({"ir_roles": ["entra|rdef-secrdr|/"]}), encoding="utf-8")
    fake = _fake_act()
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.post("/api/pim/activate-ir", json={"justification": "IR", "confirm": True})
    fake.activate_one.assert_awaited_once()  # only the tagged Entra role
    assert fake.activate_one.await_args.args[1] == "rdef-secrdr"
    assert fake.activate_one.await_args.args[3] == 4.0  # default IR duration
    assert r.json()["dry_run"] is False


async def test_excluded_role_is_not_activated(client, tmp_settings):
    tmp_settings.write_text(json.dumps({"excluded_roles": ["entra|rdef-secrdr|/"]}), encoding="utf-8")
    fake = _fake_act()
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.post("/api/pim/activate", json={
            "justification": "t", "roles": [{"id": "entra|rdef-secrdr|/"}], "confirm": True})
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    status = await client.get(f"/api/pim/activate/status/{job_id}")
    fake.activate_one.assert_not_awaited()
    assert status.json()["results"][0]["status"] == "excluded"


# --- deactivate / revoke ----------------------------------------------------

async def test_deactivate_resolves_arm_by_match_key(client):
    # ARM role_definition_id is scope-qualified; the UI sends the bare-GUID match_key.
    active = [{"plane": "arm",
               "role_definition_id": "/subscriptions/s1/providers/Microsoft.Authorization/roleDefinitions/abc-guid",
               "scope": "/subscriptions/s1/resourceGroups/rg", "display_name": "LA Contributor",
               "end_date_time": "2099-01-01T00:00:00Z", "linked_eligibility_id": "lnk1"}]
    fake = _fake_act(active=active)
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        mk = "arm|abc-guid|/subscriptions/s1/resourceGroups/rg"
        r = await client.post("/api/pim/deactivate", json={"ids": [mk]})
    fake.deactivate_one.assert_awaited_once()
    aw = fake.deactivate_one.await_args
    assert aw.args[0] == "arm"
    assert aw.kwargs.get("linked_eligibility_id") == "lnk1"
    assert r.json()["results"][0]["status"] == "cancelled"


async def test_deactivate_unknown_id_reports_not_active(client):
    fake = _fake_act(active=[])
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.post("/api/pim/deactivate", json={"ids": ["entra|ghost|/"]})
    fake.deactivate_one.assert_not_awaited()
    assert r.json()["results"][0]["status"] == "not_active"


async def test_revoke_all_calls_engine(client):
    fake = _fake_act()
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.post("/api/pim/revoke-all")
    fake.cancel_all_roles.assert_awaited_once()
    assert r.json()["results"][0]["status"] == "cancelled"


async def test_revoke_all_no_body_is_dry_run(client):
    """POST /revoke-all with no body (or confirm=false) returns dry_run=true — STAGE gate."""
    fake = _fake_act()
    activator_calls: list = []

    async def _cap_activator(*args, **kwargs):
        activator_calls.append(kwargs)
        return fake

    with patch.object(pim, "_activator", _cap_activator):
        r = await client.post("/api/pim/revoke-all")
    assert r.status_code == 200
    assert r.json()["dry_run"] is True
    # The _resolve_session call to _activator does not include dry_run; the _revoke(tid)
    # call does — check only those calls (one per discovered tenant).
    revoke_calls = [kw for kw in activator_calls if "dry_run" in kw]
    assert revoke_calls, "expected at least one activator call with dry_run kwarg"
    assert all(kw["dry_run"] is True for kw in revoke_calls)


async def test_revoke_all_confirm_true_is_live(client):
    """POST /revoke-all with confirm=true runs live (dry_run=false) — SUBMIT gate."""
    fake = _fake_act()
    activator_calls: list = []

    async def _cap_activator(*args, **kwargs):
        activator_calls.append(kwargs)
        return fake

    with patch.object(pim, "_activator", _cap_activator):
        r = await client.post("/api/pim/revoke-all", json={"confirm": True})
    assert r.status_code == 200
    assert r.json()["dry_run"] is False
    revoke_calls = [kw for kw in activator_calls if "dry_run" in kw]
    assert revoke_calls, "expected at least one activator call with dry_run kwarg"
    assert all(kw["dry_run"] is False for kw in revoke_calls)


async def test_activate_set_uses_entra_cache_when_all_misses(monkeypatch, tmp_settings):
    """_activate_set should serve eligible roles from an :entra cache key when :all key misses.

    Regression for the case where the UI loads eligible roles via ?planes=entra (fast path),
    populating the :entra cache key.  Activating afterwards must NOT trigger a full
    re-enumeration just because the :all key is absent.

    _resolve_session is mocked to fix the tenant_ids/username values so the cache
    key computed inside _activate_set matches what we pre-populate, regardless of
    what AZURE_TENANT_ID is set to in the operator environment.
    """
    from datetime import datetime, timezone
    from unittest.mock import AsyncMock, MagicMock, patch
    import api.pim as pim_mod

    monkeypatch.setenv("PIM_ELIGIBLE_CACHE_TTL", "300")

    _TENANT_IDS = ["organizations"]
    _USERNAME = "user@example.com"

    role = {
        "plane": "entra",
        "role_definition_id": "rdef-secrdr",
        "display_name": "Security Reader",
        "scope": "/", "scope_label": "Directory",
        "max_duration_hours": 8.0,
        "eligibility_end": None,
        "id": "entra|rdef-secrdr|/",
        "match_key": "entra|rdef-secrdr|/",
        "ir": False, "excluded": False,
        "tenant_id": None, "tenant_name": None,
    }

    # Pre-populate only the :entra key — the :all key is absent (the point of this test).
    entra_key = pim_mod._aggregate_cache_key(_USERNAME, _TENANT_IDS, ("entra",))
    pim_mod._ELIGIBLE_CACHE[entra_key] = (datetime.now(timezone.utc), [role], None, None, [])

    fake_app = MagicMock()
    fake_act = MagicMock()
    fake_act.arm_error = None
    fake_act.arm_incomplete = None
    fake_act.list_eligible = AsyncMock(side_effect=AssertionError("Should not re-enumerate"))
    fake_act.activate_one = AsyncMock(return_value={"status": "activated"})
    fake_act._arm_max_hours = AsyncMock(return_value=8.0)

    # Mock _resolve_session so the username/tenant_ids are exactly what we cached above,
    # independent of the operator's AZURE_TENANT_ID env var.
    async def _fake_resolve_session(_client, force=False):
        return fake_app, _USERNAME, fake_act, _TENANT_IDS, {}

    def _selector(eligible):
        return [(r, None) for r in eligible if r["id"] == role["id"]]

    with patch.object(pim_mod, "_resolve_session", _fake_resolve_session):
        with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake_act)):
            with patch.object(pim_mod, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                result = await pim_mod._activate_set(
                    "test", _selector, confirm=True, duration_hours=None
                )

    assert result["results"][0]["status"] == "activated"
    fake_act.list_eligible.assert_not_awaited()


# --- settings store ---------------------------------------------------------

async def test_settings_roundtrip_and_browser_wins(client, tmp_settings, monkeypatch):
    monkeypatch.setenv("PIM_IR_DURATION_HOURS", "6")
    r0 = await client.get("/api/pim/settings")
    assert r0.json()["ir_duration_hours"] == 6  # env seed
    r1 = await client.put("/api/pim/settings", json={"ir_duration_hours": 2, "ir_roles": ["entra|x|/"]})
    assert r1.json()["ir_duration_hours"] == 2  # browser wins
    r2 = await client.get("/api/pim/settings")
    assert r2.json()["ir_duration_hours"] == 2
    assert r2.json()["ir_roles"] == ["entra|x|/"]


async def test_settings_rejects_non_whitelisted_keys(client, tmp_settings):
    await client.put("/api/pim/settings", json={"ir_roles": ["a"], "evil": "nope"})
    saved = json.loads(tmp_settings.read_text(encoding="utf-8"))
    assert "evil" not in saved
    assert saved["ir_roles"] == ["a"]


async def test_settings_default_justification_present_and_correct(client, tmp_settings, monkeypatch):
    """GET /api/pim/settings includes default_justification with the professional default."""
    monkeypatch.delenv("PIM_DEFAULT_JUSTIFICATION", raising=False)
    r = await client.get("/api/pim/settings")
    assert r.status_code == 200
    body = r.json()
    assert "default_justification" in body
    assert body["default_justification"] == "Security Operations daily tasks"


async def test_settings_default_justification_roundtrips(client, tmp_settings, monkeypatch):
    """PUT /api/pim/settings persists an edited default_justification (writable key)."""
    monkeypatch.delenv("PIM_DEFAULT_JUSTIFICATION", raising=False)
    # Operator edits the justification
    r1 = await client.put("/api/pim/settings", json={"default_justification": "IR response ticket-4321"})
    assert r1.status_code == 200
    assert r1.json()["default_justification"] == "IR response ticket-4321"
    # Reload confirms persistence (browser-saved file wins)
    r2 = await client.get("/api/pim/settings")
    assert r2.json()["default_justification"] == "IR response ticket-4321"


def test_pim_sign_in_scopes_are_consented_and_minimal():
    """FORGE sign-in must request only scopes the app has consent for,
    so no new admin consent / AADSTS65004 is triggered.

    Consented + MS Learn-accepted set: RoleManagement.Read.Directory (read eligibility +
    assignment schedule instances) and RoleAssignmentSchedule.ReadWrite.Directory
    (selfActivate/selfDeactivate floor). It must NOT request the UNCONSENTED granular reads
    or the admin-grant scopes (RoleEligibilitySchedule.* / RoleManagement.ReadWrite).
    """
    from api.pim import _GRAPH_PIM_SCOPES
    joined = " ".join(_GRAPH_PIM_SCOPES)
    assert "RoleManagement.Read.Directory" in joined
    assert "RoleAssignmentSchedule.ReadWrite.Directory" in joined
    # Not consented on the app -> would re-trigger the consent prompt:
    assert "RoleEligibilitySchedule" not in joined, "unconsented; reads covered by RoleManagement.Read"
    assert "RoleManagement.ReadWrite" not in joined, "over-privileged + unconsented (admin)"


def test_arm_consent_scope_uses_user_impersonation():
    """ARM interactive consent must use the //user_impersonation form (matches the working
    CLI) so the token aud resolves to the ARM API — not Graph and not a mis-resolved .default."""
    from api.pim import _ARM_CONSENT_SCOPE
    assert _ARM_CONSENT_SCOPE == "https://management.azure.com//user_impersonation"


# --- planes filter (Part A) -------------------------------------------------

async def test_eligible_planes_entra_returns_only_entra(client):
    """`?planes=entra` returns Entra roles only; ARM enumeration is skipped entirely."""
    from shared.pim_engine import WebPIMActivator

    entra_role = {"plane": "entra", "role_definition_id": "rdef-secrdr",
                  "display_name": "Security Reader", "scope": "/",
                  "scope_label": "Directory", "max_duration_hours": 8.0,
                  "eligibility_end": None}
    fake = _fake_act(eligible=[entra_role])

    # Instrument _eligible_arm to fail loudly if called (it should NOT be).
    real_arm_called = False

    async def _assert_arm_not_called(**_kw):
        nonlocal real_arm_called
        real_arm_called = True
        return []

    fake._eligible_arm = _assert_arm_not_called

    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.get("/api/pim/eligible?planes=entra")

    body = r.json()
    assert r.status_code == 200
    assert body["planes"] == ["entra"]
    assert all(e["plane"] == "entra" for e in body["eligible"])
    assert not real_arm_called, "_eligible_arm must not be called for planes=entra"
    # Non-vacuous: prove the route actually FORWARDS planes=("entra",) to the
    # engine's list_eligible. The fake's list_eligible is an AsyncMock, so a
    # regression dropping the planes kwarg on the route->engine call is caught
    # here even though the fake itself ignores the value.
    assert fake.list_eligible.await_args is not None
    assert fake.list_eligible.await_args.kwargs.get("planes") == ("entra",)


async def test_eligible_planes_arm_returns_only_arm(client):
    """`?planes=arm` returns ARM roles only; Entra enumeration is skipped."""
    arm_role = {"plane": "arm", "role_definition_id": "rdef-la",
                "display_name": "Log Analytics Contributor",
                "scope": "/subscriptions/sub1/resourceGroups/rg",
                "scope_label": "Resource group: rg",
                "max_duration_hours": 4.0, "eligibility_end": None}
    fake = _fake_act(eligible=[arm_role])

    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.get("/api/pim/eligible?planes=arm")

    body = r.json()
    assert r.status_code == 200
    assert body["planes"] == ["arm"]
    assert all(e["plane"] == "arm" for e in body["eligible"])


async def test_eligible_no_planes_param_returns_both(client):
    """Absent ``planes`` param returns both planes — back-compat."""
    with patch.object(pim, "_activator", AsyncMock(return_value=_fake_act())):
        r = await client.get("/api/pim/eligible")

    body = r.json()
    assert r.status_code == 200
    assert set(body["planes"]) == {"entra", "arm"}
    planes_seen = {e["plane"] for e in body["eligible"]}
    assert planes_seen == {"entra", "arm"}


async def test_eligible_planes_invalid_returns_422(client):
    """`?planes=invalid` is rejected with 422 (no enumeration attempted)."""
    r = await client.get("/api/pim/eligible?planes=invalid")
    assert r.status_code == 422


async def test_eligible_planes_cache_keys_are_distinct(client):
    """Entra-only and ARM-only cache keys must not collide with the combined key."""
    from api.pim import _aggregate_cache_key

    key_both = _aggregate_cache_key("user@test.com", ["organizations"], ("entra", "arm"))
    key_entra = _aggregate_cache_key("user@test.com", ["organizations"], ("entra",))
    key_arm = _aggregate_cache_key("user@test.com", ["organizations"], ("arm",))

    assert key_both != key_entra
    assert key_both != key_arm
    assert key_entra != key_arm
    # Single-tenant both-plane key stays "<user>:organizations:all" for perf-test compat.
    assert key_both == "user@test.com:organizations:all"


async def test_engine_planes_filter_skips_arm_path():
    """Engine-level: list_eligible(planes=("entra",)) skips _eligible_arm entirely."""
    from unittest.mock import AsyncMock as _AM, patch as _patch
    from shared.pim_engine import WebPIMActivator

    entra_role = {"plane": "entra", "role_definition_id": "r1", "display_name": "GR",
                  "scope": "/", "scope_label": "Directory", "max_duration_hours": 8.0}
    arm_role = {"plane": "arm", "role_definition_id": "r2", "display_name": "LA Contrib",
                "scope": "/subscriptions/s1", "scope_label": "Sub", "max_duration_hours": 4.0}

    act = MagicMock(spec=WebPIMActivator)
    act._eligible_entra = _AM(return_value=[entra_role])
    act._eligible_arm = _AM(return_value=[arm_role])
    act.arm_error = None
    act.arm_incomplete = None

    # Call the real list_eligible on a partially-mocked instance.
    result = await WebPIMActivator.list_eligible(act, planes=("entra",))

    act._eligible_entra.assert_awaited_once()
    act._eligible_arm.assert_not_awaited()
    assert len(result) == 1
    assert result[0]["plane"] == "entra"


async def test_engine_planes_filter_skips_entra_path():
    """Engine-level: list_eligible(planes=("arm",)) skips _eligible_entra entirely."""
    from unittest.mock import AsyncMock as _AM
    from shared.pim_engine import WebPIMActivator

    entra_role = {"plane": "entra", "role_definition_id": "r1", "display_name": "GR",
                  "scope": "/", "scope_label": "Directory", "max_duration_hours": 8.0}
    arm_role = {"plane": "arm", "role_definition_id": "r2", "display_name": "LA Contrib",
                "scope": "/subscriptions/s1", "scope_label": "Sub", "max_duration_hours": 4.0}

    act = MagicMock(spec=WebPIMActivator)
    act._eligible_entra = _AM(return_value=[entra_role])
    act._eligible_arm = _AM(return_value=[arm_role])
    act.arm_error = None
    act.arm_incomplete = None

    result = await WebPIMActivator.list_eligible(act, planes=("arm",))

    act._eligible_arm.assert_awaited_once()
    act._eligible_entra.assert_not_awaited()
    assert len(result) == 1
    assert result[0]["plane"] == "arm"


# --- request_entra / request_arm plane toggle tests ------------------

async def test_settings_request_entra_arm_default_true(client, tmp_settings):
    """GET /api/pim/settings: request_entra and request_arm default to True."""
    r = await client.get("/api/pim/settings")
    assert r.status_code == 200
    body = r.json()
    assert body["request_entra"] is True
    assert body["request_arm"] is True


async def test_settings_request_entra_arm_roundtrip(client, tmp_settings):
    """PUT /api/pim/settings persists request_entra=False; GET returns False."""
    r1 = await client.put("/api/pim/settings", json={"request_entra": False, "request_arm": False})
    assert r1.status_code == 200
    assert r1.json()["request_entra"] is False
    assert r1.json()["request_arm"] is False
    r2 = await client.get("/api/pim/settings")
    assert r2.json()["request_entra"] is False
    assert r2.json()["request_arm"] is False


async def test_settings_request_entra_arm_env_seed(client, tmp_settings, monkeypatch):
    """PIM_REQUEST_ENTRA=false seeds request_entra=False via load_pim_settings."""
    monkeypatch.setenv("PIM_REQUEST_ENTRA", "false")
    monkeypatch.setenv("PIM_REQUEST_ARM", "1")
    r = await client.get("/api/pim/settings")
    body = r.json()
    assert body["request_entra"] is False
    assert body["request_arm"] is True


async def test_activate_arm_disabled_returns_plane_disabled(client, tmp_settings):
    """When request_arm=False, ARM roles return plane-disabled; Entra still activates."""
    tmp_settings.write_text(
        json.dumps({"request_arm": False, "request_entra": True}), encoding="utf-8"
    )
    fake = _fake_act()
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.post("/api/pim/activate", json={
            "justification": "test",
            "roles": [
                {"id": "entra|rdef-secrdr|/"},
                {"id": "arm|rdef-la|/subscriptions/sub1/resourceGroups/sentinel-rg"},
            ],
            "confirm": True,
        })
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    status = await client.get(f"/api/pim/activate/status/{job_id}")
    results = status.json()["results"]
    arm_result = next(r for r in results if "rdef-la" in r["id"])
    entra_result = next(r for r in results if "rdef-secrdr" in r["id"])
    # ARM role must report plane-disabled, NOT be activated
    assert arm_result["status"] == "plane-disabled"
    # activate_one must NOT have been called for the ARM role
    # (only called once — for the Entra role)
    assert fake.activate_one.await_count == 1
    assert fake.activate_one.await_args.args[0] == "entra"
    # Entra role activated normally
    assert entra_result["status"] == "activated"


async def test_activate_entra_disabled_returns_plane_disabled(client, tmp_settings):
    """When request_entra=False, Entra roles return plane-disabled; ARM still activates."""
    tmp_settings.write_text(
        json.dumps({"request_entra": False, "request_arm": True}), encoding="utf-8"
    )
    fake = _fake_act()
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.post("/api/pim/activate", json={
            "justification": "test",
            "roles": [
                {"id": "entra|rdef-secrdr|/"},
                {"id": "arm|rdef-la|/subscriptions/sub1/resourceGroups/sentinel-rg"},
            ],
            "confirm": True,
        })
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    status = await client.get(f"/api/pim/activate/status/{job_id}")
    results = status.json()["results"]
    entra_result = next(r for r in results if "rdef-secrdr" in r["id"])
    arm_result = next(r for r in results if "rdef-la" in r["id"])
    assert entra_result["status"] == "plane-disabled"
    # activate_one called exactly once — for the ARM role
    assert fake.activate_one.await_count == 1
    assert fake.activate_one.await_args.args[0] == "arm"
    assert arm_result["status"] == "activated"


async def test_eligible_includes_request_toggles(client, tmp_settings):
    """GET /api/pim/eligible response includes request_entra and request_arm from settings."""
    tmp_settings.write_text(
        json.dumps({"request_entra": True, "request_arm": False}), encoding="utf-8"
    )
    with patch.object(pim, "_activator", AsyncMock(return_value=_fake_act())):
        r = await client.get("/api/pim/eligible")
    body = r.json()
    assert body["request_entra"] is True
    assert body["request_arm"] is False


async def test_activate_both_planes_disabled_all_plane_disabled(client, tmp_settings):
    """When both toggles are False, every role returns plane-disabled; activate_one never called."""
    tmp_settings.write_text(
        json.dumps({"request_entra": False, "request_arm": False}), encoding="utf-8"
    )
    fake = _fake_act()
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.post("/api/pim/activate", json={
            "justification": "test",
            "roles": [
                {"id": "entra|rdef-secrdr|/"},
                {"id": "arm|rdef-la|/subscriptions/sub1/resourceGroups/sentinel-rg"},
            ],
            "confirm": True,
        })
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    status = await client.get(f"/api/pim/activate/status/{job_id}")
    results = status.json()["results"]
    assert all(res["status"] == "plane-disabled" for res in results)
    fake.activate_one.assert_not_awaited()


# ---------------------------------------------------------------------------
# Per-tenant interactive bootstrap (/auth/login multi-tenant)
# ---------------------------------------------------------------------------
#
# All three ACs test the REAL auth_login route via the ASGI client.
# Mocks:
#   _build_app           -> returns home_app (MagicMock, synchronous, not awaited)
#   _activator           -> AsyncMock (home base_act for discovery)
#   _discover_tenants    -> AsyncMock (returns home + one extra GUID tenant)
#   _build_tenant_app    -> MagicMock returning a per-tenant app (synchronous)
#   _ensure_arm_token    -> MagicMock (synchronous, returns bool)
#   make_client          -> patched so the async-with opens a fake httpx client
#
# Non-vacuity: each test asserts that acquire_token_interactive WAS or WAS NOT
# called on the per-tenant app (not just on the home app), so the silent vs
# interactive path is verified rather than merely assumed.

_EXTRA_TENANT_ID = "33333333-3333-3333-3333-333333333333"
_EXTRA_TENANT_NAME = "Contoso Corp"


def _make_home_app(*, silent_ok: bool = True) -> MagicMock:
    """A home MSAL public-client app that satisfies _interactive()."""
    app = MagicMock(name="home_app")
    if silent_ok:
        app.get_accounts.return_value = [{"username": "user@example.com"}]
        app.acquire_token_silent.return_value = {
            "access_token": "home-graph-tok",
            "id_token_claims": {"preferred_username": "user@example.com"},
        }
    else:
        app.get_accounts.return_value = []
        app.acquire_token_interactive.return_value = {
            "access_token": "home-graph-tok",
            "id_token_claims": {"preferred_username": "user@example.com"},
        }
    return app


def _make_base_act() -> MagicMock:
    """Minimal fake activator returned by the home _activator call."""
    act = MagicMock(name="base_act")
    act.me = {"userPrincipalName": "user@example.com"}
    return act


def _make_per_tenant_app(*, silent_ok: bool) -> MagicMock:
    """Per-tenant MSAL public-client app with configurable silent result."""
    app = MagicMock(name="tenant_app")
    if silent_ok:
        app.get_accounts.return_value = [{"username": "user@example.com"}]
        app.acquire_token_silent.return_value = {
            "access_token": "cross-tenant-tok"
        }
        # interactive must not be called in the silent-success path
        app.acquire_token_interactive = MagicMock(
            side_effect=AssertionError("interactive must NOT be called when silent succeeds")
        )
    else:
        app.get_accounts.return_value = []  # no cached account → silent returns None
        app.acquire_token_silent.return_value = None
        app.acquire_token_interactive.return_value = {
            "access_token": "cross-tenant-inter-tok"
        }
    return app


async def test_auth_login_extra_tenant_silent_cached(client, monkeypatch):
    """AC: extra tenant's silent SUCCEEDS → response tenants list contains that
    tenant with status='cached'; acquire_token_interactive is NOT called.

    Non-vacuous: the per-tenant app's acquire_token_interactive is wired to raise
    AssertionError if called, so any regression that sends the silent-success path
    down the interactive branch will fail the test.

    fix-062 follow-up: the cached (silent-Graph-success) branch must still call
    _ensure_arm_token for this tenant's app -- previously it `continue`d straight
    past ARM entirely, so a tenant whose Graph SSO already worked (e.g. a second tenant)
    never had its ARM audience token attempted at all, and ARM enumeration later
    failed with "ARM sign-in unavailable" for a reason that was never actually
    tried. _ensure_arm_token tries silent first, so calling it here on an
    already-cached tenant is cheap and can succeed without any interactive prompt.
    """
    monkeypatch.setenv("AZURE_CLIENT_ID", "client-abc")

    home_app = _make_home_app(silent_ok=True)
    tenant_app = _make_per_tenant_app(silent_ok=True)

    with (
        patch.object(pim, "_build_app", return_value=home_app),
        patch.object(pim, "_activator", AsyncMock(return_value=_make_base_act())),
        patch.object(
            pim, "_discover_tenants",
            AsyncMock(return_value=(
                [_EXTRA_TENANT_ID],
                {_EXTRA_TENANT_ID.lower(): _EXTRA_TENANT_NAME},
            )),
        ),
        patch.object(pim, "_build_tenant_app", return_value=tenant_app),
        patch.object(pim, "_ensure_arm_token", return_value=True) as ensure_arm,
        patch.object(pim, "make_client") as mc,
    ):
        mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
        mc.return_value.__aexit__ = AsyncMock(return_value=False)
        r = await client.post("/api/pim/auth/login")

    assert r.status_code == 200
    body = r.json()
    assert body["authenticated"] is True
    tenants = body["tenants"]
    assert len(tenants) == 1
    t = tenants[0]
    assert t["tenant_id"] == _EXTRA_TENANT_ID
    assert t["name"] == _EXTRA_TENANT_NAME
    assert t["status"] == "cached"
    assert t.get("arm") is True
    # Non-vacuous: interactive was never called (would have raised AssertionError above).
    tenant_app.acquire_token_silent.assert_called_once()
    # fix-062 follow-up: ARM must be attempted for this tenant's app even on
    # the cached (silent-Graph-success) branch, not just the interactive one.
    # (The home app also gets its own _ensure_arm_token call at L423 -- this
    # asserts the TENANT app specifically was among the calls, not total count.)
    assert call(tenant_app) in ensure_arm.call_args_list


async def test_auth_login_extra_tenant_interactive_succeeds(client, monkeypatch):
    """AC: extra tenant's silent FAILS then interactive SUCCEEDS → status='signed_in';
    acquire_token_interactive was called on the per-tenant app.

    Non-vacuous: assert acquire_token_interactive is called exactly once on the
    per-tenant app (not on the home app) and that the response reflects the
    interactive outcome.
    """
    monkeypatch.setenv("AZURE_CLIENT_ID", "client-abc")

    home_app = _make_home_app(silent_ok=True)
    tenant_app = _make_per_tenant_app(silent_ok=False)

    with (
        patch.object(pim, "_build_app", return_value=home_app),
        patch.object(pim, "_activator", AsyncMock(return_value=_make_base_act())),
        patch.object(
            pim, "_discover_tenants",
            AsyncMock(return_value=(
                [_EXTRA_TENANT_ID],
                {_EXTRA_TENANT_ID.lower(): _EXTRA_TENANT_NAME},
            )),
        ),
        patch.object(pim, "_build_tenant_app", return_value=tenant_app),
        patch.object(pim, "_ensure_arm_token", return_value=True),
        patch.object(pim, "make_client") as mc,
    ):
        mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
        mc.return_value.__aexit__ = AsyncMock(return_value=False)
        r = await client.post("/api/pim/auth/login")

    assert r.status_code == 200
    body = r.json()
    assert body["authenticated"] is True
    tenants = body["tenants"]
    assert len(tenants) == 1
    t = tenants[0]
    assert t["tenant_id"] == _EXTRA_TENANT_ID
    assert t["name"] == _EXTRA_TENANT_NAME
    assert t["status"] == "signed_in"
    assert t.get("arm") is True
    # Non-vacuous: interactive was called on the per-tenant app.
    tenant_app.acquire_token_interactive.assert_called_once()
    # Non-vacuous: interactive was NOT called on the home app (home was silent-cached).
    home_app.acquire_token_interactive.assert_not_called()


async def test_auth_login_extra_tenant_interactive_fails(client, monkeypatch):
    """AC: extra tenant's interactive FAILS → status='failed' in tenants list;
    home result still authenticated=True (no 401).

    Non-vacuous: the home `authenticated` key must be True even though the extra
    tenant failed. This proves per-tenant failure does not abort the route or
    downgrade the home result to a 401.
    """
    monkeypatch.setenv("AZURE_CLIENT_ID", "client-abc")

    home_app = _make_home_app(silent_ok=True)
    # Per-tenant app: silent fails, interactive returns an error response.
    tenant_app = MagicMock(name="tenant_app_fails")
    tenant_app.get_accounts.return_value = []
    tenant_app.acquire_token_silent.return_value = None
    tenant_app.acquire_token_interactive.return_value = {
        "error": "AADSTS700016",
        "error_description": "Application not found in directory.",
    }

    with (
        patch.object(pim, "_build_app", return_value=home_app),
        patch.object(pim, "_activator", AsyncMock(return_value=_make_base_act())),
        patch.object(
            pim, "_discover_tenants",
            AsyncMock(return_value=(
                [_EXTRA_TENANT_ID],
                {_EXTRA_TENANT_ID.lower(): _EXTRA_TENANT_NAME},
            )),
        ),
        patch.object(pim, "_build_tenant_app", return_value=tenant_app),
        patch.object(pim, "_ensure_arm_token", return_value=False),
        patch.object(pim, "make_client") as mc,
    ):
        mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
        mc.return_value.__aexit__ = AsyncMock(return_value=False)
        r = await client.post("/api/pim/auth/login")

    # Home sign-in still good — must not be a 401.
    assert r.status_code == 200
    body = r.json()
    assert body["authenticated"] is True
    tenants = body["tenants"]
    assert len(tenants) == 1
    t = tenants[0]
    assert t["tenant_id"] == _EXTRA_TENANT_ID
    assert t["status"] == "failed"
    assert "error" in t
    # Non-vacuous: interactive WAS attempted on the per-tenant app.
    tenant_app.acquire_token_interactive.assert_called_once()


# ---------------------------------------------------------------------------
# Disk-backed eligible cache (stale-while-revalidate, Task: persistent cache)
# ---------------------------------------------------------------------------


@pytest.fixture
def tmp_disk_cache(tmp_path, monkeypatch):
    """Redirect the PIM disk cache to a tmp path and clear the in-memory cache."""
    cache_path = tmp_path / "pim-eligible-cache.json"
    monkeypatch.setattr(pim, "_DISK_CACHE_PATH", cache_path)
    pim._ELIGIBLE_CACHE.clear()
    pim._REFRESH_IN_PROGRESS.clear()
    yield cache_path
    pim._ELIGIBLE_CACHE.clear()
    pim._REFRESH_IN_PROGRESS.clear()


def _write_disk_cache(path: Path, cache_key: str, roles: list, *, age_seconds: int = 0) -> None:
    """Write a synthetic disk cache entry for testing."""
    cached_at = datetime.now(timezone.utc) - timedelta(seconds=age_seconds)
    data = {
        "version": 1,
        "entries": {
            cache_key: {
                "cached_at": cached_at.isoformat(),
                "roles": roles,
                "arm_error": None,
                "arm_incomplete": None,
            }
        },
    }
    path.write_text(json.dumps(data), encoding="utf-8")


async def test_eligible_stale_disk_cache_served_immediately(client, tmp_disk_cache):
    """A stale disk entry is served on first call (stale=True) without blocking on live enumeration."""
    disk_roles = [
        {"plane": "entra", "role_definition_id": "rdef-gr", "display_name": "Global Reader",
         "scope": "/", "scope_label": "Directory", "max_duration_hours": 8.0, "eligibility_end": None},
    ]
    # Write disk cache that is older than the default 300 s TTL.
    cache_key = "user@example.com:organizations:all"
    _write_disk_cache(tmp_disk_cache, cache_key, disk_roles, age_seconds=7200)

    fake = _fake_act(eligible=disk_roles)
    # _refresh_eligible_bg is a background task that would normally do a live enumeration;
    # patch it so it completes immediately without touching the network.
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)), \
         patch.object(pim, "_refresh_eligible_bg", AsyncMock()) as mock_bg:
        r = await client.get("/api/pim/eligible")

    body = r.json()
    assert r.status_code == 200
    assert body["cached"] is True
    assert body["stale"] is True
    # Stale cache holds the disk roles.
    assert body["count"] == len(disk_roles)
    assert body["eligible"][0]["display_name"] == "Global Reader"
    # Background refresh was scheduled.
    mock_bg.assert_awaited_once()
    refresh_key, refresh_planes = mock_bg.await_args.args
    assert refresh_key == cache_key
    assert set(refresh_planes) == {"entra", "arm"}


async def test_eligible_fresh_disk_cache_served_as_normal_hit(client, tmp_disk_cache):
    """A disk cache entry within TTL is served as a normal (stale=False) cache hit."""
    disk_roles = [
        {"plane": "entra", "role_definition_id": "rdef-secrdr", "display_name": "Security Reader",
         "scope": "/", "scope_label": "Directory", "max_duration_hours": 8.0, "eligibility_end": None},
    ]
    cache_key = "user@example.com:organizations:all"
    _write_disk_cache(tmp_disk_cache, cache_key, disk_roles, age_seconds=30)

    fake = _fake_act(eligible=disk_roles)
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)), \
         patch.object(pim, "_refresh_eligible_bg", AsyncMock()) as mock_bg:
        r = await client.get("/api/pim/eligible")

    body = r.json()
    assert r.status_code == 200
    assert body["cached"] is True
    assert body["stale"] is False
    # No background refresh for a fresh hit.
    mock_bg.assert_not_awaited()


async def test_eligible_live_enumeration_saves_to_disk(client, tmp_disk_cache):
    """A successful live enumeration persists the roles to the disk cache file."""
    fake = _fake_act()
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.get("/api/pim/eligible?fresh=1")

    assert r.status_code == 200
    body = r.json()
    assert body["cached"] is False
    assert body["stale"] is False
    # Disk cache was written.
    assert tmp_disk_cache.exists(), "disk cache file should be created after live enumeration"
    saved = json.loads(tmp_disk_cache.read_text(encoding="utf-8"))
    assert "entries" in saved
    # At least one entry was stored (cache_key may vary by username from mock).
    assert len(saved["entries"]) >= 1
    first_entry = next(iter(saved["entries"].values()))
    assert "roles" in first_entry
    assert "cached_at" in first_entry


async def test_eligible_missing_disk_cache_falls_through_to_live(client, tmp_disk_cache):
    """When no disk cache exists, the route falls through to live enumeration normally."""
    assert not tmp_disk_cache.exists()
    fake = _fake_act()
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.get("/api/pim/eligible")

    body = r.json()
    assert r.status_code == 200
    # Live result — not from cache.
    assert body["cached"] is False
    assert body["stale"] is False
    assert body["count"] == 2  # both roles from _fake_eligible()


async def test_eligible_disk_cache_wrong_key_not_served(client, tmp_disk_cache):
    """A disk cache entry for a different cache key is ignored (no cross-user data served)."""
    disk_roles = [{"plane": "entra", "role_definition_id": "r-other", "display_name": "Other",
                   "scope": "/", "scope_label": "Directory", "max_duration_hours": 8.0,
                   "eligibility_end": None}]
    _write_disk_cache(tmp_disk_cache, "other-user@example.com:organizations:all",
                      disk_roles, age_seconds=7200)

    fake = _fake_act()
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.get("/api/pim/eligible")

    body = r.json()
    assert r.status_code == 200
    # Live result, not the other user's disk cache.
    assert body["cached"] is False
    assert body["count"] == 2  # _fake_eligible() roles, not the "Other" disk role


# ---------------------------------------------------------------------------
# Verbose error surfacing (timeout + ARM errors)
# ---------------------------------------------------------------------------

async def test_arm_eligible_error_includes_exception_message():
    """arm_error must include the full exception message, not just the type name."""
    from unittest.mock import AsyncMock as _AM, MagicMock as _MM
    from shared.pim_engine import WebPIMActivator
    import httpx

    act = _MM(spec=WebPIMActivator)
    act.arm_error = None
    act.arm_incomplete = None
    act._skip_roles = frozenset()
    act._token_provider = _MM()
    act._token_provider.get_token = _AM(return_value="fake-token")
    act.ARM_SCOPE = "https://management.azure.com/.default"

    timeout_exc = httpx.ReadTimeout("Read timed out while waiting for ARM response")
    act._arm_all = _AM(side_effect=timeout_exc)

    await WebPIMActivator._eligible_arm(act, defer_max_hours=True)

    assert act.arm_error is not None, "arm_error must be set on timeout"
    assert "ReadTimeout" in act.arm_error
    assert "Read timed out" in act.arm_error, "full exception message must be included"


# ---------------------------------------------------------------------------
# RW auth gate — PUT /settings (regression: missing gate found in live audit)
# ---------------------------------------------------------------------------

async def test_put_settings_requires_rw_unlock_409(client, tmp_settings):
    """PUT /api/pim/settings must return 409 when RW credentials are locked.

    Regression guard for the missing rw_is_unlocked() gate discovered during
    live credential-validation audit.  Without this gate, PIM settings (ir_roles,
    default_duration_hours, excluded_roles) could be written without RW unlock,
    enabling privilege-relevant config changes without operator authentication.
    """
    import api.secrets as sec
    with patch.object(sec, "rw_is_unlocked", return_value=False):
        r = await client.put("/api/pim/settings", json={"ir_duration_hours": 8})
    assert r.status_code == 409, (
        f"Expected 409 when RW locked; got {r.status_code}: {r.text}"
    )


async def test_put_settings_allowed_when_rw_unlocked(client, tmp_settings):
    """PUT /api/pim/settings succeeds (200) when RW credentials are unlocked."""
    import api.secrets as sec
    with patch.object(sec, "rw_is_unlocked", return_value=True):
        r = await client.put("/api/pim/settings", json={"ir_duration_hours": 4})
    assert r.status_code == 200
    assert r.json()["ir_duration_hours"] == 4


# ---------------------------------------------------------------------------
# Regression: silent role drop + tenant_id cache-key divergence
# ---------------------------------------------------------------------------

async def test_activate_reports_status_for_every_requested_role(client):
    """TD-11 part A: a requested role that does not match any entry in the
    current eligible set must still get an explicit status entry in the
    results -- it must never silently vanish before the per-role status loop.

    Reproduces the live regression: POST /activate against an already-active
    role (whose id no longer matched the eligible set used internally)
    returned {"results": [], "dry_run": false} with HTTP 200 -- no error, no
    status, zero diagnostic info for the operator.
    """
    fake = _fake_act()
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.post("/api/pim/activate", json={
            "justification": "test",
            "roles": [
                {"id": "entra|rdef-secrdr|/"},                 # matches _fake_eligible()
                {"id": "entra|ghost-role-not-eligible|/"},      # does NOT match -- must not vanish
            ],
            "confirm": True})
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    status = await client.get(f"/api/pim/activate/status/{job_id}")
    results = status.json()["results"]
    ids = {res["id"] for res in results}
    assert ids == {"entra|rdef-secrdr|/", "entra|ghost-role-not-eligible|/"}, (
        "every requested role must produce a status entry -- none may silently disappear"
    )
    matched = next(res for res in results if res["id"] == "entra|rdef-secrdr|/")
    assert matched["status"] == "activated"
    missing = next(res for res in results if res["id"] == "entra|ghost-role-not-eligible|/")
    assert missing["status"] not in (None, "", "activated"), (
        "an unmatched requested role must get an explicit non-success status, not be dropped"
    )


async def test_activate_arm_not_eligible_reports_arm_error_not_generic(client):
    """gap-014: an ARM role that fails to match must distinguish a real
    ARM-enumeration failure from genuine ineligibility. When the engine's
    ARM enumeration errored for this call, the unmatched ARM role's status
    must be 'arm-unavailable' carrying the real error -- not the generic
    'not-eligible' message, which reads (wrongly) as "you lost this role".
    """
    fake = _fake_act()
    fake.arm_error = "ARM unavailable: 403 insufficient_scope"
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.post("/api/pim/activate", json={
            "justification": "test",
            "roles": [
                {"id": "entra|rdef-secrdr|/"},                             # matches -- unaffected
                {"id": "arm|rdef-missing|/subscriptions/sub1/resourceGroups/rg"},  # ARM, no match
            ],
            "confirm": True})
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    status = await client.get(f"/api/pim/activate/status/{job_id}")
    results = status.json()["results"]
    entra_result = next(res for res in results if res["id"] == "entra|rdef-secrdr|/")
    assert entra_result["status"] == "activated"
    arm_result = next(res for res in results if "rdef-missing" in res["id"])
    assert arm_result["status"] == "arm-unavailable"
    assert arm_result["message"] == "ARM unavailable: 403 insufficient_scope"


async def test_activate_arm_not_eligible_stays_generic_when_arm_healthy(client):
    """Counterpart to the gap-014 test above: when ARM enumeration succeeded
    cleanly (arm_error/arm_incomplete both None), an unmatched ARM role must
    still report the plain 'not-eligible' status -- the new arm-unavailable
    branch must never fire for a genuine ineligibility.
    """
    fake = _fake_act()  # arm_error=None, arm_incomplete=None (default)
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.post("/api/pim/activate", json={
            "justification": "test",
            "roles": [{"id": "arm|rdef-missing|/subscriptions/sub1/resourceGroups/rg"}],
            "confirm": True})
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    status = await client.get(f"/api/pim/activate/status/{job_id}")
    result = status.json()["results"][0]
    assert result["status"] == "not-eligible"
    assert result["message"] == "Requested role not found in the current eligible set"


async def test_activation_tenant_id_matches_requested_tenant(monkeypatch, tmp_settings):
    """TD-11 part B: activating a role whose eligible-cache entry carries the
    correct real-tenant GUID must activate (and report) that SAME tenant_id --
    even when THIS call's own live tenant discovery (_resolve_session) returns
    a different/degraded tenant set than the one used to populate the cache
    (tenant discovery is a live per-call ARM operation and can legitimately
    diverge between two calls moments apart).

    Reproduces the live regression where a correctly-attributed role's
    tenant_id regressed from a real GUID to the "organizations" placeholder
    across an activate call (see the e2e validation doc referenced above).

    Non-vacuous: fake_act.list_eligible is wired to return the role WITHOUT a
    tenant_id -- _enumerate_tenants() always re-tags a re-enumerated role with
    the tenant it was just enumerated under (here "organizations", per
    _fake_resolve_session below). So a naive fix that still falls through to
    re-enumeration surfaces the exact live symptom (tenant_id == "organizations")
    instead of silently passing.
    """
    monkeypatch.setenv("PIM_ELIGIBLE_CACHE_TTL", "300")

    _REAL_TENANT_ID = "44444444-dddd-4ddd-8ddd-00000000000d"
    _USERNAME = "user@example.com"

    role = {
        "plane": "entra", "role_definition_id": "rdef-secrdr",
        "display_name": "Global Reader",
        "scope": "/", "scope_label": "Directory",
        "max_duration_hours": 8.0, "eligibility_end": None,
        "id": "entra|rdef-secrdr|/", "match_key": "entra|rdef-secrdr|/",
        "ir": False, "excluded": False,
        "tenant_id": _REAL_TENANT_ID, "tenant_name": "Fabrikam (HQ)",
    }

    # Populate the eligible cache exactly as a prior GET /eligible enumeration
    # would -- correctly attributed to the real tenant.
    write_key = pim._aggregate_cache_key(_USERNAME, [_REAL_TENANT_ID])
    pim._ELIGIBLE_CACHE[write_key] = (datetime.now(timezone.utc), [role], None, None, [])

    fake_app = MagicMock()
    fake_act = MagicMock()
    fake_act.arm_error = None
    fake_act.arm_incomplete = None
    fake_act.list_eligible = AsyncMock(
        return_value=[{k: v for k, v in role.items() if k != "tenant_id"}]
    )
    fake_act.activate_one = AsyncMock(return_value={"status": "activated"})
    fake_act._arm_max_hours = AsyncMock(return_value=8.0)

    # This call's OWN live tenant discovery diverges from the one that
    # populated the cache -- e.g. a transient ARM /tenants hiccup degrades it
    # to the "organizations" home-tenant fallback (_discover_tenants()).
    async def _fake_resolve_session(_client, force=False):
        return fake_app, _USERNAME, fake_act, ["organizations"], {}

    def _select(eligible):
        return [(r, None) for r in eligible if r["id"] == role["id"]]

    with patch.object(pim, "_resolve_session", _fake_resolve_session):
        with patch.object(pim, "_activator", AsyncMock(return_value=fake_act)):
            with patch.object(pim, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                result = await pim._activate_set(
                    "test", _select, confirm=True, duration_hours=None
                )

    assert result["results"][0]["status"] == "activated"
    assert result["results"][0]["tenant_id"] == _REAL_TENANT_ID, (
        "activation must be attributed to the correct real-tenant GUID, not a "
        "degraded 'organizations' placeholder caused by cache-key divergence"
    )
