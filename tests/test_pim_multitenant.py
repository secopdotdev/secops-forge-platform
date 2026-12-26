"""Multi-tenant eligible-role enumeration for SECOPS FORGE (api/pim.py + engine).

FORGE must enumerate eligible PIM roles across EVERY reachable tenant, not just
the home tenant, off the one shared MSAL DPAPI token cache. These tests are fully
hermetic — the MSAL app, ARM ``/tenants`` discovery, and per-tenant activators
are all mocked, so no network, no auth, and no real DPAPI cache are touched.

AC#1 — Tenant discovery (``WebPIMActivator.discover_tenants`` + ``_discover_tenants``):
  - ARM ``/tenants`` returning two tenants → both returned with friendly names.
  - ARM ``/tenants`` raising/empty → falls back to AZURE_TENANT_IDS env, then home.

AC#2 — Aggregate enumeration (``_enumerate_tenants``):
  - Two tenants, each with distinct eligible roles → every role tagged with the
    correct tenant_id + tenant_name; counts concatenate; a duplicate instance
    within a tenant is preserved.

AC#3 — Per-tenant resilience:
  - One tenant's enumeration raises (AADSTS700016) → that tenant is skipped with
    a tenant_notes entry; the OTHER tenant's roles still return.

AC#4 — Activation routing:
  - A role tagged tenant B is activated through the tenant-B activator, not A.

These tests set/clear AZURE_TENANT_IDS themselves so they pass in a clean CI env
regardless of the operator's ambient shell (FORGE's pim.env.bat exports it).
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import httpx

import api.pim as pim
from shared.pim_engine import GRAPH_BASE, WebPIMActivator

_TENANT_A = "11111111-1111-1111-1111-111111111111"
_TENANT_B = "22222222-2222-2222-2222-222222222222"
_TENANT_C = "33333333-3333-3333-3333-333333333333"


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _clean_tenant_env(monkeypatch):
    """Neutralize ambient tenant env so each test controls the tenant set."""
    monkeypatch.delenv("AZURE_TENANT_IDS", raising=False)
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)
    monkeypatch.setattr(pim, "has_cached_account", lambda: True)   # auth_status builds the app only when the local cache holds an account
    yield


def _engine_activator() -> WebPIMActivator:
    """A minimally-stubbed engine activator for discover_tenants() unit tests."""
    act = WebPIMActivator(credential=MagicMock(), justification="t",
                          client=MagicMock(), dry_run=True)
    act._token_provider = MagicMock()
    act._token_provider.get_token = AsyncMock(return_value="arm-token")
    return act


def _entra_role(rid: str, name: str, scope: str = "/") -> dict:
    return {
        "plane": "entra", "role_definition_id": rid, "display_name": name,
        "scope": scope, "scope_label": "Directory",
        "max_duration_hours": 8.0, "eligibility_end": None,
    }


def _fake_tenant_activator(
    roles: list[dict], *, arm_error=None, arm_incomplete=None, active_arm_error=None,
):
    """A fake activator standing in for one tenant's WebPIMActivator."""
    act = MagicMock()
    act.me = {"userPrincipalName": "user@example.com", "id": "uid"}
    act.arm_error = arm_error
    act.arm_incomplete = arm_incomplete
    # gap-070: explicit default so a plain MagicMock attribute access (which
    # auto-vivifies a truthy Mock) never masquerades as an ARM-plane failure.
    act.active_arm_error = active_arm_error
    act.list_eligible = AsyncMock(return_value=[dict(r) for r in roles])
    act.list_active = AsyncMock(return_value=[])
    act.activate_one = AsyncMock(return_value={"status": "activated"})
    act.discover_tenants = AsyncMock(return_value=[])
    return act


# ---------------------------------------------------------------------------
# AC#1 — Tenant discovery
# ---------------------------------------------------------------------------

async def test_engine_discover_tenants_returns_both_with_names():
    """ARM /tenants → two tenants, each surfaced with its friendly display name."""
    act = _engine_activator()
    act._arm_all = AsyncMock(return_value=[
        {"tenantId": _TENANT_A, "displayName": "Fabrikam (HQ)",
         "tenantCategory": "Home"},
        {"tenantId": _TENANT_B, "displayName": "Contoso",
         "tenantCategory": "ProjectedBy"},
    ])
    out = await act.discover_tenants()
    assert [t["tenant_id"] for t in out] == [_TENANT_A, _TENANT_B]
    assert {t["tenant_name"] for t in out} == {"Fabrikam (HQ)", "Contoso"}


async def test_engine_discover_tenants_without_a_display_name_has_an_empty_name_never_its_id():
    """A tenant with no displayName gets an empty name: an id is never passed off as a name (callers show a neutral label)."""
    act = _engine_activator()
    act._arm_all = AsyncMock(return_value=[{"tenantId": _TENANT_A, "displayName": ""}])
    out = await act.discover_tenants()
    assert out == [{"tenant_id": _TENANT_A, "tenant_name": "", "category": ""}]


async def test_discover_tenants_unions_arm_and_names(monkeypatch):
    """_discover_tenants reflects the ARM /tenants result with friendly names."""
    base = _fake_tenant_activator([])
    base.discover_tenants = AsyncMock(return_value=[
        {"tenant_id": _TENANT_A, "tenant_name": "Fabrikam (HQ)"},
        {"tenant_id": _TENANT_B, "tenant_name": "Contoso"},
    ])
    tenant_ids, name_map, degraded = await pim._discover_tenants(MagicMock(), base)
    # Real tenants discovered via ARM → the "organizations" alias is NOT added
    # (it resolves to the home tenant, which the real tenants already cover;
    # adding it would enumerate the home tenant twice — the duplicate-tenant bug).
    assert tenant_ids == [_TENANT_A, _TENANT_B]
    assert "organizations" not in tenant_ids
    assert name_map[_TENANT_A.lower()] == "Fabrikam (HQ)"
    assert name_map[_TENANT_B.lower()] == "Contoso"
    # gap-071: ARM /tenants succeeded → not degraded.
    assert degraded is False


async def test_discover_tenants_falls_back_to_env_then_home(monkeypatch):
    """ARM /tenants raising → union falls back to AZURE_TENANT_IDS env + home."""
    monkeypatch.setenv("AZURE_TENANT_IDS", f"{_TENANT_A},{_TENANT_B}")
    monkeypatch.setenv("AZURE_TENANT_ID", _TENANT_A)  # home == A
    base = _fake_tenant_activator([])
    base.discover_tenants = AsyncMock(side_effect=RuntimeError("ARM unavailable"))
    tenant_ids, _name_map, degraded = await pim._discover_tenants(MagicMock(), base)
    # env A + env B + home A (deduped) -> [A, B]
    assert tenant_ids == [_TENANT_A, _TENANT_B]
    # gap-071: ARM /tenants raised → degraded, even though env/home fallback
    # still produced a usable (non-empty) tenant set.
    assert degraded is True


async def test_discover_tenants_empty_arm_uses_home_only(monkeypatch):
    """No ARM tenants, no env → just the home tenant ('organizations' default)."""
    base = _fake_tenant_activator([])
    base.discover_tenants = AsyncMock(return_value=[])  # empty ARM result
    tenant_ids, _, degraded = await pim._discover_tenants(MagicMock(), base)
    assert tenant_ids == ["organizations"]
    # gap-071: ARM /tenants succeeded (just returned nothing) → not degraded.
    assert degraded is False


# ---------------------------------------------------------------------------
# gap-071: top-level tenant_discovery_degraded flag on the /eligible and
# /active routes, and the cache-coverage write gate (both write sites + the
# disk cache mirror).
# ---------------------------------------------------------------------------

@pytest.fixture
def _clean_eligible_cache():
    """pim._ELIGIBLE_CACHE is a module-level global -- these tests deliberately
    seed/inspect it, so isolate before AND after each one (a leaked entry from
    one of these tests can otherwise serve a stale/wrong cache hit to an
    unrelated later test in this same file/process)."""
    pim._ELIGIBLE_CACHE.clear()
    yield
    pim._ELIGIBLE_CACHE.clear()


async def test_route_list_eligible_carries_tenant_discovery_degraded_flag(
    monkeypatch, tmp_path, _clean_eligible_cache,
):
    """GET /api/pim/eligible carries the top-level flag, reflecting THIS call's
    live discovery outcome even though roles come from a fresh live
    enumeration (not a cache hit)."""
    monkeypatch.setattr(pim, "_DISK_CACHE_PATH", tmp_path / "cache.json")
    from fastapi import BackgroundTasks

    with patch.object(pim, "_resolve_session",
                      AsyncMock(return_value=(MagicMock(), "u@example.com", MagicMock(),
                                             [_TENANT_A], {}, True))):
        with patch.object(pim, "_enumerate_tenants",
                          AsyncMock(return_value=([], None, None, []))):
            with patch.object(pim, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                out = await pim.list_eligible(BackgroundTasks(), fresh=True)

    assert out["tenant_discovery_degraded"] is True


async def test_route_list_active_carries_tenant_discovery_degraded_flag(
    _clean_eligible_cache,
):
    """GET /api/pim/active carries the top-level flag too."""
    with patch.object(pim, "_resolve_session",
                      AsyncMock(return_value=(MagicMock(), "u@example.com", MagicMock(),
                                             [_TENANT_A], {}, True))):
        with patch.object(pim, "_list_active_all_tenants",
                          AsyncMock(return_value=([], []))):
            with patch.object(pim, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                out = await pim.list_active()

    assert out["tenant_discovery_degraded"] is True


async def test_route_list_active_flag_false_on_healthy_discovery(_clean_eligible_cache):
    """Healthy discovery (the common case) reports the flag as False, not
    merely absent -- every response carries an explicit boolean."""
    with patch.object(pim, "_resolve_session",
                      AsyncMock(return_value=(MagicMock(), "u@example.com", MagicMock(),
                                             [_TENANT_A], {}, False))):
        with patch.object(pim, "_list_active_all_tenants",
                          AsyncMock(return_value=([], []))):
            with patch.object(pim, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                out = await pim.list_active()

    assert out["tenant_discovery_degraded"] is False


def test_cache_key_tenant_set_parses_correctly():
    """_cache_key_tenant_set() recovers exactly the tenant set that
    _aggregate_cache_key() embedded in the key."""
    key = pim._aggregate_cache_key("u@example.com", [_TENANT_A, _TENANT_B], ("entra", "arm"))
    assert pim._cache_key_tenant_set(key) == {_TENANT_A.lower(), _TENANT_B.lower()}


def test_cache_gate_smaller_coverage_write_is_skipped(_clean_eligible_cache):
    """A write covering a SMALLER tenant set than an existing fresh entry
    under the same identity+plane must be SKIPPED."""
    now = datetime.now(timezone.utc)
    larger_key = pim._aggregate_cache_key("u@example.com", [_TENANT_A, _TENANT_B], ("entra", "arm"))
    pim._ELIGIBLE_CACHE[larger_key] = (now, [], None, None, [])

    smaller_key = pim._aggregate_cache_key("u@example.com", [_TENANT_A], ("entra", "arm"))
    assert pim._should_skip_cache_write(smaller_key, 300, now) is True


def test_cache_gate_equal_or_larger_coverage_write_is_allowed(_clean_eligible_cache):
    """A write covering the SAME or a LARGER tenant set than an existing
    fresh entry must NOT be skipped."""
    now = datetime.now(timezone.utc)
    smaller_key = pim._aggregate_cache_key("u@example.com", [_TENANT_A], ("entra", "arm"))
    pim._ELIGIBLE_CACHE[smaller_key] = (now, [], None, None, [])

    # Larger set -> allowed.
    larger_key = pim._aggregate_cache_key("u@example.com", [_TENANT_A, _TENANT_B], ("entra", "arm"))
    assert pim._should_skip_cache_write(larger_key, 300, now) is False
    # Re-writing the SAME key (self-refresh) -> always allowed.
    assert pim._should_skip_cache_write(smaller_key, 300, now) is False


def test_cache_gate_stale_entry_is_always_replaced(_clean_eligible_cache):
    """A PAST-TTL existing entry never blocks a write, regardless of its
    (larger) tenant-set coverage."""
    now = datetime.now(timezone.utc)
    stale_at = now - timedelta(seconds=1000)  # older than any realistic TTL
    larger_key = pim._aggregate_cache_key("u@example.com", [_TENANT_A, _TENANT_B], ("entra", "arm"))
    pim._ELIGIBLE_CACHE[larger_key] = (stale_at, [], None, None, [])

    smaller_key = pim._aggregate_cache_key("u@example.com", [_TENANT_A], ("entra", "arm"))
    assert pim._should_skip_cache_write(smaller_key, 300, now) is False


async def test_route_list_eligible_disk_cache_write_obeys_coverage_gate(
    monkeypatch, tmp_path, _clean_eligible_cache,
):
    """The disk cache mirror obeys the IDENTICAL gate decision as the
    in-memory write -- a smaller-coverage live enumeration must not overwrite
    either the in-memory entry OR the on-disk file for a fresher,
    larger-coverage entry."""
    monkeypatch.setattr(pim, "_DISK_CACHE_PATH", tmp_path / "cache.json")
    now = datetime.now(timezone.utc)

    # Seed a fresh, LARGER-coverage entry -- both in-memory and on disk.
    larger_key = pim._aggregate_cache_key("u@example.com", [_TENANT_A, _TENANT_B], ("entra", "arm"))
    larger_role = {"plane": "entra", "role_definition_id": "rdef-larger", "display_name": "Larger"}
    pim._ELIGIBLE_CACHE[larger_key] = (now, [larger_role], None, None, [])
    pim._save_disk_cache(larger_key, [larger_role], None, None, [])
    disk_before = json.loads(pim._DISK_CACHE_PATH.read_text())
    assert larger_key in disk_before["entries"]

    smaller_role = {"plane": "entra", "role_definition_id": "rdef-smaller", "display_name": "Smaller"}
    from fastapi import BackgroundTasks

    with patch.object(pim, "_resolve_session",
                      AsyncMock(return_value=(MagicMock(), "u@example.com", MagicMock(),
                                             [_TENANT_A], {}, False))):
        with patch.object(pim, "_enumerate_tenants",
                          AsyncMock(return_value=([smaller_role], None, None, []))):
            with patch.object(pim, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                # fresh=True bypasses the cache READ so a live enumeration (and
                # therefore a write attempt) definitely happens this call.
                await pim.list_eligible(BackgroundTasks(), fresh=True)

    smaller_key = pim._aggregate_cache_key("u@example.com", [_TENANT_A], ("entra", "arm"))
    # In-memory: the smaller-coverage key must NOT have been written.
    assert smaller_key not in pim._ELIGIBLE_CACHE
    # Disk: unchanged -- still only the larger-coverage entry.
    disk_after = json.loads(pim._DISK_CACHE_PATH.read_text())
    assert disk_after == disk_before
    assert smaller_key not in disk_after["entries"]


# ---------------------------------------------------------------------------
# AC#2 — Aggregate enumeration tags every role with its tenant
# ---------------------------------------------------------------------------

async def test_enumerate_tenants_tags_and_concatenates():
    """Two tenants, distinct roles (incl. a duplicate instance) → all tagged,
    counts concatenate, the duplicate is preserved."""
    roles_a = [_entra_role("rdef-secrdr", "Security Reader"),
               _entra_role("rdef-gr", "Global Reader"),
               _entra_role("rdef-gr", "Global Reader")]  # duplicate instance kept
    roles_b = [_entra_role("rdef-ua", "User Administrator")]
    fake_a = _fake_tenant_activator(roles_a)
    fake_b = _fake_tenant_activator(roles_b)

    def _act_side_effect(client, **kwargs):
        return fake_a if kwargs.get("tenant_id") == _TENANT_A else fake_b

    name_map = {_TENANT_A.lower(): "Fabrikam (HQ)", _TENANT_B.lower(): "Contoso"}
    with patch.object(pim, "_activator", AsyncMock(side_effect=_act_side_effect)):
        roles, arm_error, arm_incomplete, notes = await pim._enumerate_tenants(
            MagicMock(), MagicMock(), "user@example.com",
            [_TENANT_A, _TENANT_B], name_map)

    assert len(roles) == 4  # 3 + 1, duplicate preserved
    a_roles = [r for r in roles if r["tenant_id"] == _TENANT_A]
    b_roles = [r for r in roles if r["tenant_id"] == _TENANT_B]
    assert len(a_roles) == 3 and len(b_roles) == 1
    assert all(r["tenant_name"] == "Fabrikam (HQ)" for r in a_roles)
    assert b_roles[0]["tenant_name"] == "Contoso"
    # duplicate Global Reader instances both survive within tenant A
    assert sum(1 for r in a_roles if r["display_name"] == "Global Reader") == 2
    assert arm_error is None and arm_incomplete is None and notes == []


# ---------------------------------------------------------------------------
# AC#3 — Per-tenant resilience: one tenant failing is skipped with a note
# ---------------------------------------------------------------------------

async def test_one_tenant_authfailure_skipped_with_note():
    """Tenant A raises AADSTS700016 → skipped with a tenant_notes entry; tenant B
    still returns its roles, and the aggregate does not fail."""
    from shared.auth import AuthError

    fake_b = _fake_tenant_activator([_entra_role("rdef-secrdr", "Security Reader")])

    def _act_side_effect(client, **kwargs):
        if kwargs.get("tenant_id") == _TENANT_A:
            raise AuthError("AADSTS700016: application not found in the directory")
        return fake_b

    name_map = {_TENANT_A.lower(): "Fabrikam (HQ)", _TENANT_B.lower(): "Contoso"}
    with patch.object(pim, "_activator", AsyncMock(side_effect=_act_side_effect)):
        roles, _ae, _ai, notes = await pim._enumerate_tenants(
            MagicMock(), MagicMock(), "user@example.com",
            [_TENANT_A, _TENANT_B], name_map)

    # Tenant B's role survives
    assert [r["display_name"] for r in roles] == ["Security Reader"]
    assert roles[0]["tenant_id"] == _TENANT_B
    # Tenant A is recorded as a skipped note, not a fatal error
    assert len(notes) == 1
    assert notes[0]["tenant_id"] == _TENANT_A
    assert "AADSTS700016" in notes[0]["note"]


async def test_arm_unavailable_in_all_tenants_sets_arm_error():
    """When every enumerated tenant reports arm_error, the aggregate is ARM-
    unavailable (single-tenant arm_available contract preserved)."""
    fake_a = _fake_tenant_activator([_entra_role("r", "Reader")], arm_error="no ARM A")
    fake_b = _fake_tenant_activator([_entra_role("r", "Reader")], arm_error="no ARM B")

    def _side(client, **kwargs):
        return fake_a if kwargs.get("tenant_id") == _TENANT_A else fake_b

    with patch.object(pim, "_activator", AsyncMock(side_effect=_side)):
        _roles, arm_error, _ai, _n = await pim._enumerate_tenants(
            MagicMock(), MagicMock(), "u", [_TENANT_A, _TENANT_B], {})
    assert arm_error is not None


async def test_arm_available_in_one_tenant_keeps_aggregate_available():
    """If ANY tenant has ARM, the aggregate stays ARM-available (arm_error None)."""
    fake_a = _fake_tenant_activator([_entra_role("r", "Reader")], arm_error="no ARM A")
    fake_b = _fake_tenant_activator([_entra_role("r", "Reader")], arm_error=None)

    def _side(client, **kwargs):
        return fake_a if kwargs.get("tenant_id") == _TENANT_A else fake_b

    with patch.object(pim, "_activator", AsyncMock(side_effect=_side)):
        _roles, arm_error, _ai, _n = await pim._enumerate_tenants(
            MagicMock(), MagicMock(), "u", [_TENANT_A, _TENANT_B], {})
    assert arm_error is None


async def test_partial_arm_failure_surfaced_in_tenant_notes():
    """fix-062: a per-tenant ARM failure that does NOT trip the aggregate
    arm_error (because another tenant's ARM succeeded) must still be visible
    somewhere -- previously it produced zero diagnostic signal anywhere (API
    response, activity log) while silently returning 0 ARM roles for that
    tenant. It must now appear as a tenant_notes entry even though the
    aggregate stays ARM-available."""
    fake_a = _fake_tenant_activator([_entra_role("r", "Reader")],
                                     arm_error="Silent acquisition failed: cache_miss")
    fake_b = _fake_tenant_activator([_entra_role("r", "Reader")], arm_error=None)

    def _side(client, **kwargs):
        return fake_a if kwargs.get("tenant_id") == _TENANT_A else fake_b

    with patch.object(pim, "_activator", AsyncMock(side_effect=_side)):
        _roles, arm_error, _ai, notes = await pim._enumerate_tenants(
            MagicMock(), MagicMock(), "u", [_TENANT_A, _TENANT_B], {})

    # Aggregate contract unchanged: ARM stays "available" overall.
    assert arm_error is None
    # But the tenant A partial failure must now be visible in tenant_notes.
    assert any(n["tenant_id"] == _TENANT_A and "cache_miss" in n["note"]
               for n in notes)


# ---------------------------------------------------------------------------
# AC#4 — Activation routes a role to an activator bound to ITS tenant
# ---------------------------------------------------------------------------

async def test_activation_routes_role_to_its_own_tenant(tmp_path, monkeypatch):
    """A role tagged tenant B is activated via the tenant-B activator, not A."""
    monkeypatch.setattr("shared.config.pim_settings_path", lambda: tmp_path / "s.json")
    for var in ("PIM_IR_ROLES", "PIM_EXCLUDED_ROLES",
                "PIM_DEFAULT_DURATION_HOURS", "PIM_IR_DURATION_HOURS"):
        monkeypatch.delenv(var, raising=False)

    # Eligible role lives only in tenant B.
    b_role = _entra_role("rdef-secrdr", "Security Reader")
    b_role["tenant_id"] = _TENANT_B
    b_role["tenant_name"] = "Contoso"

    fake_a = _fake_tenant_activator([])
    fake_b = _fake_tenant_activator([])
    fake_b.activate_one = AsyncMock(return_value={"status": "activated"})

    def _act_side_effect(client, **kwargs):
        return fake_a if kwargs.get("tenant_id") == _TENANT_A else fake_b

    role_id = pim._role_key(b_role)

    def _select(eligible):
        return [(r, None) for r in eligible if r["id"] == role_id]

    with patch.object(pim, "_resolve_session",
                      AsyncMock(return_value=(MagicMock(), "user@example.com",
                                              fake_b, [_TENANT_B], {_TENANT_B.lower(): "Contoso"}))):
        with patch.object(pim, "_enumerate_tenants",
                          AsyncMock(return_value=([b_role], None, None, []))):
            with patch.object(pim, "_activator", AsyncMock(side_effect=_act_side_effect)):
                with patch.object(pim, "make_client") as mc:
                    mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                    mc.return_value.__aexit__ = AsyncMock(return_value=False)
                    out = await pim._activate_set(
                        "routing test", _select, confirm=True, duration_hours=None)

    # The tenant-B activator did the activation; tenant-A activator was untouched.
    fake_b.activate_one.assert_awaited_once()
    fake_a.activate_one.assert_not_awaited()
    assert out["results"][0]["tenant_id"] == _TENANT_B
    assert out["results"][0]["tenant_name"] == "Contoso"


async def test_colliding_entra_id_activates_only_pinned_tenant(tmp_path, monkeypatch):
    """An Entra built-in role with the SAME id (template GUID + scope '/') exists in
    BOTH tenants. Selecting it with tenant_id pinned must activate in exactly that
    tenant — never both directories (the cross-tenant id-collision hazard)."""
    monkeypatch.setattr("shared.config.pim_settings_path", lambda: tmp_path / "s.json")
    for var in ("PIM_IR_ROLES", "PIM_EXCLUDED_ROLES",
                "PIM_DEFAULT_DURATION_HOURS", "PIM_IR_DURATION_HOURS"):
        monkeypatch.delenv(var, raising=False)

    # Same built-in role id in both tenants → identical _role_key.
    role_a = _entra_role("rdef-gr", "Global Reader")
    role_a["tenant_id"], role_a["tenant_name"] = _TENANT_A, "Fabrikam (HQ)"
    role_b = _entra_role("rdef-gr", "Global Reader")
    role_b["tenant_id"], role_b["tenant_name"] = _TENANT_B, "Contoso"
    assert pim._role_key(role_a) == pim._role_key(role_b)  # collision confirmed

    fake_a = _fake_tenant_activator([])
    fake_b = _fake_tenant_activator([])

    def _act_side_effect(client, **kwargs):
        return fake_a if kwargs.get("tenant_id") == _TENANT_A else fake_b

    role_id = pim._role_key(role_a)
    req = pim.ActivateRequest(
        justification="pin to B", confirm=True,
        roles=[pim._RoleSel(id=role_id, tenant_id=_TENANT_B)],
    )
    wanted = [(r.id, r.tenant_id, r.hours) for r in req.roles if r.id]

    def _select(eligible):
        out = []
        for role in eligible:
            for sid, stid, sh in wanted:
                if role["id"] == sid and (stid is None or role.get("tenant_id") == stid):
                    out.append((role, sh))
                    break
        return out

    with patch.object(pim, "_resolve_session",
                      AsyncMock(return_value=(MagicMock(), "u", fake_b,
                                              [_TENANT_A, _TENANT_B], {}))):
        with patch.object(pim, "_enumerate_tenants",
                          AsyncMock(return_value=([role_a, role_b], None, None, []))):
            with patch.object(pim, "_activator", AsyncMock(side_effect=_act_side_effect)):
                with patch.object(pim, "make_client") as mc:
                    mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                    mc.return_value.__aexit__ = AsyncMock(return_value=False)
                    out = await pim._activate_set(
                        "pin to B", _select, confirm=True, duration_hours=None)

    # Pinned to B: tenant-B activator fired exactly once, tenant-A never.
    fake_b.activate_one.assert_awaited_once()
    fake_a.activate_one.assert_not_awaited()
    assert len(out["results"]) == 1
    assert out["results"][0]["tenant_id"] == _TENANT_B


# ---------------------------------------------------------------------------
# AC#5 — Route-level collision routing (exercises the REAL activate() selector)
# ---------------------------------------------------------------------------

async def test_route_activate_colliding_id_only_fires_pinned_tenant(tmp_path, monkeypatch):
    """SECURITY PROPERTY (non-vacuous route test).

    Entra built-in roles share the same role id (plane|roleDefId|scope '/') across
    tenants. ``pim.activate()`` (the real HTTP route) must route the activation to
    ONLY the tenant-pinned activator — never to both directories.

    This test calls the REAL ``activate()`` route (not _activate_set with a
    hand-rolled selector). The route builds its own ``_select`` closure at pim.py
    ~758-766. If that selector were to revert to id-only matching (dropping the
    ``role.get("tenant_id") == sel_tid`` guard), BOTH colliding role dicts would be
    selected: ``_act_for`` would route role_a → fake_a and role_b → fake_b, so
    ``fake_a.activate_one`` WOULD be awaited → the assertion
    ``fake_a.activate_one.assert_not_awaited()`` fails. The old vacuous test could
    NOT catch this regression because its hand-rolled ``_select`` already performed
    the tenant-filter the route was supposed to supply.
    """
    monkeypatch.setattr("shared.config.pim_settings_path", lambda: tmp_path / "s.json")
    for var in ("PIM_IR_ROLES", "PIM_EXCLUDED_ROLES",
                "PIM_DEFAULT_DURATION_HOURS", "PIM_IR_DURATION_HOURS"):
        monkeypatch.delenv(var, raising=False)

    # Same built-in role id in BOTH tenants → identical _role_key (collision).
    role_a = _entra_role("rdef-gr", "Global Reader")
    role_a["tenant_id"], role_a["tenant_name"] = _TENANT_A, "Fabrikam (HQ)"
    role_b = _entra_role("rdef-gr", "Global Reader")
    role_b["tenant_id"], role_b["tenant_name"] = _TENANT_B, "Contoso"
    assert pim._role_key(role_a) == pim._role_key(role_b), "collision must hold for this test to matter"

    fake_a = _fake_tenant_activator([])
    fake_b = _fake_tenant_activator([])

    def _act_side_effect(client, **kwargs):
        return fake_a if kwargs.get("tenant_id") == _TENANT_A else fake_b

    role_id = pim._role_key(role_a)  # identical for both tenants

    # The request pins to tenant B only.
    req = pim.ActivateRequest(
        justification="collision-route test",
        confirm=True,
        roles=[pim._RoleSel(id=role_id, tenant_id=_TENANT_B)],
    )

    # gap-035: a confirm=true POST /activate now dispatches the write loop as a
    # background job (BackgroundTasks) and returns 202 immediately instead of
    # the inline {results, dry_run} body -- so drive the job to completion
    # explicitly here, then assert against api.pim._ACTIVATE_JOBS[job_id].
    from fastapi import BackgroundTasks
    bg = BackgroundTasks()
    pim._ACTIVATE_JOBS.clear()

    with patch.object(pim, "_resolve_session",
                      AsyncMock(return_value=(MagicMock(), "u@example.com", MagicMock(),
                                             [_TENANT_A, _TENANT_B],
                                             {_TENANT_A.lower(): "Fabrikam (HQ)",
                                              _TENANT_B.lower(): "Contoso"}))):
        with patch.object(pim, "_enumerate_tenants",
                          AsyncMock(return_value=([role_a, role_b], None, None, []))):
            with patch.object(pim, "_activator", AsyncMock(side_effect=_act_side_effect)):
                with patch.object(pim, "make_client") as mc:
                    mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                    mc.return_value.__aexit__ = AsyncMock(return_value=False)
                    # Call the REAL route — not _activate_set with a hand-rolled selector.
                    import json as _json_local
                    resp = await pim.activate(req, bg)
                    job_id = _json_local.loads(bytes(resp.body))["job_id"]
                    await bg()  # run the background job to completion

    out = pim._ACTIVATE_JOBS[job_id]

    # Only the tenant-B activator fires — tenant-A activator MUST be silent.
    fake_b.activate_one.assert_awaited_once()
    fake_a.activate_one.assert_not_awaited()
    assert len(out["results"]) == 1
    assert out["results"][0]["tenant_id"] == _TENANT_B
    assert out["results"][0]["tenant_name"] == "Contoso"
    assert out["dry_run"] is False


# ---------------------------------------------------------------------------
# AC#6 — Route-level deactivation tenant pinning (real deactivate() route)
# ---------------------------------------------------------------------------

async def test_route_deactivate_colliding_match_key_only_fires_pinned_tenant(
        tmp_path, monkeypatch):
    """SECURITY PROPERTY: deactivating a match_key that is active in BOTH tenants
    (Entra built-in directory role, same template GUID + scope '/') with a
    tenant_id pin must call deactivate_one on ONLY the tenant-B activator.

    Calls the REAL ``deactivate()`` route with ``selections`` (tenant-pinned).
    """
    # deactivate() does not call load_pim_settings, but redirect the settings path
    # so any indirect load stays hermetic.
    monkeypatch.setattr("shared.config.pim_settings_path", lambda: tmp_path / "s.json")

    # Build two active role dicts with the SAME match_key but different tenant_ids.
    active_a: dict = {
        "plane": "entra",
        "role_definition_id": "rdef-gr",
        "display_name": "Global Reader",
        "scope": "/",
        "scope_label": "Directory",
        "end_date_time": "2099-01-01T00:00:00Z",
        "linked_eligibility_id": "lnk-a",
        "tenant_id": _TENANT_A,
        "tenant_name": "Fabrikam (HQ)",
    }
    active_b: dict = {
        "plane": "entra",
        "role_definition_id": "rdef-gr",
        "display_name": "Global Reader",
        "scope": "/",
        "scope_label": "Directory",
        "end_date_time": "2099-01-01T00:00:00Z",
        "linked_eligibility_id": "lnk-b",
        "tenant_id": _TENANT_B,
        "tenant_name": "Contoso",
    }
    # Confirm both map to the same match_key (the disambiguating field is tenant_id).
    assert pim._match_key(active_a) == pim._match_key(active_b)
    match_key = pim._match_key(active_a)

    fake_a = _fake_tenant_activator([])
    fake_a.deactivate_one = AsyncMock(return_value={"status": "cancelled"})
    fake_b = _fake_tenant_activator([])
    fake_b.deactivate_one = AsyncMock(return_value={"status": "cancelled"})

    def _act_side_effect(client, **kwargs):
        return fake_a if kwargs.get("tenant_id") == _TENANT_A else fake_b

    req = pim.DeactivateRequest(
        selections=[pim._DeactivateSel(id=match_key, tenant_id=_TENANT_B)],
    )

    with patch.object(pim, "_resolve_session",
                      AsyncMock(return_value=(MagicMock(), "u@example.com", MagicMock(),
                                             [_TENANT_A, _TENANT_B],
                                             {_TENANT_A.lower(): "Fabrikam (HQ)",
                                              _TENANT_B.lower(): "Contoso"}))):
        with patch.object(pim, "_list_active_all_tenants",
                          AsyncMock(return_value=([active_a, active_b], []))):
            with patch.object(pim, "_activator", AsyncMock(side_effect=_act_side_effect)):
                with patch.object(pim, "make_client") as mc:
                    mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                    mc.return_value.__aexit__ = AsyncMock(return_value=False)
                    # Call the REAL deactivate() route.
                    out = await pim.deactivate(req)

    # Tenant-B deactivator fires; tenant-A deactivator must be silent.
    fake_b.deactivate_one.assert_awaited_once()
    fake_a.deactivate_one.assert_not_awaited()
    assert len(out["results"]) == 1
    assert out["results"][0]["tenant_id"] == _TENANT_B


# ---------------------------------------------------------------------------
# AC#7 — /active tags every role with tenant_id + tenant_name
# ---------------------------------------------------------------------------

async def test_route_list_active_tags_all_roles_with_tenant(monkeypatch):
    """``list_active()`` (the real route) aggregates via ``_list_active_all_tenants``
    and must tag every returned active role with both ``tenant_id`` and
    ``tenant_name`` so the deactivation path can route back to the correct tenant.

    This test does NOT patch ``_list_active_all_tenants`` — that function does the
    tagging (pim.py:577-579) and is the code under test. It patches only
    ``_resolve_session`` (supplying two tenants) and ``_activator`` (per-tenant
    fake whose ``list_active`` returns UNTAGGED role dicts so tagging by the route
    is required).
    """
    monkeypatch.delenv("AZURE_TENANT_IDS", raising=False)
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)

    # Untagged active role shapes (no tenant_id / tenant_name yet).
    active_a_raw: dict = {
        "plane": "entra",
        "role_definition_id": "rdef-secrdr",
        "display_name": "Security Reader",
        "scope": "/",
        "scope_label": "Directory",
        "end_date_time": "2099-01-01T00:00:00Z",
        "linked_eligibility_id": "lnk-1",
    }
    active_b_raw: dict = {
        "plane": "entra",
        "role_definition_id": "rdef-ua",
        "display_name": "User Administrator",
        "scope": "/",
        "scope_label": "Directory",
        "end_date_time": "2099-01-01T00:00:00Z",
        "linked_eligibility_id": "lnk-2",
    }

    fake_a = _fake_tenant_activator([])
    fake_a.list_active = AsyncMock(return_value=[dict(active_a_raw)])
    fake_b = _fake_tenant_activator([])
    fake_b.list_active = AsyncMock(return_value=[dict(active_b_raw)])

    def _act_side_effect(client, **kwargs):
        return fake_a if kwargs.get("tenant_id") == _TENANT_A else fake_b

    name_map = {_TENANT_A.lower(): "Fabrikam (HQ)", _TENANT_B.lower(): "Contoso"}

    with patch.object(pim, "_resolve_session",
                      AsyncMock(return_value=(MagicMock(), "u@example.com", MagicMock(),
                                             [_TENANT_A, _TENANT_B], name_map, False))):
        with patch.object(pim, "_activator", AsyncMock(side_effect=_act_side_effect)):
            with patch.object(pim, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                # Call the REAL list_active() route.
                out = await pim.list_active()

    active = out["active"]
    assert len(active) == 2, f"expected 2 active roles across 2 tenants, got {len(active)}"
    # Every role must carry BOTH tenant_id AND tenant_name — the routing contract.
    for role in active:
        assert "tenant_id" in role, f"role missing tenant_id: {role}"
        assert "tenant_name" in role, f"role missing tenant_name: {role}"
        assert role["tenant_id"] in (_TENANT_A, _TENANT_B)
        assert role["tenant_name"] in ("Fabrikam (HQ)", "Contoso")
    # Confirm each tenant's role was tagged with the correct name (not cross-wired).
    a_role = next(r for r in active if r["tenant_id"] == _TENANT_A)
    b_role = next(r for r in active if r["tenant_id"] == _TENANT_B)
    assert a_role["tenant_name"] == "Fabrikam (HQ)"
    assert b_role["tenant_name"] == "Contoso"
    assert a_role["display_name"] == "Security Reader"
    assert b_role["display_name"] == "User Administrator"


async def test_route_list_active_surfaces_tenant_note_on_active_listing_failure(monkeypatch):
    """Regression: if a tenant's
    ``list_active()`` raises (e.g. MSAL cache_miss / upstream 5xx on BOTH
    planes), the failure must surface as a ``tenant_notes`` entry on the real
    ``/api/pim/active`` route -- not vanish with the tenant simply missing from
    ``active`` and zero warning shown to the operator.
    """
    monkeypatch.delenv("AZURE_TENANT_IDS", raising=False)
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)

    active_ok_raw: dict = {
        "plane": "entra", "role_definition_id": "rdef-secrdr",
        "display_name": "Security Reader", "scope": "/", "scope_label": "Directory",
        "end_date_time": "2099-01-01T00:00:00Z", "linked_eligibility_id": "lnk-1",
    }
    fake_ok = _fake_tenant_activator([])
    fake_ok.list_active = AsyncMock(return_value=[dict(active_ok_raw)])
    fake_broken = _fake_tenant_activator([])
    fake_broken.list_active = AsyncMock(
        side_effect=RuntimeError("Silent acquisition failed: cache_miss"))

    def _act_side_effect(client, **kwargs):
        return fake_ok if kwargs.get("tenant_id") == _TENANT_A else fake_broken

    name_map = {_TENANT_A.lower(): "Fabrikam (HQ)", _TENANT_B.lower(): "Contoso (CTS)"}

    with patch.object(pim, "_resolve_session",
                      AsyncMock(return_value=(MagicMock(), "u@example.com", MagicMock(),
                                             [_TENANT_A, _TENANT_B], name_map, False))):
        with patch.object(pim, "_activator", AsyncMock(side_effect=_act_side_effect)):
            with patch.object(pim, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                out = await pim.list_active()

    # Tenant A's role still comes through.
    assert [r["display_name"] for r in out["active"]] == ["Security Reader"]
    # Tenant B's failure is a visible note, not a silent drop.
    notes = out["tenant_notes"]
    assert len(notes) == 1
    assert notes[0]["tenant_id"] == _TENANT_B
    assert notes[0]["tenant_name"] == "Contoso (CTS)"
    assert "cache_miss" in notes[0]["note"]


async def test_route_list_active_surfaces_note_on_arm_only_failure_without_dropping_roles(
    monkeypatch,
):
    """gap-070: when ONE tenant's ARM plane fails but Entra succeeds (a real
    partial success -- ``list_active()`` does NOT raise), the response must
    carry BOTH that tenant's Entra roles AND a ``tenant_notes`` entry -- the
    combination is the whole point. A test asserting only the note would pass
    against a regression that dropped the roles; a test asserting only the
    roles would pass against a regression that dropped the note.
    """
    monkeypatch.delenv("AZURE_TENANT_IDS", raising=False)
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)

    degraded_role_raw: dict = {
        "plane": "entra", "role_definition_id": "rdef-secrdr",
        "display_name": "Security Reader", "scope": "/", "scope_label": "Directory",
        "end_date_time": "2099-01-01T00:00:00Z", "linked_eligibility_id": "lnk-1",
    }
    fake_degraded = _fake_tenant_activator(
        [], active_arm_error=(
            "ARM (Azure Resource Manager) sign-in unavailable — re-authenticate "
            "to include Azure resource roles (RuntimeError)."
        ),
    )
    fake_degraded.list_active = AsyncMock(return_value=[dict(degraded_role_raw)])

    def _act_side_effect(client, **kwargs):
        return fake_degraded

    name_map = {_TENANT_A.lower(): "Fabrikam (HQ)"}

    with patch.object(pim, "_resolve_session",
                      AsyncMock(return_value=(MagicMock(), "u@example.com", MagicMock(),
                                             [_TENANT_A], name_map, False))):
        with patch.object(pim, "_activator", AsyncMock(side_effect=_act_side_effect)):
            with patch.object(pim, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                out = await pim.list_active()

    # The Entra role is NOT dropped just because ARM degraded.
    assert [r["display_name"] for r in out["active"]] == ["Security Reader"]
    # AND a tenant_notes entry is present for the same tenant, taxonomy-shaped
    # (checkpoint option-b): class + message are first-class, note is the
    # backward-compat alias the shipped fix-062 renderer still reads.
    notes = out["tenant_notes"]
    assert len(notes) == 1
    assert notes[0]["tenant_id"] == _TENANT_A
    assert notes[0]["tenant_name"] == "Fabrikam (HQ)"
    assert notes[0]["class"] == "tenant_degraded"
    assert "Azure resource roles" in notes[0]["message"]
    assert notes[0]["note"] == notes[0]["message"]


# ---------------------------------------------------------------------------
# AC#8 — Cross-tenant TOKEN-LAYER fix (regression guards for the silent
#        authority-kwarg-ignored bug). These pin the seam the earlier tests
#        were VACUOUS about: they mocked _activator entirely, so they never
#        exercised the app-construction / acquire_token_silent call shape.
# ---------------------------------------------------------------------------

async def test_activator_builds_per_tenant_app_for_real_guid(monkeypatch):
    """FORGE's _activator must build a PER-TENANT MSAL app (authority = target
    tenant) for a real non-home GUID — NOT reuse the home app with an ignored
    authority kwarg.

    NON-VACUOUS: this does NOT patch _activator (the real function runs). It
    asserts the module-level ``get_public_app`` is invoked with the target
    GUID. Against the OLD code, _activator reused the passed-in home ``app`` and
    NEVER called get_public_app per-tenant, so this assertion fails (RED). The
    fix calls ``_build_tenant_app`` -> ``get_public_app(tenant_id, ...)``.
    """
    monkeypatch.setenv("AZURE_CLIENT_ID", "client-xyz")
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)  # home == "organizations"

    home_app = MagicMock(name="home_app")
    home_app.get_accounts.return_value = [{"username": "user@example.com"}]
    tenant_app = MagicMock(name="tenant_app")
    tenant_app.get_accounts.return_value = [{"username": "user@example.com"}]

    # get_public_app is patched at the pim module ref (the import at pim.py:32),
    # which is the symbol _build_tenant_app actually calls.
    gpa = MagicMock(return_value=tenant_app)
    monkeypatch.setattr(pim, "get_public_app", gpa)
    # No HTTP: load_me() validates the token over the network — stub it out.
    monkeypatch.setattr(WebPIMActivator, "load_me", AsyncMock(return_value=None))

    act = await pim._activator(
        MagicMock(), tenant_id=_TENANT_B, app=home_app, username="user@example.com")

    # get_public_app was called for the REAL tenant GUID (per-tenant app build).
    called_tids = [c.args[0] for c in gpa.call_args_list if c.args]
    assert _TENANT_B in called_tids, (
        f"_activator must build a per-tenant app via get_public_app({_TENANT_B}); "
        f"got calls for {called_tids}")
    # The home app must NOT be the one queried for the cross-tenant account.
    home_app.get_accounts.assert_not_called()
    tenant_app.get_accounts.assert_called()
    # Provider is bound to the per-tenant app (authority = target tenant).
    assert act._token_provider._app is tenant_app


async def test_activator_reuses_home_app_for_home_and_alias(monkeypatch):
    """For the home/single-tenant/alias case (None, 'organizations', or the home
    GUID) _activator must REUSE the passed home app and NOT build a per-tenant
    app — building one would needlessly re-enumerate the home tenant under a
    second authority."""
    monkeypatch.setenv("AZURE_CLIENT_ID", "client-xyz")
    monkeypatch.setenv("AZURE_TENANT_ID", _TENANT_A)  # home GUID == A

    home_app = MagicMock(name="home_app")
    home_app.get_accounts.return_value = [{"username": "user@example.com"}]
    gpa = MagicMock(side_effect=AssertionError("get_public_app must not be called for home"))
    monkeypatch.setattr(pim, "get_public_app", gpa)
    monkeypatch.setattr(WebPIMActivator, "load_me", AsyncMock(return_value=None))

    for home_tid in (None, "organizations", _TENANT_A):
        gpa.reset_mock()
        act = await pim._activator(
            MagicMock(), tenant_id=home_tid, app=home_app, username="user@example.com")
        gpa.assert_not_called()
        assert act._token_provider._app is home_app


async def test_get_token_does_not_pass_authority_kwarg():
    """REGRESSION GUARD for the exact bug: _MsalPublicTokenProvider.get_token must
    call acquire_token_silent_with_error WITHOUT an ``authority`` kwarg.

    NON-VACUOUS: the provider is built with a REAL (truthy) tenant_id. The OLD
    code added ``authority=`` whenever ``self._tenant_id`` was truthy, so the
    captured kwargs WOULD contain 'authority' → this assertion fails (RED). A
    None tenant_id would NOT exercise the bug (old code also omitted authority),
    so a truthy tenant_id is required to make the test meaningful.
    """
    from shared.pim_engine import _MsalPublicTokenProvider as Provider

    captured: dict = {}

    def _fake_acquire(scopes, **kwargs):
        captured["scopes"] = scopes
        captured["kwargs"] = kwargs
        return {"access_token": "tok-for-target-tenant"}

    fake_app = MagicMock()
    fake_app.get_accounts.return_value = [{"username": "user@example.com"}]
    fake_app.acquire_token_silent_with_error.side_effect = _fake_acquire

    provider = Provider(fake_app, _TENANT_B, "user@example.com")
    token = await provider.get_token("https://management.azure.com/.default")

    assert token == "tok-for-target-tenant"
    assert "authority" not in captured["kwargs"], (
        "acquire_token_silent_with_error must NOT receive an authority kwarg (MSAL ignores it; "
        "cross-tenant switching is via a per-tenant app). Got: "
        f"{sorted(captured['kwargs'])}")
    # Sanity: it was a positional-scopes + account=... call (the documented shape).
    assert captured["kwargs"].get("account") == {"username": "user@example.com"}


# ---------------------------------------------------------------------------
# AC#9 — load_me guest-tenant fallback (derive principalId from token oid)
# ---------------------------------------------------------------------------

import base64 as _base64
import json as _json


def _fake_jwt(payload: dict) -> str:
    """Build a minimal 3-segment JWT string whose payload decodes to ``payload``.

    The header and signature are arbitrary fixed strings — _jwt_claims only
    decodes the middle (payload) segment, and it is never signature-verified.
    """
    header = _base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode()
    body_bytes = _json.dumps(payload).encode()
    body = _base64.urlsafe_b64encode(body_bytes).rstrip(b"=").decode()
    return f"{header}.{body}.fakesig"


def _activator_with_stub_token(fake_token: str) -> WebPIMActivator:
    """Return a minimally-stubbed WebPIMActivator whose _token_provider always
    returns ``fake_token`` and whose _client is a MagicMock (never real network)."""
    act = WebPIMActivator(
        credential=MagicMock(),
        justification="t",
        client=MagicMock(),
        dry_run=True,
    )
    act._token_provider = MagicMock()
    act._token_provider.get_token = AsyncMock(return_value=fake_token)
    return act


_GUEST_OID = "aaaabbbb-cccc-dddd-eeee-ffffffffffff"
_GUEST_UPN = "guest@contoso.com"


async def test_load_me_403_uses_token_oid_as_principal_id():
    """NON-VACUOUS: when Graph /me returns 403, load_me must fall back to the
    token's ``oid`` claim as the principalId.

    Non-vacuity contract: if the fallback branch is removed (i.e. a non-200
    always calls r.raise_for_status()), this test will raise
    httpx.HTTPStatusError — it does NOT silently pass without the guard.
    """
    token = _fake_jwt({"oid": _GUEST_OID, "preferred_username": _GUEST_UPN})
    act = _activator_with_stub_token(token)

    req = httpx.Request("GET", f"{GRAPH_BASE}/me")
    resp_403 = httpx.Response(403, request=req,
                              json={"error": {"code": "Authorization_RequestDenied"}})

    act._send_with_retry = AsyncMock(return_value=resp_403)

    await act.load_me()

    assert act.me["id"] == _GUEST_OID
    assert act.me["userPrincipalName"] == _GUEST_UPN


async def test_load_me_200_uses_graph_body_unchanged():
    """Happy path: /me returns 200 → self.me is the full Graph response body."""
    token = _fake_jwt({"oid": _GUEST_OID})
    act = _activator_with_stub_token(token)

    me_body = {"id": "graph-id-xyz", "userPrincipalName": "user@home.com",
               "displayName": "Test User"}
    req = httpx.Request("GET", f"{GRAPH_BASE}/me")
    resp_200 = httpx.Response(200, request=req, json=me_body)

    act._send_with_retry = AsyncMock(return_value=resp_200)

    await act.load_me()

    assert act.me == me_body
    assert act.me["id"] == "graph-id-xyz"


async def test_load_me_403_no_oid_raises():
    """If /me returns non-200 AND the token has no ``oid`` claim, load_me must
    raise (genuine unrecoverable failure — cannot proceed without a principalId)."""
    token = _fake_jwt({"sub": "some-sub-claim"})  # no oid
    act = _activator_with_stub_token(token)

    req = httpx.Request("GET", f"{GRAPH_BASE}/me")
    resp_403 = httpx.Response(403, request=req,
                              json={"error": {"code": "Authorization_RequestDenied"}})
    act._send_with_retry = AsyncMock(return_value=resp_403)

    with pytest.raises(Exception):
        await act.load_me()


async def test_load_me_503_raises_even_with_oid():
    """503 / 429 must raise — NOT fall back to token oid.

    Before the fix, any non-200 with a valid oid silently used the JWT claims,
    making FORGE appear authenticated while every subsequent PIM call failed with
    opaque Graph errors.  Now only HTTP 403 (guest-tenant restriction) uses the
    oid fallback; transient Graph outages (429, 503) surface immediately.
    """
    token = _fake_jwt({"oid": _GUEST_OID, "preferred_username": _GUEST_UPN})
    act = _activator_with_stub_token(token)

    req = httpx.Request("GET", f"{GRAPH_BASE}/me")
    resp_503 = httpx.Response(503, request=req, text="Service Unavailable")
    act._send_with_retry = AsyncMock(return_value=resp_503)

    with pytest.raises(Exception):
        await act.load_me()

    # Confirm identity was NOT populated from the JWT fallback (me stays at its zero value).
    assert act.me == {}


# ---------------------------------------------------------------------------
# gap-072: per-tenant sign-in health on GET /api/pim/auth/status.
# ---------------------------------------------------------------------------

def _home_app_ok() -> MagicMock:
    app = MagicMock(name="home_app")
    app.get_accounts.return_value = [{"username": "user@example.com"}]
    app.acquire_token_silent_with_error.return_value = {"access_token": "home-tok"}
    return app


def _tenant_app_ok() -> MagicMock:
    app = MagicMock(name="tenant_app")
    app.get_accounts.return_value = [{"username": "user@example.com"}]
    app.acquire_token_silent_with_error.return_value = {"access_token": "tenant-tok"}
    return app


async def test_auth_status_top_level_keys_unchanged_in_shape_and_semantics(monkeypatch):
    """The three pre-existing top-level keys (authenticated, username,
    client_id_set) keep their exact shape and semantics -- 10-07 extends this
    chip, it does not replace it."""
    monkeypatch.setenv("AZURE_CLIENT_ID", "client-xyz")
    home_app = _home_app_ok()

    with patch.object(pim, "_build_app", return_value=home_app):
        body = await pim.auth_status()

    assert body["authenticated"] is True
    assert body["username"] == "user@example.com"
    assert body["client_id_set"] is True
    assert "tenants" in body  # new key, additive


async def test_auth_status_healthy_multi_tenant_one_entry_per_tenant_empty_degraded_subset(
    monkeypatch, _clean_eligible_cache,
):
    """One per-tenant entry per discovered tenant; a fully-healthy estate
    yields an empty degraded subset (no placeholder row)."""
    monkeypatch.setenv("AZURE_TENANT_IDS", f"{_TENANT_A},{_TENANT_B}")
    monkeypatch.setenv("AZURE_TENANT_ID", _TENANT_A)  # home == A

    home_app = _home_app_ok()
    tenant_b_app = _tenant_app_ok()

    with patch.object(pim, "_build_app", return_value=home_app):
        with patch.object(pim, "_build_tenant_app", return_value=tenant_b_app):
            body = await pim.auth_status()

    tenants = body["tenants"]
    assert len(tenants) == 2
    assert all(t["authenticated"] for t in tenants)
    degraded = [t for t in tenants if not t["authenticated"]]
    assert degraded == [], "a fully-healthy estate must not fabricate a placeholder entry"
    assert any(t["is_home"] for t in tenants)
    assert any(t["tenant_id"] == _TENANT_B and not t["is_home"] for t in tenants)


async def test_auth_status_non_home_tenant_stale_home_still_authenticated(
    monkeypatch, _clean_eligible_cache,
):
    """One non-home tenant's silent acquisition fails (no cached account) --
    that tenant is unhealthy while top-level `authenticated` still reflects
    the home tenant's own state."""
    monkeypatch.setenv("AZURE_TENANT_IDS", f"{_TENANT_A},{_TENANT_B}")
    monkeypatch.setenv("AZURE_TENANT_ID", _TENANT_A)

    home_app = _home_app_ok()
    tenant_b_app = MagicMock(name="tenant_b_app")
    tenant_b_app.get_accounts.return_value = []  # no cached account -> stale

    with patch.object(pim, "_build_app", return_value=home_app):
        with patch.object(pim, "_build_tenant_app", return_value=tenant_b_app):
            body = await pim.auth_status()

    assert body["authenticated"] is True  # home tenant unaffected
    b_entry = next(t for t in body["tenants"] if t["tenant_id"] == _TENANT_B)
    assert b_entry["authenticated"] is False
    assert b_entry["is_home"] is False
    assert b_entry["class"] == "msal_tenant_stale"
    assert "message" in b_entry


async def test_auth_status_classifies_explicit_msal_error_via_classify_msal_result(
    monkeypatch, _clean_eligible_cache,
):
    """A non-home tenant whose silent acquisition returns an EXPLICIT MSAL
    error dict is classified via classify_msal_result() -- not just the
    generic stale-cache-miss default -- proving the classifier is actually
    invoked, not bypassed."""
    monkeypatch.setenv("AZURE_TENANT_IDS", f"{_TENANT_A},{_TENANT_B}")
    monkeypatch.setenv("AZURE_TENANT_ID", _TENANT_A)

    home_app = _home_app_ok()
    tenant_b_app = MagicMock(name="tenant_b_app")
    tenant_b_app.get_accounts.return_value = [{"username": "user@example.com"}]
    tenant_b_app.acquire_token_silent_with_error.return_value = {
        "error": "invalid_grant",
        "error_description": "AADSTS700016: Application not found in directory.",
    }

    with patch.object(pim, "_build_app", return_value=home_app):
        with patch.object(pim, "_build_tenant_app", return_value=tenant_b_app):
            body = await pim.auth_status()

    b_entry = next(t for t in body["tenants"] if t["tenant_id"] == _TENANT_B)
    assert b_entry["authenticated"] is False
    assert b_entry["class"] == "tenant_unreachable"  # AADSTS700016, not the generic default
    # The raw AADSTS code and the taxonomy's descriptive label travel with the
    # entry too, so the Activity Log can badge them instead of just the prose.
    assert b_entry["aadsts_code"] == "AADSTS700016"
    assert b_entry["error_label"] == "Tenant unreachable"
    assert b_entry["message"].endswith("AADSTS700016")


async def test_auth_status_tenant_app_build_raises_still_returns_200(
    monkeypatch, _clean_eligible_cache,
):
    """fix-029 extended: when _build_tenant_app() raises for one tenant, that
    tenant reports unhealthy and the endpoint still returns (no exception
    propagates) -- no per-tenant failure can 500 the chip."""
    monkeypatch.setenv("AZURE_TENANT_IDS", f"{_TENANT_A},{_TENANT_B}")
    monkeypatch.setenv("AZURE_TENANT_ID", _TENANT_A)

    home_app = _home_app_ok()

    with patch.object(pim, "_build_app", return_value=home_app):
        with patch.object(pim, "_build_tenant_app", side_effect=RuntimeError("boom")):
            body = await pim.auth_status()  # must not raise

    assert body["authenticated"] is True
    b_entry = next(t for t in body["tenants"] if t["tenant_id"] == _TENANT_B)
    assert b_entry["authenticated"] is False


async def test_auth_status_no_env_no_cache_falls_back_to_home_only(_clean_eligible_cache):
    """Discovery-unavailable case: neither AZURE_TENANT_IDS nor a cached
    tenant set exists -- behaviour is identical to the pre-gap-072
    single-tenant response (a `tenants` list containing only the home
    entry), still 200."""
    home_app = _home_app_ok()

    with patch.object(pim, "_build_app", return_value=home_app):
        body = await pim.auth_status()

    assert body["authenticated"] is True
    assert len(body["tenants"]) == 1
    assert body["tenants"][0]["is_home"] is True


async def test_auth_status_probes_run_concurrently_without_authority_kwarg(monkeypatch):
    """Per-tenant probes are dispatched CONCURRENTLY, not serially -- proven
    with a two-party barrier that only releases once BOTH non-home tenants'
    blocking probes have started. A serial dispatch would run one probe fully
    to completion (including the executor round-trip) before starting the
    next, so only one party would ever reach the barrier and this test would
    time out. Also asserts no acquire_token_silent call anywhere received an
    authority kwarg (MSAL silently ignores it; cross-tenant switching is via
    the per-tenant app's own authority).
    """
    import threading

    monkeypatch.setenv("AZURE_TENANT_IDS", f"{_TENANT_A},{_TENANT_B},{_TENANT_C}")
    monkeypatch.setenv("AZURE_TENANT_ID", _TENANT_A)  # home == A; B and C are non-home

    barrier = threading.Barrier(2, timeout=5)
    captured_kwargs: list[dict] = []
    lock = threading.Lock()

    def _make_tenant_app(_tid: str) -> MagicMock:
        app = MagicMock(name="tenant_app")
        app.get_accounts.return_value = [{"username": "user@example.com"}]

        def _acquire(scopes, **kwargs):
            with lock:
                captured_kwargs.append(kwargs)
            barrier.wait()  # blocks until the OTHER non-home tenant has also started
            return {"access_token": "tok"}

        app.acquire_token_silent_with_error.side_effect = _acquire
        return app

    home_app = _home_app_ok()

    with patch.object(pim, "_build_app", return_value=home_app):
        with patch.object(pim, "_build_tenant_app", side_effect=_make_tenant_app):
            body = await pim.auth_status()

    assert len(body["tenants"]) == 3
    assert all(t["authenticated"] for t in body["tenants"])
    assert len(captured_kwargs) == 2
    assert all("authority" not in kwargs for kwargs in captured_kwargs), (
        "acquire_token_silent must NOT receive an authority kwarg on any "
        f"per-tenant probe. Got: {[sorted(k) for k in captured_kwargs]}"
    )


# ---------------------------------------------------------------------------
# AC#10 — "no cached account" auth loop: MSAL get_accounts() grouping by
# home_account_id collapses a multi-tenant identity into ONE synthesized
# ACCOUNT record whose ``username`` can reflect a foreign realm's format
# instead of the home-tenant UPN captured at login. Filtering get_accounts()
# by that captured preferred_username then spuriously returns [] even though
# a valid account IS in cache. See utilities/azure-pim-requestor.py's
# _MsalPublicTokenProvider.get_token().
# ---------------------------------------------------------------------------

import importlib.util as _ilu
import pathlib as _pathlib
import sys as _sysmod

_PIM_REQUESTOR_PATH = (
    _pathlib.Path(__file__).parent.parent / "utilities" / "azure-pim-requestor.py"
)
_pim_requestor_spec = _ilu.spec_from_file_location(
    "azure_pim_requestor", _PIM_REQUESTOR_PATH
)
assert _pim_requestor_spec is not None and _pim_requestor_spec.loader is not None
_pim_requestor_mod = _ilu.module_from_spec(_pim_requestor_spec)
_sysmod.modules.setdefault("azure_pim_requestor", _pim_requestor_mod)
_pim_requestor_spec.loader.exec_module(_pim_requestor_mod)

_HOME_UPN = "alex@hometenant.com"
_FOREIGN_USERNAME = "alex_hometenant.com#EXT#@othertenant.onmicrosoft.com"


def _msal_grouped_account_with_flipped_username(username: str) -> dict:
    """A single MSAL get_accounts() record as returned after MSAL's internal
    grouping-by-home_account_id -- one synthesized record whose ``username``
    reflects whichever tenant realm's cache entry was iterated last, NOT
    necessarily the home-tenant UPN captured at login."""
    return {
        "home_account_id": "same-home-account-id.same-home-account-id",
        "username": username,
        "local_account_id": "same-home-account-id",
        "environment": "login.microsoftonline.com",
    }


async def test_get_token_survives_grouped_account_username_flip():
    """Reproduces the reported auth loop: the grouped cached account's
    ``username`` has flipped to the foreign-tenant ``#EXT#`` format (because a
    cross-tenant probe ran since login), but the token provider was
    constructed with the home-tenant UPN captured at login time.

    Before the fix: get_token() filtered get_accounts() by that stale
    preferred_username, which matches nothing against the flipped grouped
    record -> spurious AuthError("No cached account...") even though a valid
    account IS in cache (demonstrated by
    test_get_token_filtered_lookup_matches_real_msal_filter_semantics below).

    After the fix: get_accounts() is called unfiltered -> accounts[0] is used
    directly, exactly like every other account lookup in this codebase, and
    get_token() succeeds regardless of the grouped account's current username.
    """
    Provider = _pim_requestor_mod._MsalPublicTokenProvider

    fake_app = MagicMock()

    def _get_accounts(username=None):
        # Simulate real MSAL filtering semantics: pass a username filter and
        # it is matched against the (flipped) grouped account's username.
        grouped = [_msal_grouped_account_with_flipped_username(_FOREIGN_USERNAME)]
        if username is None:
            return grouped
        return [a for a in grouped if a["username"] == username]

    fake_app.get_accounts.side_effect = _get_accounts
    fake_app.acquire_token_silent_with_error.return_value = {"access_token": "tok-123"}

    provider = Provider(fake_app, None, _HOME_UPN)

    token = await provider.get_token("https://graph.microsoft.com/.default")
    assert token == "tok-123"


async def test_get_token_filtered_lookup_matches_real_msal_filter_semantics():
    """Sanity check that the fake ``_get_accounts`` filter above faithfully
    reproduces the bug when a caller DOES filter by the stale
    preferred_username (i.e. shows what the pre-fix code path hit)."""
    fake_app = MagicMock()

    def _get_accounts(username=None):
        grouped = [_msal_grouped_account_with_flipped_username(_FOREIGN_USERNAME)]
        if username is None:
            return grouped
        return [a for a in grouped if a["username"] == username]

    fake_app.get_accounts.side_effect = _get_accounts

    # Filtering by the stale home-tenant UPN finds nothing (the pre-fix bug).
    assert fake_app.get_accounts(_HOME_UPN) == []
    # Unfiltered finds the grouped account (the fix).
    assert fake_app.get_accounts() != []


async def test_get_token_unfiltered_succeeds_despite_flipped_username():
    """Same scenario as above, but exercising the FIXED behavior directly:
    an unfiltered get_accounts() call (what the fix must do) still finds the
    one grouped account and succeeds, regardless of its current username."""
    Provider = _pim_requestor_mod._MsalPublicTokenProvider

    fake_app = MagicMock()
    fake_app.get_accounts.return_value = [
        _msal_grouped_account_with_flipped_username(_FOREIGN_USERNAME)
    ]
    fake_app.acquire_token_silent_with_error.return_value = {"access_token": "tok-456"}

    provider = Provider(fake_app, None, _HOME_UPN)
    token = await provider.get_token("https://graph.microsoft.com/.default")

    assert token == "tok-456"
    # The fix must call get_accounts() unfiltered (no preferred_username arg),
    # mirroring api/pim.py and shared/auth.py's unfiltered get_accounts() + accounts[0].
    fake_app.get_accounts.assert_called_once_with()


# ---------------------------------------------------------------------------
# PIMARM-01: ARM sign-in failure must keep the real (sanitized) cause.
# ---------------------------------------------------------------------------
_ARM_LEAD = ("ARM (Azure Resource Manager) sign-in unavailable — "
             "re-authenticate to include Azure resource roles.")


@pytest.mark.asyncio
@pytest.mark.parametrize("msg,needle", [
    ("cache_miss", "cache_miss"),
    ("AADSTS65001: The user or administrator has not consented. Bearer abc.def.ghi",
     "AADSTS65001"),
])
async def test_pimarm01_eligible_arm_keeps_cause(msg, needle, caplog):
    import logging
    from shared.auth import AuthError
    act = _engine_activator()
    act._token_provider.get_token = AsyncMock(side_effect=AuthError(msg))
    with caplog.at_level(logging.WARNING, logger="shared.pim_engine"):
        out = await act._eligible_arm()
    assert out == []
    assert act.arm_error.startswith(_ARM_LEAD)
    assert needle in act.arm_error
    assert "abc.def.ghi" not in act.arm_error
    assert "\n" not in act.arm_error
    assert len(act.arm_error) - len(_ARM_LEAD) <= 200
    assert any(needle in r.getMessage() and r.levelno >= logging.WARNING
               for r in caplog.records)


# ---------------------------------------------------------------------------
# REVIEW-CONSENSUS-01 / PIMARM-01: surface the real MSAL silent-refresh error.
# MSAL's acquire_token_silent returns None for ANY refresh failure; only
# acquire_token_silent_with_error returns the real error dict.
# ---------------------------------------------------------------------------

async def test_provider_surfaces_real_silent_error_from_with_error():
    from shared.auth import AuthError
    Provider = _pim_requestor_mod._MsalPublicTokenProvider

    fake_app = MagicMock()
    fake_app.get_accounts.return_value = [{"username": "user@example.com"}]
    # Real MSAL: plain acquire_token_silent hides the failure as None.
    fake_app.acquire_token_silent.return_value = None
    fake_app.acquire_token_silent_with_error.return_value = {
        "error": "invalid_grant", "error_description": "AADSTS50076 mfa"}

    provider = Provider(fake_app, None, "user@example.com")
    with pytest.raises(AuthError) as ei:
        await provider.get_token("https://management.azure.com/.default")
    assert "invalid_grant" in str(ei.value)
    assert "AADSTS50076" in str(ei.value)


async def test_provider_with_error_none_is_cache_miss():
    from shared.auth import AuthError
    Provider = _pim_requestor_mod._MsalPublicTokenProvider

    fake_app = MagicMock()
    fake_app.get_accounts.return_value = [{"username": "user@example.com"}]
    fake_app.acquire_token_silent_with_error.return_value = None

    provider = Provider(fake_app, None, "user@example.com")
    with pytest.raises(AuthError) as ei:
        await provider.get_token("https://management.azure.com/.default")
    assert "Silent acquisition failed: cache_miss" in str(ei.value)


def test_cold_cache_ui_status_arm_phrase_wins_over_cache_miss():
    from shared.pim_engine import _cold_cache_ui_status
    note = (_ARM_LEAD + " (cause: AuthError: Silent acquisition failed: cache_miss)")
    assert _cold_cache_ui_status(note) == {
        "ui_issue": "pim-arm-signin-unavailable", "ui_dedup_s": 900.0}
    # A bare cold-cache failure is still suppressed from the curated log.
    assert _cold_cache_ui_status("Silent acquisition failed: cache_miss") == {
        "ui_status": "suppress"}
    assert _cold_cache_ui_status("cache_miss") == {"ui_status": "suppress"}


async def test_pimarm01_real_cause_reaches_arm_error_and_is_not_benign_text():
    from shared.auth import AuthError
    act = _engine_activator()
    act._token_provider.get_token = AsyncMock(side_effect=AuthError(
        "invalid_grant: AADSTS50076 mfa required"))
    assert await act._eligible_arm() == []
    assert act.arm_error.startswith(_ARM_LEAD)
    assert "invalid_grant" in act.arm_error and "AADSTS50076" in act.arm_error
    assert "Silent acquisition failed" not in act.arm_error
    assert "cache_miss" not in act.arm_error


async def test_auth_status_silent_error_dict_from_with_error_is_classified(
    monkeypatch, _clean_eligible_cache,
):
    """Real MSAL: acquire_token_silent -> None, with_error -> error dict. The
    probe must classify the real error, not default to msal_tenant_stale."""
    monkeypatch.setenv("AZURE_TENANT_IDS", f"{_TENANT_A},{_TENANT_B}")
    monkeypatch.setenv("AZURE_TENANT_ID", _TENANT_A)

    home_app = _home_app_ok()
    tenant_b_app = MagicMock(name="tenant_b_app")
    tenant_b_app.get_accounts.return_value = [{"username": "user@example.com"}]
    tenant_b_app.acquire_token_silent.return_value = None
    tenant_b_app.acquire_token_silent_with_error.return_value = {
        "error": "invalid_grant", "error_description": "AADSTS50076 mfa required"}

    with patch.object(pim, "_build_app", return_value=home_app):
        with patch.object(pim, "_build_tenant_app", return_value=tenant_b_app):
            body = await pim.auth_status()

    b_entry = next(t for t in body["tenants"] if t["tenant_id"] == _TENANT_B)
    assert b_entry["authenticated"] is False
    assert b_entry["class"] == "msal_stale_token"
    assert b_entry["class"] != "msal_tenant_stale"
    assert b_entry["aadsts_code"] == "AADSTS50076"


def test_ensure_arm_token_logs_silent_error_dict_then_goes_interactive(caplog):
    import logging
    app = MagicMock(name="tenant_app")
    app.get_accounts.return_value = [{"username": "user@example.com"}]
    app.acquire_token_silent.return_value = None
    app.acquire_token_silent_with_error.return_value = {
        "error": "invalid_grant", "error_description": "AADSTS50076 mfa required"}
    app.acquire_token_interactive.return_value = {"access_token": "arm-tok"}

    with caplog.at_level(logging.WARNING, logger="api.pim"):
        assert pim._ensure_arm_token(app) is True

    app.acquire_token_interactive.assert_called_once()
    assert any("ARM silent token acquisition failed" in r.getMessage()
               and "invalid_grant" in r.getMessage()
               for r in caplog.records)
