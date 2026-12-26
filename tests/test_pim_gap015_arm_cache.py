"""Regression tests for gap-015: an ARM role silently reported "not-eligible" from
POST /api/pim/activate when only an :entra plane-cache entry is fresh.

Root cause: api/pim.py::_activate_set() reused a fresh plane-scoped `/eligible`
cache entry to avoid a slow re-enumeration on every activate call, but the lookup
could only ever recognize an entra-only or combined entry as "the eligible set" --
it never checked whether the hit actually covered the ARM plane. FORGE's UI
(docs/app-prototype.html loadPimData()) populates `:entra` and `:arm` as two
SEPARATE cache entries (never a combined `:all` entry), so any activate call for
an ARM role landing while only the `:entra` entry is fresh silently used an
eligible list with zero ARM roles in it -- reported "not-eligible" (never
"arm-unavailable") because the entra-only enumeration never touched ARM at all and
so never set arm_error/arm_incomplete.

Hermetic: mocks _resolve_session/_activator/make_client exactly like the existing
test_activate_set_uses_entra_cache_when_all_misses regression in test_api_pim.py
(the sibling case this file complements -- that test covers an Entra role selected
under the same entra-only-cache precondition; this file covers ARM roles).
"""
from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import api.pim as pim_mod

pytestmark = pytest.mark.asyncio

_TENANT_IDS = ["organizations"]
_USERNAME = "user@example.com"


@pytest.fixture(autouse=True)
def _tmp_pim_state(tmp_path, monkeypatch):
    """Redirect the PIM settings file + disk cache to tmp paths; clear in-memory
    eligible cache before and after each test (mirrors test_api_pim.py's
    `tmp_settings` fixture -- duplicated here rather than imported so this file
    stays a self-contained, independently-runnable test module)."""
    path = tmp_path / "pim-settings.json"
    monkeypatch.setattr("shared.config.pim_settings_path", lambda: path)
    monkeypatch.setattr(pim_mod, "_DISK_CACHE_PATH", tmp_path / "pim-eligible-cache.json")
    for var in ("PIM_IR_ROLES", "PIM_EXCLUDED_ROLES",
                "PIM_DEFAULT_DURATION_HOURS", "PIM_IR_DURATION_HOURS",
                "PIM_REQUEST_ENTRA", "PIM_REQUEST_ARM"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("PIM_ELIGIBLE_CACHE_TTL", "300")
    pim_mod._ELIGIBLE_CACHE.clear()
    yield
    pim_mod._ELIGIBLE_CACHE.clear()


def _arm_role() -> dict:
    return {
        "plane": "arm",
        "role_definition_id": "rdef-logreader",
        "display_name": "Log Analytics Reader",
        "scope": "/subscriptions/55555555-eeee-4eee-8eee-00000000000e",
        "scope_label": "Subscription",
        "max_duration_hours": None,
        "max_deferred": True,
        "eligibility_end": None,
        "id": "arm|rdef-logreader|/subscriptions/55555555-eeee-4eee-8eee-00000000000e",
        "match_key": "arm|rdef-logreader|/subscriptions/55555555-eeee-4eee-8eee-00000000000e",
        "ir": False, "excluded": False,
        "tenant_id": None, "tenant_name": None,
    }


def _select(arm_role: dict):
    """Mirrors activate()'s real _select(): explicit id request, with an explicit
    `_not_eligible` stub (never a silent omission) when nothing matches."""
    def _selector(eligible):
        out = []
        matched = False
        for role in eligible:
            if role["id"] == arm_role["id"]:
                out.append((role, None))
                matched = True
        if not matched:
            out.append(({
                "id": arm_role["id"], "display_name": arm_role["id"],
                "tenant_id": None, "_not_eligible": True,
            }, None))
        return out
    return _selector


def _seed_entra_only_cache() -> None:
    """Populate ONLY the :entra cache key -- no :all, no :arm -- with a NON-EMPTY
    Entra role list (the realistic case: the operator has cached, matched Entra
    roles -- e.g. "Global Reader" in the live repro). That enumeration never
    touched ARM at all, so its arm_error/arm_incomplete are (correctly) None --
    exactly the live repro's signature.

    Non-empty is deliberate and load-bearing: an EMPTY cached role list is falsy,
    which on the pre-fix code accidentally triggered the `if not eligible:` full
    re-enumeration fallback and masked the bug entirely. A non-empty entra-only
    list is what actually reproduces the silent ARM-plane drop.
    """
    entra_only_role = {
        "plane": "entra", "role_definition_id": "rdef-globalreader",
        "display_name": "Global Reader", "scope": "/", "scope_label": "Directory",
        "max_duration_hours": 8.0, "eligibility_end": None,
        "id": "entra|rdef-globalreader|/", "match_key": "entra|rdef-globalreader|/",
        "ir": False, "excluded": False, "tenant_id": None, "tenant_name": None,
    }
    entra_key = pim_mod._aggregate_cache_key(_USERNAME, _TENANT_IDS, ("entra",))
    pim_mod._ELIGIBLE_CACHE[entra_key] = (
        datetime.now(timezone.utc), [entra_only_role], None, None, []
    )


def _seed_both_planes_cached_separately(arm_role: dict) -> None:
    """Populate :entra AND :arm as two SEPARATE fresh cache entries -- no :all --
    exactly what FORGE's loadPimData() produces on a normal cold-start page load
    (phase 1 GET ?planes=entra, phase 2 GET ?planes=arm, both completing before the
    operator clicks Activate). This is the actual live-repro timing: both planes ARE
    cached, just never merged server-side into a combined :all entry."""
    entra_only_role = {
        "plane": "entra", "role_definition_id": "rdef-globalreader",
        "display_name": "Global Reader", "scope": "/", "scope_label": "Directory",
        "max_duration_hours": 8.0, "eligibility_end": None,
        "id": "entra|rdef-globalreader|/", "match_key": "entra|rdef-globalreader|/",
        "ir": False, "excluded": False, "tenant_id": None, "tenant_name": None,
    }
    entra_key = pim_mod._aggregate_cache_key(_USERNAME, _TENANT_IDS, ("entra",))
    pim_mod._ELIGIBLE_CACHE[entra_key] = (
        datetime.now(timezone.utc), [entra_only_role], None, None, []
    )
    arm_key = pim_mod._aggregate_cache_key(_USERNAME, _TENANT_IDS, ("arm",))
    pim_mod._ELIGIBLE_CACHE[arm_key] = (
        datetime.now(timezone.utc), [dict(arm_role)], None, None, []
    )


async def test_activate_set_serves_arm_role_from_separate_arm_cache_no_reenumeration():
    """Live-repro timing: both :entra and :arm are fresh (FORGE's normal cold-start
    load completes both phases before the operator clicks Activate) but no combined
    :all entry ever exists. The ARM role must be served straight from the :arm cache
    entry -- matched and activated -- with ZERO re-enumeration calls (both the
    gap-015 fix and the pre-existing TD-11 "avoid needless re-enumeration" contract
    hold simultaneously here)."""
    arm_role = _arm_role()
    _seed_both_planes_cached_separately(arm_role)

    fake_app = MagicMock()
    fake_act = MagicMock()
    fake_act.arm_error = None
    fake_act.arm_incomplete = None
    fake_act.list_eligible = AsyncMock(side_effect=AssertionError("Should not re-enumerate"))
    fake_act.activate_one = AsyncMock(return_value={"status": "activated"})
    fake_act._arm_max_hours = AsyncMock(return_value=8.0)

    async def _fake_resolve_session(_client, force=False):
        return fake_app, _USERNAME, fake_act, _TENANT_IDS, {}

    with patch.object(pim_mod, "_resolve_session", _fake_resolve_session):
        with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake_act)):
            with patch.object(pim_mod, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                result = await pim_mod._activate_set(
                    "test", _select(arm_role), confirm=True, duration_hours=None
                )

    assert result["results"][0]["status"] == "activated", result["results"]
    fake_act.list_eligible.assert_not_awaited()


async def test_activate_set_tops_up_arm_plane_when_only_entra_cached():
    """Requesting an ARM role while only the :entra cache is fresh must top up the
    missing ARM plane and activate -- NOT silently report "not-eligible" with
    arm_error/arm_incomplete both None."""
    _seed_entra_only_cache()
    arm_role = _arm_role()

    fake_app = MagicMock()
    fake_act = MagicMock()
    fake_act.arm_error = None
    fake_act.arm_incomplete = None

    calls: list[tuple] = []

    async def _list_eligible(defer_max_hours=True, planes=("entra", "arm")):
        calls.append(planes)
        return [dict(arm_role)]

    fake_act.list_eligible = AsyncMock(side_effect=_list_eligible)
    fake_act.activate_one = AsyncMock(return_value={"status": "activated"})
    fake_act._arm_max_hours = AsyncMock(return_value=8.0)

    async def _fake_resolve_session(_client, force=False):
        return fake_app, _USERNAME, fake_act, _TENANT_IDS, {}

    with patch.object(pim_mod, "_resolve_session", _fake_resolve_session):
        with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake_act)):
            with patch.object(pim_mod, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                result = await pim_mod._activate_set(
                    "test", _select(arm_role), confirm=True, duration_hours=None
                )

    assert calls == [("arm",)], f"expected exactly one targeted ARM-only top-up, got {calls}"
    assert result["results"][0]["status"] == "activated", result["results"]


async def test_activate_set_still_reports_genuinely_not_eligible_after_topup():
    """A truly-ineligible ARM role must still be reported not-eligible even after
    the gap-015 top-up runs -- proves the fix doesn't rubber-stamp every ARM role."""
    _seed_entra_only_cache()
    arm_role = _arm_role()

    fake_app = MagicMock()
    fake_act = MagicMock()
    fake_act.arm_error = None
    fake_act.arm_incomplete = None
    fake_act.list_eligible = AsyncMock(return_value=[])  # genuinely nothing eligible on ARM
    fake_act.activate_one = AsyncMock(return_value={"status": "activated"})
    fake_act._arm_max_hours = AsyncMock(return_value=8.0)

    async def _fake_resolve_session(_client, force=False):
        return fake_app, _USERNAME, fake_act, _TENANT_IDS, {}

    with patch.object(pim_mod, "_resolve_session", _fake_resolve_session):
        with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake_act)):
            with patch.object(pim_mod, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                result = await pim_mod._activate_set(
                    "test", _select(arm_role), confirm=True, duration_hours=None
                )

    assert result["results"][0]["status"] == "not-eligible", result["results"]


def _seed_arm_only_cache(arm_role: dict) -> None:
    """Populate ONLY the :arm cache key -- no :all, no :entra -- fresh. Models the
    realistic window where :entra's TTL has already expired (or was never
    populated in this session) while :arm, enumerated separately and often later
    per FORGE's phased loadPimData(), is still fresh."""
    arm_key = pim_mod._aggregate_cache_key(_USERNAME, _TENANT_IDS, ("arm",))
    pim_mod._ELIGIBLE_CACHE[arm_key] = (
        datetime.now(timezone.utc), [dict(arm_role)], None, None, []
    )


def _ir_role() -> dict:
    """An IR-tagged Entra role -- only a fresh Entra enumeration would surface it;
    it is NOT present in any cache seeded by _seed_arm_only_cache()."""
    return {
        "plane": "entra", "role_definition_id": "rdef-globalreader-ir",
        "display_name": "Global Reader (IR)", "scope": "/", "scope_label": "Directory",
        "max_duration_hours": 8.0, "eligibility_end": None,
        "id": "entra|rdef-globalreader-ir|/", "match_key": "entra|rdef-globalreader-ir|/",
        "ir": True, "excluded": False, "tenant_id": None, "tenant_name": None,
    }


def _ir_select(ir_hours: float = 4.0):
    """Mirrors activate_ir()'s REAL selector exactly: filters `eligible` in place
    and NEVER emits a `_not_eligible` stub for anything missing -- so a role
    absent from `eligible` (because its plane was never enumerated) doesn't just
    fail to match, it vanishes from `results` with zero signal."""
    def _selector(eligible):
        return [(role, ir_hours) for role in eligible if role.get("ir") and not role.get("excluded")]
    return _selector


async def test_activate_ir_tops_up_entra_plane_when_only_arm_cached(monkeypatch):
    """Mirror direction of gap-015, specific to the activate_ir() break-glass path:
    an IR-tagged ENTRA role must still activate when only the :arm plane-cache is
    fresh (:entra absent/expired) -- NOT silently vanish from `results` with no
    status at all. activate_ir()'s selector has no stub-plane mechanism to lean on
    (unlike activate()'s _select), so _activate_set must guarantee full plane
    coverage for it up front via require_full_coverage=True."""
    # _decorate() re-derives the "ir" flag from operator settings (PIM_IR_ROLES),
    # overwriting whatever "ir" the fake role dict carried -- so the role's
    # display name must actually be configured as an IR role for the real
    # selector (which filters on the POST-_decorate() "ir" flag) to select it.
    monkeypatch.setenv("PIM_IR_ROLES", "Global Reader (IR)")
    arm_role = _arm_role()
    ir_role = _ir_role()
    _seed_arm_only_cache(arm_role)

    fake_app = MagicMock()
    fake_act = MagicMock()
    fake_act.arm_error = None
    fake_act.arm_incomplete = None

    calls: list[tuple] = []

    async def _list_eligible(defer_max_hours=True, planes=("entra", "arm")):
        calls.append(planes)
        return [dict(ir_role)]

    fake_act.list_eligible = AsyncMock(side_effect=_list_eligible)
    fake_act.activate_one = AsyncMock(return_value={"status": "activated"})
    fake_act._arm_max_hours = AsyncMock(return_value=8.0)

    async def _fake_resolve_session(_client, force=False):
        return fake_app, _USERNAME, fake_act, _TENANT_IDS, {}

    with patch.object(pim_mod, "_resolve_session", _fake_resolve_session):
        with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake_act)):
            with patch.object(pim_mod, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                result = await pim_mod._activate_set(
                    "test", _ir_select(), confirm=True, duration_hours=None,
                    require_full_coverage=True,
                )

    assert calls == [("entra",)], f"expected exactly one targeted Entra-only top-up, got {calls}"
    assert len(result["results"]) == 1, result["results"]
    assert result["results"][0]["status"] == "activated", result["results"]


async def test_activate_set_surfaces_arm_unavailable_after_topup():
    """gap-014 contract preserved through the gap-015 top-up: when the targeted ARM
    top-up itself reports arm_error, the caller sees "arm-unavailable", never a bare
    "not-eligible" that reads as a transient enumeration failure being revoked."""
    _seed_entra_only_cache()
    arm_role = _arm_role()

    fake_app = MagicMock()
    fake_act = MagicMock()
    fake_act.arm_error = "ARM enumeration failed: timeout"
    fake_act.arm_incomplete = None
    fake_act.list_eligible = AsyncMock(return_value=[])
    fake_act.activate_one = AsyncMock(return_value={"status": "activated"})
    fake_act._arm_max_hours = AsyncMock(return_value=8.0)

    async def _fake_resolve_session(_client, force=False):
        return fake_app, _USERNAME, fake_act, _TENANT_IDS, {}

    with patch.object(pim_mod, "_resolve_session", _fake_resolve_session):
        with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake_act)):
            with patch.object(pim_mod, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                result = await pim_mod._activate_set(
                    "test", _select(arm_role), confirm=True, duration_hours=None
                )

    assert result["results"][0]["status"] == "arm-unavailable", result["results"]
    assert result["results"][0]["message"] == "ARM enumeration failed: timeout"
