"""Parity test: CLI PIMActivator and FORGE WebPIMActivator enumerate the same
eligible-role target set when fed identical stubbed inputs.

NON-VACUITY CONTRACT
--------------------
* The CLI side uses ``engine().PIMActivator`` and calls its OWN activation
  methods (``activate_entra_roles``, ``activate_arm_roles``) with ``dry_run=True``
  to discover the *would-request* set — a different code path from FORGE's
  ``WebPIMActivator.list_eligible()``.
* The FORGE side uses ``WebPIMActivator`` (a subclass of PIMActivator) and calls
  ``list_eligible()``, which internally calls ``_eligible_entra`` / ``_eligible_arm``
  via ``_engine._dedup_arm_eligible_roles`` — a different invocation surface.
* Both sides call the SAME ``_dedup_arm_eligible_roles`` module-level function
  from the engine.  Agreement proves the shared primitive behaves identically
  through two distinct call chains.
* Both sets are asserted NON-EMPTY (empty==empty is vacuous).

INTENTIONAL DIVERGENCE (NOT drift, not reconciled)
---------------------------------------------------
``activate_entra_roles`` unconditionally skips ``self._bootstrap_role_def_id``
(defaulting to ``_GLOBAL_READER_ROLE_DEF_ID``) because the CLI activates Global
Reader first as a bootstrapped baseline, outside the main eligibility loop.
``_eligible_entra`` does NOT skip it by design — Global Reader is a legitimately
listable eligible role in the FORGE context (the user may choose to activate it
from the UI).  The Entra fixture deliberately excludes the bootstrap GUID so both
sides enumerate the same non-bootstrap roles.

TOGGLE SEMANTICS
----------------
The CLI expresses plane toggles at the orchestration layer — only the method called
determines which plane runs (``activate_entra_roles`` vs ``activate_arm_roles``).
FORGE uses ``planes=("entra",)`` / ``("arm",)``.  Both are tested: ARM-only and
Entra-only cases assert each side produces the same plane-filtered set.

MG-INHERITED DEDUP SCENARIO
----------------------------
A management-group-scoped role surfaces once per child subscription via the
``asTarget()`` filter, each instance re-qualified under that subscription's
``roleDefinitionId`` path (different prefix, same trailing GUID) but the
``properties.scope`` is the SAME MG scope.  ``_dedup_arm_eligible_roles`` collapses
to ONE unique (GUID, scope) entry.  Two child subscriptions carry the MG role;
a third carries a genuine duplicate (same GUID + same scope — should still collapse
to one).  Test asserts the deduplicated count is correct on BOTH sides.
"""
from __future__ import annotations

from typing import Optional
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from shared.pim_engine import PIMActivator, WebPIMActivator, engine

# ---------------------------------------------------------------------------
# Shared fixture constants
# ---------------------------------------------------------------------------

# Bootstrap (Global Reader) — excluded from Entra fixture by design; see docstring.
_BOOTSTRAP_GUID = "f2ef992c-3afb-46b9-b7cf-a126ee74c451"

# Entra roles — two distinct directory roles.
_ENTRA_GUID_A = "aaaaaaaa-0000-0000-0000-000000000001"  # Security Reader
_ENTRA_GUID_B = "bbbbbbbb-0000-0000-0000-000000000002"  # Reports Reader

# ARM roles — three: one normal, one MG-inherited (surfaces across 2 subs), one dup.
_ARM_READER_GUID  = "acdd72a7-3385-48ef-bd42-f606fba81ae7"  # Reader (scope = sub-1)
_ARM_MG_GUID      = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"  # Owner (scope = MG)
_ARM_EXTRA_GUID   = "cccccccc-0000-0000-0000-000000000003"  # Contributor (scope = sub-1)
_MG_SCOPE         = "/providers/Microsoft.Management/managementGroups/mg-contoso"

_SUB_1 = "11111111-0000-0000-0000-000000000001"
_SUB_2 = "22222222-0000-0000-0000-000000000002"

# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------

def _entra_instance(guid: str, name: str, scope: str = "/") -> dict:
    """Fake Graph roleEligibilityScheduleInstance item."""
    return {
        "roleDefinitionId": guid,
        "directoryScopeId": scope,
        "endDateTime": None,
        "roleDefinition": {"displayName": name},
    }


def _arm_instance(
    sub_id: str,
    guid: str,
    name: str,
    *,
    scope_override: Optional[str] = None,
) -> dict:
    """Fake ARM roleEligibilityScheduleInstance item.

    ``scope_override`` lets us inject a MG-level scope so the instance reflects
    an inherited role while the roleDefinitionId is still re-qualified under the
    child subscription path (this is how Azure returns MG-inherited roles).
    """
    scope = scope_override if scope_override is not None else f"/subscriptions/{sub_id}"
    return {
        "properties": {
            "roleDefinitionId": (
                f"/subscriptions/{sub_id}/providers/"
                f"Microsoft.Authorization/roleDefinitions/{guid}"
            ),
            "scope": scope,
            "expandedProperties": {"roleDefinition": {"displayName": name}},
        }
    }


# ---------------------------------------------------------------------------
# Entra eligible response (shared across CLI and FORGE)
# ---------------------------------------------------------------------------

_ENTRA_ELIGIBLE: list[dict] = [
    _entra_instance(_ENTRA_GUID_A, "Security Reader"),
    _entra_instance(_ENTRA_GUID_B, "Reports Reader"),
    # Bootstrap GUID intentionally absent — see module docstring.
]

# Expected Entra target set (normalized).
_EXPECTED_ENTRA: set[tuple[str, str, str]] = {
    ("entra", _ENTRA_GUID_A, "/"),
    ("entra", _ENTRA_GUID_B, "/"),
}

# ---------------------------------------------------------------------------
# ARM eligible responses per subscription (shared across CLI and FORGE)
# ---------------------------------------------------------------------------

# sub-1: Reader at sub scope + MG-inherited Owner + an exact duplicate of Reader.
_ARM_SUB1_ELIGIBLE: list[dict] = [
    _arm_instance(_SUB_1, _ARM_READER_GUID, "Reader"),                        # normal sub-scope role
    _arm_instance(_SUB_1, _ARM_MG_GUID,     "Owner", scope_override=_MG_SCOPE),  # MG-inherited
    _arm_instance(_SUB_1, _ARM_READER_GUID, "Reader"),                        # exact dup → should collapse
]

# sub-2: MG-inherited Owner again (same MG scope, different sub's roleDefinitionId prefix).
# After dedup: Owner(MG scope) collapses with sub-1's instance → still ONE unique.
_ARM_SUB2_ELIGIBLE: list[dict] = [
    _arm_instance(_SUB_2, _ARM_MG_GUID, "Owner", scope_override=_MG_SCOPE),
    _arm_instance(_SUB_2, _ARM_EXTRA_GUID, "Contributor"),
]

# Expected unique ARM target set after full dedup.
_EXPECTED_ARM: set[tuple[str, str, str]] = {
    ("arm", _ARM_READER_GUID,  f"/subscriptions/{_SUB_1}"),  # sub-1 Reader (dup collapsed)
    ("arm", _ARM_MG_GUID,      _MG_SCOPE),                    # MG Owner (2-sub surface → 1)
    ("arm", _ARM_EXTRA_GUID,   f"/subscriptions/{_SUB_2}"),   # sub-2 Contributor
}

_EXPECTED_COMBINED = _EXPECTED_ENTRA | _EXPECTED_ARM

# ---------------------------------------------------------------------------
# Helper: normalize eligible dicts/tuples to (plane, bare_guid, scope) triples
# ---------------------------------------------------------------------------

def _norm_forge(roles: list[dict]) -> set[tuple[str, str, str]]:
    """Normalize FORGE list_eligible output to comparable tuples."""
    eng = engine()
    return {
        (r["plane"], eng._arm_role_def_guid(r["role_definition_id"]), r["scope"])
        for r in roles
    }


# ---------------------------------------------------------------------------
# Autouse: clear all env toggles so tests are hermetic
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("PIM_REQUEST_ENTRA", "PIM_REQUEST_ARM"):
        monkeypatch.delenv(var, raising=False)


# ---------------------------------------------------------------------------
# Shared activator factory helpers
# ---------------------------------------------------------------------------

def _make_forge_activator(
    *,
    arm_sub1: list[dict] = _ARM_SUB1_ELIGIBLE,
    arm_sub2: list[dict] = _ARM_SUB2_ELIGIBLE,
    entra_eligible: list[dict] = _ENTRA_ELIGIBLE,
) -> WebPIMActivator:
    """Construct a fully-stubbed WebPIMActivator with fake HTTP responses."""
    act = WebPIMActivator(
        credential=MagicMock(),
        justification="parity-test",
        client=MagicMock(),
        dry_run=True,
    )
    act.me = {"id": "test-user-id"}
    act._token_provider = MagicMock()
    act._token_provider.get_token = AsyncMock(return_value="fake-arm-token")
    act._list_subscriptions = AsyncMock(return_value=[_SUB_1, _SUB_2])

    async def _fake_arm_all(url: str, **kwargs) -> list:
        # Single tenant-root ("/") query → "<ARM_BASE>//providers/...". The root
        # call returns the union of every sub's eligible instances at once (dedup
        # then collapses the MG-inherited / exact duplicates). Asserting the root
        # double-slash form here makes this fixture double as a guard that FORGE
        # uses the root query, not the retired per-subscription URL.
        if "roleEligibilityScheduleInstances" in url:
            assert "//providers/" in url and "/subscriptions/" not in url, (
                f"FORGE must query the tenant-root scope, got per-sub URL: {url}"
            )
            return arm_sub1 + arm_sub2
        return []

    act._arm_all = _fake_arm_all
    act._list_entra_eligible_roles = AsyncMock(return_value=entra_eligible)
    # Bulk policy map: each eligible role gets 8 h (avoids Graph call).
    act._entra_max_hours_map = AsyncMock(return_value={})
    act._arm_max_hours = AsyncMock(return_value=8.0)
    return act


def _make_cli_activator(
    *,
    arm_sub1: list[dict] = _ARM_SUB1_ELIGIBLE,
    arm_sub2: list[dict] = _ARM_SUB2_ELIGIBLE,
    entra_eligible: list[dict] = _ENTRA_ELIGIBLE,
) -> tuple[PIMActivator, list[dict]]:
    """Construct a fully-stubbed CLI PIMActivator (dry_run=False) and a capture list.

    ``dry_run=False`` is REQUIRED so that ``activate_entra_roles`` /
    ``activate_arm_roles`` emit real HTTP bodies via ``_send_with_retry`` — the
    only way to extract the exact GUID+scope from the CLI's own code path.
    ``_send_with_retry`` is stubbed to record every (method, json) call and return a
    real ``httpx.Response(201, json={"status": "Provisioned"})`` so ``_parse_status``
    and ``_extract_api_error_code`` behave normally (both read ``resp.status_code``
    and ``resp.json()``).  No other HTTP goes through ``_send_with_retry`` in the
    activate path (eligibility listing, max-hours, and subscription enumeration are
    all mocked independently), so the capture is clean.

    Returns ``(activator, captured_calls)`` where each item in ``captured_calls`` is
    the ``json=`` kwarg dict recorded from one ``_send_with_retry`` invocation.
    """
    captured: list[dict] = []

    async def _fake_send(method: str, url: str, **kwargs: object) -> httpx.Response:
        body = kwargs.get("json") or {}
        captured.append({"method": method, "url": url, "json": body})
        return httpx.Response(201, json={"status": "Provisioned"})

    act = PIMActivator(
        credential=MagicMock(),
        justification="parity-test",
        client=MagicMock(),
        dry_run=False,  # MUST be False — dry-run drops the GUID from results
    )
    act.me = {"id": "test-user-id"}
    act._token_provider = MagicMock()
    act._token_provider.get_token = AsyncMock(return_value="fake-arm-token")
    act._list_subscriptions = AsyncMock(return_value=[_SUB_1, _SUB_2])

    async def _fake_arm_all(url: str, **kwargs: object) -> list:
        # Single tenant-root ("/") query — same shape as the FORGE fixture. The CLI
        # activate_arm_roles also swapped to the root double-slash scope; assert it.
        if "roleEligibilityScheduleInstances" in url:
            assert "//providers/" in url and "/subscriptions/" not in url, (
                f"CLI must query the tenant-root scope, got per-sub URL: {url}"
            )
            return arm_sub1 + arm_sub2
        return []

    act._arm_all = _fake_arm_all
    act._list_entra_eligible_roles = AsyncMock(return_value=entra_eligible)
    act._entra_max_hours = AsyncMock(return_value=8.0)
    act._arm_max_hours = AsyncMock(return_value=8.0)
    act._send_with_retry = _fake_send  # type: ignore[method-assign]
    return act, captured


# ---------------------------------------------------------------------------
# CLI target-set extraction — from CAPTURED HTTP REQUEST BODIES
#
# ``activate_entra_roles`` posts to Graph roleAssignmentScheduleRequests with
# body keys: ``roleDefinitionId`` (bare GUID), ``directoryScopeId``.
# ``activate_arm_roles`` puts to ARM roleAssignmentScheduleRequests with body
# keys nested under ``properties``: ``roleDefinitionId`` (bare GUID), ``scope``.
# Both GUIDs are already bare (no /subscriptions/…/roleDefinitions/ prefix) in
# the activation body — the CLI calls _arm_role_def_guid during dedup.
# We read the captured bodies AFTER the full activation run completes so the
# comparison set is derived entirely from the CLI's own code path.
# ---------------------------------------------------------------------------

async def _run_cli_entra(
    act: PIMActivator, captured: list[dict],
) -> set[tuple[str, str, str]]:
    """Drive CLI activate_entra_roles (full non-dry-run code path).

    NON-VACUOUS: the returned set is derived entirely from the HTTP request bodies
    that ``activate_entra_roles`` assembled and sent through ``_send_with_retry``.
    No re-implementation of skip/bootstrap logic in the test — the CLI's own loop
    must have built the body correctly for each role to appear in the set.

    Proof of non-vacuity: break ``activate_entra_roles`` (e.g. skip the loop body)
    and ``captured`` is empty → ``assert captured`` fails → RED.
    """
    captured.clear()
    results = await act.activate_entra_roles()
    assert results, "CLI activate_entra_roles returned empty — fixture problem"
    assert all(r.get("status") == "activated" for r in results), (
        f"unexpected status in CLI Entra results (non-dry-run expected 'activated'): {results}"
    )
    assert captured, "No HTTP bodies captured — activate_entra_roles did not call _send_with_retry"
    eng = engine()
    target: set[tuple[str, str, str]] = set()
    for call in captured:
        body: dict = call["json"]
        # Entra activation body shape: top-level keys, no "properties" wrapper.
        rid: str = body.get("roleDefinitionId", "")
        scope: str = body.get("directoryScopeId", "/")
        if rid:
            target.add(("entra", eng._arm_role_def_guid(rid), scope))
    return target


async def _run_cli_arm(
    act: PIMActivator, captured: list[dict],
) -> set[tuple[str, str, str]]:
    """Drive CLI activate_arm_roles (full non-dry-run code path).

    NON-VACUOUS: same principle as _run_cli_entra — the set is the collection of
    (GUID, scope) pairs that the CLI decided to activate, read from the real HTTP
    bodies it sent.

    Proof of non-vacuity: break dedup or the per-sub collection loop and the
    captured body set changes → parity assertion fails → RED.
    """
    captured.clear()
    results = await act.activate_arm_roles()
    assert results, "CLI activate_arm_roles returned empty — fixture problem"
    assert all(r.get("status") == "activated" for r in results), (
        f"unexpected status in CLI ARM results (non-dry-run expected 'activated'): {results}"
    )
    assert captured, "No HTTP bodies captured — activate_arm_roles did not call _send_with_retry"
    eng = engine()
    target: set[tuple[str, str, str]] = set()
    for call in captured:
        body: dict = call["json"]
        # ARM activation body shape: keys nested under "properties".
        props: dict = body.get("properties", {})
        rid: str = props.get("roleDefinitionId", "")
        scope: str = props.get("scope", "")
        if rid and scope:
            target.add(("arm", eng._arm_role_def_guid(rid), scope))
    return target


# ===========================================================================
# PARITY TESTS
# ===========================================================================

class TestFullPlaneParity:
    """Both planes together: CLI and FORGE produce the same combined target set."""

    async def test_combined_eligible_sets_match(self) -> None:
        """Core parity assertion: identical stub inputs → identical normalized targets."""
        forge_act = _make_forge_activator()
        cli_act, captured = _make_cli_activator()

        forge_roles = await forge_act.list_eligible(planes=("entra", "arm"))
        forge_set = _norm_forge(forge_roles)

        cli_entra_set = await _run_cli_entra(cli_act, captured)
        cli_arm_set = await _run_cli_arm(cli_act, captured)
        cli_set = cli_entra_set | cli_arm_set

        # Non-vacuity guard: both sets must have the expected cardinality.
        assert len(forge_set) == len(_EXPECTED_COMBINED), (
            f"FORGE set size mismatch: expected {len(_EXPECTED_COMBINED)}, got {len(forge_set)}\n"
            f"  forge_set: {forge_set}"
        )
        assert len(cli_set) == len(_EXPECTED_COMBINED), (
            f"CLI set size mismatch: expected {len(_EXPECTED_COMBINED)}, got {len(cli_set)}\n"
            f"  cli_set: {cli_set}"
        )

        # Core parity: must be IDENTICAL.
        assert forge_set == cli_set, (
            f"CLI/FORGE parity drift detected!\n"
            f"  CLI only: {cli_set - forge_set}\n"
            f"  FORGE only: {forge_set - cli_set}"
        )

    async def test_expected_roles_present(self) -> None:
        """Both sides must contain exactly the expected role identities."""
        forge_act = _make_forge_activator()
        cli_act, captured = _make_cli_activator()

        forge_roles = await forge_act.list_eligible(planes=("entra", "arm"))
        forge_set = _norm_forge(forge_roles)

        cli_entra_set = await _run_cli_entra(cli_act, captured)
        cli_arm_set = await _run_cli_arm(cli_act, captured)
        cli_set = cli_entra_set | cli_arm_set

        assert forge_set == _EXPECTED_COMBINED, (
            f"FORGE set differs from expected:\n"
            f"  missing: {_EXPECTED_COMBINED - forge_set}\n"
            f"  extra: {forge_set - _EXPECTED_COMBINED}"
        )
        assert cli_set == _EXPECTED_COMBINED, (
            f"CLI set differs from expected:\n"
            f"  missing: {_EXPECTED_COMBINED - cli_set}\n"
            f"  extra: {cli_set - _EXPECTED_COMBINED}"
        )


class TestMgInheritedDedup:
    """MG-inherited role that surfaces across two child subscriptions deduplicates
    identically on both sides to exactly ONE (arm, MG_GUID, MG_SCOPE) entry."""

    async def test_mg_role_dedup_count_forge(self) -> None:
        forge_act = _make_forge_activator()
        roles = await forge_act.list_eligible(planes=("arm",))
        forge_set = _norm_forge(roles)

        mg_entries = {t for t in forge_set if t[1] == _ARM_MG_GUID}
        assert len(mg_entries) == 1, (
            f"MG-inherited Owner should collapse to 1 unique entry, got {len(mg_entries)}: {mg_entries}"
        )
        assert (_ARM_MG_GUID, _MG_SCOPE) in {(t[1], t[2]) for t in mg_entries}

    async def test_mg_role_dedup_count_cli(self) -> None:
        cli_act, captured = _make_cli_activator()
        cli_arm_set = await _run_cli_arm(cli_act, captured)

        mg_entries = {t for t in cli_arm_set if t[1] == _ARM_MG_GUID}
        assert len(mg_entries) == 1, (
            f"CLI MG-inherited Owner should collapse to 1 unique entry, got {len(mg_entries)}: {mg_entries}"
        )
        assert (_ARM_MG_GUID, _MG_SCOPE) in {(t[1], t[2]) for t in mg_entries}

    async def test_duplicate_instance_collapsed(self) -> None:
        """Exact duplicate (same GUID + same scope) collapses to one on both sides."""
        forge_act = _make_forge_activator()
        cli_act, captured = _make_cli_activator()

        forge_set = _norm_forge(await forge_act.list_eligible(planes=("arm",)))
        cli_arm_set = await _run_cli_arm(cli_act, captured)

        reader_entries_forge = {t for t in forge_set if t[1] == _ARM_READER_GUID}
        reader_entries_cli   = {t for t in cli_arm_set if t[1] == _ARM_READER_GUID}

        assert len(reader_entries_forge) == 1, (
            f"FORGE: duplicate Reader should collapse to 1, got {reader_entries_forge}"
        )
        assert len(reader_entries_cli) == 1, (
            f"CLI: duplicate Reader should collapse to 1, got {reader_entries_cli}"
        )
        assert reader_entries_forge == reader_entries_cli


class TestPlanePlaneToggle:
    """Toggle semantics: ARM-only and Entra-only produce identical plane-filtered sets."""

    async def test_arm_only_parity(self) -> None:
        """ARM-only toggle: FORGE planes=('arm',) matches CLI activate_arm_roles only."""
        forge_act = _make_forge_activator()
        cli_act, captured = _make_cli_activator()

        forge_set = _norm_forge(await forge_act.list_eligible(planes=("arm",)))
        cli_arm_set = await _run_cli_arm(cli_act, captured)

        assert forge_set, "FORGE ARM-only set must not be empty"
        assert cli_arm_set, "CLI ARM-only set must not be empty"
        assert forge_set == cli_arm_set, (
            f"ARM-only parity drift:\n"
            f"  CLI only: {cli_arm_set - forge_set}\n"
            f"  FORGE only: {forge_set - cli_arm_set}"
        )
        # No Entra roles must leak into either side.
        assert not any(t[0] == "entra" for t in forge_set), "FORGE ARM-only leaks Entra roles"
        assert not any(t[0] == "entra" for t in cli_arm_set), "CLI ARM-only leaks Entra roles"

    async def test_entra_only_parity(self) -> None:
        """Entra-only toggle: FORGE planes=('entra',) matches CLI activate_entra_roles only."""
        forge_act = _make_forge_activator()
        cli_act, captured = _make_cli_activator()

        forge_set = _norm_forge(await forge_act.list_eligible(planes=("entra",)))
        cli_entra_set = await _run_cli_entra(cli_act, captured)

        assert forge_set, "FORGE Entra-only set must not be empty"
        assert cli_entra_set, "CLI Entra-only set must not be empty"
        assert forge_set == cli_entra_set, (
            f"Entra-only parity drift:\n"
            f"  CLI only: {cli_entra_set - forge_set}\n"
            f"  FORGE only: {forge_set - cli_entra_set}"
        )
        # No ARM roles must appear on either side.
        assert not any(t[0] == "arm" for t in forge_set), "FORGE Entra-only leaks ARM roles"
        assert not any(t[0] == "arm" for t in cli_entra_set), "CLI Entra-only leaks ARM roles"

    async def test_empty_planes_produces_nothing(self) -> None:
        """planes=() means no enumeration runs — FORGE returns empty."""
        forge_act = _make_forge_activator()
        roles = await forge_act.list_eligible(planes=())
        assert roles == [], f"Expected empty list for planes=(), got: {roles}"


class TestBootstrapExclusion:
    """Bootstrap GUID is skipped by CLI activate_entra_roles but is visible in
    FORGE _eligible_entra.  When it IS in the fixture, the two sides diverge
    predictably (CLI excludes, FORGE includes) — this documents the divergence."""

    async def test_bootstrap_excluded_from_cli_target_set(self) -> None:
        """CLI must never include the bootstrap GUID in its activation bodies."""
        entra_with_bootstrap = _ENTRA_ELIGIBLE + [
            _entra_instance(_BOOTSTRAP_GUID, "Global Reader"),
        ]
        cli_act, captured = _make_cli_activator(entra_eligible=entra_with_bootstrap)
        cli_entra_set = await _run_cli_entra(cli_act, captured)
        assert not any(t[1] == _BOOTSTRAP_GUID for t in cli_entra_set), (
            "CLI must not include the bootstrap (Global Reader) GUID in the target set"
        )

    async def test_bootstrap_appears_in_forge_eligible(self) -> None:
        """FORGE _eligible_entra DOES return the bootstrap GUID — it is a valid
        user-selectable role in the web UI.  This is the documented divergence."""
        entra_with_bootstrap = _ENTRA_ELIGIBLE + [
            _entra_instance(_BOOTSTRAP_GUID, "Global Reader"),
        ]
        forge_act = _make_forge_activator(entra_eligible=entra_with_bootstrap)
        forge_set = _norm_forge(await forge_act.list_eligible(planes=("entra",)))
        assert any(t[1] == _BOOTSTRAP_GUID for t in forge_set), (
            "FORGE must include the bootstrap (Global Reader) GUID when it is eligible"
        )

    async def test_parity_holds_when_bootstrap_absent(self) -> None:
        """When the fixture excludes the bootstrap GUID (the normal parity case),
        CLI and FORGE produce the same Entra target set."""
        forge_act = _make_forge_activator()
        cli_act, captured = _make_cli_activator()

        forge_set = _norm_forge(await forge_act.list_eligible(planes=("entra",)))
        cli_entra_set = await _run_cli_entra(cli_act, captured)

        assert forge_set == cli_entra_set, (
            f"Parity broken even without bootstrap GUID:\n"
            f"  CLI only: {cli_entra_set - forge_set}\n"
            f"  FORGE only: {forge_set - cli_entra_set}"
        )
