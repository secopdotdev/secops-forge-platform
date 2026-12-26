"""Unit tests for ARM eligible/active role deduplication in azure-pim-requestor.py.

Root cause being guarded against: a management-group-scoped PIM role is inherited
by every child subscription, and ARM's `asTarget()` filter surfaces it once per
subscription — re-qualifying its roleDefinitionId under each subscription's path.
The same role (same GUID, same MG scope) therefore returns N times with N distinct
roleDefinitionId strings. Deduping on the raw roleDefinitionId fails to collapse
them, so the script fires one activation/deactivation per child subscription
(1 success + N-1 benign 400s). The dedup must key on the bare role-definition GUID
plus the scope.

Instances here mirror the real Azure response shape observed in run.logs:
  roleDefinitionId = /subscriptions/<subid>/providers/Microsoft.Authorization/roleDefinitions/<guid>
  scope            = /providers/Microsoft.Management/managementGroups/CONTOSO   (constant for an MG role)
"""
from __future__ import annotations

import importlib.util
import pathlib
import sys as _sys

_SCRIPT = pathlib.Path(__file__).parent.parent / "utilities" / "azure-pim-requestor.py"
_spec = importlib.util.spec_from_file_location("azure_pim_requestor", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
_sys.modules.setdefault("azure_pim_requestor", _mod)
_spec.loader.exec_module(_mod)

_arm_role_def_guid = _mod._arm_role_def_guid
_dedup_arm_eligible_roles = _mod._dedup_arm_eligible_roles
_dedup_arm_active_roles = _mod._dedup_arm_active_roles

_READER = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
_OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
_MG_CONTOSO = "/providers/Microsoft.Management/managementGroups/CONTOSO"


def _role_def(sub_id: str, guid: str) -> str:
    return f"/subscriptions/{sub_id}/providers/Microsoft.Authorization/roleDefinitions/{guid}"


def _eligible(sub_id: str, guid: str, scope: str, *, name: str | None = None,
              end_dt: str | None = None) -> dict:
    props: dict = {"roleDefinitionId": _role_def(sub_id, guid), "scope": scope}
    if name is not None:
        props["expandedProperties"] = {"roleDefinition": {"displayName": name}}
    if end_dt is not None:
        props["endDateTime"] = end_dt
    return {"properties": props}


def _active(sub_id: str, guid: str, scope: str, *, name: str | None = None,
            assignment_type: str = "Activated") -> dict:
    props: dict = {
        "roleDefinitionId": _role_def(sub_id, guid),
        "scope": scope,
        "assignmentType": assignment_type,
    }
    if name is not None:
        props["expandedProperties"] = {"roleDefinition": {"displayName": name}}
    return {"properties": props}


class TestArmRoleDefGuid:
    def test_strips_subscription_prefix(self):
        assert _arm_role_def_guid(_role_def("sub-a", _READER)) == _READER

    def test_strips_management_group_prefix(self):
        mg_qualified = f"{_MG_CONTOSO}/providers/Microsoft.Authorization/roleDefinitions/{_READER}"
        assert _arm_role_def_guid(mg_qualified) == _READER

    def test_bare_guid_unchanged(self):
        assert _arm_role_def_guid(_READER) == _READER

    def test_empty_string_safe(self):
        assert _arm_role_def_guid("") == ""


class TestDedupArmEligibleRoles:
    def test_mg_role_across_child_subscriptions_collapses_to_one(self):
        # The reported bug: Reader inherited from MG CONTOSO, surfacing on 3 subs.
        collected = [
            ("subscriptions/sub-a", _eligible("sub-a", _READER, _MG_CONTOSO, name="Reader")),
            ("subscriptions/sub-b", _eligible("sub-b", _READER, _MG_CONTOSO, name="Reader")),
            ("subscriptions/sub-c", _eligible("sub-c", _READER, _MG_CONTOSO, name="Reader")),
        ]
        result = _dedup_arm_eligible_roles(collected, set())
        assert len(result) == 1
        # First-seen roleDefinitionId is preserved (Azure resolves by GUID).
        assert result[0][0] == _role_def("sub-a", _READER)
        assert result[0][2] == _MG_CONTOSO

    def test_same_guid_different_scopes_stays_distinct(self):
        # Regression guard for keeping `scope` in the key, not GUID alone.
        collected = [
            ("subscriptions/sub-a", _eligible("sub-a", _READER, _MG_CONTOSO, name="Reader")),
            ("subscriptions/sub-a", _eligible("sub-a", _READER, "/subscriptions/sub-a", name="Reader")),
        ]
        assert len(_dedup_arm_eligible_roles(collected, set())) == 2

    def test_different_guids_same_scope_stays_distinct(self):
        collected = [
            ("subscriptions/sub-a", _eligible("sub-a", _READER, _MG_CONTOSO, name="Reader")),
            ("subscriptions/sub-a", _eligible("sub-a", _OWNER, _MG_CONTOSO, name="Owner")),
        ]
        assert len(_dedup_arm_eligible_roles(collected, set())) == 2

    def test_skip_roles_by_role_name(self):
        collected = [("subscriptions/sub-a", _eligible("sub-a", _READER, _MG_CONTOSO, name="Reader"))]
        assert _dedup_arm_eligible_roles(collected, {"Reader"}) == []

    def test_skip_roles_by_role_id(self):
        rid = _role_def("sub-a", _READER)
        collected = [("subscriptions/sub-a", _eligible("sub-a", _READER, _MG_CONTOSO, name="Reader"))]
        assert _dedup_arm_eligible_roles(collected, {rid}) == []

    def test_role_name_falls_back_to_role_id_when_missing(self):
        collected = [("subscriptions/sub-a", _eligible("sub-a", _READER, _MG_CONTOSO))]
        result = _dedup_arm_eligible_roles(collected, set())
        assert result[0][1] == _role_def("sub-a", _READER)

    def test_end_datetime_carried_through(self):
        collected = [("subscriptions/sub-a", _eligible("sub-a", _READER, _MG_CONTOSO,
                                                       name="Reader", end_dt="2026-12-31T00:00:00Z"))]
        result = _dedup_arm_eligible_roles(collected, set())
        assert result[0][3] == "2026-12-31T00:00:00Z"

    def test_scope_defaults_to_subscription_when_key_absent(self):
        inst = {"properties": {"roleDefinitionId": _role_def("sub-a", _READER)}}  # no 'scope'
        result = _dedup_arm_eligible_roles([("subscriptions/sub-a", inst)], set())
        assert result[0][2] == "/subscriptions/sub-a"


class TestDedupArmActiveRoles:
    def test_mg_active_role_across_child_subscriptions_collapses_to_one(self):
        # The deactivate-path twin: active Reader inherited from MG CONTOSO.
        collected = [
            ("sub-a", _active("sub-a", _READER, _MG_CONTOSO, name="Reader")),
            ("sub-b", _active("sub-b", _READER, _MG_CONTOSO, name="Reader")),
            ("sub-c", _active("sub-c", _READER, _MG_CONTOSO, name="Reader")),
        ]
        result = _dedup_arm_active_roles(collected)
        assert len(result) == 1
        assert result[0][0] == "sub-a"

    def test_permanent_admin_assignment_skipped(self):
        collected = [("sub-a", _active("sub-a", _READER, _MG_CONTOSO, name="Reader",
                                       assignment_type="Assigned"))]
        assert _dedup_arm_active_roles(collected) == []

    def test_same_guid_different_scopes_stays_distinct(self):
        collected = [
            ("sub-a", _active("sub-a", _READER, _MG_CONTOSO, name="Reader")),
            ("sub-a", _active("sub-a", _READER, "/subscriptions/sub-a", name="Reader")),
        ]
        assert len(_dedup_arm_active_roles(collected)) == 2
