"""Unit tests for _parse_status and _parse_cancel_status in azure-pim-requestor.py.

Verifies that:
- HTTP 200/201 maps to "requested" (not "activated")
- PendingRoleAssignmentRequest (400) maps to "already-requested" (not an error)
- RoleAssignmentExists (400) maps to "already-active"
- HTTP 409 maps to "already-active"
- Genuine errors (403, 500) remain error strings
- _parse_cancel_status returns "cancelled" for 200/201/204
- _log_response_headers does NOT WARN on expected idempotency signals
  (benign 400 / 409) but DOES WARN — with the error code — on genuine failures
"""
from __future__ import annotations

import importlib.util
import json
import logging
import pathlib
import sys as _sys

import httpx

_SCRIPT = pathlib.Path(__file__).parent.parent / "utilities" / "azure-pim-requestor.py"
_spec = importlib.util.spec_from_file_location("azure_pim_requestor", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
_sys.modules.setdefault("azure_pim_requestor", _mod)
_spec.loader.exec_module(_mod)

_parse_status = _mod._parse_status
_parse_cancel_status = _mod._parse_cancel_status
_extract_api_error_code = _mod._extract_api_error_code
_error_result = _mod._error_result
_log_response_headers = _mod._log_response_headers
_is_expected_non_success = _mod._is_expected_non_success
_LOGGER_NAME = _mod.LOG.name


def _resp(status_code: int, body: dict | None = None) -> httpx.Response:
    content = json.dumps(body or {}).encode()
    return httpx.Response(status_code, content=content,
                          headers={"content-type": "application/json"})


class TestParseStatus:
    def test_201_is_requested(self):
        assert _parse_status(_resp(201)) == "requested"

    def test_200_is_requested(self):
        assert _parse_status(_resp(200)) == "requested"

    def test_201_provisioned_body_is_activated(self):
        assert _parse_status(_resp(201, {"status": "Provisioned"})) == "activated"

    def test_201_granted_body_is_activated(self):
        assert _parse_status(_resp(201, {"status": "Granted"})) == "activated"

    def test_201_pending_approval_body_is_pending_approval(self):
        # The reported defect: a role awaiting an approver was flattened to "requested".
        assert _parse_status(_resp(201, {"status": "PendingApproval"})) == "pending-approval"

    def test_201_denied_body_is_denied(self):
        assert _parse_status(_resp(201, {"status": "Denied"})) == "denied"

    def test_201_empty_body_still_requested(self):
        # Backward-compatible: no body status falls back to the legacy "requested".
        assert _parse_status(_resp(201)) == "requested"

    def test_409_is_already_active(self):
        assert _parse_status(_resp(409)) == "already-active"

    def test_400_role_assignment_exists_is_already_active(self):
        body = {"error": {"code": "RoleAssignmentExists", "message": "already assigned"}}
        assert _parse_status(_resp(400, body)) == "already-active"

    def test_400_pending_is_already_requested(self):
        body = {"error": {"code": "PendingRoleAssignmentRequest", "message": "pending"}}
        assert _parse_status(_resp(400, body)) == "already-requested"

    def test_already_requested_does_not_start_with_error(self):
        body = {"error": {"code": "PendingRoleAssignmentRequest", "message": "pending"}}
        status = _parse_status(_resp(400, body))
        assert not status.startswith("error"), f"Expected non-error status, got: {status!r}"

    def test_403_is_error(self):
        body = {"error": {"code": "Forbidden", "message": "denied"}}
        status = _parse_status(_resp(403, body))
        assert status.startswith("error")

    def test_500_is_error(self):
        body = {"error": {"code": "InternalServerError", "message": "oops"}}
        status = _parse_status(_resp(500, body))
        assert status.startswith("error")

    def test_400_unknown_code_is_error(self):
        body = {"error": {"code": "SomethingUnknown", "message": "unexpected"}}
        status = _parse_status(_resp(400, body))
        assert status.startswith("error")


class TestParseCancelStatus:
    def test_200_is_cancelled(self):
        assert _parse_cancel_status(_resp(200)) == "cancelled"

    def test_201_is_cancelled(self):
        assert _parse_cancel_status(_resp(201)) == "cancelled"

    def test_204_is_cancelled(self):
        assert _parse_cancel_status(_resp(204)) == "cancelled"

    def test_400_not_found_is_already_inactive(self):
        body = {"error": {"code": "RoleAssignmentNotFound", "message": "not found"}}
        assert _parse_cancel_status(_resp(400, body)) == "already-inactive"


class TestExtractApiErrorCode:
    def test_returns_code_for_403_permission_scope_not_granted(self):
        body = {"error": {"code": "PermissionScopeNotGranted", "message": "missing scope"}}
        assert _extract_api_error_code(_resp(403, body)) == "PermissionScopeNotGranted"

    def test_returns_none_for_200_success(self):
        assert _extract_api_error_code(_resp(200)) is None

    def test_returns_none_when_code_field_empty(self):
        body = {"error": {"code": "", "message": "something"}}
        assert _extract_api_error_code(_resp(500, body)) is None

    def test_returns_none_on_non_json_response(self):
        resp = httpx.Response(500, content=b"not json", headers={"content-type": "text/plain"})
        assert _extract_api_error_code(resp) is None

    def test_extract_promotes_inner_error_code(self):
        inner = {"errorCode": "PermissionScopeNotGranted", "message": "Required scope not granted"}
        body = {"error": {"code": "Authorization_RequestDenied", "message": json.dumps(inner)}}
        assert _extract_api_error_code(_resp(403, body)) == "PermissionScopeNotGranted"

    def test_extract_uses_outer_code_when_no_inner(self):
        body = {"error": {"code": "Authorization_RequestDenied", "message": "plain text, no JSON"}}
        assert _extract_api_error_code(_resp(403, body)) == "Authorization_RequestDenied"

    def test_extract_returns_none_when_error_not_dict(self):
        body = {"error": "Unauthorized"}
        assert _extract_api_error_code(_resp(401, body)) is None


class TestErrorResult:
    def test_error_result_schema_has_error_code_none(self):
        result = _error_result(None, "TestRole", "error: something")
        assert result["error_code"] is None

    def test_error_result_schema_all_required_keys(self):
        result = _error_result(None, "TestRole", "error: exc", scope="/subscriptions/abc")
        assert {"tenant", "role", "scope", "status", "error_code"} <= result.keys()


class TestIsExpectedNonSuccess:
    """The predicate that decides whether a non-2xx response is a benign PIM
    idempotency signal (already-active / already-requested) rather than a failure."""

    def test_409_is_expected(self):
        assert _is_expected_non_success(_resp(409)) is True

    def test_400_pending_is_expected(self):
        body = {"error": {"code": "PendingRoleAssignmentRequest", "message": "pending"}}
        assert _is_expected_non_success(_resp(400, body)) is True

    def test_400_role_assignment_exists_is_expected(self):
        body = {"error": {"code": "RoleAssignmentExists", "message": "already assigned"}}
        assert _is_expected_non_success(_resp(400, body)) is True

    def test_400_unknown_code_is_not_expected(self):
        body = {"error": {"code": "SomethingUnknown", "message": "unexpected"}}
        assert _is_expected_non_success(_resp(400, body)) is False

    def test_403_is_not_expected(self):
        body = {"error": {"code": "Forbidden", "message": "denied"}}
        assert _is_expected_non_success(_resp(403, body)) is False

    def test_500_is_not_expected(self):
        body = {"error": {"code": "InternalServerError", "message": "oops"}}
        assert _is_expected_non_success(_resp(500, body)) is False


class TestLogResponseHeaders:
    """The observability layer must align with the business layer: a 400/409 that
    _parse_status treats as success must NOT be logged at WARNING, or routine
    re-runs flood the log with false alarms (the reported defect)."""

    def _warnings(self, caplog):
        return [r for r in caplog.records if r.levelno >= logging.WARNING]

    def test_benign_400_pending_does_not_warn(self, caplog):
        body = {"error": {"code": "PendingRoleAssignmentRequest", "message": "pending"}}
        with caplog.at_level(logging.DEBUG, logger=_LOGGER_NAME):
            _log_response_headers(_resp(400, body), context="https://management.azure.com/x")
        assert self._warnings(caplog) == [], "benign 400 must not WARN"

    def test_benign_400_role_assignment_exists_does_not_warn(self, caplog):
        body = {"error": {"code": "RoleAssignmentExists", "message": "already assigned"}}
        with caplog.at_level(logging.DEBUG, logger=_LOGGER_NAME):
            _log_response_headers(_resp(400, body), context="https://management.azure.com/x")
        assert self._warnings(caplog) == [], "benign 400 must not WARN"

    def test_409_does_not_warn(self, caplog):
        with caplog.at_level(logging.DEBUG, logger=_LOGGER_NAME):
            _log_response_headers(_resp(409), context="https://management.azure.com/x")
        assert self._warnings(caplog) == [], "409 already-active must not WARN"

    def test_genuine_400_warns_with_error_code(self, caplog):
        body = {"error": {"code": "SomethingUnknown", "message": "bad request"}}
        with caplog.at_level(logging.DEBUG, logger=_LOGGER_NAME):
            _log_response_headers(_resp(400, body), context="https://management.azure.com/x")
        warns = self._warnings(caplog)
        assert len(warns) == 1, "a genuine 400 must still WARN"
        assert "SomethingUnknown" in warns[0].getMessage(), "the error code must be in the log line"

    def test_403_warns(self, caplog):
        body = {"error": {"code": "Forbidden", "message": "denied"}}
        with caplog.at_level(logging.DEBUG, logger=_LOGGER_NAME):
            _log_response_headers(_resp(403, body), context="https://management.azure.com/x")
        assert len(self._warnings(caplog)) == 1, "403 must WARN"

    def test_success_does_not_warn(self, caplog):
        with caplog.at_level(logging.DEBUG, logger=_LOGGER_NAME):
            _log_response_headers(_resp(200), context="https://management.azure.com/x")
        assert self._warnings(caplog) == [], "2xx must not WARN"
