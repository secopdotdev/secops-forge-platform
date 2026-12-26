"""Unit tests for _warn_missing_graph_scopes (azure-pim-requestor.py).

Verifies the JWT-decode diagnostic that fires at sign-in time when none of the
accepted PIM activation scopes are present in the Graph token's scp claim.
"""
from __future__ import annotations

import base64
import importlib.util
import json
import pathlib
import sys as _sys

import pytest

# Load the hyphenated script via importlib (same pattern as test_pim_finalize.py).
_SCRIPT = pathlib.Path(__file__).parent.parent / "utilities" / "azure-pim-requestor.py"
_spec = importlib.util.spec_from_file_location("azure_pim_requestor", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
_sys.modules.setdefault("azure_pim_requestor", _mod)
_spec.loader.exec_module(_mod)

_warn_missing_graph_scopes = _mod._warn_missing_graph_scopes
_GRAPH_ACTIVATION_SCOPES = _mod._GRAPH_ACTIVATION_SCOPES


def _make_token(scopes: list) -> str:
    """Build a minimal fake JWT with the given scp claim."""
    payload = {"scp": " ".join(scopes)}
    payload_b64 = base64.urlsafe_b64encode(
        json.dumps(payload).encode()
    ).rstrip(b"=").decode()
    return f"header.{payload_b64}.sig"


def test_no_warning_when_least_privileged_scope_present(caplog):
    """No warning when RoleAssignmentSchedule.ReadWrite.Directory is in the token."""
    token = _make_token(["RoleAssignmentSchedule.ReadWrite.Directory", "User.Read"])
    with caplog.at_level("WARNING"):
        _warn_missing_graph_scopes(token, "fake-client-id")
    assert not any("activation" in r.message.lower() for r in caplog.records)


def test_no_warning_for_role_management_alternate(caplog):
    """RoleManagement.ReadWrite.Directory is a valid alternate — no warning."""
    token = _make_token(["RoleManagement.ReadWrite.Directory"])
    with caplog.at_level("WARNING"):
        _warn_missing_graph_scopes(token, "fake-client-id")
    assert not any("activation" in r.message.lower() for r in caplog.records)


def test_no_warning_for_every_accepted_scope(caplog):
    """Each scope in _GRAPH_ACTIVATION_SCOPES individually suppresses the warning."""
    for scope in _GRAPH_ACTIVATION_SCOPES:
        caplog.clear()
        token = _make_token([scope])
        with caplog.at_level("WARNING"):
            _warn_missing_graph_scopes(token, "fake-client-id")
        assert not any("activation" in r.message.lower() for r in caplog.records), (
            f"Unexpected warning when {scope!r} was present"
        )


def test_warning_when_no_activation_scope_present(caplog):
    """Warning is emitted when none of the four accepted scopes appear."""
    token = _make_token(["User.Read", "openid", "profile"])
    with caplog.at_level("WARNING"):
        _warn_missing_graph_scopes(token, "fake-client-id")
    assert any("activation" in r.message.lower() for r in caplog.records)


def test_warning_lists_all_accepted_scopes(caplog):
    """Warning message enumerates all accepted alternatives so the operator knows their options."""
    token = _make_token(["User.Read"])
    with caplog.at_level("WARNING"):
        _warn_missing_graph_scopes(token, "fake-client-id")
    full_text = " ".join(r.message for r in caplog.records)
    for scope in _GRAPH_ACTIVATION_SCOPES:
        assert scope in full_text, f"Expected {scope!r} in warning text"


def test_warning_includes_client_id(caplog):
    """Warning message includes the client ID so the operator knows which app to fix."""
    token = _make_token([])
    client_id = "11111111-2222-3333-4444-555555555555"
    with caplog.at_level("WARNING"):
        _warn_missing_graph_scopes(token, client_id)
    full_text = " ".join(r.message for r in caplog.records)
    assert client_id in full_text


def test_empty_scp_triggers_warning(caplog):
    """Empty scp claim (no scopes at all) must trigger the warning."""
    token = _make_token([])
    with caplog.at_level("WARNING"):
        _warn_missing_graph_scopes(token, "fake-client-id")
    assert any(r for r in caplog.records)


def test_malformed_token_never_raises():
    """Malformed or truncated JWTs must never raise — the function is purely diagnostic."""
    _warn_missing_graph_scopes("not.a.valid.jwt", "fake-client-id")
    _warn_missing_graph_scopes("", "fake-client-id")
    _warn_missing_graph_scopes("header_only", "fake-client-id")
    _warn_missing_graph_scopes("a.!invalid_base64!.c", "fake-client-id")
