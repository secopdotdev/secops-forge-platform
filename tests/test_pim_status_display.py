"""Unit tests for _display_status (azure-pim-requestor.py).

Verifies the display-layer normalizer maps every internal status string
to exactly one of three live-outcome states (or the preview / deactivation
pass-throughs) without touching internal control flow.

Internal status vocabulary (from _parse_status / activation paths):
  requested, already-active, already-requested, activated (legacy/dead),
  dry-run, cancelled, already-inactive, error <code>: <message>

Display contract (live outcomes):
  active   → GREEN  (internal: activated, already-active)
  requested → YELLOW (internal: requested, already-requested)
  error XXX: <Message> → RED (internal: any status starting with "error")

Preview / deactivation pass-throughs (not part of the 3-state contract):
  dry-run   → ("dry-run", "cyan")   — must NOT be "active"/"requested"/"error"
  cancelled / already-inactive → ("cancelled"/"already-inactive", "green")
"""
from __future__ import annotations

import importlib.util
import pathlib
import sys as _sys

import pytest

_SCRIPT = pathlib.Path(__file__).parent.parent / "utilities" / "azure-pim-requestor.py"
_spec = importlib.util.spec_from_file_location("azure_pim_requestor", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
_sys.modules.setdefault("azure_pim_requestor", _mod)
_spec.loader.exec_module(_mod)

_display_status = _mod._display_status


# ---------------------------------------------------------------------------
# GREEN — active
# ---------------------------------------------------------------------------

class TestActiveState:
    """Internal statuses that mean the role is usable now → green "active"."""

    def test_activated_maps_to_active_green(self):
        text, color = _display_status("activated")
        assert text == "active"
        assert color == "green"

    def test_already_active_maps_to_active_green(self):
        text, color = _display_status("already-active")
        assert text == "active"
        assert color == "green"

    def test_activated_case_insensitive(self):
        text, color = _display_status("ACTIVATED")
        assert text == "active"
        assert color == "green"

    def test_already_active_case_insensitive(self):
        text, color = _display_status("Already-Active")
        assert text == "active"
        assert color == "green"


# ---------------------------------------------------------------------------
# YELLOW — requested (pending, not yet usable)
# ---------------------------------------------------------------------------

class TestRequestedState:
    """Internal statuses that mean the request was submitted but not yet active."""

    def test_requested_maps_to_requested_yellow(self):
        text, color = _display_status("requested")
        assert text == "requested"
        assert color == "yellow"

    def test_already_requested_maps_to_requested_yellow(self):
        text, color = _display_status("already-requested")
        assert text == "requested"
        assert color == "yellow"

    def test_requested_case_insensitive(self):
        text, color = _display_status("REQUESTED")
        assert text == "requested"
        assert color == "yellow"

    def test_already_requested_case_insensitive(self):
        text, color = _display_status("Already-Requested")
        assert text == "requested"
        assert color == "yellow"


# ---------------------------------------------------------------------------
# RED — error
# ---------------------------------------------------------------------------

class TestErrorState:
    """Any internal status starting with 'error' → red, text unchanged."""

    def test_error_with_numeric_code_maps_to_red(self):
        text, color = _display_status("error 403: Forbidden message")
        assert text.startswith("error 403:")
        assert color == "red"

    def test_error_with_api_code_maps_to_red(self):
        # _format_api_error produces: "error 403: Forbidden - missing scope"
        text, color = _display_status("error 403: Forbidden - missing scope")
        assert text.startswith("error 403:")
        assert color == "red"

    def test_error_500_maps_to_red(self):
        text, color = _display_status("error 500: InternalServerError")
        assert text.startswith("error 500:")
        assert color == "red"

    def test_error_with_colon_format_maps_to_red(self):
        # _format_plain_error produces: "error 400: <message>"
        text, color = _display_status("error 400: bad request")
        assert text.startswith("error 400:")
        assert color == "red"

    def test_error_passthrough_preserves_full_text(self):
        """The full error string must be preserved — no truncation or reparsing."""
        original = "error 403: PermissionScopeNotGranted - missing permission scope x"
        text, color = _display_status(original)
        assert text == original
        assert color == "red"

    def test_error_bare_prefix_maps_to_red(self):
        # Legacy exception-path strings: "error: Authentication failed: ..."
        text, color = _display_status("error: Authentication failed: timeout")
        assert color == "red"
        assert text.startswith("error")

    def test_error_case_insensitive(self):
        text, color = _display_status("ERROR 403: Forbidden")
        assert color == "red"


# ---------------------------------------------------------------------------
# PREVIEW — dry-run (must NOT be one of the 3 live-outcome states)
# ---------------------------------------------------------------------------

class TestDryRunState:
    """dry-run is a preview mode — NOT a live outcome; must not render as active/requested/error."""

    def test_dry_run_is_not_active(self):
        text, _ = _display_status("dry-run")
        assert text != "active"

    def test_dry_run_is_not_requested(self):
        text, _ = _display_status("dry-run")
        assert text != "requested"

    def test_dry_run_does_not_start_with_error(self):
        text, _ = _display_status("dry-run")
        assert not text.startswith("error")

    def test_dry_run_color_is_cyan(self):
        _, color = _display_status("dry-run")
        assert color == "cyan"

    def test_dry_run_text_preserved(self):
        text, _ = _display_status("dry-run")
        assert "dry-run" in text or text == "dry-run"


# ---------------------------------------------------------------------------
# DEACTIVATION pass-throughs (not part of the 3-state contract)
# ---------------------------------------------------------------------------

class TestDeactivationStates:
    """cancelled / already-inactive are deactivation outcomes — kept as green pass-throughs."""

    def test_cancelled_maps_to_green(self):
        _, color = _display_status("cancelled")
        assert color == "green"

    def test_already_inactive_maps_to_green(self):
        _, color = _display_status("already-inactive")
        assert color == "green"

    def test_cancelled_text_preserved(self):
        text, _ = _display_status("cancelled")
        assert text == "cancelled"

    def test_already_inactive_text_preserved(self):
        text, _ = _display_status("already-inactive")
        assert text == "already-inactive"
