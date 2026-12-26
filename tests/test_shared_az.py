"""shared/az.py — extracted az-CLI helpers (moved out of shared/auth.py).

Hermetic: no real `az` subprocess is invoked; subprocess.run is mocked.
"""
from __future__ import annotations

import base64
import json
from unittest.mock import MagicMock, patch

import pytest


class TestModuleShape:
    def test_shared_az_module_exists_with_all_four_functions(self):
        import shared.az as az

        assert callable(az.check_az_token)
        assert callable(az.run_az_login)
        assert callable(az.ensure_az_sessions)
        assert callable(az.check_az_graph_pim_scope)


class TestBackCompatReExport:
    def test_shared_auth_still_exposes_the_same_functions(self):
        import shared.auth as auth
        import shared.az as az

        assert auth.check_az_token is az.check_az_token
        assert auth.run_az_login is az.run_az_login
        assert auth.ensure_az_sessions is az.ensure_az_sessions
        assert auth.check_az_graph_pim_scope is az.check_az_graph_pim_scope


class TestRunAzLoginEmptyTenantGuard:
    async def test_empty_tenant_returns_false_without_calling_subprocess(self):
        """Invariant: never call az login with an empty tenant."""
        import shared.az as az

        with patch("shared.az.subprocess.run") as mock_run:
            result = az.run_az_login("")
            assert result is False
            mock_run.assert_not_called()


# ── run_az_login() — scopes parameter ─────────────────────────────────────────

def _make_jwt(scp: str) -> str:
    """Build a minimal fake JWT with the given scp claim (no signature)."""
    header = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
    payload_bytes = json.dumps({"scp": scp}).encode()
    payload = base64.urlsafe_b64encode(payload_bytes).rstrip(b"=").decode()
    return f"{header}.{payload}.fakesig"


def test_run_az_login_passes_scopes_as_repeated_flags():
    """--scope is emitted once per scope item, not space-joined into one argument."""
    from shared.az import run_az_login
    with patch("shared.az.shutil.which", return_value="/usr/bin/az"), \
         patch("shared.az.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0)
        run_az_login("tenant-guid", scopes=[
            "https://graph.microsoft.com/RoleEligibilitySchedule.ReadWrite.Directory",
            "https://graph.microsoft.com/offline_access",
        ])
        cmd = mock_run.call_args[0][0]
        # Each scope must appear after its own --scope flag
        assert "--scope" in cmd
        scope_pairs = [(cmd[i], cmd[i + 1]) for i in range(len(cmd) - 1) if cmd[i] == "--scope"]
        scope_values = [v for _, v in scope_pairs]
        assert "https://graph.microsoft.com/RoleEligibilitySchedule.ReadWrite.Directory" in scope_values
        assert "https://graph.microsoft.com/offline_access" in scope_values


def test_run_az_login_no_scopes_emits_no_scope_flag():
    """When scopes=None, no --scope argument appears in the command."""
    from shared.az import run_az_login
    with patch("shared.az.shutil.which", return_value="/usr/bin/az"), \
         patch("shared.az.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0)
        run_az_login("tenant-guid")
        cmd = mock_run.call_args[0][0]
        assert "--scope" not in cmd


# ── check_az_graph_pim_scope() ────────────────────────────────────────────────

def test_check_az_graph_pim_scope_returns_true_when_scope_present():
    """Returns True when JWT scp claim contains a matching short scope name."""
    from shared.az import check_az_graph_pim_scope
    tok = _make_jwt("User.Read RoleEligibilitySchedule.ReadWrite.Directory openid")
    az_output = json.dumps({"accessToken": tok})
    with patch("shared.az.shutil.which", return_value="/usr/bin/az"), \
         patch("shared.az.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout=az_output)
        result = check_az_graph_pim_scope(
            "tenant-guid",
            ["https://graph.microsoft.com/RoleEligibilitySchedule.ReadWrite.Directory"],
        )
    assert result is True


def test_check_az_graph_pim_scope_returns_false_when_scope_absent():
    """Returns False when scp claim has no PIM scope."""
    from shared.az import check_az_graph_pim_scope
    tok = _make_jwt("User.Read openid offline_access")
    az_output = json.dumps({"accessToken": tok})
    with patch("shared.az.shutil.which", return_value="/usr/bin/az"), \
         patch("shared.az.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout=az_output)
        result = check_az_graph_pim_scope(
            "tenant-guid",
            ["https://graph.microsoft.com/RoleEligibilitySchedule.ReadWrite.Directory"],
        )
    assert result is False


def test_check_az_graph_pim_scope_returns_false_on_az_failure():
    """Returns False when az CLI exits non-zero (session missing or expired)."""
    from shared.az import check_az_graph_pim_scope
    with patch("shared.az.shutil.which", return_value="/usr/bin/az"), \
         patch("shared.az.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=1, stdout="")
        result = check_az_graph_pim_scope(
            "tenant-guid",
            ["https://graph.microsoft.com/RoleEligibilitySchedule.Read.Directory"],
        )
    assert result is False


def test_check_az_graph_pim_scope_returns_false_when_az_not_found():
    """Returns False when az is not on PATH."""
    from shared.az import check_az_graph_pim_scope
    with patch("shared.az.shutil.which", return_value=None):
        result = check_az_graph_pim_scope("tid", ["https://graph.microsoft.com/Foo"])
    assert result is False


def test_check_az_graph_pim_scope_accepts_bare_short_names():
    """Short-name candidates (without URL prefix) also match."""
    from shared.az import check_az_graph_pim_scope
    tok = _make_jwt("RoleManagement.Read.All openid")
    az_output = json.dumps({"accessToken": tok})
    with patch("shared.az.shutil.which", return_value="/usr/bin/az"), \
         patch("shared.az.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout=az_output)
        result = check_az_graph_pim_scope("tid", ["RoleManagement.Read.All"])
    assert result is True
