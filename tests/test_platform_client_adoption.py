"""Regression guard: 15 reconciled scripts must import from shared.platform.

PR #242's reconcile merge reverted 15 scripts from main's shared.platform clients
back to hand-rolled HTTP/auth. This guard ensures each script has been restored
to import from shared.platform (GraphClient, DefenderClient, FalconClient, etc.)
via either direct import or from-import, detected via AST.
"""
import ast
from pathlib import Path

import pytest


def _has_platform_import(source: str) -> bool:
    """Check if source contains an import from shared.platform (direct or from-import).

    Returns True if the source contains:
      - import shared.platform (and variants)
      - from shared.platform import ...
      - from shared.platform.<module> import ...

    Uses AST to avoid substring false positives.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False

    for node in ast.walk(tree):
        # Direct import: import shared.platform[.submodule]
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("shared.platform"):
                    return True

        # From-import: from shared.platform[.submodule] import ...
        if isinstance(node, ast.ImportFrom):
            if node.module and node.module.startswith("shared.platform"):
                return True

    return False


def test_adoption_helper_rejects_bad_sample():
    """Prove the helper returns False on code that only imports httpx or shared.http."""
    bad_sample = """
from shared.http import make_client
import httpx

async def main():
    async with make_client() as client:
        pass
"""
    assert not _has_platform_import(bad_sample)


def test_adoption_helper_accepts_good_sample():
    """Prove the helper returns True on code importing from shared.platform."""
    good_sample = """
from shared.platform.defender import DefenderClient

async def main():
    async with DefenderClient.from_env(cfg) as defender:
        pass
"""
    assert _has_platform_import(good_sample)


@pytest.mark.parametrize("script_path", [
    "incident-response/bulk-alert-triage.py",
    "incident-response/close-incidents.py",
    "incident-response/defender-machine-action.py",
    "incident-response/defender-unisolate-devices.py",
    "incident-response/disable-entra-user.py",
    "incident-response/falcon-rtr-run.py",
    "investigations/defender-identity-alerts.py",
    "investigations/identity-risk-correlate.py",
    "investigations/mdo-email-hunt.py",
    "investigations/risky-user-check.py",
    "investigations/shift-handoff-brief.py",
    "kpi-reporting/defender-mdvm-export.py",
    "kpi-reporting/defender-poll-to-csv.py",
    "kpi-reporting/mdca-alerts-export.py",
    "utilities/sentinel-analytics-export.py",
])
def test_scripts_adopt_platform_clients(script_path):
    """Each of 15 reconciled scripts must import from shared.platform."""
    repo_root = Path(__file__).resolve().parents[1]
    script_file = repo_root / script_path
    assert script_file.exists(), f"Script not found: {script_file}"
    source = script_file.read_text()
    assert _has_platform_import(source), f"{script_path} must import from shared.platform"
