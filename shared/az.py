"""az CLI session helpers — extracted from shared/auth.py (2026-09-14).

Functionally unrelated to shared.auth's MSAL token-cache management; these
four functions shell out to the `az` CLI for ARM-token/session bootstrapping
(azure-pim-requestor.py's ARM path).
"""
from __future__ import annotations

import base64
import json
import logging
import shutil
import subprocess
from typing import List, Optional

_LOG = logging.getLogger(__name__)


def check_az_token(tenant_id: str) -> bool:
    """Return True if az CLI has a valid cached token for tenant_id.

    Uses --output none so the check is silent and encoding-safe.
    A False return means the token is missing, expired, or az is not on PATH.
    """
    az = shutil.which("az") or shutil.which("az.cmd")
    if not az:
        return False
    try:
        r = subprocess.run(
            [az, "account", "get-access-token", "--tenant", tenant_id, "--output", "none"],
            capture_output=True,
            timeout=15,
        )
        return r.returncode == 0
    except Exception:
        return False


def run_az_login(
    tenant_id: str,
    *,
    device_code: bool = False,
    scopes: Optional[List[str]] = None,
) -> bool:
    """Run 'az login --tenant <tenant_id>' interactively; return True on success.

    stdio is inherited from the parent process so the browser URL or device-code
    prompt appears directly in the user's terminal.  A tenant ID is always
    required — omitting it risks satisfying the login from a cached token for a
    different tenant.

    Pass ``scopes`` to request additional OAuth2 delegated scopes at login time
    (e.g. Graph PIM permission scopes).  This is the only supported path for adding
    Graph PIM scopes to an az CLI session: 'az account get-access-token --scope
    <graph_pim_scope>' fails with AADSTS65002 (first-party to first-party
    preauthorisation required), so consent must come through the interactive
    az login code flow.
    """
    if not tenant_id:
        _LOG.warning(
            "run_az_login called with no tenant_id — skipping. "
            "Pass --tenant-id or set AZURE_TENANT_ID to scope the login."
        )
        return False
    az = shutil.which("az") or shutil.which("az.cmd")
    if not az:
        _LOG.error("Cannot find 'az' on PATH. Install the Azure CLI to use this auth flow.")
        return False
    cmd = [az, "login", "--tenant", tenant_id]
    if device_code:
        cmd.append("--use-device-code")
    for s in (scopes or []):
        cmd.extend(["--scope", s])
    _LOG.info("Running: %s", " ".join(cmd))
    try:
        r = subprocess.run(cmd, timeout=300)  # inherits stdio for interactivity
        if r.returncode != 0:
            _LOG.error("az login failed (exit %d) for tenant %s.", r.returncode, tenant_id)
            return False
        return True
    except Exception as exc:
        _LOG.error("az login error for tenant %s: %s", tenant_id, exc)
        return False


def ensure_az_sessions(
    tenant_ids: list[str],
    *,
    device_code: bool = False,
    name_map: Optional[dict[str, str]] = None,
) -> dict[str, bool]:
    """Ensure a valid az CLI session for each tenant_id; prompt login if stale.

    For each tenant in order:
      1. ``az account get-access-token --tenant ID`` — if valid, skip login.
      2. Otherwise run ``az login --tenant ID`` interactively.
      3. Re-check token after login to confirm the session was established.

    Runs serially because az login is interactive and cannot be parallelised.
    Returns ``{tenant_id: True/False}`` for each tenant.
    Gracefully handles az not being on PATH (all entries return False).
    """
    results: dict[str, bool] = {}
    for tid in tenant_ids:
        label = (name_map or {}).get(tid.lower(), tid)
        if check_az_token(tid):
            results[tid] = True
            continue
        _LOG.info(
            "az session expired or missing for %s — running: az login --tenant %s",
            label, tid,
        )
        if run_az_login(tid, device_code=device_code) and check_az_token(tid):
            results[tid] = True
        else:
            _LOG.warning(
                "az login for %s did not yield a valid session "
                "(login failed or token not propagated yet).",
                label,
            )
            results[tid] = False
    return results


def check_az_graph_pim_scope(tenant_id: str, candidate_scopes: List[str]) -> bool:
    """Return True if the az CLI Graph token for tenant_id includes any candidate scope.

    Calls 'az account get-access-token --resource https://graph.microsoft.com/' and
    decodes the JWT payload to inspect the 'scp' claim.  Returns False on any error
    (az not on PATH, session missing, malformed token, etc.).

    ``candidate_scopes`` may be full URIs
    (e.g. 'https://graph.microsoft.com/RoleEligibilitySchedule.Read.Directory')
    or bare short names ('RoleEligibilitySchedule.Read.Directory'); only the last
    path segment is compared against the 'scp' token set.

    Note: 'az account get-access-token --scope <graph_pim_scope>' fails with
    AADSTS65002 for first-party Graph resources.  Always use --resource (v1.0
    audience) here; the scp claim reflects what was consented at az login time.
    """
    az = shutil.which("az") or shutil.which("az.cmd")
    if not az:
        return False
    try:
        r = subprocess.run(
            [az, "account", "get-access-token", "--output", "json",
             "--resource", "https://graph.microsoft.com/", "--tenant", tenant_id],
            capture_output=True, text=True, timeout=15,
        )
        if r.returncode != 0:
            return False
        tok = json.loads(r.stdout)["accessToken"]
        payload_b64 = tok.split(".")[1]
        padding = (4 - len(payload_b64) % 4) % 4
        payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "=" * padding))
        scp_tokens: set = set(payload.get("scp", "").split())
        short_candidates = {s.rsplit("/", 1)[-1] for s in candidate_scopes}
        return bool(scp_tokens & short_candidates)
    except Exception as exc:
        _LOG.warning(
            "check_az_graph_pim_scope: failed to inspect Graph token for tenant %s: %s: %s",
            tenant_id, type(exc).__name__, exc,
        )
        return False
