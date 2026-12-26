"""shared.diagnostics — structured error guidance for Microsoft PIM API errors.

Provides a registry of known Microsoft identity / ARM error patterns
(``DIAG_RULES``) and the ``print_diagnostics`` function that matches result
rows against those rules and prints actionable run-now / fix-later guidance
after the results table.

Extracted from ``utilities/azure-pim-requestor.py`` so any consumer of the
PIM activation flow can surface the same structured guidance without importing
the full script.

Public API
----------
ErrorGuidance          Frozen dataclass: title, run_now, fix_later
DIAG_RULES             List[Tuple[re.Pattern, ErrorGuidance]] — ordered match table
print_diagnostics(all_results, colors)  Print grouped guidance to stdout
"""
from __future__ import annotations

import dataclasses
import os
import re
import sys
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# ANSI helpers (self-contained — no import from azure-pim-requestor.py)
# ---------------------------------------------------------------------------

_ANSI: Dict[str, str] = {
    "reset":  "\033[0m",
    "bold":   "\033[1m",
    "dim":    "\033[2m",
    "green":  "\033[32m",
    "red":    "\033[31m",
    "yellow": "\033[33m",
    "cyan":   "\033[36m",
}


def _color(text: str, name: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{_ANSI[name]}{text}{_ANSI['reset']}"


def _can_render_unicode_box() -> bool:
    """True if stdout's encoding can handle Unicode box-drawing characters."""
    enc = (getattr(sys.stdout, "encoding", "") or "").lower()
    if "utf" in enc:
        return True
    try:
        "┌".encode(enc or "ascii")
        return True
    except (UnicodeEncodeError, LookupError):
        return False


# ---------------------------------------------------------------------------
# ErrorGuidance dataclass
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class ErrorGuidance:
    """Structured actionable guidance for a matched error class.

    Attributes
    ----------
    title:      Human-readable label for the error class.
    run_now:    Tuple of strings — workarounds applicable to the current run.
    fix_later:  Tuple of strings — root-cause resolution steps for future runs.
    """
    title: str
    run_now: tuple
    fix_later: tuple


# ---------------------------------------------------------------------------
# Diagnostic rules registry
# ---------------------------------------------------------------------------
# Each entry maps a compiled regex (matched against result row ``status``
# strings) to an :class:`ErrorGuidance` instance.
#
# Rules are checked in order; only the first match per row is used.
# ``run_now``  — actionable for the CURRENT invocation (workarounds that work today)
# ``fix_later`` — root-cause resolution for future runs

DIAG_RULES: List[Tuple[re.Pattern, ErrorGuidance]] = [

    # ── AADSTS65002: first-party app blocked from Graph PIM scopes ────────────
    (
        re.compile(r"AADSTS65002", re.I),
        ErrorGuidance(
            title="AADSTS65002 — Microsoft first-party app ID cannot request Graph PIM scopes",
            run_now=(
                "Pass --no-entra to skip Entra ID roles and activate ARM resource roles only "
                "(ARM uses its own .default scope — unaffected by AADSTS65002).",
                "Pass --client-id <guid> if you have a custom app registered but AZURE_CLIENT_ID "
                "is not yet set in your environment.",
            ),
            fix_later=(
                "Register a custom public client app: Entra admin center → App registrations → "
                "New registration → Mobile and desktop application → redirect: http://localhost",
                "API permissions → Microsoft Graph → Delegated → add both:",
                "  RoleEligibilitySchedule.ReadWrite.Directory",
                "  RoleManagement.ReadWrite.Directory",
                "Click 'Grant admin consent for <tenant>'.",
                "Add to .env:  AZURE_CLIENT_ID=<new-app-client-id>  then run:  .\\run.ps1",
                "First run opens a browser for sign-in; subsequent runs use the MSAL cache at "
                "%USERPROFILE%\\.secops-forge\\token_cache.bin (silent, no prompt).",
            ),
        ),
    ),

    # ── AADSTS700016: app not found in tenant ─────────────────────────────────
    (
        re.compile(r"AADSTS700016", re.I),
        ErrorGuidance(
            title="AADSTS700016 — App registration not found in target tenant",
            run_now=(
                "Pass --no-entra to skip Entra ID roles; ARM activations are unaffected.",
                "Pass --tenant-ids <single-guid> to isolate which tenant is failing.",
                "Run with --verbose to see the full AADSTS error message and tenant context.",
            ),
            fix_later=(
                "Option A — make AZURE_CLIENT_ID app multi-tenant: in its home tenant, "
                "change 'Supported account types' to 'Any Azure AD directory' and re-grant consent.",
                "Option B — register a separate single-tenant app in the failing tenant and "
                "use --client-id <that-app-guid> for runs targeting that tenant.",
                "Hardened tenants may also require explicit admin consent before the app is visible.",
            ),
        ),
    ),

    # ── AADSTS70043: ARM token expired (CA sign-in frequency) ────────────────
    (
        re.compile(r"AADSTS70043", re.I),
        ErrorGuidance(
            title="AADSTS70043 — ARM refresh token expired (Conditional Access sign-in frequency)",
            run_now=(
                "Open a separate PowerShell window and run:  az login --tenant <tenant-id>",
                "Then re-run this script — the refreshed ARM session is picked up automatically.",
                "Or pass --device-code to force a fresh MSAL interactive sign-in inline.",
            ),
            fix_later=(
                "A Conditional Access sign-in frequency policy limits how long ARM tokens stay valid. "
                "This is intentional and cannot be bypassed without an admin policy change.",
                "For scheduled/automated runs: add  az login --tenant <id>  as the first step "
                "in your wrapper script or .\\run.ps1 invocation.",
                "For unattended automation without a browser: use a service principal with a "
                "client secret or certificate instead of a delegated user flow.",
            ),
        ),
    ),

    # ── AADSTS50076/50078/50074: MFA required ────────────────────────────────
    (
        re.compile(r"AADSTS5007[468]", re.I),
        ErrorGuidance(
            title="AADSTS5007x — Multi-factor authentication required",
            run_now=(
                "Re-run the script — the interactive browser will prompt for MFA completion.",
                "If running headless (SSH / no browser): pass --device-code and authenticate "
                "at https://microsoft.com/devicelogin with the code shown in the terminal.",
            ),
            fix_later=(
                "Ensure your MFA method (Microsoft Authenticator, FIDO2 key, phone) is "
                "registered and healthy: https://mysignins.microsoft.com",
                "If running on a schedule, work with your identity team to establish a "
                "Conditional Access exclusion or use a managed identity / service principal "
                "with certificate auth instead of a delegated user flow.",
            ),
        ),
    ),

    # ── AADSTS53003: Conditional Access blocked ───────────────────────────────
    (
        re.compile(r"AADSTS53003|ConditionalAccessBlock", re.I),
        ErrorGuidance(
            title="AADSTS53003 — Conditional Access policy blocked PIM activation",
            run_now=(
                "Re-run; the browser will redirect you to satisfy the CA policy "
                "(typically step-up MFA or compliant-device check).",
                "Pass --device-code if no browser is available; authenticate at "
                "https://microsoft.com/devicelogin.",
                "Pass --no-entra to skip Entra ID roles while the CA issue is investigated.",
            ),
            fix_later=(
                "Identify the blocking policy: Azure portal → Entra ID → Security → "
                "Conditional Access → Sign-in logs → filter by your UPN + this app client ID.",
                "Common causes:",
                "  • CA Authentication Context required on PIM — must complete step-up MFA first",
                "  • Compliant / hybrid-joined device required — sign in from a managed device",
                "  • IP/location restriction — ensure you are on a trusted network or VPN",
                "Work with your identity team; review the Conditional Access policy that applies to the role.",
            ),
        ),
    ),

    # ── AADSTS90002: tenant not found ────────────────────────────────────────
    (
        re.compile(r"AADSTS90002|TenantNotFound", re.I),
        ErrorGuidance(
            title="AADSTS90002 — Tenant not found",
            run_now=(
                "Pass --dry-run to see which tenant GUIDs the script resolved without calling APIs.",
                "Run with --verbose to log the exact GUID that caused the failure.",
                "Verify the tenant GUID: Azure portal → Entra ID → Overview → Tenant ID.",
            ),
            fix_later=(
                "Correct the value in .env (AZURE_TENANT_ID / AZURE_TENANT_IDS) then run: .\\run.ps1",
                ".\\run.ps1 refreshes both HKCU\\Environment (persistent env vars) and the "
                "DPAPI keyring — open a new shell after it completes.",
            ),
        ),
    ),

    # ── PermissionScopeNotGranted / missing PIM Graph scope ──────────────────
    (
        re.compile(r"PermissionScopeNotGranted|RoleEligibilitySchedule|Missing Graph scope", re.I),
        ErrorGuidance(
            title="403 PermissionScopeNotGranted — app lacks Graph PIM delegated scope",
            run_now=(
                "Pass --no-entra to skip Entra ID roles and still activate ARM resource roles.",
                "If you are a Global Admin: re-run without --no-entra and approve the consent "
                "prompt that appears in the browser sign-in flow.",
            ),
            fix_later=(
                "In Entra admin center → App registrations → <AZURE_CLIENT_ID app> → "
                "API permissions → Add a permission → Microsoft Graph → Delegated → add:",
                "  RoleEligibilitySchedule.ReadWrite.Directory  (required for activation)",
                "  RoleManagement.ReadWrite.Directory           (required for policy reads)",
                "Click 'Grant admin consent for <tenant name>'.",
                "After granting: re-run with --verbose; look for 'MSAL: silent cache hit' — "
                "if absent, the cached token predates the consent and you must run once with "
                "--device-code to force a fresh token that includes the new scopes.",
                "See docs/api-permissions.md for permissions.",
            ),
        ),
    ),

    # ── PendingRoleAssignmentRequest ──────────────────────────────────────────
    (
        re.compile(r"PendingRoleAssignment", re.I),
        ErrorGuidance(
            title="PendingRoleAssignmentRequest — activation request already in flight",
            run_now=(
                "This is expected — not a failure. A previous request (portal, prior script run, "
                "or parallel session) already submitted activation for this role.",
                "Check Azure portal → PIM → My roles → Active assignments to see its status.",
                "Re-running after the pending request processes will show 'already-active'.",
            ),
            fix_later=(
                "No action needed. The role will become active once Azure finishes processing "
                "the existing request (typically within 1–2 minutes).",
                "To suppress this status in future table output, the role will self-resolve to "
                "'already-active' on the next run. No config change required.",
            ),
        ),
    ),

    # ── ExpirationRule: duration exceeds policy ───────────────────────────────
    (
        re.compile(r"ExpirationRule|activation time exceeds|maximum.*duration|exceeds.*maximum", re.I),
        ErrorGuidance(
            title="ExpirationRule — requested duration exceeds the PIM policy maximum",
            run_now=(
                "Pass --dry-run to see the max_hours column — confirm the script read the correct "
                "policy maximum. If it shows 8h but your policy is lower, the policy fetch failed.",
                "Run with --verbose; look for 'Could not fetch Entra/ARM role policy' warnings "
                "that indicate why the script fell back to the 8h default.",
            ),
            fix_later=(
                "Check the PIM policy: Azure portal → PIM → Settings → <role> → "
                "Maximum activation duration.",
                "If the policy fetch is failing, verify AZURE_CLIENT_ID has "
                "RoleManagement.Read permissions (needed to read unifiedRoleManagementPolicy).",
                "Tune bootstrap_propagation_seconds in config.local.toml if the policy is "
                "read before Global Reader propagates — a higher value gives more time.",
                "See the Microsoft Graph unifiedRoleManagementPolicyExpirationRule documentation.",
            ),
        ),
    ),

    # ── SubjectNotEligible ────────────────────────────────────────────────────
    (
        re.compile(r"SubjectNotEligible|not eligible|NoEligibleAssignment", re.I),
        ErrorGuidance(
            title="SubjectNotEligible — no eligible assignment for this role at this scope",
            run_now=(
                "The role appeared in the eligibility listing but activation was rejected — "
                "eligibility may have expired between the listing and the activation call.",
                "Pass --dry-run; if the role no longer appears, its eligibility lapsed.",
                "To silence this role for future runs: add its display name or definition GUID to "
                "[pim] skip_roles in config.local.toml.",
            ),
            fix_later=(
                "Request a new eligible assignment from your Azure admin.",
                "Verify current status: Azure portal → PIM → My roles → Eligible assignments.",
            ),
        ),
    ),

    # ── SSL / Zscaler certificate error ───────────────────────────────────────
    (
        re.compile(r"SSL|certificate verify|unable to get local issuer|CERTIFICATE_VERIFY_FAILED", re.I),
        ErrorGuidance(
            title="SSL certificate verification failed (Zscaler / corporate MITM proxy)",
            run_now=(
                "Pass --ca-bundle /path/to/ZscalerRootCA.pem (or your org's corporate CA bundle).",
                "To find the CA file on Windows: certmgr.msc → Trusted Root Certification "
                "Authorities → export the Zscaler root as Base-64 encoded X.509 (.pem).",
                "LAST RESORT / TESTING ONLY: pass --no-verify-ssl — never use in production.",
            ),
            fix_later=(
                "If a TLS-inspecting proxy is in the path, get its root CA certificate (PEM).",
                "Import it into the OS trust store so truststore.SSLContext "
                "picks it up automatically on every future run — no --ca-bundle needed.",
                "Set REQUESTS_CA_BUNDLE=/path/to/ca.pem in .env as a fallback for azure-identity.",
                "See .env.template ZSCALER_CA_BUNDLE / REQUESTS_CA_BUNDLE entries.",
            ),
        ),
    ),

    # ── Network connectivity ──────────────────────────────────────────────────
    (
        re.compile(r"ConnectError|ConnectionError|getaddrinfo|ProxyError|Cannot connect|NETWORK_BROKEN|NameResolutionError", re.I),
        ErrorGuidance(
            title="Network error — cannot reach Microsoft identity or management endpoints",
            run_now=(
                "Check basic connectivity:  Test-NetConnection login.microsoftonline.com -Port 443",
                "If behind a proxy: pass --proxy http://proxy.corp:8080",
                "Run with --verbose for the full transport error chain.",
                "Try --device-code — some proxy configurations block browser redirect flows "
                "but allow outbound HTTPS to the device-code polling endpoint.",
            ),
            fix_later=(
                "Set HTTPS_PROXY=http://proxy.corp:8080 in .env for persistent proxy config.",
                "Ensure the host can reach (port 443):",
                "  login.microsoftonline.com   (MSAL / Azure AD token endpoint)",
                "  graph.microsoft.com          (Entra PIM API)",
                "  management.azure.com         (ARM PIM API)",
                "Behind a TLS-inspecting proxy, add its root CA to the OS trust store.",
            ),
        ),
    ),

    # ── InsufficientPrivileges ────────────────────────────────────────────────
    (
        re.compile(r"InsufficientPrivileges|AuthorizationFailed", re.I),
        ErrorGuidance(
            title="InsufficientPrivileges — token lacks required permissions for this call",
            run_now=(
                "Run with --verbose to identify which API call returned 403.",
                "Pass --no-entra to skip Entra directory roles if those are the source.",
                "Pass --no-arm to skip Azure resource roles if those are the source.",
            ),
            fix_later=(
                "For Entra operations: confirm AZURE_CLIENT_ID app has Graph PIM delegated "
                "permissions and that admin consent has been granted (see PermissionScopeNotGranted guidance).",
                "For ARM operations: the signed-in user must have eligible PIM assignments — "
                "verify in Azure portal → PIM → Azure resources → Eligible assignments.",
                "Run with --dry-run to confirm the role eligibility listing succeeds before "
                "attempting activation.",
            ),
        ),
    ),

    # ── selfDeactivate / cancel errors ───────────────────────────────────────
    (
        re.compile(r"selfDeactivate|SelfDeactivate|RoleAssignmentScheduleRequest.*cancel|cancel.*roleAssignment", re.I),
        ErrorGuidance(
            title="selfDeactivate request failed",
            run_now=(
                "Run --cancel --dry-run first to confirm there are active JIT activations to cancel.",
                "Run --cancel --verbose to see the full API response body.",
                "If the role already expired, it will show 'already-inactive' automatically.",
            ),
            fix_later=(
                "If cancellation fails with 400 RoleAssignmentDoesNotExist, the activation "
                "already expired or was cancelled by another session — this is benign.",
                "For ARM roles, confirm linkedRoleEligibilityScheduleId is present in the "
                "roleAssignmentScheduleInstances response (--verbose shows the raw payload).",
                "ARM deactivation requires the same token scopes as activation. Verify "
                "AZURE_CLIENT_ID app has RoleManagement.ReadWrite.Directory (Graph) and "
                "the user has the activated role in scope (ARM .default).",
            ),
        ),
    ),

    # ── Generic authentication failure ───────────────────────────────────────
    (
        re.compile(r"Authentication failed", re.I),
        ErrorGuidance(
            title="Authentication failed — sign-in to tenant unsuccessful",
            run_now=(
                "Run with --verbose to see the full MSAL error code (look for AADSTS...).",
                "Try --device-code for a headless sign-in that avoids browser redirect issues.",
                "Try --tenant-ids <single-guid> to isolate which tenant is failing.",
                "Confirm AZURE_CLIENT_ID is set: run  echo $env:AZURE_CLIENT_ID  in PowerShell.",
            ),
            fix_later=(
                "Confirm AZURE_CLIENT_ID in .env is a CUSTOM app registration (not 04b07795... "
                "which is the Azure CLI first-party app — blocked for Graph PIM scopes).",
                "Verify the app's redirect URI includes http://localhost (required for "
                "interactive browser flow).",
                "Verify the app is registered in the target tenant or is multi-tenant.",
                "Run: .\\run.ps1  to reload secrets from .env into HKCU\\Environment and "
                "the DPAPI keyring, then open a new shell.",
                "Look up the AADSTS code in the Microsoft Entra error code reference.",
            ),
        ),
    ),
]


# ---------------------------------------------------------------------------
# print_diagnostics
# ---------------------------------------------------------------------------

def print_diagnostics(all_results: List[dict], colors: bool) -> None:
    """Print grouped run-now/fix-later guidance for every distinct error class in the results.

    Called after the results table and summary counts so the table output is
    never interrupted.  Errors that match no rule get a fallback entry directing
    the user to ``--verbose``.

    Parameters
    ----------
    all_results:
        List of result row dicts produced by the PIM activation run.  Each dict
        is expected to have at least a ``"status"`` key; rows whose status does
        not start with ``"error"`` (case-insensitive) are ignored.
    colors:
        When ``True``, ANSI colour codes are emitted.  Pass the return value of
        ``_colors_enabled()`` from the calling script, or ``False`` for plain
        output (e.g. when redirected to a file).
    """
    error_rows = [
        r for r in all_results
        if (r.get("status") or "").lower().startswith("error")
    ]
    if not error_rows:
        return

    seen_guidances: List[ErrorGuidance] = []
    unmatched_statuses: List[str] = []

    for row in error_rows:
        status = row.get("status", "")
        matched = False
        for pattern, guidance in DIAG_RULES:
            if pattern.search(status):
                if guidance not in seen_guidances:
                    seen_guidances.append(guidance)
                matched = True
                break
        if not matched:
            compact = re.sub(r"\s+", " ", status).strip()[:120]
            if compact not in unmatched_statuses:
                unmatched_statuses.append(compact)

    if not seen_guidances and not unmatched_statuses:
        return

    uni = _can_render_unicode_box()
    line_char = "─" if uni else "-"
    bullet = "•"
    arrow = "▸" if uni else ">"

    sep_wide = _color(line_char * 68, "dim", colors)
    sep_thin = _color(line_char * 68, "dim", colors)

    print(f"\n{sep_wide}")
    print(_color("  Diagnostics", "cyan", colors))
    print(sep_wide)

    for g in seen_guidances:
        print(f"\n  {_color(g.title, 'yellow', colors)}")
        print(f"\n  {_color(f'{arrow} Run now (workarounds for this invocation):', 'bold', colors)}")
        for item in g.run_now:
            print(f"      {bullet} {item}")
        print(f"\n  {_color(f'{arrow} Fix later (root-cause resolution):', 'bold', colors)}")
        for item in g.fix_later:
            print(f"      {bullet} {item}")

    if unmatched_statuses:
        print(
            f"\n  {_color('Unclassified error(s) — run with --verbose for full detail:', 'dim', colors)}"
        )
        for u in unmatched_statuses:
            print(f"      {bullet} {u}")

    print(f"\n{sep_thin}\n")
