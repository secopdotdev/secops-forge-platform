"""Service-principal / workload-identity risk detection for ITDR (HUNT-06, SPN part only —
ADCS ESC1-ESC8 detection is explicitly out of scope per REQUIREMENTS.md's Out-of-Scope
table and this repo's worktree-agent task boundary; nothing here touches certificate
escalation).

Pure scoring functions — no network I/O, hermetically testable. Callers (e.g. a Graph-API
fetch script) pass already-retrieved Microsoft Graph objects (servicePrincipal,
appRoleAssignment, passwordCredential, federatedIdentityCredential — the same shapes
`GET /servicePrincipals`, `GET /servicePrincipals/{id}/appRoleAssignments`, and
`GET /applications/{id}/federatedIdentityCredentials` return) and get back a list of
findings with a severity and a WHY justification.

Risk patterns implemented (each documented inline with WHY it is risky — grounded in
well-known, widely-documented Entra ID / Graph privilege-escalation and workload-identity
hygiene guidance, not invented from scratch):

1. Overly-broad Graph application (app role) permission — a small, well-documented set of
   Graph app roles are directory-wide privilege-escalation primitives: a compromised SP
   holding one of them can grant itself (or any other principal) further privileges
   without any additional foothold.
2. Client secret (password credential) with no expiry or a far-future expiry — an
   indefinite-lifetime secret means a leaked credential grants indefinite access with no
   forced rotation window; this is a standard Secure-Score-style credential-hygiene check.
3. Workload identity federated credential trusting an unexpected issuer, or whose subject
   claim is scoped too broadly (e.g. a GitHub Actions federated credential not pinned to a
   specific repo/branch/environment) — Microsoft's own Workload ID Federation guidance
   documents that a loosely-scoped subject lets tokens minted in unintended contexts
   impersonate the SP; an issuer outside the expected trust boundary is a direct
   externally-controlled-credential-source finding.

CONFIRMATION NOTE: this pattern list was authored from general, widely-documented Entra ID
/ Microsoft Graph security guidance available to the author at implementation time, NOT
verified against a live microsoft-docs/context7 lookup in this pass (no doc-lookup tooling
was available in this execution context). Treat the specific Graph app-role names below as
a reviewed-but-not-freshly-grounded starting set; re-verify against current Microsoft
Entra ID / Graph permissions reference before treating this as an authoritative detection
rule set for a live tenant.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

# ── Pattern 1: overly-broad Graph application permissions ──────────────────────────────
# Each of these Graph app roles (application permission, NOT delegated) lets the holder
# escalate its own or another principal's privilege without a further foothold:
#   RoleManagement.ReadWrite.Directory  -- assign/modify Entra ID directory roles directly
#   AppRoleAssignment.ReadWrite.All     -- grant app role assignments to ANY principal for
#                                          ANY resource, including itself -- a direct
#                                          self-privilege-escalation primitive
#   Application.ReadWrite.All           -- modify ANY app registration's credentials, incl.
#                                          adding a new secret to a MORE privileged app and
#                                          impersonating it (a well-documented AzureAD
#                                          privilege-escalation chain)
#   Directory.ReadWrite.All             -- broad directory write, incl. modifying
#                                          role-assignable group membership
_HIGH_RISK_APP_ROLES: frozenset[str] = frozenset({
    "RoleManagement.ReadWrite.Directory",
    "AppRoleAssignment.ReadWrite.All",
    "Application.ReadWrite.All",
    "Directory.ReadWrite.All",
})

# Pattern 2: a client secret with no expiry, or an expiry further out than this, is
# flagged. 2 years is a conservative ceiling — most credential-hygiene guidance recommends
# secrets rotate well inside 1 year; this catches the "set once, never touched" pattern
# without generating noise on every legitimately 1-year secret.
_MAX_REASONABLE_SECRET_LIFETIME = timedelta(days=730)

# Federated-credential issuers considered trusted by default. A caller should pass its own
# tenant-specific allow-list (e.g. the org's actual GitHub org OIDC issuer, its own tenant
# issuer for cross-tenant federation) — this default set only covers the two most common,
# well-documented issuer URL SHAPES (not tenant-specific values), so an unconfigured
# caller still gets a meaningful baseline rather than zero detection.
DEFAULT_TRUSTED_ISSUER_PREFIXES: frozenset[str] = frozenset({
    "https://token.actions.githubusercontent.com",
    "https://login.microsoftonline.com/",
})


@dataclass(frozen=True)
class RiskFinding:
    """One risk finding for one service principal."""

    pattern: str        # "broad-app-role" | "secret-no-expiry" | "federated-untrusted-issuer" | "federated-broad-subject"
    severity: str        # "high" | "medium" | "low"
    detail: str          # human-readable, includes the offending value
    why: str              # justification (mirrors the module-docstring rationale)


@dataclass(frozen=True)
class SpnRiskResult:
    """All findings for one service principal, plus a rollup."""

    app_id: str
    display_name: str
    findings: list[RiskFinding] = field(default_factory=list)

    @property
    def risk_level(self) -> str:
        levels = {f.severity for f in self.findings}
        if "high" in levels:
            return "high"
        if "medium" in levels:
            return "medium"
        if "low" in levels:
            return "low"
        return "none"


# ── Pattern 1 ─────────────────────────────────────────────────────────────────────────

def score_app_role_assignments(
    assignments: list[dict[str, Any]],
    *,
    high_risk_roles: frozenset[str] = _HIGH_RISK_APP_ROLES,
) -> list[RiskFinding]:
    """Flag app role assignments granting a directory-wide privilege-escalation primitive.

    Args:
        assignments: Graph appRoleAssignment objects (or any dict exposing a role NAME —
            checks ``resourceDisplayName``/``appRoleId``... in practice callers resolve the
            appRoleId to its role VALUE first via the resource SP's ``appRoles`` list and
            pass that resolved name in a ``role_value`` key, since Graph's raw
            appRoleAssignment object only carries the GUID, not the human-readable
            permission string).
    """
    findings: list[RiskFinding] = []
    for a in assignments:
        role_value = str(a.get("role_value") or a.get("roleValue") or "").strip()
        if role_value in high_risk_roles:
            findings.append(RiskFinding(
                pattern="broad-app-role",
                severity="high",
                detail=f"app role assignment grants '{role_value}'",
                why=(
                    f"'{role_value}' is a directory-wide privilege-escalation primitive — "
                    "a compromised SP holding it can grant itself or another principal "
                    "further privileges without any additional foothold."
                ),
            ))
    return findings


# ── Pattern 2 ─────────────────────────────────────────────────────────────────────────

def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        s = str(value).replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def score_password_credentials(
    credentials: list[dict[str, Any]],
    *,
    now: datetime | None = None,
    max_lifetime: timedelta = _MAX_REASONABLE_SECRET_LIFETIME,
) -> list[RiskFinding]:
    """Flag client secrets with no expiry or an unreasonably far-future expiry.

    Args:
        credentials: Graph passwordCredential objects (``startDateTime``/``endDateTime``
            ISO-8601 strings, ``keyId``, ``displayName``).
        now: injected clock for hermetic testing; defaults to the real UTC now.
    """
    now = now or datetime.now(timezone.utc)
    findings: list[RiskFinding] = []
    for cred in credentials:
        key_id = str(cred.get("keyId", "") or cred.get("displayName", "") or "unknown")
        end = _parse_dt(cred.get("endDateTime"))
        start = _parse_dt(cred.get("startDateTime"))

        if end is None:
            findings.append(RiskFinding(
                pattern="secret-no-expiry",
                severity="high",
                detail=f"credential '{key_id}' has no endDateTime (no expiry)",
                why=(
                    "A non-expiring client secret means a leaked credential grants "
                    "indefinite access with no forced rotation window — standard "
                    "credential-hygiene guidance requires every secret to have a bounded "
                    "lifetime."
                ),
            ))
            continue

        lifetime = end - (start or now)
        if lifetime > max_lifetime:
            findings.append(RiskFinding(
                pattern="secret-no-expiry",
                severity="medium",
                detail=(
                    f"credential '{key_id}' expires {end.date().isoformat()} "
                    f"({lifetime.days}d lifetime, exceeds {max_lifetime.days}d guidance)"
                ),
                why=(
                    "An unreasonably far-future expiry is functionally equivalent to "
                    "'never rotates' for practical operational purposes — same leaked-"
                    "credential exposure window as a no-expiry secret."
                ),
            ))
    return findings


# ── Pattern 3 ─────────────────────────────────────────────────────────────────────────

def score_federated_credentials(
    credentials: list[dict[str, Any]],
    *,
    trusted_issuer_prefixes: frozenset[str] = DEFAULT_TRUSTED_ISSUER_PREFIXES,
) -> list[RiskFinding]:
    """Flag workload-identity federated credentials with an untrusted issuer or an
    overly-broad subject claim.

    Args:
        credentials: Graph federatedIdentityCredential objects (``issuer``, ``subject``,
            ``name``).
        trusted_issuer_prefixes: allow-listed issuer URL prefixes. Pass a tenant-specific
            set (the org's actual GitHub org issuer, expected cross-tenant issuers) —
            DEFAULT_TRUSTED_ISSUER_PREFIXES only covers well-known issuer URL SHAPES.
    """
    findings: list[RiskFinding] = []
    for cred in credentials:
        issuer = str(cred.get("issuer", "") or "").strip()
        subject = str(cred.get("subject", "") or "").strip()
        name = str(cred.get("name", "") or "unknown")

        if not issuer or not any(issuer.startswith(p) for p in trusted_issuer_prefixes):
            findings.append(RiskFinding(
                pattern="federated-untrusted-issuer",
                severity="high",
                detail=f"federated credential '{name}' trusts issuer '{issuer or '(empty)'}'",
                why=(
                    "A federated credential's issuer is who is allowed to mint a token "
                    "trusted by this SP — an issuer outside the expected trust boundary "
                    "is a direct externally-controlled-credential-source finding "
                    "(Workload Identity Federation guidance: only trust issuers you "
                    "actually control or explicitly federate with)."
                ),
            ))
            continue  # untrusted issuer already flagged; subject-scope check adds noise

        # GitHub Actions subject-scope check: a subject like "repo:org/*" (wildcard repo)
        # or missing the ref:/environment: qualifier lets tokens from ANY branch/PR in the
        # org impersonate this SP, not just the intended pipeline.
        if issuer.startswith("https://token.actions.githubusercontent.com"):
            # Structural check on the subject's qualifier segment, not a colon count
            # (adversarial-review fix: the prior "subject.count(':') < 2" heuristic
            # missed the real, documented "repo:org/repo:pull_request" shape -- that
            # subject has exactly 2 colons, same as a scoped one, so the count-based
            # check silently let it through un-flagged even though it lets a token
            # minted from ANY pull request against the repo impersonate this SP).
            # GitHub's subject format is repo:<org>/<repo>:<qualifier>[:<value>] --
            # scoped iff the qualifier segment itself is "ref" or "environment".
            segments = subject.split(":")
            qualifier = segments[2] if len(segments) >= 3 else ""
            is_scoped = qualifier.startswith("ref") or qualifier.startswith("environment")
            if "*" in subject or not is_scoped:
                findings.append(RiskFinding(
                    pattern="federated-broad-subject",
                    severity="medium",
                    detail=f"federated credential '{name}' subject '{subject}' is not scoped to a specific branch/environment",
                    why=(
                        "An unscoped GitHub Actions subject lets tokens minted from ANY "
                        "branch/PR/workflow in the referenced repo impersonate this SP — "
                        "Microsoft's Workload ID Federation guidance recommends pinning "
                        "the subject to a specific ref or deployment environment."
                    ),
                ))
    return findings


# ── Combined ─────────────────────────────────────────────────────────────────────────

def score_service_principal(
    sp: dict[str, Any],
    *,
    app_role_assignments: list[dict[str, Any]] | None = None,
    password_credentials: list[dict[str, Any]] | None = None,
    federated_credentials: list[dict[str, Any]] | None = None,
    trusted_issuer_prefixes: frozenset[str] = DEFAULT_TRUSTED_ISSUER_PREFIXES,
    now: datetime | None = None,
) -> SpnRiskResult:
    """Run all three risk patterns against one service principal and its related objects."""
    findings: list[RiskFinding] = []
    findings.extend(score_app_role_assignments(app_role_assignments or []))
    findings.extend(score_password_credentials(password_credentials or [], now=now))
    findings.extend(score_federated_credentials(
        federated_credentials or [], trusted_issuer_prefixes=trusted_issuer_prefixes,
    ))
    return SpnRiskResult(
        app_id=str(sp.get("appId", "") or ""),
        display_name=str(sp.get("displayName", "") or ""),
        findings=findings,
    )
