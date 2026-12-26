"""Hermetic tests for shared.spn_risk (HUNT-06 SPN/workload-identity risk detection)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from shared.spn_risk import (
    DEFAULT_TRUSTED_ISSUER_PREFIXES,
    score_app_role_assignments,
    score_federated_credentials,
    score_password_credentials,
    score_service_principal,
)

_NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


# ── Pattern 1: overly-broad app role assignment ─────────────────────────────────────────

def test_high_risk_app_role_flagged():
    findings = score_app_role_assignments([
        {"role_value": "RoleManagement.ReadWrite.Directory"},
    ])
    assert len(findings) == 1
    assert findings[0].pattern == "broad-app-role"
    assert findings[0].severity == "high"
    assert "RoleManagement.ReadWrite.Directory" in findings[0].detail
    assert findings[0].why  # justification must be non-empty


def test_low_risk_app_role_not_flagged():
    findings = score_app_role_assignments([{"role_value": "User.Read.All"}])
    assert findings == []


def test_multiple_high_risk_roles_each_flagged():
    findings = score_app_role_assignments([
        {"role_value": "Application.ReadWrite.All"},
        {"role_value": "Directory.ReadWrite.All"},
        {"role_value": "AppRoleAssignment.ReadWrite.All"},
    ])
    assert len(findings) == 3


def test_empty_assignments_no_findings():
    assert score_app_role_assignments([]) == []


# ── Pattern 2: password credential (client secret) hygiene ─────────────────────────────

def test_secret_with_no_expiry_flagged_high():
    findings = score_password_credentials([{"keyId": "k1", "endDateTime": None}], now=_NOW)
    assert len(findings) == 1
    assert findings[0].pattern == "secret-no-expiry"
    assert findings[0].severity == "high"
    assert "no expiry" in findings[0].detail


def test_secret_with_reasonable_expiry_not_flagged():
    findings = score_password_credentials([{
        "keyId": "k1",
        "startDateTime": "2026-01-01T00:00:00Z",
        "endDateTime": "2026-06-01T00:00:00Z",  # 5 months — well within guidance
    }], now=_NOW)
    assert findings == []


def test_secret_with_far_future_expiry_flagged_medium():
    findings = score_password_credentials([{
        "keyId": "k1",
        "startDateTime": "2026-01-01T00:00:00Z",
        "endDateTime": "2036-01-01T00:00:00Z",  # 10 years
    }], now=_NOW)
    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert findings[0].pattern == "secret-no-expiry"


def test_multiple_secrets_only_risky_ones_flagged():
    findings = score_password_credentials([
        {"keyId": "good", "startDateTime": "2026-01-01T00:00:00Z", "endDateTime": "2026-06-01T00:00:00Z"},
        {"keyId": "bad", "endDateTime": None},
    ], now=_NOW)
    assert len(findings) == 1
    assert "bad" in findings[0].detail


# ── Pattern 3: workload identity federated credential ───────────────────────────────────

def test_untrusted_issuer_flagged_high():
    findings = score_federated_credentials([{
        "name": "evil-fic", "issuer": "https://attacker.example.com", "subject": "repo:x/y:ref:refs/heads/main",
    }])
    assert len(findings) == 1
    assert findings[0].pattern == "federated-untrusted-issuer"
    assert findings[0].severity == "high"


def test_trusted_github_issuer_with_scoped_subject_not_flagged():
    findings = score_federated_credentials([{
        "name": "ci-deploy",
        "issuer": "https://token.actions.githubusercontent.com",
        "subject": "repo:secopdotdev/secops-toolkit:ref:refs/heads/main",
    }])
    assert findings == []


def test_trusted_github_issuer_with_wildcard_subject_flagged_medium():
    findings = score_federated_credentials([{
        "name": "ci-deploy",
        "issuer": "https://token.actions.githubusercontent.com",
        "subject": "repo:secopdotdev/*",
    }])
    assert len(findings) == 1
    assert findings[0].pattern == "federated-broad-subject"
    assert findings[0].severity == "medium"


def test_trusted_github_issuer_with_unscoped_pull_request_subject_flagged():
    """repo:org/repo:pull_request is a real, documented GitHub OIDC subject shape
    (adversarial-review finding): it has exactly 2 colons, the SAME count as a
    properly-scoped subject like repo:org/repo:ref:... has BEFORE its qualifier --
    a prior colon-counting heuristic missed this shape entirely. A token minted from
    ANY pull request against the repo can impersonate this SP via this subject."""
    findings = score_federated_credentials([{
        "name": "ci-pr-checks",
        "issuer": "https://token.actions.githubusercontent.com",
        "subject": "repo:secopdotdev/secops-toolkit:pull_request",
    }])
    assert len(findings) == 1
    assert findings[0].pattern == "federated-broad-subject"
    assert findings[0].severity == "medium"


def test_trusted_github_issuer_with_scoped_environment_subject_not_flagged():
    findings = score_federated_credentials([{
        "name": "ci-deploy-prod",
        "issuer": "https://token.actions.githubusercontent.com",
        "subject": "repo:secopdotdev/secops-toolkit:environment:production",
    }])
    assert findings == []


def test_trusted_azure_ad_issuer_prefix_accepted():
    findings = score_federated_credentials([{
        "name": "cross-tenant",
        "issuer": "https://login.microsoftonline.com/some-tenant-id/v2.0",
        "subject": "some-subject",
    }])
    assert findings == []  # trusted issuer prefix; not a GitHub subject so no scope check


def test_empty_issuer_flagged():
    findings = score_federated_credentials([{"name": "broken", "issuer": "", "subject": "x"}])
    assert len(findings) == 1
    assert findings[0].pattern == "federated-untrusted-issuer"


def test_custom_trusted_issuer_prefixes_respected():
    """A caller-supplied allow-list narrower than the default must be honored."""
    findings = score_federated_credentials(
        [{"name": "x", "issuer": "https://token.actions.githubusercontent.com", "subject": "repo:x:ref:refs/heads/main"}],
        trusted_issuer_prefixes=frozenset({"https://login.microsoftonline.com/"}),
    )
    assert len(findings) == 1
    assert findings[0].pattern == "federated-untrusted-issuer"


def test_default_trusted_issuer_prefixes_are_frozen_and_nonempty():
    assert isinstance(DEFAULT_TRUSTED_ISSUER_PREFIXES, frozenset)
    assert DEFAULT_TRUSTED_ISSUER_PREFIXES


# ── Combined: score_service_principal ────────────────────────────────────────────────

def test_score_service_principal_combines_all_patterns():
    sp = {"appId": "app-1", "displayName": "risky-app"}
    result = score_service_principal(
        sp,
        app_role_assignments=[{"role_value": "Directory.ReadWrite.All"}],
        password_credentials=[{"keyId": "k1", "endDateTime": None}],
        federated_credentials=[{"name": "f1", "issuer": "https://attacker.example.com", "subject": "x"}],
        now=_NOW,
    )
    assert result.app_id == "app-1"
    assert result.display_name == "risky-app"
    assert len(result.findings) == 3
    assert result.risk_level == "high"


def test_score_service_principal_clean_sp_has_no_findings():
    sp = {"appId": "app-2", "displayName": "clean-app"}
    result = score_service_principal(sp, app_role_assignments=[{"role_value": "User.Read.All"}])
    assert result.findings == []
    assert result.risk_level == "none"


def test_score_service_principal_risk_level_reflects_highest_severity():
    sp = {"appId": "app-3", "displayName": "medium-app"}
    result = score_service_principal(sp, password_credentials=[{
        "keyId": "k1", "startDateTime": "2026-01-01T00:00:00Z", "endDateTime": "2036-01-01T00:00:00Z",
    }], now=_NOW)
    assert result.risk_level == "medium"
