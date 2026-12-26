"""ONE manifest of what each credential needs and what FORGE loses without it, transcribed from
the "Manifest rows" table in docs/api-permissions.md (tests/test_scope_manifest.py fails if
they differ). Never add a row without a table row.

kind: role / scp = token-checkable (roles / scp claim); rbac / vendor-scope = not checkable from token
claims (a read that returns 401/403 points at them). group: rows sharing a non-blank group are
alternatives (one suffices). credentials: the credential prefixes (e.g. DEFENDER_RO) that need the row.
impact: the FORGE capabilities (keys of CAPABILITIES) that stop working without it.

A row yields a "missing" verdict only when it is enforced (_enforced): verified, no UNVERIFIED audience or
permission, not a Defender role (research section 7: whether Defender API roles appear in the roles claim
is UNVERIFIED), and not informational. A non-blank group containing an unenforced member yields no verdict.

Fail-back relation (W2): satisfied_by / AUDIENCE_SATISFIERS say which OTHER apps' permissions MAY stand in for a
row. It is only a relation; the live result stays the arbiter. Rows whose credentials are all *_RW (writes) are
never satisfied by another app. `others` maps a credential prefix to the names it holds on the SAME audience and
tenant (None = not loaded); missing_for(..., others=None) is exactly the pre-fail-back output.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping, Optional

from shared.platform.tenancy import MAX_LINE, tenant_label

# Products a row may carry (D3). sentinel_data_lake has a probe row only, no manifest row.
PRODUCTS = frozenset({"defender", "graph", "sentinel", "arm", "sentinel_ingest", "crowdstrike",
                      "sentinel_data_lake"})

UNVERIFIED = "UNVERIFIED"
# Research section 7: whether Defender API roles appear in the roles claim of an app-only token is UNVERIFIED.
# M-1: keyed on product for every token kind (roles and scp), so a future Defender scp row is covered too.
ROLE_CLAIM_UNVERIFIED_PRODUCTS = frozenset({"defender"})
_TOKEN_KINDS = ("role", "scp")
# Which token flow can show a row: roles ride an app-only token, scp a delegated (user) one. A row whose flow was not
# evidenced is "not tested", never missing; callers pass the flows they actually observed (token_claims.token_flow).
_KIND_FLOW = {"role": "app", "scp": "user"}
_DEFAULT_FLOWS = frozenset({"app"})


@dataclass(frozen=True)
class ScopeRequirement:
    product: str
    audience: str
    permission: str
    kind: str
    group: str
    verified: bool
    source: str = ""          # vendor citation (library id / URL) or, when UNVERIFIED, the repo doc it came from
    credentials: tuple = ()   # credential prefixes that need it
    impact: tuple = ()        # capability ids (keys of CAPABILITIES)
    satisfied_by: tuple = ()  # credential prefixes that may stand in for this row; () = AUDIENCE_SATISFIERS
    optional: bool = False    # never required: its absence shows no indicator anywhere (a held one is not listed either)

    def __post_init__(self) -> None:
        if self.product not in PRODUCTS:
            raise ValueError(f"scope product {self.product!r} is not in PRODUCTS. "
                             f"Fix: use one of {', '.join(sorted(PRODUCTS))}.")

# Graph reads may fail back across these apps, in the runtime failback_chain order. Other audiences: none.
AUDIENCE_SATISFIERS: dict[str, tuple[str, ...]] = {
    "https://graph.microsoft.com": ("DEFENDER_RO", "DEFENDER_RW", "GRAPH_RO", "GRAPH_RW")}


MANIFEST = (
    ScopeRequirement("defender", "https://api.security.microsoft.com", "AdvancedQuery.Read.All", "role", "", True,
                     "/microsoftdocs/defender-docs defender-endpoint/api/run-advanced-query-api.md", ("DEFENDER_RO",), ("mdo-email-hunt", "mdca-alerts-export", "threat-hunting/run-hunt.py:110")),
    ScopeRequirement("defender", "https://api.security.microsoft.com", "AdvancedHunting.Read.All", "role", "informational-not-called", True,
                     "/microsoftdocs/defender-docs defender-xdr/api-advanced-hunting.md", ("DEFENDER_RO",), ("mdca-alerts-export", "mdo-email-hunt")),
    ScopeRequirement("defender", "https://api.security.microsoft.com", "Alert.Read.All", "role", "defender-alerts-list", False,
                     "kpi-reporting/secops-metrics.py:18 (candidate; Alert.Read.All was returned only for get-user-related-alerts and get-ip-related-alerts, not for List alerts)", ("DEFENDER_RO",), ("secops-metrics", "shift-handoff-brief", "api/tools.py:260")),
    ScopeRequirement("defender", "https://api.security.microsoft.com", "Alert.ReadWrite.All", "role", "defender-alerts-list", True,
                     "/microsoftdocs/defender-docs defender-endpoint/api/get-alerts.md", ("DEFENDER_RO",), ("secops-metrics", "shift-handoff-brief", "api/tools.py:260")),
    ScopeRequirement("defender", "https://api.security.microsoft.com", "Alert.ReadWrite.All", "role", "", False,
                     "/microsoftdocs/defender-docs (get domain-related alerts doc; the update-alert doc returned the misspelt Alerts.ReadWrite.All, so the update-alert permission is not confirmed)", ("DEFENDER_RW",), ("bulk-alert-triage",)),
    ScopeRequirement("defender", "https://api.securitycenter.microsoft.com", "Machine.Isolate", "role", "", True,
                     "/microsoftdocs/defender-docs defender-endpoint/api/isolate-machine.md", ("DEFENDER_RW",), ("defender-machine-action", "defender-unisolate-devices")),
    ScopeRequirement("defender", "https://api.securitycenter.microsoft.com", "Machine.Scan", "role", "", True,
                     "/microsoftdocs/defender-docs (Run antivirus scan API > Permissions)", ("DEFENDER_RW",), ("defender-machine-action",)),
    ScopeRequirement("defender", "https://api.securitycenter.microsoft.com", "Machine.RestrictExecution", "role", "", True,
                     "/microsoftdocs/defender-docs (Restrict app execution API > Permissions)", ("DEFENDER_RW",), ("defender-machine-action",)),
    ScopeRequirement("defender", "https://api.securitycenter.microsoft.com", "Machine.ReadWrite.All", "role", "", False,
                     "/microsoftdocs/defender-docs (List MachineActions API > Permissions); quote is for List MachineActions, the repo does a get-by-id at defender-machine-action.py:141", ("DEFENDER_RW",), ("defender-machine-action", "defender-unisolate-devices")),
    ScopeRequirement("defender", "UNVERIFIED", "Machine.LiveResponse", "role", "", True,
                     "/microsoftdocs/defender-docs defender-endpoint/api/run-live-response.md (audience UNVERIFIED: incident-response/defender-rtr-script.py has no audience reference)", ("DEFENDER_RW",), ("defender-rtr-script",)),
    ScopeRequirement("defender", "UNVERIFIED", "Library.Manage", "role", "", True,
                     "/microsoftdocs/defender-docs (Upload files to the live response library > Permissions) (audience UNVERIFIED: incident-response/defender-rtr-script.py has no audience reference)", ("DEFENDER_RW",), ("defender-rtr-script",)),
    ScopeRequirement("defender", "https://api.security.microsoft.com", "Ti.ReadWrite.All", "role", "", True,
                     "/microsoftdocs/defender-docs defender-endpoint/api/import-ti-indicators.md", ("DEFENDER_RW",), ("ioc-pusher",)),
    ScopeRequirement("defender", "https://api.securitycenter.microsoft.com", "Vulnerability.Read.All", "role", "", False,
                     "/microsoftdocs/defender-docs get-assessment-software-vulnerabilities.md (export API, not the /vulnerabilities endpoints the repo calls)", ("DEFENDER_RO",), ("defender-mdvm-export", "vuln-report")),
    ScopeRequirement("graph", "https://graph.microsoft.com", "ThreatHunting.Read.All", "role", "", True,
                     "/microsoftgraph/microsoft-graph-docs-contrib concepts/permissions-reference.md", ("DEFENDER_RO",), ("hunt-alerts-rollup", "hunt-hash", "hunt-host", "hunt-identity", "hunt-ip", "hunt-lateral-movement", "hunt-url")),
    ScopeRequirement("graph", "https://graph.microsoft.com", "SecurityAlert.Read.All", "role", "", True,
                     "/microsoftgraph/microsoft-graph-docs-contrib alertsv1-alertsv2-migration.md (Permissions list for GET /v1.0/security/alerts_v2)", ("DEFENDER_RO",), ("defender-identity-alerts", "identity-risk-correlate", "mdca-alerts-export")),
    ScopeRequirement("graph", "https://graph.microsoft.com", "SecurityIncident.Read.All", "role", "", True,
                     "/microsoftgraph/microsoft-graph-docs-contrib concepts/permissions-reference.md", ("DEFENDER_RO",), ("close-incidents",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "SecurityIncident.ReadWrite.All", "role", "", True,
                     "/microsoftgraph/microsoft-graph-docs-contrib concepts/permissions-reference.md", ("DEFENDER_RW",), ("close-incidents",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "IdentityRiskyUser.Read.All", "role", "", True,
                     "/microsoftgraph/microsoft-graph-docs-contrib concepts/permissions-reference.md", ("DEFENDER_RO",), ("risky-user-check", "identity-risk-correlate")),
    ScopeRequirement("graph", "https://graph.microsoft.com", "IdentityRiskEvent.Read.All", "role", "", True,
                     "/microsoftgraph/microsoft-graph-docs-contrib concepts/permissions-reference.md", ("DEFENDER_RO",), ("identity-risk-correlate",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "Application.Read.All", "role", "", False,
                     "/microsoftgraph/microsoft-graph-docs-contrib serviceprincipal-list-permissions.md (list table; the appRoleAssignment table also lists Application.Read.All for servicePrincipal); quote is for list servicePrincipals, the repo calls appRoleAssignments (spn-risk-check.py:81)", ("DEFENDER_RO",), ("investigations/spn-risk-check.py:81",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "Organization.Read.All", "role", "", True,
                     "/microsoftgraph/microsoft-graph-docs-contrib concepts/permissions-reference.md (also not listed in docs/SETUP-azure-admin.md)", ("DEFENDER_RO",), ("api/tools.py:287",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "User.EnableDisableAccount.All", "role", "", True,
                     "/microsoftgraph/microsoft-graph-docs-contrib user-update.md", ("GRAPH_RW",), ("disable-entra-user",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "User.Read.All", "role", "", True,
                     "/microsoftgraph/microsoft-graph-docs-contrib api-reference/v1.0/api/user-list.md", ("GRAPH_RO",), ("disable-entra-user",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "User.Read.All", "role", "", True,
                     "/microsoftgraph/microsoft-graph-docs-contrib user-update.md", ("GRAPH_RW",), ("disable-entra-user",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "Mail.Send", "role", "o365-mail-send", True,
                     "/microsoftgraph/microsoft-graph-docs-contrib concepts/permissions-reference.md", ("MAIL",), ("emailer",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "Mail.ReadWrite", "role", "o365-mail-write", True,
                     "/microsoftgraph/microsoft-graph-docs-contrib concepts/permissions-reference.md (needed only for attachments over 3 MiB per utilities/emailer.py:23)", ("MAIL",), ("emailer",), optional=True),
    ScopeRequirement("graph", "https://graph.microsoft.com", "Mail.Send", "scp", "o365-mail-send", True,
                     "https://learn.microsoft.com/en-us/graph/permissions-reference (fetched 2026-10-22)", ("MAIL",), ("emailer",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "Mail.ReadWrite", "scp", "o365-mail-write", True,
                     "https://learn.microsoft.com/en-us/graph/permissions-reference (fetched 2026-10-22); attachments over 3 MiB per utilities/emailer.py:23", ("MAIL",), ("emailer",), optional=True),
    ScopeRequirement("graph", "https://graph.microsoft.com", "Mail.Send.Shared", "scp", "", False,
                     "candidate: docs/handoff/2026-10-22-health-fallback-intent.md item 5; no FORGE call site yet", ("MAIL",), ("emailer",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "Mail.ReadWrite.Shared", "scp", "", False,
                     "candidate: docs/handoff/2026-10-22-health-fallback-intent.md item 5; no FORGE call site yet", ("MAIL",), ("emailer",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "User.Read", "scp", "", False,
                     "candidate: docs/handoff/2026-10-22-health-fallback-intent.md item 5; no FORGE call site yet", ("MAIL",), ("emailer",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "Files.ReadWrite.All", "role", "o365-files", False,
                     "candidate: docs/handoff/2026-10-22-health-fallback-intent.md item 5; no FORGE call site yet", ("MAIL",), ("emailer",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "Files.ReadWrite.All", "scp", "o365-files", False,
                     "candidate: docs/handoff/2026-10-22-health-fallback-intent.md item 5; no FORGE call site yet", ("MAIL",), ("emailer",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "Sites.Selected", "role", "o365-sites", False,
                     "candidate: docs/handoff/2026-10-22-health-fallback-intent.md item 5; no FORGE call site yet", ("MAIL",), ("emailer",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "Sites.Selected", "scp", "o365-sites", False,
                     "candidate: docs/handoff/2026-10-22-health-fallback-intent.md item 5; no FORGE call site yet", ("MAIL",), ("emailer",)),
    ScopeRequirement("graph", "https://graph.microsoft.com", "CustomDetection.ReadWrite.All", "role", "", True,
                     "/microsoftgraph/microsoft-graph-docs-contrib concepts/permissions-reference.md", ("GRAPH_RW",), ("defender-custom-detection-upload",)),
    # Log Analytics Data Reader also satisfies this row (rbac: a 401/403 points at it, the token cannot show it).
    ScopeRequirement("sentinel", "https://api.loganalytics.io", "Log Analytics Reader", "rbac", "", True,
                     "/microsoftdocs/azure-monitor-docs (Log Analytics API authentication and permissions)", ("SENTINEL_RO", "DEFENDER_RO"), ("azure-sentinel-query", "signin-analytics", "sentinel-alert-export", "secops-metrics", "risky-user-check", "hunt-alerts-rollup", "hunt-hash", "hunt-host", "hunt-identity", "hunt-ip", "hunt-lateral-movement", "hunt-url")),
    ScopeRequirement("arm", "https://management.azure.com", "Microsoft Sentinel Reader", "rbac", "arm-sentinel-read", False,
                     "unverified candidate (candidate; /microsoftdocs/azure-docs returned the role name and id only, no role actions)", ("SENTINEL_RO", "DEFENDER_RO"), ("sentinel-analytics-export", "sentinel-analytics-bridge")),
    ScopeRequirement("arm", "https://management.azure.com", "Microsoft Sentinel Contributor", "rbac", "", False,
                     "unverified candidate (candidate; role exists in /microsoftdocs/azure-docs built-in roles, linkage to alertRules PUT not returned)", ("SENTINEL_DEST_RW",), ("utilities/sentinel-analytics-import.py:77",)),
    ScopeRequirement("sentinel_ingest", "https://monitor.azure.com", "Monitoring Metrics Publisher", "rbac", "", True,
                     "/microsoftdocs/azure-monitor-docs Logs Ingestion API", ("SENTINEL_INGEST_AUTO_RW",), ("netbox-sentinel-push",)),
    ScopeRequirement("crowdstrike", "falcon", "Hosts: Read (hosts:read)", "vendor-scope", "", True,
                     "/crowdstrike/falconpy src/falconpy/_endpoint/_hosts.py", ("FALCON_RO",), ("hunt-alerts-rollup", "hunt-hash", "hunt-host", "hunt-identity", "hunt-ip", "hunt-lateral-movement", "hunt-url", "vuln-report")),
    ScopeRequirement("crowdstrike", "falcon", "Alerts: Read (alerts:read)", "vendor-scope", "", True,
                     "/crowdstrike/falconpy Alerts service class", ("FALCON_RO",), ("hunt-alerts-rollup", "hunt-hash", "hunt-host", "hunt-identity", "hunt-ip", "hunt-lateral-movement", "hunt-url", "secops-metrics")),
    ScopeRequirement("crowdstrike", "falcon", "Spotlight Vulnerabilities: Read (spotlight-vulnerabilities:read)", "vendor-scope", "", True,
                     "/crowdstrike/falconpy SpotlightVulnerabilities service class", ("FALCON_RO",), ("falcon-spotlight-export", "vuln-report")),
    ScopeRequirement("crowdstrike", "falcon", "Falcon Intelligence Actors: Read", "vendor-scope", "", True,
                     "/crowdstrike/falconpy Intel service class", ("FALCON_RO",), ("falcon-intel-enrich", "ioc-enrich")),
    ScopeRequirement("crowdstrike", "falcon", "Falcon Intelligence Indicators: Read", "vendor-scope", "", False,
                     "investigations/falcon-intel-enrich.py:21 (candidate; FalconPy returned scope tag indicators-falcon-intelligence:read only for GetIntelIndicatorEntities, the repo calls query_indicator_entities)", ("FALCON_RO",), ("falcon-intel-enrich", "ioc-enrich")),
    ScopeRequirement("crowdstrike", "falcon", "Identity Protection GraphQL (identity-protection-graphql:write per repo docstring)", "vendor-scope", "", False,
                     "investigations/falcon-identity-detections.py:12-16 (repo docstring names identity-protection-graphql:write as the sole scope for the GraphQL query); /crowdstrike/falconpy GraphQL sample says Identity Protection READ, a conflicting adjacent sample; no vendor line names the graphql scope", ("FALCON_RO",), ("falcon-identity-detections",)),
    ScopeRequirement("crowdstrike", "falcon", "Hosts: Write (hosts:write)", "vendor-scope", "", True,
                     "/crowdstrike/falconpy wiki Service-Collections/Hosts", ("FALCON_RW",), ("falcon-contain-device",)),
    ScopeRequirement("crowdstrike", "falcon", "IOC Management: Write (ioc-management:write)", "vendor-scope", "", True,
                     "/crowdstrike/falconpy IOC service class", ("FALCON_RW",), ("ioc-pusher",)),
    ScopeRequirement("crowdstrike", "falcon", "Real Time Response Admin: Write (real-time-response-admin:write)", "vendor-scope", "", True,
                     "/crowdstrike/falconpy RealTimeResponseAdmin", ("FALCON_RW",), ("falcon-rtr-run",)),
    ScopeRequirement("crowdstrike", "falcon", "Real Time Response: Read and Write", "vendor-scope", "", False,
                     "unverified candidate (candidate; FalconPy returned only a sample README table row)", ("FALCON_RW",), ("falcon-rtr-run", "falcon-rtr-script")),
)
CAPABILITIES: dict[str, tuple[str, str]] = {
    "hunt-alerts-rollup": ("Hunt", "Alerts rollup hunt"),
    "hunt-hash": ("Hunt", "File hash hunt"),
    "hunt-host": ("Hunt", "Hostname hunt"),
    "hunt-identity": ("Hunt", "User principal name hunt"),
    "hunt-ip": ("Hunt", "IP address hunt"),
    "hunt-lateral-movement": ("Hunt", "Lateral movement hunt"),
    "hunt-url": ("Hunt", "URL or domain hunt"),
    "threat-hunting/run-hunt.py:110": ("Hunt", "Defender hunt runner"),
    "bulk-alert-triage": ("IR", "Bulk Defender alert triage"),
    "close-incidents": ("IR", "Close Defender incidents"),
    "defender-machine-action": ("IR", "Defender machine action"),
    "defender-rtr-script": ("IR", "Defender live response script"),
    "defender-unisolate-devices": ("IR", "Unisolate Defender devices"),
    "disable-entra-user": ("IR", "Disable or enable Entra user"),
    "falcon-contain-device": ("IR", "Falcon contain device"),
    "falcon-rtr-run": ("IR", "CrowdStrike RTR run"),
    "falcon-rtr-script": ("IR", "CrowdStrike RTR script"),
    "netbox-sentinel-push": ("IR", "NetBox to Sentinel push"),
    "emailer": ("IR", "Email a CSV report"),
    "ioc-pusher": ("IR", "IOC push to CrowdStrike and Defender"),
    "defender-identity-alerts": ("Investigations", "Defender Identity alerts"),
    "falcon-identity-detections": ("Investigations", "Falcon Identity detections"),
    "falcon-intel-enrich": ("Investigations", "Falcon Intelligence enrichment"),
    "identity-risk-correlate": ("Investigations", "Identity risk correlation"),
    "mdo-email-hunt": ("Investigations", "MDO email hunt"),
    "risky-user-check": ("Investigations", "Risky user check"),
    "shift-handoff-brief": ("Investigations", "Shift handoff brief"),
    "vuln-report": ("Investigations", "Vulnerability report"),
    "investigations/spn-risk-check.py:81": ("Investigations", "Service principal risk check"),
    "azure-sentinel-query": ("KPI", "Ad-hoc Sentinel KQL"),
    "defender-mdvm-export": ("KPI", "Defender MDVM export"),
    "falcon-spotlight-export": ("KPI", "Falcon Spotlight export"),
    "mdca-alerts-export": ("KPI", "MDCA alerts export"),
    "netbox-ipam-export": ("KPI", "NetBox IPAM export"),
    "secops-metrics": ("KPI", "SecOps KPI metrics"),
    "sentinel-alert-export": ("KPI", "Sentinel alert export"),
    "signin-analytics": ("KPI", "Sign-in analytics"),
    "sentinel-analytics-export": ("KPI", "Sentinel analytics export"),
    "defender-custom-detection-upload": ("Utilities", "Upload Defender custom detections"),
    "ioc-enrich": ("Utilities", "IOC enrichment"),
    "kql-translate": ("Utilities", "KQL translate"),
    "sentinel-analytics-bridge": ("Utilities", "Sentinel analytics bridge"),
    "utilities/sentinel-analytics-import.py:77": ("Utilities", "Sentinel analytics import"),
    "api/tools.py:260": ("Utilities", "Defender connection check"),
    "api/tools.py:287": ("Utilities", "Graph tenant connection check"),
}


AREAS = {"hunt": "Hunt", "kpi": "KPI", "response": "IR", "investigation": "Investigations", "utility": "Utilities"}


def _rows(manifest):
    return MANIFEST if manifest is None else manifest


def _informational(r: ScopeRequirement) -> bool:
    """D4: informational rows are never enforced, add no impact and satisfy nothing."""
    return r.group.startswith("informational")


def _enforced(r: ScopeRequirement) -> bool:
    """D1: a row yields a missing verdict only when every marker is verified."""
    return (r.verified and r.kind in _TOKEN_KINDS and not _informational(r)
            and UNVERIFIED not in (r.audience, r.permission)
            and r.product not in ROLE_CLAIM_UNVERIFIED_PRODUCTS)


def _token_rows(rows, audience: str, prefix: str) -> list:
    """Token-checkable, non-informational rows this credential needs on this audience (enforced or not)."""
    return [r for r in rows if r.kind in _TOKEN_KINDS and not _informational(r) and not r.optional
            and r.audience == audience and prefix in r.credentials]


def satisfiers(r: ScopeRequirement) -> tuple[str, ...]:
    """Credential prefixes whose same-audience permissions MAY stand in for this row: satisfied_by (only when every
    key is a chain member for the audience, else ignored), else the audience chain, minus the row's own credentials.
    EMPTY for a row nobody needs, a write row (all credentials *_RW: runtime write clients are strict), and any row
    with a credential outside the audience chain (e.g. MAIL is never merged with the sign-in apps)."""
    chain = AUDIENCE_SATISFIERS.get(r.audience, ())
    if not r.credentials or all(c.endswith("_RW") for c in r.credentials) or not set(r.credentials) <= set(chain):
        return ()
    base = r.satisfied_by if r.satisfied_by and set(r.satisfied_by) <= set(chain) else chain
    return tuple(k for k in base if k not in r.credentials)


def _sibling(r: ScopeRequirement, others) -> Optional[str]:
    """First satisfier (chain order) whose loaded names hold this row's permission, else None."""
    return next((k for k in satisfiers(r) if r.permission in ((others or {}).get(k) or ())), None)


def _verdicts(rows, names, others=None, flows=_DEFAULT_FLOWS) -> tuple[list, list]:
    """(missing, untested): (name, kind) for each enforced requirement. A row is judged, and can be held, only when its
    kind's flow is in `flows`; otherwise it is untested. A non-blank group is one requirement, "A | B", granted when any
    member is held; missing only when every member's flow is evidenced; else untested (the unevidenced members). A
    group yields a verdict only when every member is enforced (D4)."""
    def seen(r):
        return _KIND_FLOW.get(r.kind) in flows

    def have(r):
        return seen(r) and (r.permission in names or _sibling(r, others) is not None)
    missing = [(r.permission, r.kind) for r in rows if _enforced(r) and not r.group and seen(r) and not have(r)]
    untested = [(r.permission, r.kind) for r in rows if _enforced(r) and not r.group and not seen(r)]
    for g in sorted({r.group for r in rows if r.group}):
        members = [r for r in rows if r.group == g]
        if not all(_enforced(m) for m in members) or any(have(m) for m in members):
            continue
        blind = [m for m in members if not seen(m)]
        pool = blind or members
        (untested if blind else missing).append((" | ".join(sorted({m.permission for m in pool})), pool[0].kind))
    return missing, sorted(set(untested))


def _blind_groups(rows, names, others, flows) -> frozenset:
    """Groups no evidenced member holds while some member's flow is not in `flows`: they cannot be judged (see _verdicts)."""
    def have(r):
        return _KIND_FLOW.get(r.kind) in flows and (r.permission in names or _sibling(r, others) is not None)
    out = set()
    for g in {r.group for r in rows if r.group}:
        members = [r for r in rows if r.group == g]
        if all(_enforced(m) for m in members) and not any(have(m) for m in members) \
                and any(_KIND_FLOW.get(m.kind) not in flows for m in members):
            out.add(g)
    return frozenset(out)


def _check_names(names) -> None:
    """M-6: names must be a set of permission names. A str would make membership a substring test."""
    if isinstance(names, str):
        raise TypeError("permission names must be a frozenset, not a str. Fix: pass the value from token_claims.snapshot().")


def _check_others(others) -> None:
    for names in (others or {}).values():
        if names is not None:
            _check_names(names)


def missing_for(prefix: str, audience: str, names: frozenset, manifest=None,
                others: Optional[Mapping[str, Optional[frozenset]]] = None,
                flows: frozenset = _DEFAULT_FLOWS) -> tuple:
    """Enforced token rows this credential needs on this audience that `names` lacks: ((permission, kind, True), ...);
    a group is reported once as "A | B" when no member is present and every member is enforced. `others` (prefix ->
    names held on the same audience and tenant, None = not loaded) lets a row's satisfiers cover it. `flows` are the
    token flows evidenced ("app", "user"); a row of an unevidenced flow is never missing (see untested_for)."""
    _check_names(names)
    _check_others(others)
    rows = _token_rows(_rows(manifest), audience, prefix)
    return tuple(sorted((name, kind, True) for name, kind in _verdicts(rows, names, others, flows)[0]))


def untested_for(prefix: str, audience: str, names: frozenset, manifest=None,
                 others: Optional[Mapping[str, Optional[frozenset]]] = None,
                 flows: frozenset = _DEFAULT_FLOWS) -> tuple:
    """Enforced rows missing_for cannot judge because their flow is not in `flows`: ((permission, kind, False), ...)."""
    _check_names(names)
    _check_others(others)
    rows = _token_rows(_rows(manifest), audience, prefix)
    return tuple((name, kind, False) for name, kind in _verdicts(rows, names, others, flows)[1])


def held_via(prefix: str, audience: str, names: frozenset, others=None, manifest=None) -> tuple[tuple[str, str], ...]:
    """((permission, key), ...) for each non-informational token row this credential needs that is held: by its
    own key first, else by the first satisfier holding it. Sorted by permission."""
    _check_names(names)
    _check_others(others)
    held: dict[str, str] = {}
    for r in _token_rows(_rows(manifest), audience, prefix):
        key = prefix if r.permission in names else _sibling(r, others)
        if key is not None:
            held.setdefault(r.permission, key)
    return tuple(sorted(held.items()))


def unconsulted_for(prefix: str, audience: str, others, manifest=None) -> tuple[str, ...]:
    """Satisfier keys of this credential's rows on this audience whose names are not loaded (value None or absent)."""
    keys = [k for r in _token_rows(_rows(manifest), audience, prefix) for k in satisfiers(r)]
    return tuple(k for k in dict.fromkeys(keys) if (others or {}).get(k) is None)


def grants_for(prefix: str, product: str, manifest=None) -> tuple:
    """Rows a 401/403 from `product` points at for this credential: the not-token-checkable ones
    (rbac / vendor-scope), verified or not: ((permission, kind, verified), ...)."""
    return tuple((r.permission, r.kind, r.verified) for r in _rows(manifest)
                 if prefix in r.credentials and r.product == product and r.kind not in _TOKEN_KINDS)


def impact_for(prefix: str, names: Optional[Iterable[str]], manifest=None) -> tuple:
    """Capability ids lost when this credential lacks `names` (None = the whole credential is unusable).
    Informational rows add no impact (D4)."""
    wanted = None if names is None else {p for n in names for p in n.split(" | ")}
    ids: list[str] = []
    for r in _rows(manifest):
        if _informational(r) or prefix not in r.credentials:
            continue
        if wanted is None or r.permission in wanted:
            ids.extend(i for i in r.impact if i not in ids)
    return tuple(ids)


def impact_summary(capability_ids: Iterable[str], limit: int = 3) -> str:
    """'IR: Isolate devices unavailable; Hunt: Defender advanced hunting unavailable; +2 more' (<= 200 chars)."""
    parts = [f"{CAPABILITIES[i][0]}: {CAPABILITIES[i][1]} unavailable"
             for i in dict.fromkeys(capability_ids) if i in CAPABILITIES]
    shown = min(limit, len(parts))
    while True:
        more = len(parts) - shown
        text = "; ".join(parts[:shown]) + (f"; +{more} more" if more else "")
        if len(text) <= MAX_LINE or shown <= 1:
            return text[:MAX_LINE]
        shown -= 1


def missing_line(label: str, prefix: str, names: list, tenant_id: Optional[str] = None,
                 tenant_name: Optional[str] = None) -> str:
    """One line: '<label> (<PREFIX>) permission check failed: missing X and 2 more in tenant NAME. Fix: ...'.
    The tenant is named by its friendly name, else 'in one tenant'; its id is never printed."""
    n = len(names)
    first = names[0] if names else "a permission"
    more = f" and {n - 1} more" if n > 1 else ""
    fix = f"Fix: grant {'them' if n > 1 else 'it'} to the app and give admin consent."
    name = tenant_label(tenant_id, tenant_name) if tenant_id else None
    for where in (((f" in tenant {name}" if name else " in one tenant") if tenant_id else ""), ""):
        line = f"{label} ({prefix}) permission check failed: missing {first}{more}{where}. {fix}"
        if len(line) <= MAX_LINE:
            return line
    return f"{prefix} permission check failed: {n} permission(s) missing. {fix}"


def _siblings(observed, client_prefixes, aud, cid, tid, prefix) -> dict:
    """Other attributed observations on the same (audience, tenant): {prefix: names}. Never crosses tenants; a
    client id with no prefix (e.g. shared between credentials) stays unattributed and contributes nothing."""
    out: dict[str, frozenset] = {}
    for (a, c, t), names in observed.items():
        p = client_prefixes.get(c)
        if (a, t) == (aud, tid) and c != cid and p is not None and p != prefix:
            out[p] = out.get(p, frozenset()) | names
    return out


def _held_flow(permission, key, audience, tenant, by_flow, client_prefixes) -> str:
    """The token flow ("app"|"user") that evidenced `permission` for credential `key`; "" when unknown or both."""
    found = {f for (a, c, t), flow_names in (by_flow or {}).items()
             if a == audience and t == tenant and (client_prefixes or {}).get(c) == key
             for f, names in flow_names.items() if permission in names}
    return found.pop() if len(found) == 1 else ""


def scope_status(observed: Mapping[tuple[str, str, str], frozenset], manifest=None,
                 client_prefixes: Optional[Mapping[str, str]] = None,
                 by_flow: Optional[Mapping[tuple[str, str, str], Mapping[str, frozenset]]] = None) -> list[dict]:
    """Passive check of tokens already acquired. client_prefixes maps a lower-case client id to its credential
    prefix; a row applies only to the credential it names. With client_prefixes None no row applies (D5), so
    no observation can yield ok or missing. ok needs at least one enforced row checked; otherwise
    not-checkable. by_flow (token_claims.snapshot_by_flow(): key -> {flow: names}) makes it flow-aware: a role row is
    judged only from an "app" observation, an scp row only from a "user" one, and a missing/"unknown" flow is
    never judged (not-checkable). by_flow=None keeps the flow-blind pre-Task-25 reading of `observed`."""
    manifest = _rows(manifest)
    for names in observed.values():
        _check_names(names)
    for flow_names in (by_flow or {}).values():
        for names in flow_names.values():
            _check_names(names)
    out: list[dict] = []
    for product in dict.fromkeys(r.product for r in manifest):
        rows = [r for r in manifest if r.product == product]
        token_rows = [r for r in rows if r.kind in _TOKEN_KINDS and not _informational(r) and not r.optional]
        entry = {
            "product": product,
            "not_checkable": [f"{r.permission} ({r.kind})" for r in rows if r.kind not in _TOKEN_KINDS],
            "unverified": [r.permission for r in token_rows if not r.verified],
            "not_enforced": [r.permission for r in token_rows if not _enforced(r)],
            "observations": [],
        }
        audiences = {r.audience for r in token_rows}
        checked = False
        any_missing = False
        for (aud, cid, tid), names in sorted(observed.items()):
            if aud not in audiences:
                continue
            prefix = None if client_prefixes is None else client_prefixes.get(cid)
            if client_prefixes is not None and prefix is None:
                continue
            flows = frozenset(_KIND_FLOW.values())
            if by_flow is not None:    # judge only the flows this key evidenced, and sibling names of those flows
                flows = frozenset(by_flow.get((aud, cid, tid), {})) & flows
                observed_now = {k: frozenset().union(*(by_flow.get(k, {}).get(f, frozenset()) for f in flows))
                                for k in observed}
                names = observed_now[(aud, cid, tid)]
            missing: list[str] = []
            via: list[dict] = []
            obs_checked = False
            if prefix is not None:
                applicable = _token_rows(token_rows, aud, prefix)
                others = _siblings(observed if by_flow is None else observed_now, client_prefixes, aud, cid, tid, prefix)
                missing = sorted(name for name, _kind in _verdicts(applicable, names, others, flows)[0])
                via = [{"permission": p, "key": k, "flow": _held_flow(p, k, aud, tid, by_flow, client_prefixes)}
                       for p, k in held_via(prefix, aud, names, others, applicable)]
                obs_checked = bool(missing) or (      # a group no evidenced member holds (its other flow unseen) is not ok
                    not _blind_groups(applicable, names, others, flows)
                    and any(_enforced(r) and _KIND_FLOW.get(r.kind) in flows for r in applicable))
                checked = checked or obs_checked
            any_missing = any_missing or bool(missing)
            entry["observations"].append({"audience": aud, "client_id": cid, "tenant_id": tid,
                                          "credential": prefix, "missing": missing, "checked": obs_checked,
                                          "via": via})
        if not token_rows:
            entry["status"] = "not-checkable"
        elif not entry["observations"]:
            entry["status"] = "not-observed"
        elif not checked:
            entry["status"] = "not-checkable"
        elif any_missing:
            entry["status"] = "missing"
        else:
            entry["status"] = "ok"
        out.append(entry)
    return out
