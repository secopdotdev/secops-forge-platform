"""Shared result row models for SOC script CSV output.

Every SOC script produces a CSV with at least these columns:
  timestamp_utc, status, detail

Typed subclasses add platform-specific identifier columns.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field

# Bound to the concrete subclass so the factory methods are typed as returning that
# subclass (VulnResultRow.ok(...) -> VulnResultRow, not ResultRow). Runtime `cls` is
# already the subclass; this only narrows the static type.
_R = TypeVar("_R", bound="ResultRow")


class ResultRow(BaseModel):
    """Base result row. Every script result inherits from this."""
    model_config = ConfigDict(extra="forbid")

    timestamp_utc: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    status: Literal["ok", "error", "dry-run", "skipped"]
    detail: str = ""

    @classmethod
    def ok(cls: type[_R], **extra) -> _R:
        return cls(status="ok", **extra)

    @classmethod
    def error(cls: type[_R], detail: str, **extra) -> _R:
        return cls(status="error", detail=detail, **extra)

    @classmethod
    def dry_run(cls: type[_R], **extra) -> _R:
        return cls(status="dry-run", **extra)

    @classmethod
    def skipped(cls: type[_R], detail: str = "", **extra) -> _R:
        return cls(status="skipped", detail=detail, **extra)

    def to_dict(self) -> dict[str, object]:
        """Return a plain dict with timestamp_utc as ISO string."""
        d = self.model_dump()
        d["timestamp_utc"] = self.timestamp_utc.isoformat()
        return d


class DeviceResultRow(ResultRow):
    """Result row for device containment/isolation operations."""
    device_id: str
    hostname: str = ""
    action: str


class AlertResultRow(ResultRow):
    """Result row for alert triage operations."""
    alert_id: str
    action: str


class UserResultRow(ResultRow):
    """Result row for user management operations."""
    upn: str
    user_id: str = ""
    action: str


class IocResultRow(ResultRow):
    """Result row for IOC push operations."""
    ioc_value: str
    ioc_type: str
    platform: str
    action: str


class RtrResultRow(ResultRow):
    """Result row for a CrowdStrike Real Time Response command on one host."""
    device_id: str
    command: str = ""
    session_id: str = ""
    complete: bool = False
    stdout_excerpt: str = ""   # stdout truncated to 2000 chars (excerpt, not full capture)


class MachineActionResultRow(ResultRow):
    """Result row for a Microsoft Defender for Endpoint async machine action."""
    device_id: str
    action: str = ""
    machine_action_id: str = ""
    action_status: str = ""   # Succeeded | Failed | TimeOut | Cancelled (or synthetic timeout)


class LiveResponseResultRow(ResultRow):
    """Result row for a Microsoft Defender for Endpoint Live Response run on one
    device in one tenant (PutFile/RunScript/GetFile chain, D-25)."""
    tenant_id: str
    tenant_name: str = ""
    device_id: str
    hostname: str = ""
    script_name: str = ""
    machine_action_id: str = ""
    action_status: str = ""   # Succeeded | Failed | TimeOut | Cancelled (or synthetic timeout)
    exit_code: int | None = None
    transcript_path: str = ""
    output_head: str = ""     # first line of script_output, for the FORGE UI row (D-21)
    attempt: int = 1          # which busy-retry pass produced this row (D-17); 1 = first pass
    degraded_tenants: str = ""          # ";"-joined degraded source names (D-11); "" when none
    resolved_target_count: int | None = None  # total resolved targets for the whole run (D-15)
    soft_cap_exceeded: str = ""         # the configured soft cap, as a string, when exceeded (D-15)


class MetricResultRow(ResultRow):
    """One SecOps KPI measurement in tidy long format (one row per snapshot x platform x metric).

    Tidy long format makes the history append trivial and the delta-vs-previous a simple group-by.
    """
    snapshot_utc: str = ""       # ISO-8601 UTC of the snapshot (the run window end)
    platform: str                # sentinel | defender | crowdstrike | all
    metric: str = ""             # e.g. alert_volume, mttd_detection_latency_hours, mttr_hours, tp_rate
    dimension: str = ""          # e.g. severity bucket / status bucket ("" when N/A)
    value: float | None = None   # measurement; None when not computable
    unit: str = ""               # count | hours | ratio


class VulnResultRow(ResultRow):
    """One vulnerability finding (a host x CVE pair) from CS Spotlight or Defender MDVM.

    Correlation key is `hostname` (normalized short name, lowercased) — NOT `device_id`,
    because CrowdStrike `aid` and Defender `machineId` are different identifier spaces.
    Reports rank on `severity` + `cvss` and surface `exposure_score`.
    """
    hostname: str = ""        # normalized correlation key (lowercased short name)
    platform: str             # "crowdstrike" | "defender"
    cve_id: str = ""          # e.g. CVE-2020-6494
    severity: str = ""        # raw vendor severity, lowercased on write
    cvss: str = ""            # CVSS v3 base score as string ("" if unknown)
    product: str = ""         # product/app string (vendor + name + version, or Spotlight app)
    device_id: str = ""       # CS aid / Defender machineId — provenance, not the join key
    exposure_score: str = ""  # org-level (Defender) or "" when N/A (Spotlight)


class IdentityResultRow(ResultRow):
    """One identity-risk observation from one identity-security plane (CS IDP / MDI / Entra).

    The join key across planes is `upn` (lowercased). `risk_score` is numeric only for the
    CrowdStrike IDP plane; MDI and Entra have no numeric score and leave it None.
    """
    upn: str = ""                    # primary join key (normalized lowercase)
    source_platform: str             # "crowdstrike-idp" | "defender-identity" | "entra-id-protection"
    risk_level: str = ""             # normalized: high | medium | low | none | informational
    risk_score: float | None = None  # CS IDP numeric riskScore; None where the plane has no score
    detection_type: str = ""         # CS riskFactor type / MDI alert title / Entra riskEventType
    last_seen: str = ""              # ISO-8601 UTC of the most recent risk signal for this identity
    entity_id: str = ""              # CS entity id / MDI alert id / Entra riskDetection id (provenance)


class CorrelatedIdentityRow(ResultRow):
    """A unified per-identity risk view joining CS IDP + MDI + Entra by lowercased UPN.

    `planes_flagging` (0-3) is the cross-plane corroboration signal; `composite_risk` is high
    when any plane is high OR >=2 planes flag the identity.
    """
    upn: str = ""
    cs_risk_level: str = ""
    cs_risk_score: float | None = None
    mdi_alert_count: int = 0
    mdi_top_alert: str = ""
    entra_risk_level: str = ""
    entra_state: str = ""
    entra_detection_types: str = ""      # distinct riskEventType, ";"-joined
    planes_flagging: int = 0             # count of planes (0-3) reporting non-none risk
    composite_risk: str = ""             # high | medium | low | none
    last_seen: str = ""                  # max last_seen across planes


class IntelResultRow(ResultRow):
    """One Falcon Intelligence enrichment observation for an indicator or actor.

    List-valued intel fields (malware_families/actors/kill_chains) are flattened to
    "; "-joined strings so the CSV stays one-row-per-IOC and round-trippable.
    """
    ioc_value: str = ""
    ioc_type: str = ""                 # hash | ip | domain | url | actor
    malicious_confidence: str = ""     # high | medium | low | unverified | "" (unknown/not-found)
    malware_families: str = ""         # "; "-joined
    actors: str = ""                   # "; "-joined adversary names/slugs
    kill_chains: str = ""              # "; "-joined
    report_count: int = 0
    suggested_action: str = ""         # block | detect | none | "" (set by ioc-enrich.py, not here)


class CloudAlertResultRow(ResultRow):
    """A Defender for Cloud Apps alert (Graph alerts_v2) or activity event (CloudAppEvents AH)."""
    alert_id: str = ""           # alerts_v2 .id; "" for activity events (no alert id)
    source: str                  # "alert" | "activity"
    title: str = ""
    category: str = ""           # alerts_v2 categories[0] (fallback deprecated category)
    severity: str = ""
    alert_status: str = ""       # new | inProgress | resolved
    service_source: str = ""     # microsoftDefenderForCloudApps
    detection_source: str = ""
    app: str = ""                # activities: Application | alerts: parsed if present
    account: str = ""            # activities: AccountDisplayName | alerts: assignedTo/actorDisplayName
    ip_address: str = ""
    created_utc: str = ""        # alerts: createdDateTime | activities: Timestamp
    classification: str = ""
    determination: str = ""
    alert_web_url: str = ""
    incident_id: str = ""


class EmailHuntResultRow(ResultRow):
    """One hunted email (EmailEvents row, optionally URL/attachment-pivoted) from MDO AH."""
    network_message_id: str = ""   # NetworkMessageId (join key / dedup)
    timestamp_utc_event: str = ""  # EmailEvents.Timestamp (event time, distinct from row timestamp_utc)
    sender: str = ""               # SenderFromAddress (P2 From); SenderMailFromAddress in detail
    recipient: str = ""            # RecipientEmailAddress
    subject: str = ""
    url: str = ""                  # EmailUrlInfo.Url (when URL-pivoted / present)
    verdict: str = ""              # DeliveryAction + LatestDeliveryLocation
    threat_types: str = ""         # ThreatTypes (+ DetectionMethods)
