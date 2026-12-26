# Mapping Provenance

**Capture date:** 2026-06-08  
**Captured by:** microsoft-docs MCP (live documentation fetch)  

All mapping entries carry a `provenance` URL field pointing to the authoritative source. This document summarizes the sources and their roles.

---

## Primary Sources (HIGH confidence)

| Source URL | What it grounds |
|-----------|----------------|
| https://learn.microsoft.com/defender-xdr/advanced-hunting-entraidsigninevents-table | SigninLogs->EntraIdSignInEvents column map; ErrorCode/ResultType; RiskLevel/RiskState/CA enum values |
| https://learn.microsoft.com/defender-xdr/advanced-hunting-security-copilot#scope-of-security-copilot-in-advanced-hunting | List of Sentinel/LA tables available as-is in unified portal |
| https://learn.microsoft.com/defender-xdr/advanced-hunting-microsoft-defender | Two-universe model; TimeGenerated vs Timestamp; GCC-M limits; known issues |
| https://learn.microsoft.com/defender-xdr/advanced-hunting-microsoft-defender#what-to-expect-for-defender-xdr-tables-streamed-to-microsoft-sentinel | Universal time column rule |
| https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-changes#november-2025 | Boolean 1/0->True/False change (2026-02-25); AADSignInEventsBeta deprecation (Dec 2025) |
| https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-changes#january-2021 | DetectionSource/ServiceSource value renames in AlertInfo/AlertEvidence |
| https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-changes#february-2021 | EmailEvents/EmailAttachmentInfo column merges (DetectionMethods, ThreatTypes, EmailAction renames) |
| https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-changes#may-2025 | IdentityInfo: SourceProvider->IdentityEnvironment rename |
| https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-changes#september-2025 | AadDeviceId->EntraIdDeviceId rename in EntraIdSignInEvents |
| https://learn.microsoft.com/defender-xdr/advanced-hunting-migrate-from-mde#map-devicealertevents-table | DeviceAlertEvents->AlertInfo+AlertEvidence column map |
| https://learn.microsoft.com/defender-xdr/advanced-hunting-migrate-from-mde#schema-tables-in-microsoft-defender-xdr-only | XDR-only tables list; SecurityEvent->Device* closest-equivalents |
| https://learn.microsoft.com/defender-xdr/advanced-hunting-identityinfo-table | IdentityInfo XDR column differences; UEBA columns |
| https://learn.microsoft.com/azure/sentinel/move-to-defender#run-operations-in-the-defender-portal | IdentityInfo post-onboarding behavior; RBAC changes |

---

## Per-Table Schema Sources

| Table | Source |
|-------|--------|
| DeviceInfo | https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceinfo-table |
| DeviceEvents | https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceevents-table |
| DeviceProcessEvents | https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceprocessevents-table |
| DeviceNetworkEvents | https://learn.microsoft.com/defender-xdr/advanced-hunting-devicenetworkevents-table |
| DeviceFileEvents | https://learn.microsoft.com/defender-xdr/advanced-hunting-devicefileevents-table |
| DeviceLogonEvents | https://learn.microsoft.com/defender-xdr/advanced-hunting-devicelogonevents-table |
| DeviceRegistryEvents | https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceregistryevents-table |
| IdentityLogonEvents | https://learn.microsoft.com/defender-xdr/advanced-hunting-identitylogonevents-table |
| IdentityQueryEvents | https://learn.microsoft.com/defender-xdr/advanced-hunting-identityqueryevents-table |
| IdentityDirectoryEvents | https://learn.microsoft.com/defender-xdr/advanced-hunting-identitydirectoryevents-table |
| EmailEvents | https://learn.microsoft.com/defender-xdr/advanced-hunting-emailevents-table |
| EmailAttachmentInfo | https://learn.microsoft.com/defender-xdr/advanced-hunting-emailattachmentinfo-table |
| EmailUrlInfo | https://learn.microsoft.com/defender-xdr/advanced-hunting-emailurlinfo-table |
| CloudAppEvents | https://learn.microsoft.com/defender-xdr/advanced-hunting-cloudappevents-table |
| AlertInfo | https://learn.microsoft.com/defender-xdr/advanced-hunting-alertinfo-table |
| AlertEvidence | https://learn.microsoft.com/defender-xdr/advanced-hunting-alertevidence-table |
| EntraIdSignInEvents | https://learn.microsoft.com/defender-xdr/advanced-hunting-entraidsigninevents-table |
| EntraIdSpnSignInEvents | https://learn.microsoft.com/defender-xdr/advanced-hunting-entraidspnsigninevents-table |
| IdentityInfo (XDR) | https://learn.microsoft.com/defender-xdr/advanced-hunting-identityinfo-table |
| SigninLogs | https://learn.microsoft.com/azure/azure-monitor/reference/tables/signinlogs |
| SecurityEvent | https://learn.microsoft.com/azure/azure-monitor/reference/tables/securityevent |
| AuditLogs | https://learn.microsoft.com/azure/azure-monitor/reference/tables/auditlogs |
| Syslog | https://learn.microsoft.com/azure/azure-monitor/reference/tables/syslog |
| CommonSecurityLog | https://learn.microsoft.com/azure/azure-monitor/reference/tables/commonsecuritylog |
| OfficeActivity | https://learn.microsoft.com/azure/azure-monitor/reference/tables/officeactivity |
| SecurityAlert | https://learn.microsoft.com/azure/azure-monitor/reference/tables/securityalert |
| SecurityIncident | https://learn.microsoft.com/azure/azure-monitor/reference/tables/securityincident |
| AzureActivity | https://learn.microsoft.com/azure/azure-monitor/reference/tables/azureactivity |
| Heartbeat | https://learn.microsoft.com/azure/azure-monitor/reference/tables/heartbeat |
| IdentityInfo (LA) | https://learn.microsoft.com/azure/sentinel/ueba-reference#identityinfo-table |

---

## LOW Confidence Entries (Inferred)

The following mappings are marked `confidence: low` because they are inferred from well-known
Windows/Microsoft event semantics rather than explicitly documented by Microsoft as 1:1 equivalences.
They represent closest-available substitutes with known data population differences.

| Mapping | Basis | Caveat |
|---------|-------|--------|
| SecurityEvent EventID 4625 -> DeviceLogonEvents ActionType 'LogonFailed' | Well-known Windows Security Event semantics; DeviceLogonEvents table doc | Different data populations: MMA/AMA vs MDE sensor |
| SecurityEvent EventID 4624 -> DeviceLogonEvents ActionType 'LogonSuccess' | Same basis | Same caveat |
| SecurityEvent EventID 4688 -> DeviceProcessEvents ActionType 'ProcessCreated' | Well-known; general guidance | Same caveat |
| OfficeActivity -> CloudAppEvents | Documented as overlapping (general guidance) but column map not 1:1 | medium confidence; different coverage |

---

## Schema Completeness Notes

XDR table schemas (Device*, Identity*, Email*, CloudAppEvents, Alert*, EntraIdSignInEvents)
were captured in full from Microsoft Learn (2026-06-08) via microsoft-docs MCP.

Sentinel/LA table schemas (SigninLogs, SecurityEvent, AuditLogs, Syslog, CommonSecurityLog,
OfficeActivity, SecurityAlert, SecurityIncident, AzureActivity, Heartbeat, IdentityInfo)
are **partial** — only the columns referenced in the mapping documentation were captured.
Full schemas can be pulled on demand using `runbooks/pull-schema.md`.
