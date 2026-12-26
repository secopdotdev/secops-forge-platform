# NOTE: live verification pending credentials — unit-tested against mocks only.
"""credential-access hunt — T1003 (LSASS) + T1558 (Kerberoasting).

Platforms queried: defender (DeviceProcessEvents — LSASS dumping) + sentinel (SecurityEvent 4769
RC4 Kerberoasting). No new env vars — reuses DEFENDER_RO_* + SENTINEL_RO_*/SENTINEL_WORKSPACE_ID.

Pure module (metadata + build_queries + normalize); the harness owns all network I/O.
"""
from __future__ import annotations

from workflows._harness import _NORM_COLS

name = "credential-access"
mitre = "T1003,T1558"
description = "LSASS credential dumping (Defender) + RC4 Kerberoasting (Sentinel 4769)."

_LIMIT = 200


def build_queries(params: dict) -> dict[str, str]:
    hours = int(params.get("hours", 24))
    defender = f"""DeviceProcessEvents
| where Timestamp > ago({hours}h)
| where (FileName =~ "rundll32.exe" and ProcessCommandLine has_all ("comsvcs.dll", "MiniDump"))
     or ProcessCommandLine has_any ("lsass", "procdump", "-ma lsass")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine,
          InitiatingProcessFileName, FolderPath, SHA256, SHA1
| top {_LIMIT} by Timestamp"""
    sentinel = f"""SecurityEvent
| where TimeGenerated > ago({hours}h)
| where EventID == 4769 and TicketEncryptionType == "0x17" and ServiceName != "krbtgt"
| project TimeGenerated, Computer, TargetUserName, ServiceName, IpAddress, TicketEncryptionType
| top {_LIMIT} by TimeGenerated"""
    return {"defender": defender, "sentinel": sentinel}


def _row(values: dict) -> dict:
    r = dict.fromkeys(_NORM_COLS, "")
    r.update(values)
    return r


def normalize(rows: list[dict], platform: str) -> list[dict]:
    out: list[dict] = []
    for r in rows:
        if platform == "sentinel":
            out.append(_row({
                "ts": r.get("TimeGenerated", ""),
                "platform": "sentinel",
                "event-type": "kerberos",
                "source-table": "SecurityEvent",
                "hostname": r.get("Computer", ""),
                "upn": r.get("TargetUserName", ""),
                "source-ip": r.get("IpAddress", ""),
                "description": (f"Kerberoast RC4 service={r.get('ServiceName', '')} "
                               f"enc={r.get('TicketEncryptionType', '')}"),
            }))
        else:
            out.append(_row({
                "ts": r.get("Timestamp", ""),
                "platform": "defender",
                "event-type": "process",
                "source-table": "DeviceProcessEvents",
                "hostname": r.get("DeviceName", ""),
                "upn": r.get("AccountName", ""),
                "process-name": r.get("FileName", ""),
                "process-path": r.get("FolderPath", ""),
                "command-line": r.get("ProcessCommandLine", ""),
                "file-name": r.get("FileName", ""),
                "sha256": r.get("SHA256") or r.get("SHA1", ""),
                "description": f"LSASS/credential access: {r.get('ProcessCommandLine', '')}"[:200],
            }))
    return out
