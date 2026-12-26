# NOTE: live verification pending credentials — unit-tested against mocks only.
"""lateral-movement hunt — T1021 (RDP/SMB/WMI/PsExec). Extends notebook Hunt 7.

Platforms queried: defender (DeviceLogonEvents remote logons) + sentinel (SecurityEvent 4624).
No new env vars — reuses DEFENDER_RO_* + SENTINEL_RO_*/SENTINEL_WORKSPACE_ID.

LANDMINE (spec §9): LogonType is a STRING enum in Defender AH DeviceLogonEvents
("RemoteInteractive"/"Network") but an INT in Sentinel SecurityEvent (10/3). Using the wrong
form silently returns zero rows. Each query uses the correct form for its source.
"""
from __future__ import annotations

from workflows._harness import _NORM_COLS

name = "lateral-movement"
mitre = "T1021"
description = "Remote-service lateral movement: RDP/SMB/WMI/PsExec (Defender + Sentinel logons)."

_LIMIT = 200


def build_queries(params: dict) -> dict[str, str]:
    hours = int(params.get("hours", 24))
    # Defender AH: LogonType is a STRING enum — DO NOT use (3, 10) here (silent zero rows).
    defender = f"""DeviceLogonEvents
| where Timestamp > ago({hours}h)
| where LogonType in ("RemoteInteractive", "Network")
| project Timestamp, DeviceName, AccountName, RemoteIP, RemoteDeviceName, LogonType,
          InitiatingProcessFileName
| top {_LIMIT} by Timestamp"""
    # Sentinel SecurityEvent: LogonType is an INT — 3=Network, 10=RemoteInteractive.
    sentinel = f"""SecurityEvent
| where TimeGenerated > ago({hours}h)
| where EventID == 4624 and LogonType in (3, 10)
| project TimeGenerated, Computer, Account, IpAddress, LogonType, LogonProcessName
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
                "event-type": "logon",
                "source-table": "SecurityEvent",
                "hostname": r.get("Computer", ""),
                "upn": r.get("Account", ""),
                "source-ip": r.get("IpAddress", ""),
                "process-name": r.get("LogonProcessName", ""),
                "description": f"LogonType={r.get('LogonType', '')} (4624)",
            }))
        else:
            out.append(_row({
                "ts": r.get("Timestamp", ""),
                "platform": "defender",
                "event-type": "logon",
                "source-table": "DeviceLogonEvents",
                "hostname": r.get("DeviceName", ""),
                "upn": r.get("AccountName", ""),
                "source-ip": r.get("RemoteIP", ""),
                "process-name": r.get("InitiatingProcessFileName", ""),
                "description": (f"LogonType={r.get('LogonType', '')} "
                               f"from={r.get('RemoteDeviceName', '')}/{r.get('RemoteIP', '')}"),
            }))
    return out
