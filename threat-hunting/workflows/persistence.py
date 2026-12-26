# NOTE: live verification pending credentials — unit-tested against mocks only.
"""persistence hunt — T1547 (run keys), T1053 (scheduled tasks), T1543 (services).

Platforms queried: defender (DeviceRegistryEvents run-keys + DeviceProcessEvents schtasks,
unioned with a HuntEventType tag) + sentinel (SecurityEvent 7045 service install).
No new env vars — reuses DEFENDER_RO_* + SENTINEL_RO_*/SENTINEL_WORKSPACE_ID.
"""
from __future__ import annotations

from workflows._harness import _NORM_COLS

name = "persistence"
mitre = "T1547,T1053,T1543"
description = "Autostart persistence: Run keys + scheduled tasks (Defender) + services (Sentinel)."

_LIMIT = 200


def build_queries(params: dict) -> dict[str, str]:
    hours = int(params.get("hours", 24))
    defender = f"""union
 (DeviceRegistryEvents
  | where Timestamp > ago({hours}h)
  | where RegistryKey has_any (@"\\CurrentVersion\\Run", @"\\CurrentVersion\\RunOnce")
  | where ActionType in ("RegistryValueSet", "RegistryKeyCreated")
  | project Timestamp, HuntEventType = "registry", DeviceName,
            Detail = strcat(RegistryKey, " :: ", RegistryValueName, " = ", RegistryValueData),
            InitiatingProcessFileName, Account = InitiatingProcessAccountName),
 (DeviceProcessEvents
  | where Timestamp > ago({hours}h)
  | where FileName =~ "schtasks.exe" and ProcessCommandLine has "/create"
  | project Timestamp, HuntEventType = "scheduled-task", DeviceName,
            Detail = ProcessCommandLine, InitiatingProcessFileName, Account = AccountName)
| top {_LIMIT} by Timestamp"""
    sentinel = f"""SecurityEvent
| where TimeGenerated > ago({hours}h)
| where EventID == 7045
| project TimeGenerated, Computer, ServiceName, ServiceFileName, ServiceType, Account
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
                "event-type": "service",
                "source-table": "SecurityEvent",
                "hostname": r.get("Computer", ""),
                "upn": r.get("Account", ""),
                "process-name": r.get("ServiceName", ""),
                "process-path": r.get("ServiceFileName", ""),
                "description": (f"Service install: {r.get('ServiceName', '')} "
                               f"-> {r.get('ServiceFileName', '')} ({r.get('ServiceType', '')})"),
            }))
        else:
            kind = r.get("HuntEventType") or "registry"
            src = "DeviceRegistryEvents" if kind == "registry" else "DeviceProcessEvents"
            out.append(_row({
                "ts": r.get("Timestamp", ""),
                "platform": "defender",
                "event-type": kind,
                "source-table": src,
                "hostname": r.get("DeviceName", ""),
                "upn": r.get("Account", ""),
                "process-name": r.get("InitiatingProcessFileName", ""),
                "command-line": r.get("Detail", ""),
                "description": r.get("Detail", ""),
            }))
    return out
