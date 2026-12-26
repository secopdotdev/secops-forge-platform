# NOTE: live verification pending credentials — unit-tested against mocks only.
"""ransomware-precursors hunt — T1490 (shadow-copy delete) + T1486 (mass encryption signal).

Platforms queried: defender. Unions two signals with a HuntEventType tag:
  - recovery-tamper (DeviceProcessEvents): vssadmin/wbadmin/bcdedit/wmic recovery sabotage.
  - mass-rename (DeviceFileEvents, aggregated): a burst of file renames/modifications by one process.
No new env vars (DEFENDER_RO_*). normalize maps both shapes into _NORM_COLS.
"""
from __future__ import annotations

from workflows._harness import _NORM_COLS

name = "ransomware-precursors"
mitre = "T1490,T1486"
description = "Recovery tampering (vssadmin/wbadmin/bcdedit) + mass file-rename bursts (Defender)."

_LIMIT = 200
_RENAME_BURST = 200


def build_queries(params: dict) -> dict[str, str]:
    hours = int(params.get("hours", 24))
    defender = f"""union
 (DeviceProcessEvents
  | where Timestamp > ago({hours}h)
  | where (FileName =~ "vssadmin.exe" and ProcessCommandLine has_all ("delete", "shadows"))
       or (FileName =~ "wbadmin.exe" and ProcessCommandLine has "delete")
       or (FileName =~ "bcdedit.exe" and ProcessCommandLine has_any ("recoveryenabled no", "bootstatuspolicy ignoreallfailures"))
       or (FileName =~ "wmic.exe" and ProcessCommandLine has "shadowcopy delete")
  | project Timestamp, HuntEventType = "recovery-tamper", DeviceName, FileName,
            Detail = ProcessCommandLine, InitiatingProcessFileName, RenameCount = 0),
 (DeviceFileEvents
  | where Timestamp > ago({hours}h)
  | where ActionType in ("FileRenamed", "FileModified")
  | summarize RenameCount = dcount(FileName) by DeviceName, InitiatingProcessFileName, bin(Timestamp, 5m)
  | where RenameCount > {_RENAME_BURST}
  | project Timestamp, HuntEventType = "mass-rename", DeviceName, FileName = "",
            Detail = "", InitiatingProcessFileName, RenameCount)
| top {_LIMIT} by Timestamp"""
    return {"defender": defender}


def _row(values: dict) -> dict:
    r = dict.fromkeys(_NORM_COLS, "")
    r.update(values)
    return r


def normalize(rows: list[dict], platform: str) -> list[dict]:
    out: list[dict] = []
    for r in rows:
        kind = r.get("HuntEventType") or "recovery-tamper"
        if kind == "mass-rename":
            desc = f"mass file change RenameCount={r.get('RenameCount', '')}"
            proc = r.get("InitiatingProcessFileName", "")
            cmd = ""
        else:
            kind = "recovery-tamper"
            desc = f"recovery tampering: {r.get('Detail', '')}"
            proc = r.get("FileName", "")
            cmd = r.get("Detail", "")
        out.append(_row({
            "ts": r.get("Timestamp", ""),
            "platform": "defender",
            "event-type": kind,
            "source-table": "DeviceProcessEvents" if kind == "recovery-tamper" else "DeviceFileEvents",
            "hostname": r.get("DeviceName", ""),
            "process-name": proc,
            "command-line": cmd,
            "description": desc,
        }))
    return out
