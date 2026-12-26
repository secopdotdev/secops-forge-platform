# NOTE: live verification pending credentials — unit-tested against mocks only.
"""exfiltration hunt — T1048 / T1567: outbound to cloud-storage / FTP egress.

Platforms queried: defender (DeviceNetworkEvents aggregation). No new env vars (DEFENDER_RO_*).

Aggregation-shaped like c2-beaconing: normalize maps the summarized projection, ts <- LastSeen.
"""
from __future__ import annotations

from workflows._harness import _NORM_COLS

name = "exfiltration"
mitre = "T1048,T1567"
description = "Egress to cloud-storage / FTP destinations (DeviceNetworkEvents aggregation)."

_LIMIT = 200


def build_queries(params: dict) -> dict[str, str]:
    hours = int(params.get("hours", 24))
    defender = f"""DeviceNetworkEvents
| where Timestamp > ago({hours}h)
| where RemoteUrl has_any ("dropbox.com", "mega.nz", "wetransfer.com", "anonfiles",
        "transfer.sh", "drive.google.com", "1drv.ms", "sendspace")
     or RemotePort in (21, 22)
| summarize ConnCount = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
        by DeviceName, RemoteUrl, RemoteIP, InitiatingProcessFileName
| top {_LIMIT} by ConnCount"""
    return {"defender": defender}


def _row(values: dict) -> dict:
    r = dict.fromkeys(_NORM_COLS, "")
    r.update(values)
    return r


def normalize(rows: list[dict], platform: str) -> list[dict]:
    out: list[dict] = []
    for r in rows:
        out.append(_row({
            "ts": r.get("LastSeen", ""),
            "platform": "defender",
            "event-type": "exfil-candidate",
            "source-table": "DeviceNetworkEvents",
            "hostname": r.get("DeviceName", ""),
            "dest-ip": r.get("RemoteIP", ""),
            "process-name": r.get("InitiatingProcessFileName", ""),
            "description": (f"{r.get('RemoteUrl', '')} "
                           f"ConnCount={r.get('ConnCount', '')}").strip(),
        }))
    return out
