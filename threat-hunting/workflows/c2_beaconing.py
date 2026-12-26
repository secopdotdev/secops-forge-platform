# NOTE: live verification pending credentials — unit-tested against mocks only.
"""c2-beaconing hunt — T1071 (Command & Control): periodic outbound to rare public IPs.

Platforms queried: defender (DeviceNetworkEvents aggregation). No new env vars (DEFENDER_RO_*).

The query is a `summarize` (count + duration heuristic) that ALSO collects up to 500
per-connection timestamps per group (`Timestamps = make_list(Timestamp, 500)`), so
normalize can score interval regularity in Python — see `shared.beacon_score`
(HUNT-02 v2). `ts` still <- LastSeen (there is no single per-row event timestamp for an
aggregated group). v1 used ONLY connection-count + sustained-duration heuristics; v2 adds
a genuine periodicity/jitter score on top, computed from the raw interval list.
"""
from __future__ import annotations

from workflows._harness import _NORM_COLS

from shared.beacon_score import score_beacon_periodicity

name = "c2-beaconing"
mitre = "T1071"
description = "Periodic outbound beaconing candidates (DeviceNetworkEvents count+duration+jitter heuristic)."

_LIMIT = 200
_MIN_CONNS = 20
_MIN_DURATION_MIN = 30
_TIMESTAMP_SAMPLE_CAP = 500  # KQL make_list cap — bounds query cost/row size


def build_queries(params: dict) -> dict[str, str]:
    hours = int(params.get("hours", 24))
    defender = f"""DeviceNetworkEvents
| where Timestamp > ago({hours}h)
| where RemoteIPType == "Public"
| summarize ConnCount = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp),
            Ports = make_set(RemotePort, 10), Timestamps = make_list(Timestamp, {_TIMESTAMP_SAMPLE_CAP})
        by DeviceName, RemoteIP, InitiatingProcessFileName
| where ConnCount >= {_MIN_CONNS}
| extend DurationMin = datetime_diff('minute', LastSeen, FirstSeen)
| where DurationMin >= {_MIN_DURATION_MIN}
| top {_LIMIT} by ConnCount"""
    return {"defender": defender}


def _row(values: dict) -> dict:
    r = dict.fromkeys(_NORM_COLS, "")
    r.update(values)
    return r


def normalize(rows: list[dict], platform: str) -> list[dict]:
    out: list[dict] = []
    for r in rows:
        score = score_beacon_periodicity(r.get("Timestamps", []) or [])
        severity = "high" if score.classification == "likely_beacon" else "medium"
        out.append(_row({
            "ts": r.get("LastSeen", ""),
            "platform": "defender",
            "event-type": "beacon-candidate",
            "source-table": "DeviceNetworkEvents",
            "hostname": r.get("DeviceName", ""),
            "dest-ip": r.get("RemoteIP", ""),
            "process-name": r.get("InitiatingProcessFileName", ""),
            "severity": severity,
            "description": (f"ConnCount={r.get('ConnCount', '')} "
                           f"DurationMin={r.get('DurationMin', '')} "
                           f"Ports={r.get('Ports', '')} "
                           f"Periodicity={score.classification} "
                           f"Dispersion={score.dispersion:.3f} "
                           f"MedianIntervalSec={score.median_interval_s:.1f} "
                           f"IntervalSamples={score.sample_count}"),
        }))
    return out
