# NOTE: live verification pending credentials — unit-tested against mocks only.
"""phishing hunt — T1566 (Initial Access) across Defender Advanced Hunting.

Platforms queried: defender (EmailEvents + UrlClickEvents, unioned with a HuntEventType tag).
No new env vars — reuses DEFENDER_RO_* (AdvancedHunting.Read.All).

Pure module: metadata + build_queries + normalize. The harness (workflows/_harness.py) owns all
network I/O. Entity-scoping is a future param — the live dispatcher passes only {"hours": int},
so the queries are parameterised solely by the look-back window (no untrusted interpolation).
"""
from __future__ import annotations

from workflows._harness import _NORM_COLS

name = "phishing"
mitre = "T1566"
description = "Inbound phishing/malware email + clicked-through malicious URLs (Defender AH)."

_LIMIT = 200


def build_queries(params: dict) -> dict[str, str]:
    hours = int(params.get("hours", 24))
    defender = f"""union
 (EmailEvents
  | where Timestamp > ago({hours}h)
  | where EmailDirection == "Inbound"
  | where ThreatTypes has_any ("Phish", "Malware") and DeliveryAction in ("Delivered", "Junked")
  | project Timestamp, HuntEventType = "email", Upn = RecipientEmailAddress,
            Sender = SenderFromAddress, Subject, Url = "", ThreatTypes,
            ActionType = DeliveryAction, NetworkMessageId),
 (UrlClickEvents
  | where Timestamp > ago({hours}h)
  | where ThreatTypes has "Phish"
  | where ActionType == "ClickAllowed" or IsClickedThrough
  | project Timestamp, HuntEventType = "url-click", Upn = AccountUpn,
            Sender = "", Subject = "", Url, ThreatTypes, ActionType, NetworkMessageId)
| top {_LIMIT} by Timestamp"""
    return {"defender": defender}


def _row(values: dict) -> dict:
    """Build a row carrying every _NORM_COLS key (missing -> "")."""
    r = dict.fromkeys(_NORM_COLS, "")
    r.update(values)
    return r


def normalize(rows: list[dict], platform: str) -> list[dict]:
    out: list[dict] = []
    for r in rows:
        kind = r.get("HuntEventType") or "email"
        threats = r.get("ThreatTypes", "")
        if kind == "url-click":
            desc = f"{r.get('Url', '')} | threats={threats} | {r.get('ActionType', '')}"
            source_table = "UrlClickEvents"
        else:
            kind = "email"
            desc = (f"{r.get('Subject', '')} | from={r.get('Sender', '')} "
                    f"| threats={threats} | {r.get('ActionType', '')}")
            source_table = "EmailEvents"
        out.append(_row({
            "ts": r.get("Timestamp", ""),
            "platform": "defender",
            "event-type": kind,
            "source-table": source_table,
            "upn": r.get("Upn", ""),
            "description": desc.strip(),
        }))
    return out
