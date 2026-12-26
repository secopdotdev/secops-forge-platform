"""Per-credential expiry from operator-tracked ``<FAMILY>_EXPIRES`` keys (YYYY-MM-DD).

Pure: takes an env mapping and a date, never reads os.environ or the clock itself. Every known
credential (the template keys) gets a row: unpopulated -> state "none" (UI: "no expiry recorded";
an RW row is only populated after an RW unlock). A value that is not a valid date is reported as
"invalid" and NEVER returned (an operator may have pasted a secret into the wrong line). Reminder
states: due-30, due-14, due-7 (days_left <= 30/14/7, including 0 = expires today) and expired
(days_left < 0).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from typing import Iterable, Mapping, Optional

EXPIRES_SUFFIX = "_EXPIRES"
REMINDER_DAYS = (30, 14, 7)
# Every *_EXPIRES key in ro-template.env + rw-template.env (pinned by tests/test_credential_expiry.py).
KNOWN_EXPIRY_KEYS = (
    "AZURE_RO_EXPIRES", "AZURE_RW_EXPIRES", "DEFENDER_RO_EXPIRES", "DEFENDER_RW_EXPIRES",
    "FALCON_RO_EXPIRES", "FALCON_RW_EXPIRES", "GRAPH_RO_EXPIRES", "GRAPH_RW_EXPIRES",
    "MAIL_RO_EXPIRES", "MAIL_RW_EXPIRES", "NETBOX_RO_EXPIRES", "NETBOX_RW_EXPIRES",
    "SENTINEL_INGEST_EXPIRES", "SENTINEL_RO_EXPIRES", "SENTINEL_RW_EXPIRES",
)
_KEY_RE = re.compile(r"^([A-Z][A-Z0-9_]*)" + EXPIRES_SUFFIX + r"$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


@dataclass(frozen=True)
class ExpiryStatus:
    key: str
    family: str
    tier: str                   # ro | rw
    state: str                  # ok | due-30 | due-14 | due-7 | expired | invalid | none
    expires: Optional[str]      # ISO date, only when it parsed
    days_left: Optional[int]


def _state(days_left: int) -> str:
    if days_left < 0:
        return "expired"
    for d in sorted(REMINDER_DAYS):
        if days_left <= d:
            return f"due-{d}"
    return "ok"


def expiry_statuses(env: Mapping[str, str], today: date, known: Iterable[str] = KNOWN_EXPIRY_KEYS) -> list[ExpiryStatus]:
    keys = sorted(set(known) | {k for k in env if _KEY_RE.match(k)})
    out: list[ExpiryStatus] = []
    for key in keys:
        m = _KEY_RE.match(key)
        if not m:
            continue
        family, tier = m.group(1), ("rw" if "_RW_" in key else "ro")
        raw = (env.get(key) or "").strip()
        if not raw:
            out.append(ExpiryStatus(key, family, tier, "none", None, None))
            continue
        parsed: Optional[date] = None
        if _DATE_RE.match(raw):
            try:
                parsed = date.fromisoformat(raw)
            except ValueError:
                parsed = None
        if parsed is None:
            out.append(ExpiryStatus(key, family, tier, "invalid", None, None))
            continue
        days = (parsed - today).days
        out.append(ExpiryStatus(key, family, tier, _state(days), parsed.isoformat(), days))
    return out
