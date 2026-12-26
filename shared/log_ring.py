"""Bounded in-memory log ring for the Web UI activity feed.

Attached to the root logger alongside the file handler. Feeds GET /api/logs.
Records carry structured fields (status/job_id) rather than a flattened string,
so the frontend can render them without re-parsing prose.

The full transcript (every level, every message) still lands on disk via the
file handler attached alongside this one (run.py's RotatingFileHandler,
server.py's _configure_file_logging) — this ring is a curated UI feed, not
the durable record. Admission here is deliberately narrow: a record only
reaches the UI if it carries an explicit `ui_status` marker (set via
`extra={"ui_status": "pass"|"fail"|"warn"}` at the call site) or is WARNING+
severity (safety net — an unmarked error is never silently dropped from the
UI). Plain INFO chatter (polls, re-auth, background refresh) is on-disk only.
"""
from __future__ import annotations

import itertools
import logging
import re
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Optional

from .log_redact import redact_text

_MAX_RECORDS = 2000

# Same underlying condition (e.g. "ARM sign-in unavailable") is often emitted from
# several independent call sites within one operation (a background cache-refresh
# task, a foreground enumeration loop, a per-tenant note) — each technically true,
# but reads as spam when N of them land in the curated feed within seconds of each
# other. Collapse repeats of the same concept to one line per window rather than
# admitting each source's copy.
_DEDUP_WINDOW_S = 90.0
_DEDUP_MAX_TRACKED = 500

# ``extra={"ui_issue": "<id>"}`` marks a persistent condition: the first record is shown, one
# reminder follows after ``ui_dedup_s`` (default below), every later record is dropped until
# ``clear_issue(id)`` (the condition recovered). Bounded so a runaway id space cannot grow it.
_ISSUE_REMINDER_S = 900.0
_ISSUE_MAX = 500

# Strips high-cardinality identifiers (GUIDs, cache keys) from a message before
# using it as a dedup key, so "tenant A failed" and "tenant B failed" with the same
# underlying reason still collapse to one concept.
_GUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
# Same for embedded timestamps (an AADSTS body ends "Timestamp: 2026-10-22 16:36:56Z"): without
# this the key changes every second and the dedup window never matches.
_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?")

# Handler-level floor stays INFO so a marked ui_status=... INFO record can still
# reach emit() — the real admission filter is the ui_status/WARNING+ check inside
# emit() itself, not this level.
_UI_MIN_LEVEL = logging.INFO

# Marker values that make an otherwise-below-WARNING record UI-worthy.
_UI_STATUS_VALUES = {"pass", "fail", "warn"}

# Explicit non-admit: overrides the WARNING+ safety net. For raw transport-layer
# noise (e.g. shared/http.py's httpx failure logger) that must never reach the
# curated UI feed even at WARNING/ERROR — it stays disk-only via the file handler
# attached alongside this one. Distinct from "no marker", which still falls
# through to the WARNING+ safety net.
_UI_STATUS_SUPPRESS = "suppress"


class RingBufferHandler(logging.Handler):
    def __init__(self, maxlen: int = _MAX_RECORDS) -> None:
        super().__init__(level=_UI_MIN_LEVEL)
        self._buf: deque[dict] = deque(maxlen=maxlen)
        self._seq = itertools.count(1)
        self._lock = threading.Lock()
        # key -> (time of last emit, window that emit asked for)
        self._recent_concepts: dict[str, tuple[float, float]] = {}
        # issue id -> [time of first record, reminder already shown]
        self._issues: dict[str, list] = {}

    def _concept_key(self, record: logging.LogRecord, message: str) -> str:
        """One key per underlying condition, not per call site.

        Call sites can opt in to an explicit shared key via
        ``extra={"ui_concept": "arm-signin-unavailable"}``; otherwise the message
        itself (with GUID-shaped identifiers normalized out) stands in as the key.
        """
        explicit = getattr(record, "ui_concept", None)
        if explicit:
            return str(explicit)
        return _TS_RE.sub("<ts>", _GUID_RE.sub("<id>", message))

    def _is_duplicate_concept(self, key: str, window_s: float = _DEDUP_WINDOW_S) -> bool:
        now = time.monotonic()
        prev = self._recent_concepts.get(key)
        if prev is not None:
            # A shorter-window record cannot re-emit inside the stored longer window.
            if now - prev[0] < max(window_s, prev[1]):
                return True
        self._recent_concepts[key] = (now, window_s)
        if len(self._recent_concepts) > _DEDUP_MAX_TRACKED:
            self._recent_concepts = {
                k: v for k, v in self._recent_concepts.items() if now - v[0] < v[1]
            }
            while len(self._recent_concepts) > _DEDUP_MAX_TRACKED:
                # Still full: drop the key that expires soonest, so a long-window key survives.
                soonest = min(self._recent_concepts, key=lambda k: sum(self._recent_concepts[k]))
                del self._recent_concepts[soonest]
        return False

    def _is_duplicate_issue(self, issue: str, reminder_s: float) -> bool:
        """First record admitted; one reminder once ``reminder_s`` elapsed; then dropped."""
        now = time.monotonic()
        state = self._issues.get(issue)
        if state is None:
            if len(self._issues) >= _ISSUE_MAX:
                victim = next((k for k, v in self._issues.items() if v[1]), None)
                if victim is None:
                    victim = next(iter(self._issues))
                del self._issues[victim]
            self._issues[issue] = [now, False]
            return False
        if not state[1] and now - state[0] >= reminder_s:
            state[1] = True
            return False
        return True

    def clear_issue(self, key: str) -> bool:
        """Forget an issue (it recovered) so its next failure is shown afresh. True if it existed."""
        with self._lock:
            return self._issues.pop(key, None) is not None

    def clear_issues_with_prefix(self, prefix: str) -> int:
        """Forget every issue whose key starts with ``prefix``. Returns how many were removed."""
        with self._lock:
            keys = [k for k in self._issues if k.startswith(prefix)]
            for k in keys:
                del self._issues[k]
            return len(keys)

    def emit(self, record: logging.LogRecord) -> None:
        ui_status = getattr(record, "ui_status", None)
        if ui_status == _UI_STATUS_SUPPRESS:
            return
        if ui_status not in _UI_STATUS_VALUES and record.levelno < logging.WARNING:
            return
        try:
            message = redact_text(record.getMessage())
        except Exception:
            message = "<unformattable log record>"
        with self._lock:
            # ``ui_dedup_s``: a call site for a persistent condition (e.g. an expired ARM
            # grant, re-hit on every poll tick) asks for a longer quiet window than 90 s.
            raw = getattr(record, "ui_dedup_s", None)
            issue = getattr(record, "ui_issue", None)
            if issue:
                reminder = float(raw) if raw and float(raw) > 0 else _ISSUE_REMINDER_S
                if self._is_duplicate_issue(str(issue), reminder):
                    return
            else:
                window = float(raw) if raw and float(raw) > 0 else _DEDUP_WINDOW_S
                if self._is_duplicate_concept(self._concept_key(record, message), window):
                    return
        entry = {
            "seq": next(self._seq),
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "ui_status": ui_status,
            "http_status": getattr(record, "http_status", None),
            "job_id": getattr(record, "job_id", None),
            "message": message,
            # MSAL/AADSTS-layer taxonomy fields (shared/troubleshooter.py's
            # msal_log_extra()) -- None for every non-MSAL record, so existing
            # consumers that don't look at these two keys are unaffected.
            "aadsts_code": getattr(record, "aadsts_code", None),
            "error_class": getattr(record, "error_class", None),
            "error_label": getattr(record, "error_label", None),
        }
        with self._lock:
            self._buf.append(entry)

    def since(self, seq: int, min_level: Optional[str] = None) -> list[dict]:
        with self._lock:
            snapshot = list(self._buf)
        out = [e for e in snapshot if e["seq"] > seq]
        if min_level:
            levels = logging.getLevelNamesMapping()
            threshold = levels.get(min_level.upper())
            if threshold is not None:
                out = [e for e in out if levels.get(e["level"], 0) >= threshold]
        return out

    def latest_seq(self) -> int:
        with self._lock:
            return self._buf[-1]["seq"] if self._buf else 0


_RING: Optional[RingBufferHandler] = None


def get_ring_handler() -> RingBufferHandler:
    """Singleton ring handler — attach once to the root logger at server startup."""
    global _RING
    if _RING is None:
        _RING = RingBufferHandler()
    return _RING
