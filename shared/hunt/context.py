"""HuntContext — single source of truth for an active threat hunt.

Pure module: no pandas, no network, no env reads at import time.
Builds KQL/FQL filter fragments only from populated pivots; blanks are dropped.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import List, Optional
from urllib.parse import urlparse


def parse_dt(value: str) -> Optional[datetime]:
    if not value:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(value.strip(), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def clean_ioc(value: str) -> str:
    if not value:
        return ""
    bad = {'"', "'", "\\", "`", "\r", "\n", "\t", ";"}
    return "".join(c for c in str(value).strip() if c not in bad)


@dataclass
class HuntContext:
    upn:        str = ""
    hostname:   str = ""
    url:        str = ""
    ip_address: str = ""
    file_hash:  str = ""
    window_start: Optional[datetime] = None
    window_end:   Optional[datetime] = None

    @classmethod
    def from_globals(
        cls, *, upn="", hostname="", url="", ip_address="", file_hash="",
        lookback_days=7, window_start="", window_end="",
    ) -> "HuntContext":
        end   = parse_dt(window_end)   or datetime.now(timezone.utc)
        start = parse_dt(window_start) or (end - timedelta(days=max(1, int(lookback_days or 7))))
        return cls(
            upn=       (upn        or "").strip(),
            hostname=  (hostname   or "").strip(),
            url=       (url        or "").strip(),
            ip_address=(ip_address or "").strip(),
            file_hash= (file_hash  or "").strip(),
            window_start=start, window_end=end,
        )

    def has(self, name: str) -> bool:
        return bool(getattr(self, name, ""))

    def active_pivots(self) -> List[tuple]:
        return [(f, getattr(self, f))
                for f in ("upn","hostname","url","ip_address","file_hash")
                if getattr(self, f)]

    @property
    def domain(self) -> str:
        if not self.url:
            return ""
        raw = self.url.strip()
        if "://" not in raw:
            raw = "//" + raw
        return urlparse(raw).hostname or ""

    # ── KQL helpers ───────────────────────────────────────────────────────────

    def kql_time(self, ts_col: str = "Timestamp") -> str:
        assert self.window_start is not None, "window_start must be set before calling kql_time"
        assert self.window_end is not None, "window_end must be set before calling kql_time"
        s = self.window_start.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        e = self.window_end.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return f"{ts_col} between (datetime({s}) .. datetime({e}))"

    @staticmethod
    def _kql_group(cols, value, op) -> Optional[str]:
        val = clean_ioc(value)
        if not val or not cols:
            return None
        lit   = f'"{val}"'
        terms = [f"{c} {op} {lit}" for c in cols]
        return "(" + " or ".join(terms) + ")"

    def _kql_groups(self, *, upn_cols=(), host_cols=(), url_cols=(),
                    ip_cols=(), hash_cols=()) -> List[str]:
        return [g for g in [
            self._kql_group(upn_cols,  self.upn,        "=~"),
            self._kql_group(host_cols, self.hostname,   "has"),
            self._kql_group(url_cols,  self.domain,     "has"),
            self._kql_group(ip_cols,   self.ip_address, "=="),
            self._kql_group(hash_cols, self.file_hash,  "=~"),
        ] if g]

    def kql_filter(self, *, upn_cols=(), host_cols=(), url_cols=(),
                   ip_cols=(), hash_cols=()) -> str:
        groups = self._kql_groups(
            upn_cols=upn_cols, host_cols=host_cols, url_cols=url_cols,
            ip_cols=ip_cols, hash_cols=hash_cols)
        return " and ".join(groups) if groups else "true"

    def kql_filter_or(self, *, upn_cols=(), host_cols=(), url_cols=(),
                      ip_cols=(), hash_cols=()) -> str:
        groups = self._kql_groups(
            upn_cols=upn_cols, host_cols=host_cols, url_cols=url_cols,
            ip_cols=ip_cols, hash_cols=hash_cols)
        return " or ".join(groups) if groups else "true"

    # ── FQL helpers (CrowdStrike) ─────────────────────────────────────────────

    def fql_time(self, field: str = "last_seen") -> str:
        assert self.window_start is not None, "window_start must be set before calling fql_time"
        assert self.window_end is not None, "window_end must be set before calling fql_time"
        s = self.window_start.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        e = self.window_end.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return f"{field}:>'{s}'+{field}:<'{e}'"

    def fql_device_filter(self) -> str:
        parts = [self.fql_time()]
        h  = clean_ioc(self.hostname)
        ip = clean_ioc(self.ip_address)
        if h:  parts.append(f"hostname:'{h}'")
        if ip: parts.append(f"(local_ip:'{ip}',external_ip:'{ip}')")
        return "+".join(parts)

    def fql_alert_filter(self) -> str:
        parts = [self.fql_time("created_timestamp")]
        h   = clean_ioc(self.hostname)
        upn = clean_ioc(self.upn)
        if h:   parts.append(f"device.hostname:'{h}'")
        if upn: parts.append(f"(user_name:'{upn}',user_id:'{upn}')")
        return "+".join(parts)
