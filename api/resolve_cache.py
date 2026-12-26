"""api/resolve_cache.py -- session-scoped, in-memory ID-resolution cache (FORGE-03).

Multiple Action-registry scripts independently resolve a hostname to a CrowdStrike/
Defender device ID or a UPN to an Entra user ID via live API calls. This cache lives in
the FORGE backend's own process memory (one instance per running FORGE server -- "session
scoped", no persistence, nothing survives a restart) and is keyed by
``(platform, lookup_type, normalized_value)``. Action-registry scripts run as short-lived
subprocesses (see api/actions.py's ``_run()``), so they consult this cache over a
loopback HTTP call (its client, shared/resolve_cache_client.py, was removed in the 2026-10 completion run; see AF-24) rather than importing this module
directly -- there is no shared process memory across a subprocess boundary.

Only successful resolutions are ever cached: a miss/empty value is never stored, so a
transient lookup failure can never poison a later, real resolution.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from threading import Lock
from typing import Optional

_DEFAULT_TTL_S = 300.0  # 5 minutes -- hostnames/UPNs can be re-provisioned; keep it short


@dataclass
class _Entry:
    resolved_id: str
    expires_at: float


class ResolveCache:
    """Thread-safe in-memory TTL cache. One instance per FORGE server process."""

    def __init__(self, ttl_s: float = _DEFAULT_TTL_S) -> None:
        self._ttl_s = ttl_s
        self._store: dict[tuple[str, str, str], _Entry] = {}
        self._lock = Lock()

    @staticmethod
    def _key(platform: str, lookup_type: str, value: str) -> tuple[str, str, str]:
        # Normalize case -- scripts already lowercase hostnames/UPNs before comparing
        # (norm_host / _norm_upn), but the cache must not silently miss on casing alone.
        return (
            (platform or "").strip().lower(),
            (lookup_type or "").strip().lower(),
            (value or "").strip().lower(),
        )

    def get(self, platform: str, lookup_type: str, value: str) -> Optional[str]:
        key = self._key(platform, lookup_type, value)
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            if entry.expires_at <= now:
                del self._store[key]
                return None
            return entry.resolved_id

    def set(self, platform: str, lookup_type: str, value: str, resolved_id: str) -> None:
        if not resolved_id:
            return  # never cache a miss/empty -- would mask a later real resolve
        key = self._key(platform, lookup_type, value)
        with self._lock:
            self._store[key] = _Entry(resolved_id=resolved_id, expires_at=time.monotonic() + self._ttl_s)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._store)


# Singleton -- one cache per FORGE server process (the whole point of "session-scoped").
CACHE = ResolveCache()
