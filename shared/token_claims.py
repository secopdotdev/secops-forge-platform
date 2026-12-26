"""Permission names from access tokens this process already acquired (no network, no probes).

Keeps ONLY: (audience, client_id, tenant_id) -> frozenset of permission names from the token's
``roles`` (app-only) and ``scp`` (delegated) claims. Client and tenant ids come from the CALLER,
never from the token. No token, signature or other claim is kept or logged. In-memory, per
process. Every lock clears it: shared/secrets.py lock_ro()/lock_rw() call clear(), and so do the
api/secrets.py routes. clear() bumps an epoch, and an observation whose inputs were read before the
bump is never recorded (an acquisition in flight, or an app built, before a lock).
"""
from __future__ import annotations

import base64
import json
import threading
import urllib.parse
from typing import Optional

_LOCK = threading.Lock()
_OBSERVED: dict[tuple[str, str, str], frozenset[str]] = {}
_BY_FLOW: dict[tuple[str, str, str], dict[str, frozenset[str]]] = {}
_EPOCH = 0


def _payload(access_token: str) -> Optional[dict]:
    try:
        parts = access_token.split(".")
        if len(parts) != 3:
            return None
        seg = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(seg.encode("ascii")))
    except Exception:  # noqa: BLE001 - opaque or malformed token: record nothing
        return None
    return payload if isinstance(payload, dict) else None


def token_flow(access_token: str) -> Optional[str]:
    """"user" (non-empty scp), "app" (idtyp app or non-empty roles list), else None (ambiguous or malformed: never judged)."""
    payload = _payload(access_token)
    if payload is None:
        return None
    scp, roles = payload.get("scp"), payload.get("roles")
    if isinstance(scp, str) and scp:
        return "user"
    if payload.get("idtyp") == "app" or (isinstance(roles, list) and roles):
        return "app"
    return None


def permission_names(access_token: str) -> Optional[frozenset[str]]:
    """roles + scp from a JWT payload; None when the token is not a decodable JWT or a claim has an unreadable shape."""
    payload = _payload(access_token)
    if payload is None:
        return None
    roles = payload.get("roles")
    scp = payload.get("scp")
    if roles is not None and not isinstance(roles, list):
        return None  # an unreadable shape is "not observed", never read as an empty set (M-3)
    if scp is not None and not isinstance(scp, str):
        return None
    names: set[str] = set()
    if roles:
        names.update(r for r in roles if isinstance(r, str))
    if scp:
        names.update(scp.split())
    return frozenset(names)


def audience_of(scope: str) -> str:
    s = scope.strip()
    s = s[: -len("/.default")] if s.endswith("/.default") else s
    s = s.rstrip("/")
    parts = urllib.parse.urlsplit(s)
    if not (parts.scheme and parts.netloc):
        return s
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path}"


def epoch() -> int:
    """Bumped by every clear(). Read before an acquisition starts; an app records it at build time."""
    with _LOCK:
        return _EPOCH


def observe(scope: str, client_id: str, tenant_id: str, access_token: str, since: Optional[int] = None) -> None:
    names = permission_names(access_token)
    if names is None:
        return
    flow = token_flow(access_token) or "unknown"
    key = (audience_of(scope), client_id.strip().lower(), tenant_id.strip().lower())
    with _LOCK:
        if since is not None and since != _EPOCH:
            return  # a lock ran after the inputs were read: these names are stale (I-1, F1/F2)
        _OBSERVED[key] = names
        _BY_FLOW.setdefault(key, {})[flow] = names


def snapshot() -> dict[tuple[str, str, str], frozenset[str]]:
    with _LOCK:
        return dict(_OBSERVED)


def snapshot_by_flow() -> dict[tuple[str, str, str], dict[str, frozenset[str]]]:
    with _LOCK:
        return {k: dict(v) for k, v in _BY_FLOW.items()}


def clear() -> None:
    global _EPOCH
    with _LOCK:
        _OBSERVED.clear()
        _BY_FLOW.clear()
        _EPOCH += 1
