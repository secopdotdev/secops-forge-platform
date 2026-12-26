"""api/resolve.py -- session-scoped ID-resolution cache endpoints (FORGE-03).

Local-loopback-only by convention (FORGE binds 127.0.0.1, see server.py's CORS comment).
Consulted by Action-registry scripts via FORGE_CACHE_URL (set into the FORGE server
process's own os.environ at real app startup -- server.py's ``_lifespan`` -- and inherited
unmodified by every action subprocess, since api/actions.py's ``_run()`` never overrides
``env=``, per CRIT-01) so a hostname->device-id or UPN->user-id resolution made by one
action is reused by a later action in the same operator session instead of re-resolving
via a live API call every time.
"""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel

from api.resolve_cache import CACHE

router = APIRouter()


class CacheSetBody(BaseModel):
    platform: str
    lookup_type: str
    value: str
    resolved_id: str


@router.get("")
async def resolve_cache_get(platform: str, lookup_type: str, value: str) -> dict:
    """Best-effort lookup. Never errors on a miss -- callers fall through to real resolution."""
    resolved = CACHE.get(platform, lookup_type, value)
    return {"hit": resolved is not None, "resolved_id": resolved}


@router.post("")
async def resolve_cache_set(body: CacheSetBody) -> dict:
    """Store a resolution just made by an action script. Empty resolved_id is a silent no-op."""
    CACHE.set(body.platform, body.lookup_type, body.value, body.resolved_id)
    return {"status": "ok"}
