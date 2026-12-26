"""api/logs.py -- serves the Web UI activity feed from the in-memory ring buffer.

GET /api/logs?since=<seq>&level=<min> -- polled by the dashboard. Not SSE/WebSocket;
matches the rest of FORGE's polling architecture.
"""
from __future__ import annotations

import logging
from typing import Optional

from fastapi import APIRouter, Query

from shared.log_ring import get_ring_handler

LOG = logging.getLogger(__name__)
router = APIRouter()


@router.get("")
async def get_logs(
    since: int = Query(0, ge=0, description="Return only entries with seq > since"),
    level: Optional[str] = Query(None, description="Minimum level, e.g. WARNING"),
) -> dict:
    ring = get_ring_handler()
    entries = ring.since(since, min_level=level)
    return {"entries": entries, "latest_seq": ring.latest_seq()}
