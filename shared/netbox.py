"""Shared NetBox IPAM/DCIM fetch helpers.

Single source of truth for talking to the NetBox REST API (read-only, Token auth).
Used by:
  kpi-reporting/netbox-ipam-export.py    — full multi-endpoint CSV export
  kpi-reporting/netbox-sentinel-push.py  — curated ip-address ingestion into Sentinel
"""
from __future__ import annotations

import sys
from typing import Any

import httpx

from shared.http import retry_send


def clean_base_url(url: str) -> str:
    """Normalize a NetBox base URL to end in a single '/api', no trailing slash."""
    trimmed = url.strip().rstrip("/")
    if trimmed.endswith("/api"):
        return trimmed
    return f"{trimmed}/api"


def build_headers(token: str) -> dict[str, str]:
    """NetBox Token-auth headers (read-only token)."""
    return {"Authorization": f"Token {token}", "Accept": "application/json"}


async def fetch_all(
    client: httpx.AsyncClient,
    base_url: str,
    api_path: str,
    headers: dict[str, str],
    page_size: int,
) -> list[dict[str, Any]]:
    """Return every record from a NetBox list endpoint by following ``next``.

    No ``brief``/``fields``/``limit=0`` — the full default serialization is retained so no
    field is trimmed. Pagination follows the absolute ``next`` URL NetBox returns, which
    already carries limit/offset. Progress is logged to stderr.
    """
    url: str | None = f"{base_url}/{api_path}/"
    params: dict[str, Any] | None = {"limit": page_size}
    rows: list[dict[str, Any]] = []
    page = 0
    while url:
        page += 1
        resp = await retry_send(client, "get", url, headers=headers, params=params)
        resp.raise_for_status()
        payload = resp.json()
        results = payload.get("results") or []
        rows.extend(results)
        print(
            f"{api_path} page {page}: +{len(results)} "
            f"(total {len(rows)} / {payload.get('count', '?')})",
            file=sys.stderr,
        )
        url = payload.get("next")
        params = None  # `next` is absolute and already contains limit/offset
    return rows
