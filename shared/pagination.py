"""Generic pagination generators for Graph, ARM, and FalconPy.

Each function is a thin async generator. Graph/ARM page fetches go through
shared.http.retry_send (429/503 Retry-After backoff); the generators add no
retry logic of their own.
"""
from __future__ import annotations

import asyncio
from typing import Any, AsyncIterator, Callable, Literal, Optional
from urllib.parse import urlsplit

import httpx

from shared.http import bearer_headers, retry_send

_DEFAULT_MAX_PAGES = 10_000


class PaginationError(RuntimeError):
    """A continuation link/cursor was unsafe (cross-origin), looping, or unbounded."""


def _origin(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    return parts.scheme.lower(), (parts.hostname or "").lower()


def next_link(body: dict, *, arm: bool = False, relation: str = "") -> Optional[str]:
    """The only place the continuation keys are spelled.

    OData: ``<relation>@odata.nextLink`` (relation "" = the page's own link,
    "alerts" = a nested expansion). ARM: the bare ``nextLink``.
    """
    if arm:
        return body.get("nextLink")
    return body.get(f"{relation}@odata.nextLink")


def _check_next(first_url: str, next_url: str, seen: set[str], pages: int, max_pages: int) -> None:
    if _origin(next_url) != _origin(first_url):
        raise PaginationError(f"next link origin {_origin(next_url)} differs from {_origin(first_url)}")
    if next_url in seen:
        raise PaginationError("next link repeats an already-fetched page")
    if pages >= max_pages:
        raise PaginationError(f"exceeded max_pages={max_pages}")


async def paginate_graph(
    client: httpx.AsyncClient,
    token: str,
    url: str,
    *,
    params: Optional[dict] = None,
    result_key: str = "value",
    extra_headers: Optional[dict] = None,
    max_pages: int = _DEFAULT_MAX_PAGES,
) -> AsyncIterator[dict]:
    """Yield items from a Microsoft Graph @odata.nextLink paginated endpoint.

    The nextLink URL is treated as fully opaque (it carries its own encoded
    $skiptoken) — params are only sent on the first request.
    """
    next_url: Optional[str] = url
    next_params = params
    seen: set[str] = set()
    pages = 0
    while next_url:
        seen.add(next_url)
        pages += 1
        resp = await retry_send(
            client, "get", next_url,
            headers={**bearer_headers(token), **(extra_headers or {})}, params=next_params,
        )
        resp.raise_for_status()
        body = resp.json()
        for item in body.get(result_key, []):
            yield item
        next_url = next_link(body)
        next_params = None
        if next_url:
            _check_next(url, next_url, seen, pages, max_pages)


async def paginate_arm(
    client: httpx.AsyncClient,
    token: str,
    url: str,
    *,
    params: Optional[dict] = None,
    max_pages: int = _DEFAULT_MAX_PAGES,
) -> AsyncIterator[dict]:
    """Yield items from an Azure ARM nextLink paginated endpoint.

    ARM's continuation key is the bare "nextLink" (not "@odata.nextLink") —
    a genuinely different field name from Graph.
    """
    next_url: Optional[str] = url
    next_params = params
    seen: set[str] = set()
    pages = 0
    while next_url:
        seen.add(next_url)
        pages += 1
        resp = await retry_send(
            client, "get", next_url, headers=bearer_headers(token), params=next_params,
        )
        resp.raise_for_status()
        body = resp.json()
        for item in body.get("value", []):
            yield item
        next_url = next_link(body, arm=True)
        next_params = None
        if next_url:
            _check_next(url, next_url, seen, pages, max_pages)


async def paginate_falcon(
    fn: Callable[..., dict],
    *,
    style: Literal["offset", "scroll", "after"] = "offset",
    page_size: int = 5000,
    fql_filter: str = "",
    **extra_kwargs: Any,
) -> AsyncIterator[str]:
    """Yield resource IDs from a synchronous FalconPy query method.

    fn is called via asyncio.to_thread (FalconPy is synchronous — see
    shared/platform/falcon.py).

    style="offset"  — integer offset/total in body.meta.pagination (most
                       query_* endpoints).
    style="scroll"  — string cursor in body.meta.pagination.offset (used as
                       the next "offset" kwarg verbatim).
    style="after"   — string after-token in body.meta.pagination.after
                       (get_alerts_combined-style endpoints).
    """
    offset: Any = 0 if style == "offset" else ""
    while True:
        kwargs: dict[str, Any] = dict(extra_kwargs, limit=page_size)
        if fql_filter:
            kwargs["filter"] = fql_filter
        if style == "offset":
            kwargs["offset"] = offset
        elif style in ("scroll", "after"):
            if offset:
                kwargs["offset"] = offset

        resp = await asyncio.to_thread(fn, **kwargs)
        body = resp.get("body", {})
        resources = body.get("resources") or []
        for rid in resources:
            yield rid

        pagination = body.get("meta", {}).get("pagination", {})
        if style == "offset":
            total = pagination.get("total", 0)
            new_offset = pagination.get("offset", 0)
            if not resources:
                break
            if new_offset + len(resources) >= total:
                # FalconPy's offset pagination reports the offset of the page
                # just returned; advance by what we consumed.
                break
            offset = new_offset + len(resources)
        else:
            next_cursor = pagination.get("offset") or pagination.get("after")
            if not next_cursor or not resources:
                break
            offset = next_cursor
