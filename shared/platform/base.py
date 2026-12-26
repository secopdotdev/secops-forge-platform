"""PlatformClient ABC — the async-context-manager base every platform client
(GraphClient, DefenderClient, SentinelClient, ArmClient, FalconClient)
subclasses.

Deliberately thin: token acquisition and HTTP send/retry are delegated to the
functions this repo already ships and the scripts already depend on
(shared.http.retry_send/bearer_headers/make_client, shared.errors.
classify_and_raise) — this class adds no new retry/backoff/auth logic of its
own.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Optional

import httpx

from shared.config import AppConfig
from shared.http import bearer_headers, make_client, retry_send
from shared.pagination import paginate_graph


class PlatformClient(ABC):
    """Async context manager wrapping an httpx.AsyncClient with token
    acquisition and shared.http.retry_send-backed retry.

    Subclasses set the class attribute `_base` (platform base URL) and
    implement `_token()`.
    """

    _base: str = ""

    def __init__(self, cfg: AppConfig) -> None:
        self._cfg = cfg
        self._client: Optional[httpx.AsyncClient] = None

    def _http(self) -> httpx.AsyncClient:
        """The underlying client, opened on first use — AddonContext hands out
        clients without an `async with`, so every call path must open lazily."""
        if self._client is None:
            self._client = make_client(self._cfg)
        return self._client

    async def aclose(self) -> None:
        """Close the HTTP client idempotently."""
        if self._client is not None:
            client, self._client = self._client, None
            await client.aclose()

    async def __aenter__(self) -> "PlatformClient":
        self._http()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    @abstractmethod
    async def _token(self) -> str:
        """Acquire (or reuse a cached) bearer token for this platform."""
        raise NotImplementedError

    async def get(self, path: str, *, params: Optional[dict] = None) -> httpx.Response:
        token = await self._token()
        return await retry_send(
            self._http(), "get", self._base + path,
            headers=bearer_headers(token), params=params,
        )

    async def post(self, path: str, *, json: Optional[dict] = None) -> httpx.Response:
        token = await self._token()
        return await retry_send(
            self._http(), "post", self._base + path,
            headers=bearer_headers(token), json=json,
        )

    async def patch(self, path: str, *, json: Optional[dict] = None) -> httpx.Response:
        token = await self._token()
        return await retry_send(
            self._http(), "patch", self._base + path,
            headers=bearer_headers(token), json=json,
        )

    async def delete(self, path: str, *, params: Optional[dict] = None) -> httpx.Response:
        token = await self._token()
        return await retry_send(
            self._http(), "delete", self._base + path,
            headers=bearer_headers(token), params=params,
        )

    async def put(self, path: str, *, json: Optional[dict] = None, content: Optional[bytes] = None, headers: Optional[dict] = None) -> httpx.Response:
        token = await self._token()
        hdrs = bearer_headers(token)
        if headers:
            hdrs.update(headers)
        return await retry_send(
            self._http(), "put", self._base + path,
            headers=hdrs, json=json, content=content,
        )

    async def paginate(
        self,
        path: str,
        *,
        select: Optional[str] = None,
        odata_filter: Optional[str] = None,
        max_pages: int = 2000,
    ) -> list[dict]:
        """Paginate an OData endpoint, following @odata.nextLink until exhausted.

        Delegates to shared.pagination.paginate_graph: raises PaginationError on
        a foreign-origin or repeated link, or when max_pages is exhausted.

        Args:
            path: API path (relative to base URL)
            select: OData $select parameter (column projection)
            odata_filter: OData $filter parameter
            max_pages: Maximum pages to follow (safety bound against infinite loops)

        Returns:
            List of all row dicts accumulated across pages
        """
        token = await self._token()
        params: dict[str, str] = {}
        if select:
            params["$select"] = select
        if odata_filter:
            params["$filter"] = odata_filter

        return [
            row
            async for row in paginate_graph(
                self._http(), token, self._base + path,
                params=params, max_pages=max_pages,
            )
        ]
