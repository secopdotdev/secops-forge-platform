"""FalconClient — async wrapper around FalconPy service classes.

FalconPy is synchronous (the CrowdStrike
FalconPy SDK has no async client). Every call runs inside asyncio.to_thread. Uses
falconpy.Alerts exclusively — falconpy.Detects was decommissioned
2025-09-30 (spec §9); this module must never import Detects.
"""
from __future__ import annotations

import asyncio
from typing import Any, AsyncIterator, Callable, Literal

import falconpy
from falconpy import OAuth2, Alerts, Hosts, IOC, SpotlightVulnerabilities  # noqa: F401  (re-exported for callers)

from shared.pagination import PaginationError, paginate_falcon
from shared.platform.base import PlatformClient

_CLOUD_BASE_URLS = {
    "us-1": "https://api.crowdstrike.com",
    "us-2": "https://api.us-2.crowdstrike.com",
    "eu-1": "https://api.eu-1.crowdstrike.com",
    "us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
}


def _resolve_service(service: "str | type") -> type:
    """A falconpy service class from its class name (or the class itself)."""
    if not isinstance(service, str):
        return service
    cls = getattr(falconpy, service, None)
    if not isinstance(cls, type):
        raise ValueError(f"unknown falconpy service {service!r}")
    return cls


class FalconClient(PlatformClient):
    """Async client for FalconPy-based CrowdStrike API calls.

    Unlike other PlatformClient subclasses, FalconClient does not use
    httpx. It wraps FalconPy's synchronous service classes (Hosts, Alerts,
    IOC) via asyncio.to_thread and manages tokens through FalconPy's OAuth2
    object.
    """

    def __init__(self, auth: OAuth2) -> None:
        # Don't call super().__init__ — we don't use httpx or AppConfig
        self._auth = auth

    @property
    def auth(self):
        return self._auth

    def service(self, service: "str | type"):
        """Instantiate a FalconPy service (class or class name) reusing this client's OAuth2 token cache."""
        return _resolve_service(service)(auth_object=self._auth)

    @classmethod
    def from_credentials(
        cls,
        *,
        client_id: str,
        client_secret: str,
        cloud: str = "us-1",
        base_url: str | None = None,
        ssl_verify: bool | None = None,
        proxy: Any = None,
    ) -> "FalconClient":
        """Build a client from explicit credentials.

        An explicit ``base_url`` wins and is passed through unchanged; otherwise
        it is derived from ``cloud`` (unknown cloud falls back to us-1).
        """
        if base_url is None:
            base_url = _CLOUD_BASE_URLS.get(cloud, _CLOUD_BASE_URLS["us-1"])
        kw: dict[str, Any] = {
            "client_id": client_id, "client_secret": client_secret, "base_url": base_url,
        }
        if ssl_verify is not None:
            kw["ssl_verify"] = ssl_verify
        if proxy:
            kw["proxy"] = proxy
        return cls(OAuth2(**kw))

    async def aclose(self) -> None:
        """Idempotent; FalconPy holds no connection pool for us to close."""
        self._closed = True

    @classmethod
    def create(cls, scope: Literal["ro", "rw"]) -> "FalconClient":
        """Create a FalconClient for the given scope (ro or rw).

        Reads FALCON_{RO,RW}_CLIENT_ID, FALCON_{RO,RW}_CLIENT_SECRET,
        and FALCON_CLOUD env vars.
        """
        from shared.platform import registry
        from shared.platform.credentials import resolve_client

        res = resolve_client(registry.get("falcon"), scope=scope, cfg=None)
        return cls.from_credentials(**res.options)

    async def _token(self) -> str:
        """Acquire a bearer token from FalconPy's OAuth2 object.

        FalconPy manages token refresh internally; this method fetches it
        via asyncio.to_thread to avoid blocking.
        """
        def _get_token() -> str:
            return self._auth.token()

        return await asyncio.to_thread(_get_token)

    async def __aenter__(self) -> "FalconClient":
        """No-op context manager entry (unlike PlatformClient, we don't use
        httpx.AsyncClient)."""
        return self

    async def __aexit__(self, *exc: object) -> None:
        """No-op context manager exit."""
        pass

    async def call(self, service_class: "str | type", method: str, **kwargs: Any) -> list:
        """Run a FalconPy method in a worker thread. Returns
        body["resources"] on 2xx, raises RuntimeError from body["errors"]
        otherwise."""
        def _invoke() -> list:
            svc = _resolve_service(service_class)(auth_object=self._auth)
            resp = getattr(svc, method)(**kwargs)
            status_code = resp["status_code"]
            body = resp["body"]
            if status_code not in (200, 201):
                errs = "; ".join(
                    f"[{e.get('code')}] {e.get('message')}" for e in body.get("errors", [])
                )
                raise RuntimeError(f"Falcon {method} HTTP {status_code}: {errs}")
            return body.get("resources") or []

        return await asyncio.to_thread(_invoke)

    async def call_raw(self, service_class: "str | type", method: str, **kwargs: Any) -> dict:
        """Run a FalconPy method in a worker thread. Returns the full body dict on 2xx,
        raises RuntimeError from body["errors"] otherwise. Use this for methods like
        IdentityProtection.graphql() that don't return resources."""
        def _invoke() -> dict:
            svc = _resolve_service(service_class)(auth_object=self._auth)
            resp = getattr(svc, method)(**kwargs)
            status_code = resp["status_code"]
            body = resp["body"]
            if status_code not in (200, 201):
                errs = "; ".join(
                    f"[{e.get('code')}] {e.get('message')}" for e in body.get("errors", [])
                )
                raise RuntimeError(f"Falcon {method} HTTP {status_code}: {errs}")
            return body

        return await asyncio.to_thread(_invoke)

    async def paginate(
        self,
        service: "str | type",
        op: str,
        *,
        style: Literal["offset", "scroll", "after"] = "offset",
        page_size: int = 5000,
        **kwargs: Any,
    ) -> AsyncIterator[str]:
        """Yield resource IDs from a FalconPy query method via shared.pagination.paginate_falcon."""
        def _query(**kw: Any) -> dict:
            return getattr(self.service(service), op)(**kw)

        async for rid in paginate_falcon(_query, style=style, page_size=page_size, **kwargs):
            yield rid

    async def pages(
        self,
        service: "str | type",
        op: str,
        *,
        next_cursor: Callable[[dict], Any],
        advance: Callable[[dict, Any], dict],
        max_pages: int = 10_000,
        **kwargs: Any,
    ) -> AsyncIterator[dict]:
        """Yield each raw response body of a cursor-paginated call.

        Stops when ``next_cursor(body)`` is falsy; raises PaginationError when a
        cursor repeats or ``max_pages`` is exceeded; continues with
        ``kw = advance(kw, cursor)``.
        """
        kw = kwargs
        seen: set = set()
        count = 0
        while True:
            body = await self.call_raw(service, op, **kw)
            count += 1
            yield body
            cursor = next_cursor(body)
            if not cursor:
                return
            if cursor in seen:
                raise PaginationError("Falcon cursor repeats — server is not advancing")
            if count >= max_pages:
                raise PaginationError(f"exceeded max_pages={max_pages}")
            seen.add(cursor)
            kw = advance(kw, cursor)

    async def paginate_hosts(self, fql_filter: str = "") -> AsyncIterator[str]:
        """Scroll-paginate all matching host IDs via Hosts.query_devices_by_filter_scroll."""
        async for device_id in self.paginate(
            "Hosts", "query_devices_by_filter_scroll",
            style="scroll", page_size=10000, fql_filter=fql_filter,
        ):
            yield device_id

    async def paginate_alerts(self, fql_filter: str = "") -> AsyncIterator[dict]:
        """Paginate alert composite IDs via Alerts.query_alerts_v2 (offset style)."""
        async for alert_id in self.paginate(
            "Alerts", "query_alerts_v2",
            style="offset", page_size=5000, fql_filter=fql_filter,
        ):
            yield alert_id
