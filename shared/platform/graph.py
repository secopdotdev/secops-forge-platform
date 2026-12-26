"""GraphClient — Microsoft Graph security/identity endpoints.

Credential convention matches every existing Graph-calling script in this
repo (verified against investigations/risky-user-check.py this session):
DEFENDER_RO_CLIENT_ID/SECRET with DEFENDER_RW_* fallback via
resolve_app_credentials, and DEFENDER_TENANT_ID falling back to
AZURE_TENANT_ID via getenv_required's fallback-chain support. This is NOT
the spec's invented naming — it is what the repo already does.
"""
from __future__ import annotations

import contextlib
import logging
import os
import re
import time
from typing import Any, AsyncIterator, Optional, Sequence
from urllib.parse import quote, urlsplit

import httpx

from shared.auth import AuthError, acquire_token_async, get_confidential_app
from shared.config import AppConfig
from shared.http import bearer_headers, retry_send
from shared.pagination import PaginationError, next_link, paginate_graph
from shared.platform.base import PlatformClient

_SCOPE = "https://graph.microsoft.com/.default"
SCOPE = _SCOPE  # public: single source of truth for api/tools.py probes
_DETECTION_RULES_URL = "https://graph.microsoft.com/beta/security/rules/detectionRules"
_LOG = logging.getLogger(__name__)

# Fail-back (READS ONLY): a Graph 403 that is an authorization denial is retried once
# on each remaining app in order. UNVERIFIED: the vendor documentation
# does NOT confirm the permission-gap code strings (``Authorization_RequestDenied``
# and ``accessDenied`` were not found on any page), so GRAPH_AUTHZ_CODES stays empty = "any 403 whose code is
# not a documented NON-permission code, or whose body is unreadable"; the code is logged for observation.
# Fill it only from an observed or documented list: a non-empty set restricts fail-back to it.
GRAPH_AUTHZ_CODES: frozenset[str] = frozenset()
# Documented by the vendor as 403s that are NOT a permission gap (conditional access, EWS policy): never failed back.
GRAPH_NON_PERMISSION_CODES = frozenset({"insufficient_claims", "erroraccessdenied"})  # compared lower-case
_STICKY_SECONDS = 15 * 60
_ID_FREE = re.compile(r"^[A-Za-z][A-Za-z0-9_.]{0,39}$")
_SAFE_CODE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def _rel_path(path_or_url: str) -> str:
    """``/a/b/...`` without query or API version, whether given a path or a full Graph URL."""
    segs = [x for x in urlsplit(path_or_url).path.split("/") if x]
    if segs and segs[0] in ("v1.0", "beta"):
        segs = segs[1:]
    return "/" + "/".join(segs)


def _route(path_or_url: str) -> str:
    """The first two path segments: the unit a working fail-back app is remembered for."""
    return "/" + "/".join(_rel_path(path_or_url).split("/")[1:3])


def _loggable_route(route: str) -> str:
    return "/" + "/".join(x if _ID_FREE.match(x) else "{id}" for x in route.split("/")[1:])


def _denial_code(resp: httpx.Response) -> Optional[str]:
    """The Graph ``error.code`` of a response, or None when the body is unreadable."""
    try:
        code = resp.json()["error"]["code"]
    except Exception:  # noqa: BLE001 - any unparseable body counts as unreadable
        return None
    return code if isinstance(code, str) else None


def _same_origin(a: str, b: str) -> bool:
    pa, pb = urlsplit(a), urlsplit(b)
    return (pa.scheme.lower(), (pa.hostname or "").lower()) == (pb.scheme.lower(), (pb.hostname or "").lower())


class GraphClient(PlatformClient):
    _base = "https://graph.microsoft.com/v1.0"
    _scope = _SCOPE

    def __init__(self, cfg: AppConfig) -> None:
        super().__init__(cfg)
        self._app = None  # set by from_env(); a bare GraphClient(cfg) requires
                           # the caller to set self._app before first use in tests
        self._failbacks: list[tuple[str, Any]] = []   # READ fail-back (prefix, app or zero-arg app factory); empty = none
        self._built: dict[int, Any] = {}              # id(factory) -> the app it built (first use, then reused)
        self._primary_key = "primary"
        self._sticky: dict[str, tuple[str, Any, float]] = {}   # route -> (key, app, expires_at)
        self._clock = time.monotonic

    @property
    def app(self):
        return self._app

    @classmethod
    def from_env(cls, cfg: AppConfig) -> "GraphClient":
        from shared.platform import registry
        from shared.platform.credentials import attach_read_failbacks, resolve_client

        spec = registry.get("graph")
        res = resolve_client(spec, cfg=cfg, app_factory=get_confidential_app)
        self = cls(cfg)
        self._app = res.app
        attach_read_failbacks(self, spec, env=os.environ, cfg=cfg, tenant_id=res.tenant_id,
                              primary=res.pair, app_factory=get_confidential_app)
        return self

    @classmethod
    def from_app(cls, cfg: AppConfig, app) -> "GraphClient":
        """Build a GraphClient from an already-constructed MSAL confidential-client
        app — the public seam for callers building per-tenant/explicit-credential
        clients (previously a `client._app = app` reach-in from outside this module)."""
        self = cls(cfg)
        self._app = app
        return self

    async def _token(self) -> str:
        return await acquire_token_async(self._app, [self._scope])

    def set_failbacks(self, items: Sequence[tuple[str, Any]], *, primary_key: str = "primary") -> None:
        """Apps tried in order after the primary on an authorization 403: ``[(prefix, app_or_factory), ...]``. A
        callable is a zero-argument factory, called on first need and remembered (an MSAL app does a network
        authority discovery when built). READS ONLY: writes never fail back. ``self._app`` is never replaced."""
        seen = {id(self._app)}
        self._failbacks = []
        for key, app in items:
            if id(app) not in seen:
                seen.add(id(app))
                self._failbacks.append((str(key), app))
        self._primary_key = primary_key
        self._sticky.clear()
        self._built.clear()

    def _failback_app(self, entry: Any) -> Any:
        """The MSAL app for a failback entry, building it on first use. May raise whatever the factory raises."""
        if not callable(entry):
            return entry
        if id(entry) not in self._built:
            self._built[id(entry)] = entry()
        return self._built[id(entry)]

    @property
    def failback_keys(self) -> tuple[str, ...]:
        return tuple(k for k, _ in self._failbacks)

    @staticmethod
    def _failback_allowed(method: str, rel: str) -> bool:
        """The ONLY reads that may fail back: GET, and POST to the hunting query. Everything else never."""
        return method == "get" or (method == "post" and rel == "/security/runHuntingQuery")

    def _is_authz_denial(self, resp: httpx.Response) -> bool:
        code = _denial_code(resp)
        if code is None:
            return True  # unreadable body
        if code.lower() in GRAPH_NON_PERMISSION_CODES:
            return False
        return not GRAPH_AUTHZ_CODES or code in GRAPH_AUTHZ_CODES

    async def _route_token(self, route: str) -> str:
        """The token for ``route``: the remembered fail-back app's while it is fresh, else the primary's."""
        hit = self._sticky.get(route)
        if hit and self._clock() < hit[2]:
            return await acquire_token_async(hit[1], [self._scope])
        return await self._token()

    async def _read_send(self, method: str, url: str, *, headers: Optional[dict] = None, **kw: Any) -> tuple[httpx.Response, str]:
        """Send a READ, failing back to the next app on an authorization 403. Returns (response, token used).
        Anything but an allowed read, or a client with no fail-backs, makes exactly one primary attempt."""
        rel, route = _rel_path(url), _route(url)
        if not self._failbacks or not self._failback_allowed(method, rel):
            token = await self._token()
            return await retry_send(self._http(), method, url, headers={**bearer_headers(token), **(headers or {})}, **kw), token
        chain = [(self._primary_key, self._app), *self._failbacks]
        hit = self._sticky.get(route)
        if hit and self._clock() < hit[2]:
            chain.sort(key=lambda kv: kv[0] != hit[0])  # stable: the remembered app first
        original = prev = None   # the primary's 403 (else the first one seen); previous denial (key, code)
        for key, entry in chain:
            primary = entry is self._app
            try:
                app = entry if primary else self._failback_app(entry)
            except Exception:  # noqa: BLE001 - a failback app that cannot be built is skipped; its text is never logged
                _LOG.info("graph failback: %s skipped %s (app unavailable)", _loggable_route(route), key)
                continue
            try:
                token = await (self._token() if primary else acquire_token_async(app, [self._scope]))
            except AuthError:
                if primary:
                    raise  # a dead primary is never masked by a failback, whatever the order
                _LOG.info("graph failback: %s skipped %s (no token)", _loggable_route(route), key)
                continue
            resp = await retry_send(self._http(), method, url, headers={**bearer_headers(token), **(headers or {})}, **kw)
            if prev:
                _LOG.info("graph failback: %s 403 (%s) with %s; retried with %s -> %s",
                          _loggable_route(route), prev[1], prev[0], key, resp.status_code)
            if resp.status_code != 403 or not self._is_authz_denial(resp):
                if not primary and resp.status_code not in (401, 429) and resp.status_code < 500:
                    if not (hit and hit[0] == key and self._clock() < hit[2]):  # never extend a live memory
                        self._sticky[route] = (key, app, self._clock() + _STICKY_SECONDS)
                elif primary:
                    self._sticky.pop(route, None)
                return resp, token
            self._sticky.pop(route, None)  # a remembered app that now denies is forgotten
            if original is None or primary:
                original = resp
            code = _denial_code(resp)
            prev = (key, code if code and _SAFE_CODE.match(code) else "unreadable")
        if original is None:  # unreachable: the primary either answers or raises above
            raise AuthError("graph read: no app could be tried. Fix: check the Graph credential pairs")
        return original, ""  # the original 403; the caller raises on it, the token is unused

    async def get(self, path: str, *, params: Optional[dict] = None) -> httpx.Response:
        if not self._failbacks:
            return await super().get(path, params=params)
        return (await self._read_send("get", self._base + path, params=params))[0]

    async def post(self, path: str, *, json: Optional[dict] = None) -> httpx.Response:
        if not self._failbacks or not self._failback_allowed("post", path):
            return await super().post(path, json=json)
        return (await self._read_send("post", self._base + path, json=json))[0]

    async def _paged(self, url: str, *, params: Optional[dict] = None, extra_headers: Optional[dict] = None) -> AsyncIterator[dict]:
        """paginate_graph, but the FIRST page may fail back; later pages use that page's (sticky) token."""
        if not self._failbacks:
            token = await self._token()
            async for item in paginate_graph(self._http(), token, url, params=params, extra_headers=extra_headers):
                yield item
            return
        resp, token = await self._read_send("get", url, headers=extra_headers, params=params)
        resp.raise_for_status()
        body = resp.json()
        for item in body.get("value", []):
            yield item
        nxt = next_link(body)
        if nxt:
            if not _same_origin(url, nxt):
                raise PaginationError(f"nextLink origin differs from {url}: {nxt}")
            async with contextlib.aclosing(paginate_graph(self._http(), token, nxt, extra_headers=extra_headers)) as gen:
                async for item in gen:
                    yield item

    async def paginate(self, path: str, *, params: Optional[dict] = None, extra_headers: Optional[dict] = None) -> AsyncIterator[dict]:
        async for item in self._paged(self._base + path, params=params, extra_headers=extra_headers):
            yield item

    async def run_hunting_query(self, kql: str, timespan: str | None = "P30D") -> list[dict]:
        """POST /security/runHuntingQuery -> list of row dicts.

        ``timespan=None`` omits the "Timespan" key entirely; any other value
        (including the empty string) is sent through unchanged.
        """
        payload: dict = {"Query": kql}
        if timespan is not None:
            payload["Timespan"] = timespan
        resp = await self.post(
            "/security/runHuntingQuery",
            json=payload,
        )
        resp.raise_for_status()
        return resp.json().get("results", [])

    async def run_hunting_query_with_schema(self, kql: str, timespan: str = "PT1H") -> dict:
        """Run a v1.0 hunting query and retain its result schema."""
        response = await self.post(
            "/security/runHuntingQuery",
            json={"Query": kql, "Timespan": timespan},
        )
        response.raise_for_status()
        data = response.json()
        if not isinstance(data.get("schema"), list):
            raise ValueError("Graph hunting response has no schema")
        return data

    async def list_detection_rules(self) -> list[dict]:
        """List all Graph beta custom detection rules."""
        return [rule async for rule in self._paged(_DETECTION_RULES_URL)]

    async def get_detection_rule(self, rule_id: str) -> dict | None:
        """Fetch one Graph beta custom detection rule, or None for 404."""
        response, _ = await self._read_send("get", f"{_DETECTION_RULES_URL}/{quote(rule_id, safe='')}")
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return response.json()

    async def create_detection_rule(self, payload: dict) -> dict:
        """Create one Graph beta custom detection rule."""
        token = await self._token()
        response = await retry_send(
            self._http(), "post", _DETECTION_RULES_URL,
            headers=bearer_headers(token), json=payload,
        )
        response.raise_for_status()
        if response.status_code != 201:
            raise ValueError(f"Graph create returned HTTP {response.status_code}, expected 201")
        return response.json()

    async def list_alerts(self, filter_expr: str = "") -> AsyncIterator[dict]:
        """GET /security/alerts_v2 with an optional OData $filter, paginated."""
        params = {"$filter": filter_expr} if filter_expr else None
        async for alert in self.paginate("/security/alerts_v2", params=params):
            yield alert

    async def update_alert(self, alert_id: str, **fields: object) -> None:
        """PATCH /security/alerts_v2/{id}."""
        resp = await self.patch(f"/security/alerts_v2/{alert_id}", json=dict(fields))
        resp.raise_for_status()

    async def list_risky_users(self, min_risk: str = "medium") -> AsyncIterator[dict]:
        """GET /identityProtection/riskyUsers, fully paginated (fixes the
        $top=100 silent-truncation bug in investigations/risky-user-check.py
        script)."""
        levels = ["medium", "high"] if min_risk == "medium" else ["high"]
        level_filter = " or ".join(f"riskLevel eq '{lv}'" for lv in levels)
        params = {
            "$filter": level_filter,
            "$select": "id,userPrincipalName,riskLevel,riskState,riskLastUpdatedDateTime",
            "$top": "100",
        }
        async for user in self.paginate("/identityProtection/riskyUsers", params=params):
            yield user

    async def list_incidents(
        self,
        filter_expr: str = "",
        *,
        top: Optional[int] = None,
        expand: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> AsyncIterator[dict]:
        """Paginate /security/incidents. Sends Prefer: include-unknown-enum-members to
        prevent silent truncation at the unknownFutureValue sentinel (evolvable
        Graph enums otherwise truncate silently) -- on the first AND every later
        page (``self.paginate`` reuses the same ``extra_headers`` across pages).

        ``top``: ``$top`` page size (default: omitted -- Graph's own default page size
        applies). ``expand``: ``$expand`` value (e.g. ``"alerts"``). ``limit``: stops
        yielding once this many rows have been produced, closing the underlying
        generator rather than letting it keep fetching pages (``contextlib.aclosing``).
        """
        params: dict[str, str] = {}
        if filter_expr:
            params["$filter"] = filter_expr
        if top is not None:
            params["$top"] = str(top)
        if expand:
            params["$expand"] = expand

        count = 0
        async with contextlib.aclosing(
            self.paginate(
                "/security/incidents",
                params=params or None,
                extra_headers={"Prefer": "include-unknown-enum-members"},
            )
        ) as gen:
            async for incident in gen:
                if limit is not None and count >= limit:
                    break
                yield incident
                count += 1

    async def get_incident_alerts(self, incident_id: str) -> list[dict]:
        """GET /security/incidents/{id}?$expand=alerts, then follow the nested
        ``alerts@odata.nextLink`` continuation (a different relation than the
        incident list's own top-level ``@odata.nextLink``) via
        ``shared.pagination.next_link(body, relation="alerts")`` and
        ``paginate_graph``.

        The nested link's origin is validated against this client's own base URL
        before it is followed -- ``paginate_graph`` itself only guards hops AFTER
        its own (trusted) seed URL, so a foreign FIRST nested link would otherwise
        be followed unchecked. A foreign link (first hop or any later one) raises
        ``PaginationError``.
        """
        resp = await self.get(f"/security/incidents/{incident_id}", params={"$expand": "alerts"})
        resp.raise_for_status()
        body = resp.json()
        alerts = list(body.get("alerts") or [])
        next_url = next_link(body, relation="alerts")
        if next_url:
            if not _same_origin(self._base, next_url):
                raise PaginationError(
                    f"alerts nextLink origin differs from {self._base}: {next_url}"
                )
            token = await self._route_token(_route("/security/incidents"))
            async with contextlib.aclosing(
                paginate_graph(self._http(), token, next_url)
            ) as gen:
                async for alert in gen:
                    alerts.append(alert)
        return alerts

    async def update_incident(self, incident_id: str, **fields: object) -> None:
        """PATCH /security/incidents/{id}."""
        resp = await self.patch(f"/security/incidents/{incident_id}", json=dict(fields))
        resp.raise_for_status()
