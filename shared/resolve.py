"""Shared identifier resolver — turn a flexible device or user identifier into the
right API value in the right tenant, and refuse before a destructive action when the
input is ambiguous.

Device inputs: hostname · FQDN · Defender machine-ID (40-hex) · Falcon AID (32-hex).
User inputs:   username · UPN · email.

This module is the **credential-free core** (RES-01..06, RES-09):
classification, the immutable :class:`ResolvedIdentity`, the tri-state
:class:`ResolveResult`, the destructive-safe :func:`require_unique` gate, and a
provider-agnostic fan-out orchestrator. The live provider functions (Defender /
Falcon / Graph lookups, RES-07) and the per-script wiring (resolve **only at SUBMIT**,
RES-01/RES-04) are injected on top of this core — nothing here touches the network or
a credential, so the whole module is hermetically testable.

Threat model:
Security-critical: a defect in dedupe or tenant-pinning is wired into every RW
destructive script, so the invariants below (never dedupe on hostname; never treat an
incomplete search as unique; never auto-pick for a destructive action) are enforced
here and covered by ``tests/test_resolve.py`` before any script is wired.
"""
from __future__ import annotations

import asyncio
import functools
import ipaddress
import os
import re
from typing import Any, Awaitable, Callable, Iterable, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from shared.auth import acquire_token_async, get_confidential_app
from shared.config import TENANT_NAME_UNSET, TENANT_UUID_RE, AppConfig, falconpy_base_url, tenant_display_name
from shared.http import bearer_headers, make_client
from shared.kql import escape_fql_literal, is_fql_safe

# ── Vocabulary ────────────────────────────────────────────────────────────────

Platform = Literal["defender", "falcon", "graph"]
"""The three lookup surfaces. `defender`/`falcon` resolve devices; `graph` resolves users."""

IdentifierKind = Literal[
    "user",          # has '@' → UPN or email (Graph)
    "ip",            # IPv4/IPv6 literal — never silently treated as a hostname
    "defender_id",   # 40-hex Defender machine id
    "falcon_aid",    # 32-hex Falcon agent id
    "fqdn",          # dotted, non-hex → a fully-qualified hostname (device)
    "ambiguous",     # bare token: could be a short hostname OR a username
]

# A destructive action may target a device OR a user; `ambiguous` inputs fan out to
# both and let require_unique disambiguate across types.
DEVICE_KINDS: frozenset[IdentifierKind] = frozenset({"defender_id", "falcon_aid", "fqdn"})

_DEFENDER_ID_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_FALCON_AID_RE = re.compile(r"^[0-9a-fA-F]{32}$")

# Override tokens an operator can pass via `--type` to bypass the guesser entirely.
TypeOverride = Literal["defender-id", "falcon-aid", "fqdn", "host", "user"]
_OVERRIDE_KIND: dict[TypeOverride, IdentifierKind] = {
    "defender-id": "defender_id",
    "falcon-aid": "falcon_aid",
    "fqdn": "fqdn",
    "host": "ambiguous",
    "user": "user",
}


class Classification(BaseModel):
    """The classifier's guess for one identifier, with its own uncertainty surfaced.

    `alternates` lists the OTHER interpretations to retry if the primary lookup returns
    zero matches — this is what stops a bare ``first.last`` (a username) from being
    silently mis-resolved as a hostname and reported "not found" (RES-05).
    `device_forms` are the exact-match hostname strings to try, most-specific first
    (FQDN then short label), each already normalized (RES-08).
    """
    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: IdentifierKind
    confidence: Literal["high", "medium", "low"]
    alternates: tuple[IdentifierKind, ...] = ()
    device_forms: tuple[str, ...] = ()
    user_forms: tuple[str, ...] = ()

    @property
    def resolve_device(self) -> bool:
        return self.kind in DEVICE_KINDS or "fqdn" in self.alternates or self.kind == "ambiguous"

    @property
    def resolve_user(self) -> bool:
        return self.kind == "user" or "user" in self.alternates or self.kind == "ambiguous"


def _dedupe_preserve(items: Iterable[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    out: list[str] = []
    for it in items:
        if it and it not in seen:
            seen.add(it)
            out.append(it)
    return tuple(out)


def _host_forms(identifier: str) -> tuple[str, ...]:
    """Exact-match hostname candidates, most-specific first, original + lowercased.

    Defender/Falcon may store either the FQDN or the short label, and case behavior is
    not guaranteed — so we try the original casing first, then lowercase, for both the
    full string and its first label (RES-08). Order is deterministic and de-duplicated.
    """
    forms: list[str] = [identifier]
    short = identifier.split(".", 1)[0]
    if short != identifier:
        forms.append(short)
    forms += [f.lower() for f in list(forms)]
    return _dedupe_preserve(forms)


def classify(identifier: str, *, override: Optional[TypeOverride] = None) -> Classification:
    """Classify an identifier with a priority-ordered, non-mutually-exclusive rule set.

    Priority (RES-05): explicit ``--type`` override → '@' (user) → IP literal → 40-hex
    (Defender id) → 32-hex (Falcon AID) → dotted (FQDN) → else ambiguous (short host OR
    username, which fans out to both). An IP literal is its own branch and is never
    absorbed into the FQDN or host cases.
    """
    raw = identifier.strip()
    if not raw:
        raise ValueError("empty identifier")

    if override is not None:
        kind = _OVERRIDE_KIND[override]
        return Classification(
            kind=kind, confidence="high",
            device_forms=_host_forms(raw) if kind in {"fqdn", "ambiguous"} else (raw,) if kind in DEVICE_KINDS else (),
            user_forms=(raw,) if kind == "user" else (),
            alternates=("user",) if kind == "ambiguous" else (),
        )

    if "@" in raw:
        return Classification(kind="user", confidence="high", user_forms=(raw,))

    try:
        ipaddress.ip_address(raw)
        return Classification(kind="ip", confidence="high")
    except ValueError:
        pass

    if _DEFENDER_ID_RE.match(raw):
        return Classification(kind="defender_id", confidence="high", device_forms=(raw,))
    if _FALCON_AID_RE.match(raw):
        return Classification(kind="falcon_aid", confidence="high", device_forms=(raw,))

    if "." in raw:
        # Dotted, non-hex, not an IP → a FQDN hostname. Still carry `user` as an alternate
        # for the `first.last` username case, retried only if device lookup finds nothing.
        return Classification(
            kind="fqdn", confidence="medium",
            device_forms=_host_forms(raw), user_forms=(raw,), alternates=("user",),
        )

    # Bare token — genuinely ambiguous between a short hostname and a username.
    return Classification(
        kind="ambiguous", confidence="low",
        device_forms=_host_forms(raw), user_forms=(raw,), alternates=("user",),
    )


# ── Resolved identity (immutable, threaded resolve→act) ─────────────────────────

class ResolvedIdentity(BaseModel):
    """One concrete, actionable target in exactly one tenant/CID.

    Immutable by construction (RES-04): the resolve step returns this and the act step
    acts on THIS object — it must never re-derive the tenant from ambient env between
    resolve and act (the TOCTOU wrong-tenant hazard). `native_id` is the platform's own
    id (Defender machine id / Falcon AID / Graph user id) — never a hostname.
    """
    model_config = ConfigDict(extra="forbid", frozen=True)

    platform: Platform
    tenant_id: str
    tenant_name: str
    native_id: str
    label: str = ""                       # hostname or UPN, for the confirm prompt only
    last_seen: Optional[str] = None       # disambiguation field (ISO-8601 if present)
    health: Optional[str] = None          # e.g. Active / Inactive

    @property
    def dedupe_key(self) -> tuple[str, str, str]:
        """Identity key — (platform, tenant, native_id). NEVER hostname (RES-03)."""
        return (self.platform, self.tenant_id, self.native_id)

    def confirm_line(self) -> str:
        """One-line human confirmation naming the TENANT (RES-04), shown even on a single match."""
        who = self.label or self.native_id
        extra = f", last_seen={self.last_seen}" if self.last_seen else ""
        return (f"{self.platform}: {who} → {self.native_id} in tenant "
                f"{_shown_name(self.tenant_id, self.tenant_name)}{extra}")


def _shown_name(tenant_id: str, tenant_name: str) -> str:
    """The tenant name to show: the friendly name, else the fixed neutral label. A GUID-shaped name (what some
    callers pass when none is configured) is no name: an id is never shown."""
    name = (tenant_name or "").strip()
    if not name or TENANT_UUID_RE.match(name):
        return TENANT_NAME_UNSET
    return name


class SourceOutcome(BaseModel):
    """The tri-state result of querying ONE tenant/CID on ONE platform (RES-02).

    `error` is never folded into `matched=[]` — an errored source is explicitly distinct
    from a source that was searched and genuinely had no match, so an incomplete search
    can never masquerade as "verified unique".
    """
    model_config = ConfigDict(extra="forbid")

    source: str                                   # e.g. "defender/<tenant-name>"
    status: Literal["matched", "no_match", "error"]
    matches: list[ResolvedIdentity] = Field(default_factory=list)
    error: Optional[str] = None


class ResolveResult(BaseModel):
    """The union across every source that was fanned out to, with errors preserved."""
    model_config = ConfigDict(extra="forbid")

    identifier: str
    matched: list[ResolvedIdentity] = Field(default_factory=list)
    errored_sources: list[str] = Field(default_factory=list)
    searched: list[str] = Field(default_factory=list)

    @classmethod
    def from_outcomes(cls, identifier: str, outcomes: Iterable[SourceOutcome]) -> "ResolveResult":
        matched: list[ResolvedIdentity] = []
        errored: list[str] = []
        searched: list[str] = []
        seen: set[tuple[str, str, str]] = set()
        for oc in outcomes:
            searched.append(oc.source)
            if oc.status == "error":
                errored.append(oc.source)
                continue
            for m in oc.matches:
                if m.dedupe_key not in seen:      # dedupe per (platform,tenant,native_id) — RES-03
                    seen.add(m.dedupe_key)
                    matched.append(m)
        return cls(identifier=identifier, matched=matched,
                   errored_sources=errored, searched=searched)


# ── The destructive-safe gate ───────────────────────────────────────────────────

class ResolveError(Exception):
    """Base for every refusal. Carries the human-readable candidate/diagnostic text."""


class NoMatchError(ResolveError):
    """Zero matches across all searched sources — a loud, distinct failure (RES-06)."""


class IncompleteSearchError(ResolveError):
    """At least one source errored, so uniqueness cannot be trusted (RES-02)."""


class AmbiguousMatchError(ResolveError):
    """More than one candidate — never auto-picked for a destructive action (RES-03)."""


def require_unique(result: ResolveResult, *, destructive: bool) -> ResolvedIdentity:
    """Return the single resolved identity, or refuse loudly.

    Refuses when: any source errored (incomplete search ≠ unique), zero matches (loud
    no-op guard), or more than one match. For a **destructive** action it never
    auto-picks even the "most recent" of several — the operator must re-run with an
    explicit id/AID/``--type``. For a non-destructive caller the same refusals apply;
    `destructive` is threaded through so the message can name the stakes.
    """
    if result.errored_sources:
        raise IncompleteSearchError(
            f"Incomplete search for {result.identifier!r}: "
            f"{len(result.errored_sources)} of {len(result.searched)} source(s) errored "
            f"({', '.join(result.errored_sources)}). Refusing"
            f"{' a destructive action' if destructive else ''} on a search that did not "
            f"cover every tenant — fix the source(s) or pass an explicit id and retry."
        )
    n = len(result.matched)
    if n == 0:
        raise NoMatchError(
            f"0 targets matched {result.identifier!r} across {len(result.searched)} "
            f"source(s) searched. Nothing was acted on — check the identifier or --type."
        )
    if n > 1:
        lines = "\n".join(f"  - {m.confirm_line()}" for m in result.matched)
        raise AmbiguousMatchError(
            f"{n} targets matched {result.identifier!r} — refusing to "
            f"{'act destructively' if destructive else 'proceed'} on an ambiguous match. "
            f"Re-run with an explicit id/AID (or --type). Candidates:\n{lines}"
        )
    return result.matched[0]


# ── Provider-agnostic fan-out orchestrator ─────────────────────────────────────

# A provider resolves ONE identifier against ONE tenant/CID and returns a tri-state
# SourceOutcome. The live Defender/Falcon/Graph providers (RES-07) match this shape;
# tests inject mocks. The orchestrator itself is credential-free.
Provider = Callable[[str, Classification], Awaitable[SourceOutcome]]


async def _run_provider(fn: Provider, identifier: str, cls: Classification) -> SourceOutcome:
    """Call one provider, converting a raised exception into an `error` outcome — never
    swallow it into a silent no_match (RES-02)."""
    try:
        return await fn(identifier, cls)
    except Exception as exc:  # noqa: BLE001 — deliberately broad: any failure = errored source, not "not found"
        name = getattr(fn, "source_name", None) or getattr(fn, "__name__", "provider")
        return SourceOutcome(source=str(name), status="error", error=f"{type(exc).__name__}: {exc}")


async def _fan_out(identifier: str, cls: Classification, providers: Iterable[Provider]) -> ResolveResult:
    import asyncio
    provs = list(providers)
    outcomes = await asyncio.gather(*(_run_provider(p, identifier, cls) for p in provs))
    return ResolveResult.from_outcomes(identifier, outcomes)


async def resolve_device(
    identifier: str, *, providers: Iterable[Provider], override: Optional[TypeOverride] = None,
) -> ResolveResult:
    """Resolve a device identifier across every provided source (one per tenant/CID).

    `providers` is the already-bound set of per-tenant/per-CID device lookups (Defender
    machines + Falcon hosts). The classifier decides which forms to query; the caller
    supplies the fanned-out providers (all tenants, per decision D-all-tenants).
    """
    return await _fan_out(identifier, classify(identifier, override=override), providers)


async def resolve_user(
    identifier: str, *, providers: Iterable[Provider], override: Optional[TypeOverride] = None,
) -> ResolveResult:
    """Resolve a user identifier (username/UPN/email) across every provided Graph source."""
    return await _fan_out(identifier, classify(identifier, override=override), providers)


def bind_provider(fn: Provider, source_name: str) -> Provider:
    """Tag a provider with a stable `source_name` for outcome/error attribution."""
    setattr(fn, "source_name", source_name)
    return fn


# ── RO-only live providers (RES-07, D2) ─────────────────────────────────────
#
# Below this line the module DOES touch the network — Defender / Graph via MSAL
# confidential-client + httpx, Falcon via a synchronous FalconPy `Hosts` object
# run in an executor. Everything above stays credential-free and hermetically
# tested without mocks; everything below is designed to be hermetically tested
# WITH mocks (tests/test_resolve.py injects a fake `client_factory`/`get_token`/
# `hosts_factory` — never a real network call).
#
# RO-ONLY (decision D2): every credential read here is a `*_RO_*` env var. No
# `*_RW_*` credential is ever read in this module — the destructive act itself
# (contain/isolate/disable) happens in the calling script, never in a resolver.
# Token material is never logged (RES-07 threat T-02-07-6): only the tenant
# name / source string appear in SourceOutcome, never the bearer token.

# The Defender/Graph HTTP client is deliberately typed as `Any`, not a strict
# Protocol: `httpx.AsyncClient.get()` carries several extra keyword-only params
# with library-specific sentinel defaults (`USE_CLIENT_DEFAULT`) that make a
# hand-written structural Protocol perpetually out of sync with httpx's real
# signature. `client_factory` is genuinely duck-typed by design — real
# `httpx.AsyncClient` (via `shared.http.make_client`) in production, a minimal
# fake exposing only `__aenter__`/`__aexit__`/`get()` in `tests/test_resolve.py`.
_AsyncHttpClientFactory = Callable[[], Any]


_DEFENDER_MACHINES_URL = "https://api.security.microsoft.com/api/machines"
_DEFENDER_RESOURCE = "https://api.security.microsoft.com"
_GRAPH_USERS_URL = "https://graph.microsoft.com/v1.0/users"
_GRAPH_RESOURCE = "https://graph.microsoft.com"


def _escape_odata(value: str) -> str:
    """Escape a string for safe embedding in a single-quoted OData `$filter` literal.

    OData string-literal escaping doubles an embedded single quote (``'`` -> ``''``) —
    the sibling of ``shared.kql.escape_fql_literal`` for the Graph/Defender surface.
    """
    return value.replace("'", "''")


def _scrub(text: str, token: str) -> str:
    """Defense-in-depth (RES-07 threat T-02-07-6): strip an acquired bearer token
    out of any text before it can land in an operator-visible `SourceOutcome.error`.

    A non-200 response body is not expected to echo the caller's own Authorization
    header back, but an API gateway/proxy error page occasionally does (e.g. a WAF
    block page reflecting request headers) -- this is a second, independent layer
    on top of "never log token material", not a substitute for it.
    """
    if not token:
        return text
    return text.replace(token, "***")


async def _msal_token(
    tenant_id: str, client_id: str, client_secret: str, cfg: AppConfig, resource: str,
) -> str:
    """Acquire a confidential-client bearer token for `resource` in `tenant_id`.

    Uses the shared MSAL token cache (shared.auth) so repeated resolves in one
    process reuse a cached token instead of re-authenticating every call.
    """
    app = get_confidential_app(tenant_id, client_id, client_secret, cfg)
    return await acquire_token_async(app, [f"{resource}/.default"])


# ── Defender device provider ────────────────────────────────────────────────

async def _defender_id_probe(
    machine_id: str, *, tenant_id: str, tenant_name: str, token: str, client: Any,
) -> SourceOutcome:
    """D-07: a direct resource fetch (GET /api/machines/{id}), NOT a $filter query --
    for an identifier already classified as a 40-hex Defender machine id. Probed
    across every selected tenant; the caller (``_defender_lookup``) fans this out
    per tenant exactly like the existing hostname path.

    200 -> matched (one ResolvedIdentity). 404 -> no_match: a device simply not
    being in THIS tenant is the expected outcome of a cross-tenant probe and must
    never poison D-11's degraded-tenant signal by looking like an error. Anything
    else -> error, carrying the status code and a token-scrubbed body excerpt.
    """
    source = f"defender/{_shown_name(tenant_id, tenant_name)}"
    resp = await client.get(f"{_DEFENDER_MACHINES_URL}/{machine_id}", headers=bearer_headers(token))
    if resp.status_code == 200:
        m = resp.json() or {}
        ident = ResolvedIdentity(
            platform="defender", tenant_id=tenant_id, tenant_name=tenant_name,
            native_id=str(m.get("id") or machine_id), label=m.get("computerDnsName", machine_id),
            last_seen=m.get("lastSeen"), health=m.get("healthStatus"),
        )
        return SourceOutcome(source=source, status="matched", matches=[ident])
    if resp.status_code == 404:
        return SourceOutcome(source=source, status="no_match")
    return SourceOutcome(
        source=source, status="error",
        error=f"HTTP {resp.status_code}: {_scrub(resp.text[:200], token)}",
    )


async def _defender_lookup(
    identifier: str, cls: Classification, *,
    tenant_id: str, tenant_name: str,
    get_token: Callable[[], Awaitable[str]],
    client_factory: _AsyncHttpClientFactory,
) -> SourceOutcome:
    """GET api/machines?$filter=computerDnsName eq '<form>' — tries every RES-08
    normalized device form (FQDN, short label, both lowercased) and unions the
    result, deduped by Defender machine id. A non-200 short-circuits into an
    `error` outcome (RES-02) rather than continuing to try more forms.

    A `defender_id`-classified identifier (D-07) takes a distinct direct-lookup
    branch instead -- see `_defender_id_probe`. Every other classification keeps
    this function's original `computerDnsName eq` loop unchanged."""
    source = f"defender/{_shown_name(tenant_id, tenant_name)}"
    if not cls.resolve_device:
        return SourceOutcome(source=source, status="no_match")
    forms = cls.device_forms or (identifier,)
    try:
        token = await get_token()
    except Exception as exc:  # noqa: BLE001 — never let a token-acquisition failure's
        # diagnostic text (which can embed secret material) reach an operator-visible
        # SourceOutcome.error; only the exception TYPE name is safe to surface.
        return SourceOutcome(
            source=source, status="error",
            error=f"token acquisition failed: {type(exc).__name__}",
        )
    seen: dict[str, ResolvedIdentity] = {}
    async with client_factory() as client:
        if cls.kind == "defender_id":
            return await _defender_id_probe(
                identifier, tenant_id=tenant_id, tenant_name=tenant_name, token=token, client=client,
            )
        for form in forms:
            filt = f"computerDnsName eq '{_escape_odata(form)}'"
            resp = await client.get(
                _DEFENDER_MACHINES_URL,
                headers=bearer_headers(token),
                params={"$filter": filt},
            )
            if resp.status_code != 200:
                return SourceOutcome(
                    source=source, status="error",
                    error=f"HTTP {resp.status_code}: {_scrub(resp.text[:200], token)}",
                )
            for m in resp.json().get("value", []):
                mid = m.get("id")
                if mid and mid not in seen:
                    seen[mid] = ResolvedIdentity(
                        platform="defender", tenant_id=tenant_id, tenant_name=tenant_name,
                        native_id=mid, label=m.get("computerDnsName", form),
                        last_seen=m.get("lastSeen"), health=m.get("healthStatus"),
                    )
    if seen:
        return SourceOutcome(source=source, status="matched", matches=list(seen.values()))
    return SourceOutcome(source=source, status="no_match")


def make_defender_device_provider(
    *, tenant_id: str, tenant_name: str,
    get_token: Callable[[], Awaitable[str]],
    client_factory: _AsyncHttpClientFactory,
) -> Provider:
    """Bind a Defender machines-lookup provider for one tenant."""
    source = f"defender/{_shown_name(tenant_id, tenant_name)}"

    async def _p(identifier: str, cls: Classification) -> SourceOutcome:
        return await _defender_lookup(
            identifier, cls, tenant_id=tenant_id, tenant_name=tenant_name,
            get_token=get_token, client_factory=client_factory,
        )

    return bind_provider(_p, source)


# ── Falcon device provider (FalconPy is SYNCHRONOUS -> run_in_executor) ─────

def _falcon_lookup_sync(
    hosts_factory: Callable[[], object], forms: tuple[str, ...], tenant_id: str, tenant_name: str,
) -> list[ResolvedIdentity]:
    """Synchronous FalconPy Hosts construction + query+details, generalizing the
    inline lookup in incident-response/falcon-contain-device.py::_lookup_device_ids.
    Runs entirely on the executor thread — never called directly from the event
    loop. `hosts_factory()` (the FalconPy `Hosts(...)` constructor, or a test
    fake) is deliberately invoked HERE, not by the caller, so its constructor
    I/O (auth-on-construction) can never touch the event loop either.

    The constructed `hosts` object only needs `query_devices_by_filter(filter=,
    limit=)` and `get_device_details_v2(ids=)`, matching FalconPy's `Hosts`
    service class — real in production, a fake with the same two methods in tests.
    """
    hosts = hosts_factory()
    seen: dict[str, ResolvedIdentity] = {}
    for form in forms:
        if not is_fql_safe(form):
            continue
        filt = f"hostname:'{escape_fql_literal(form)}'"
        resp: dict = hosts.query_devices_by_filter(filter=filt, limit=50)  # type: ignore[attr-defined]
        body = resp.get("body", {})
        if resp.get("status_code", 0) not in (200, 201):
            raise RuntimeError(f"Falcon Hosts query failed: {body.get('errors', [])}")
        ids = [i for i in body.get("resources", []) if i not in seen]
        if not ids:
            continue
        details_resp: dict = hosts.get_device_details_v2(ids=ids)  # type: ignore[attr-defined]
        dbody = details_resp.get("body", {})
        if details_resp.get("status_code", 0) not in (200, 201):
            raise RuntimeError(f"Falcon GetDeviceDetailsV2 failed: {dbody.get('errors', [])}")
        for d in dbody.get("resources", []):
            aid = d.get("device_id")
            if aid and aid not in seen:
                seen[aid] = ResolvedIdentity(
                    platform="falcon", tenant_id=d.get("cid") or tenant_id,
                    tenant_name=tenant_name, native_id=aid,
                    label=d.get("hostname", form), last_seen=d.get("last_seen"),
                    health=d.get("status"),
                )
    return list(seen.values())


def make_falcon_device_provider(
    *, hosts_factory: Callable[[], object], tenant_id: str = "falcon", tenant_name: str = "Falcon",
) -> Provider:
    """Bind a Falcon hosts-lookup provider. `hosts_factory` is a zero-arg callable
    returning a FalconPy `Hosts`-shaped object — real in production
    (`_build_falcon_hosts`), a fake in tests. `tenant_id` defaults to a fixed
    label since Falcon has no Azure-tenant dimension; the real CID (from the
    device payload's `cid` field) overrides it per-match when present."""
    source = f"falcon/{_shown_name(tenant_id, tenant_name)}"

    async def _p(identifier: str, cls: Classification) -> SourceOutcome:
        if not cls.resolve_device:
            return SourceOutcome(source=source, status="no_match")
        forms = cls.device_forms or (identifier,)
        loop = asyncio.get_running_loop()
        try:
            matches = await loop.run_in_executor(
                None, _falcon_lookup_sync, hosts_factory, forms, tenant_id, tenant_name,
            )
        except Exception as exc:  # noqa: BLE001 — any failure is an errored source, not "not found"
            return SourceOutcome(source=source, status="error", error=f"{type(exc).__name__}: {exc}")
        if matches:
            return SourceOutcome(source=source, status="matched", matches=matches)
        return SourceOutcome(source=source, status="no_match")

    return bind_provider(_p, source)


def _build_falcon_hosts(client_id: str, client_secret: str, cloud: str) -> object:
    """Real FalconPy `Hosts` service class — lazy import (see shared/platform/falcon.py
    precedent), so importing shared.resolve never requires falconpy installed."""
    from falconpy import Hosts
    return Hosts(client_id=client_id, client_secret=client_secret, base_url=falconpy_base_url(cloud))


# ── Graph user provider ─────────────────────────────────────────────────────

_GetToken = Callable[[], Awaitable[str]]


async def _graph_users_get(
    forms: tuple[str, ...], token: str, client_factory: _AsyncHttpClientFactory,
) -> tuple[Optional[list[tuple[str, dict]]], Any]:
    """GET /users once per form with ONE app's token: (rows, None) on 200, else (None, the first non-200 response)."""
    rows: list[tuple[str, dict]] = []
    async with client_factory() as client:
        for form in forms:
            esc = _escape_odata(form)
            filt = f"userPrincipalName eq '{esc}' or mail eq '{esc}'"
            resp = await client.get(
                _GRAPH_USERS_URL,
                headers={**bearer_headers(token), "ConsistencyLevel": "eventual"},
                params={"$filter": filt, "$count": "true"},
            )
            if resp.status_code != 200:
                return None, resp
            rows.extend((form, u) for u in resp.json().get("value", []))
    return rows, None


async def _graph_lookup(
    identifier: str, cls: Classification, *,
    tenant_id: str, tenant_name: str,
    get_token: _GetToken,
    client_factory: _AsyncHttpClientFactory,
    label: str = "the Graph app",
    failbacks: Iterable[tuple[str, _GetToken]] = (),
) -> SourceOutcome:
    """GET /users?$filter=userPrincipalName eq '<form>' or mail eq '<form>' —
    an OR-across-properties filter needs the eventual-consistency header/param
    per Graph's advanced-query rules. A non-200 short-circuits into `error`.

    READS ONLY fail-back: an authorization 403 is retried once on each `failbacks` app in
    order (the registry graph.failback_chain relation, the one health reports); anything else stops there."""
    source = f"graph/{_shown_name(tenant_id, tenant_name)}"
    if not cls.resolve_user:
        return SourceOutcome(source=source, status="no_match")
    forms = cls.user_forms or (identifier,)
    seen: dict[str, ResolvedIdentity] = {}
    refused: list[str] = []
    for i, (app_label, app_token) in enumerate([(label, get_token), *failbacks]):
        try:
            token = await app_token()
        except Exception as exc:  # noqa: BLE001 — see _defender_lookup: never surface raw
            # token-acquisition exception text, which can embed secret material.
            if i:
                continue  # an unusable fail-back app is skipped; a dead primary is never masked
            return SourceOutcome(
                source=source, status="error",
                error=f"token acquisition failed: {type(exc).__name__}",
            )
        rows, resp = await _graph_users_get(forms, token, client_factory)
        if resp is None:
            for form, u in rows or []:
                uid = u.get("id")
                if uid and uid not in seen:
                    seen[uid] = ResolvedIdentity(
                        platform="graph", tenant_id=tenant_id, tenant_name=tenant_name,
                        native_id=uid, label=u.get("userPrincipalName", form),
                    )
            break
        if resp.status_code != 403 or not _is_permission_denial(resp):
            return SourceOutcome(
                source=source, status="error",
                error=f"HTTP {resp.status_code}: {_scrub(resp.text[:200], token)}",
            )
        refused.append(app_label)
    else:
        return SourceOutcome(
            source=source, status="error",
            error=(f"user lookup refused: HTTP 403 from {', '.join(refused)}. "
                   + ("Fix: grant User.Read.All (application) to it and consent" if len(refused) == 1
                      else "Fix: grant User.Read.All (application) to one of them and consent")),
        )
    if seen:
        return SourceOutcome(source=source, status="matched", matches=list(seen.values()))
    return SourceOutcome(source=source, status="no_match")


def _is_permission_denial(resp: Any) -> bool:
    """A 403 that is a permission gap (the Graph client's own rule): not a documented non-permission code."""
    from shared.platform.graph import GRAPH_AUTHZ_CODES, GRAPH_NON_PERMISSION_CODES, _denial_code

    code = _denial_code(resp)
    if code is None:
        return True  # unreadable body
    if code.lower() in GRAPH_NON_PERMISSION_CODES:
        return False
    return not GRAPH_AUTHZ_CODES or code in GRAPH_AUTHZ_CODES


def make_graph_user_provider(
    *, tenant_id: str, tenant_name: str,
    get_token: _GetToken,
    client_factory: _AsyncHttpClientFactory,
    label: str = "the Graph app",
    failbacks: Iterable[tuple[str, _GetToken]] = (),
) -> Provider:
    """Bind a Graph users-lookup provider for one tenant. `failbacks` are `(label, get_token)` apps tried in
    order after `get_token` (labelled `label`) on a permission 403; none = one attempt."""
    source = f"graph/{_shown_name(tenant_id, tenant_name)}"
    failbacks = tuple(failbacks)

    async def _p(identifier: str, cls: Classification) -> SourceOutcome:
        return await _graph_lookup(
            identifier, cls, tenant_id=tenant_id, tenant_name=tenant_name,
            get_token=get_token, client_factory=client_factory, label=label, failbacks=failbacks,
        )

    return bind_provider(_p, source)


# ── Builders: env -> fanned-out provider lists (RO-only, D2) ───────────────

def _split_csv(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def _tenant_ids_from_env() -> list[str]:
    """AZURE_TENANT_IDS (comma-separated) if set, else the single AZURE_TENANT_ID."""
    multi = os.environ.get("AZURE_TENANT_IDS", "")
    if multi.strip():
        return _split_csv(multi)
    single = os.environ.get("AZURE_TENANT_ID", "").strip()
    return [single] if single else []


def _fallback_single_tenant(*names: str) -> list[str]:
    for n in names:
        v = os.environ.get(n, "").strip()
        if v:
            return [v]
    return []


def _tenant_name_map_from_env(max_slots: int = 20) -> dict[str, str]:
    """{tenant_id.lower(): friendly_name} from AZURE_TENANT_ID_MATCHER_N / _NAME.

    Mirrors utilities/azure-pim-requestor.py's `_load_tenant_name_map` bounded-scan
    (stop after 10 consecutive empty slots past slot 3) so the same
    ro-template.env AZURE_TENANT_ID_MATCHER_* entries serve both PIM and this
    resolver — one source of tenant-name truth, no second env-var convention.
    """
    out: dict[str, str] = {}
    consecutive_empty = 0
    n = 1
    while n <= max_slots:
        tid = os.environ.get(f"AZURE_TENANT_ID_MATCHER_{n}", "").strip()
        if not tid:
            consecutive_empty += 1
            if n > 3 and consecutive_empty >= 10:
                break
            n += 1
            continue
        consecutive_empty = 0
        name = os.environ.get(f"AZURE_TENANT_ID_MATCHER_{n}_NAME", "").strip()
        if name and name.lower() != tid.lower():     # an id is never a name
            out[tid.lower()] = name
        n += 1
    return out


def build_device_providers(
    cfg: Optional[AppConfig] = None, *, tenant_ids: Optional[Iterable[str]] = None,
) -> list[Provider]:
    """Fan out Defender + Falcon device providers from RO env creds (RES-07, D2).

    RO-ONLY: reads `DEFENDER_RO_CLIENT_ID/SECRET` and `FALCON_RO_CLIENT_ID/SECRET`
    -- never a `*_RW_*` credential. Defender is fanned out one provider per tenant
    in `AZURE_TENANT_IDS` (falling back to `DEFENDER_TENANT_ID`/`AZURE_TENANT_ID`
    for a single-tenant deployment); Falcon has no Azure-tenant dimension, so it
    is a single provider. A source whose creds are absent is simply NOT added --
    this never crashes/raises (an operator running before RO is fully provisioned
    still gets whatever sources ARE configured); `require_unique`'s error-aware
    refusal is the safety net for a genuinely incomplete search, not a crash here.

    fix-289: ``tenant_ids``, when given, scopes the Defender fan-out to ONLY those
    tenants -- a caller with an explicit operator-selected tenant scope (e.g.
    ``defender-rtr-script.py --tenant-ids``) should never construct (and therefore
    never call) a provider for a tenant outside that scope. ``None`` (the default)
    preserves the previous every-configured-tenant behavior for every other caller.
    Falcon has no Azure-tenant dimension and is never scoped by this parameter.
    """
    if cfg is None:
        from shared.config import load as _load_config
        cfg = _load_config()

    providers: list[Provider] = []
    tenant_names = _tenant_name_map_from_env()

    d_id = os.environ.get("DEFENDER_RO_CLIENT_ID", "").strip()
    d_secret = os.environ.get("DEFENDER_RO_CLIENT_SECRET", "").strip()
    if d_id and d_secret:
        d_tenants = _tenant_ids_from_env() or _fallback_single_tenant(
            "DEFENDER_TENANT_ID", "AZURE_TENANT_ID")
        if tenant_ids is not None:
            scope = {t.lower() for t in tenant_ids}
            d_tenants = [t for t in d_tenants if t.lower() in scope]
        for tid in d_tenants:
            name = tenant_display_name(tid, tenant_names) or TENANT_NAME_UNSET
            providers.append(make_defender_device_provider(
                tenant_id=tid, tenant_name=name,
                get_token=functools.partial(_msal_token, tid, d_id, d_secret, cfg, _DEFENDER_RESOURCE),
                client_factory=functools.partial(make_client, cfg),
            ))

    f_id = os.environ.get("FALCON_RO_CLIENT_ID", "").strip()
    f_secret = os.environ.get("FALCON_RO_CLIENT_SECRET", "").strip()
    if f_id and f_secret:
        cloud = os.environ.get("FALCON_CLOUD", "us-1")
        providers.append(make_falcon_device_provider(
            hosts_factory=functools.partial(_build_falcon_hosts, f_id, f_secret, cloud),
        ))

    return providers


def build_user_providers(cfg: Optional[AppConfig] = None) -> list[Provider]:
    """Fan out Graph user providers from RO env creds (RES-07, D2).

    RO-ONLY primary: reads `GRAPH_RO_CLIENT_ID/SECRET`; no provider without it. The lookup is a READ, so on a
    permission 403 it fails back across the registry's graph.failback_chain (DEFENDER_RO,
    DEFENDER_RW, GRAPH_RO, GRAPH_RW, the relation health reports), reusing credentials.failback_pairs. A locked
    RW pair is absent from the environment, so it is never prompted for. The disable itself uses GRAPH_RW
    elsewhere (disable-entra-user.py); a write never fails back.
    Fanned out one provider per tenant in `AZURE_TENANT_IDS`, falling back to
    `GRAPH_TENANT_ID` -> `DEFENDER_TENANT_ID` -> `AZURE_TENANT_ID` for a
    single-tenant deployment. Absent creds -> no provider added (see
    build_device_providers's docstring for the same non-crashing rationale).
    """
    if cfg is None:
        from shared.config import load as _load_config
        cfg = _load_config()

    providers: list[Provider] = []
    g_id = os.environ.get("GRAPH_RO_CLIENT_ID", "").strip()
    g_secret = os.environ.get("GRAPH_RO_CLIENT_SECRET", "").strip()
    if g_id and g_secret:
        g_tenants = _tenant_ids_from_env() or _fallback_single_tenant(
            "GRAPH_TENANT_ID", "DEFENDER_TENANT_ID", "AZURE_TENANT_ID")
        tenant_names = _tenant_name_map_from_env()
        from shared.platform import registry
        from shared.platform.credentials import failback_pairs, pair_from_env

        fb = failback_pairs(registry.get("graph"), os.environ, pair_from_env(os.environ, "GRAPH_RO", strip=True))
        for tid in g_tenants:
            name = tenant_display_name(tid, tenant_names) or TENANT_NAME_UNSET
            providers.append(make_graph_user_provider(
                tenant_id=tid, tenant_name=name,
                get_token=functools.partial(_msal_token, tid, g_id, g_secret, cfg, _GRAPH_RESOURCE),
                client_factory=functools.partial(make_client, cfg),
                label="GRAPH_RO",
                failbacks=[(p.prefix, functools.partial(_msal_token, tid, p.client_id, p.client_secret, cfg,
                                                        _GRAPH_RESOURCE)) for p in fb],
            ))

    return providers


__all__ = [
    "Platform", "IdentifierKind", "TypeOverride", "DEVICE_KINDS",
    "Classification", "classify",
    "ResolvedIdentity", "SourceOutcome", "ResolveResult",
    "ResolveError", "NoMatchError", "IncompleteSearchError", "AmbiguousMatchError",
    "require_unique", "Provider", "resolve_device", "resolve_user", "bind_provider",
    "make_defender_device_provider", "make_falcon_device_provider", "make_graph_user_provider",
    "build_device_providers", "build_user_providers",
]
