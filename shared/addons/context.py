"""AddonContext — the one state object every addon.run() receives.

In-process state object built on shared.platform's typed clients and driven by the
PLATFORMS registry (shared/platform/registry.py): which clients exist, which
credentials each one reads and in what order are registry data, resolved by
shared/platform/credentials.py. from_env(cfg, env={}) builds a fully offline context
(all clients None) with no network calls (tests/test_hunt_smoke.py). Client
construction triggers no auth until an addon actually calls a client method.

Credential convention mirrors the existing platform clients:
- App mode Graph/Defender/ARM: DEFENDER_RO_CLIENT_ID/SECRET (fallback RW),
  DEFENDER_TENANT_ID/AZURE_TENANT_ID
- App mode Sentinel: SENTINEL_RO_CLIENT_ID/SECRET (fallback DEFENDER_RO then RW),
  + SENTINEL_WORKSPACE_ID or SENTINEL_WORKSPACES (either satisfies the requirement)
- Interactive mode Microsoft clients: AZURE_TENANT_ID and
  DEFENDER_PUBLIC_CLIENT_ID/AZURE_CLIENT_ID, with no client secret
- Falcon RO: FALCON_RO_CLIENT_ID/SECRET, optional FALCON_CLOUD (default us-1)
- ctx.client(name, write=True): strict RW-only on-demand clients, never an RO fallback
"""
from __future__ import annotations

import asyncio
import logging
import os
from dataclasses import dataclass, field, replace
from typing import Any, Awaitable, Callable, Iterable, Literal, Mapping, Optional, Sequence

from shared.addons.spec import AddonTier
from shared.auth import get_confidential_app, get_public_app
from shared.config import AppConfig, tenant_display_name, tenant_name_map
from shared.errors import MissingCredentialsError  # noqa: F401  re-export (defined in shared.errors)
from shared.hunt.context import HuntContext
from shared.platform import (
    ArmClient,
    DefenderClient,
    FalconClient,
    GraphClient,
    SentinelClient,
    registry,
)
from shared.platform import tenancy
from shared.platform.credentials import (
    Pair,
    Resolution,
    attach_read_failbacks,
    pair_from_env,
    pick_pair,
    resolve_ctx,
    resolve_write,
)
from shared.progress import ProgressFn

LOG = logging.getLogger("addons")

# One-line aliases for names that moved to shared/platform/ (tests and notes still
# mention them). `_pick_pair` / `_pair` now return a `Pair` rather than a tuple.
_pick_pair = pick_pair
_pair = pair_from_env
_CRED_SERVICES: dict[str, tuple[str, str]] = {
    s.creds_service: s.creds_pair for s in registry.PLATFORMS if s.creds_service and s.creds_pair
}


def _noop_progress(target_id: str, status: str, detail: str = "", **extra: Any) -> None:
    return None


def _pick_tiered(
    e: dict, tier: AddonTier, ro_keys: tuple[str, ...], rw_keys: tuple[str, ...]
) -> str:
    """RO tier: try ro_keys then rw_keys (existing least-privilege-fallback convention,
    RO creds fall back RO->RW). RW/auto_rw tier:
    try rw_keys FIRST then ro_keys — the missing half of that convention; before this,
    every AddonContext client ignored the calling addon's tier entirely and always
    picked RO, which is why falcon-contain-device (tier=rw) always 403'd."""
    ordered = (rw_keys + ro_keys) if tier in ("rw", "auto_rw") else (ro_keys + rw_keys)
    for k in ordered:
        v = e.get(k, "")
        if v:
            return v
    return ""


def _build_prebuilt(spec: Any, cfg: AppConfig, res: Resolution, env: Mapping[str, str], *, failbacks: bool = False) -> Any:
    """Construct the client for a resolved (``res.missing == ""``) prebuilt platform. ``failbacks``
    (read tier, app mode) lets the graph client try the other complete pairs on an authorization 403."""
    klass = spec.load_client()
    if spec.kind == "msal":
        client = klass.from_app(cfg, res.app)
        if failbacks:
            attach_read_failbacks(client, spec, env=env, cfg=cfg, tenant_id=res.tenant_id, primary=res.pair,
                                  app_factory=get_confidential_app)
        for key, value in res.options.items():  # e.g. Sentinel's workspace_id -> _workspace_id
            setattr(client, f"_{key}", value)
        return client
    return klass.from_credentials(**res.options)  # falcon


@dataclass
class AddonContext:
    """Injected context for every addon run() call."""

    graph: Optional[GraphClient] = None
    defender: Optional[DefenderClient] = None
    sentinel: Optional[SentinelClient] = None
    arm: Optional[ArmClient] = None
    sentinel_arm: Optional[ArmClient] = None
    falcon: Optional[FalconClient] = None
    sentinel_dest_arm: Optional[ArmClient] = None  # on-demand only: ctx.client(..., write=True)
    mail: Optional[GraphClient] = None  # on-demand only: ctx.client(..., write=True)
    hunt_ctx: Optional[HuntContext] = None
    log: logging.Logger = field(default_factory=lambda: logging.getLogger("addons"))
    tier: AddonTier = "ro"
    cfg: Optional[AppConfig] = None
    env: Mapping[str, str] = field(default_factory=dict)
    missing: dict[str, str] = field(default_factory=dict)
    progress: ProgressFn = _noop_progress
    job_id: Optional[str] = None
    auth_mode: str = "app"
    # Set by the caller that can unlock RW on demand (None: the FORGE server unlocks
    # before SUBMIT, so ensure_rw() is a no-op).
    unlock: Optional[Callable[[], Awaitable[None]]] = None
    # Fan-out (AddonSpec.fan_out == "workspace"): the workspace this derived ctx is bound to
    # (None on a normal ctx), and the one-line per-workspace failures call_addon collected
    # (the route returns them as ``warnings``; shared by reference with derived contexts).
    workspace: Optional[tenancy.WorkspaceRef] = None
    warnings: list[str] = field(default_factory=list)
    # internal state ---------------------------------------------------------
    # prebuilt platforms that are not typed fields (a registry entry added later)
    _extra: dict[str, Any] = field(default_factory=dict, repr=False)
    # on-demand write clients, cached per (name, tenant_id)
    _write_clients: dict[tuple[str, Optional[str]], Any] = field(default_factory=dict, repr=False)
    # on-demand per-tenant READ clients, cached per (name, tenant_id.lower(), workspace_id.lower()
    # or ""); and the one
    # credential Pair each platform group reads with (same Pair for every tenant authority)
    _read_clients: dict[tuple[str, str, str], Any] = field(default_factory=dict, repr=False)
    _read_pairs: dict[str, Optional[Pair]] = field(default_factory=dict, repr=False)
    # the `platforms=` names given to from_env; None = every prebuilt platform
    _declared: Optional[frozenset[str]] = field(default=None, repr=False)
    _live_env: bool = field(default=False, repr=False)  # built from os.environ (env=None)
    _rw_ready: bool = field(default=False, repr=False)
    # True on a ctx made by derive_for_workspace: it borrows the parent's clients (shared
    # caches) and never closes them; the parent's aclose() closes everything exactly once.
    _derived: bool = field(default=False, repr=False)

    def __repr__(self) -> str:
        # ``env`` holds every loaded secret and the clients hold credentials: print only
        # which platforms are available, never their contents.
        held = [n for n in registry.names() if self._held(n) is not None]
        ws = f", workspace={self.workspace.workspace_id!r}" if self.workspace else ""
        return (
            f"AddonContext(platforms={held!r}, tier={self.tier!r}, "
            f"auth_mode={self.auth_mode!r}, job_id={self.job_id!r}{ws})"
        )

    # --- credentials ---------------------------------------------------------

    @staticmethod
    def _creds_spec(service: str):
        for spec in registry.PLATFORMS:
            if spec.creds_service == service:
                return spec
        raise KeyError(service)

    def creds(self, service: str, *, write: bool) -> tuple[str, str]:
        ro, rw = self._creds_spec(service).creds_pair
        if write:
            p = pair_from_env(self.env, rw)
            if not p:
                raise MissingCredentialsError(
                    f"{rw}_CLIENT_ID/{rw}_CLIENT_SECRET not loaded — unlock RW credentials"
                )
            return p.client_id, p.client_secret
        picked = pick_pair(self.env, (ro,), (rw,), f"{service} read")
        if not picked:
            raise MissingCredentialsError(
                f"neither {ro} nor {rw} CLIENT_ID/CLIENT_SECRET loaded"
            )
        return picked.client_id, picked.client_secret

    def tenant_id(self) -> str:
        tid = self.env.get("DEFENDER_TENANT_ID") or self.env.get("AZURE_TENANT_ID") or ""
        if not tid:
            raise MissingCredentialsError("DEFENDER_TENANT_ID / AZURE_TENANT_ID not set")
        return tid

    def app_for(self, service: str, *, write: bool, tenant_id: Optional[str] = None):
        cid, sec = self.creds(service, write=write)
        return get_confidential_app(tenant_id or self.tenant_id(), cid, sec, self.cfg)

    # --- clients -------------------------------------------------------------

    def _held(self, name: str) -> Any:
        """The prebuilt client held under ``name`` (a typed field, else ``_extra``)."""
        if name in self.__dataclass_fields__:
            return getattr(self, name)
        return self._extra.get(name)

    def client(self, name: str, *, write: bool = False, tenant_id: Optional[str] = None) -> Any:
        """The client registered under ``name``.

        ``write=False``: the prebuilt read client, or ``MissingCredentialsError``.
        ``write=True``: a strict RW-only client built on demand (never falls back to
        RO, never consults ``platforms``, tier-independent) and cached per
        ``(name, tenant_id)``.
        """
        spec = registry.get(name)  # ValueError(f"unknown platform {name!r}")
        if not write:
            held = self._held(name)
            if held is not None:
                return held
            if not spec.prebuilt:
                raise MissingCredentialsError(
                    f"{name} is write-only; use ctx.client({name!r}, write=True)"
                )
            if self._declared is not None and name not in self._declared:
                raise MissingCredentialsError(f"{name} not declared by this caller", platform=name)
            raise MissingCredentialsError(
                self.missing.get(name, f"{name} not configured"), platform=name
            )
        if not spec.write_chain:
            raise MissingCredentialsError(
                f"{name} has no write credentials", platform=name, write=True
            )
        key = (name, tenant_id)
        if key not in self._write_clients:
            self._write_clients[key] = self._build_write(spec, tenant_id)
        return self._write_clients[key]

    # --- N-tenant / workspace API (spec 2026-10-14; resolution is pure, see tenancy) ---

    def tenants(self) -> list[tenancy.TenantRef]:
        """The EXPLICIT tenant list: AZURE_TENANT_IDS + the default tenant keys. Never the
        PIM/ARM discovery union."""
        return [tenancy.TenantRef(t) for t in tenancy.tenant_ids(self.env)]

    def access_path(self, tenant_id: str) -> tenancy.AccessPath:
        """How to reach ``tenant_id`` (TENANT_ACCESS; ``direct`` when unlisted)."""
        return tenancy.access_path(self.env, tenant_id)

    def workspaces(self, tenant_id: Optional[str] = None) -> list[tenancy.WorkspaceRef]:
        """Configured workspaces (SENTINEL_WORKSPACES + legacy SENTINEL_WORKSPACE_ID),
        optionally only ``tenant_id``'s. Raises ``tenancy.TenancyConfigError`` when malformed."""
        return tenancy.resolve_workspaces(self.env, tenant_id)

    def _read_pair(self, spec: Any) -> Optional[Pair]:
        key = spec.group or spec.name
        if key not in self._read_pairs:
            preferred, fallback = spec.ctx_rw if self.tier in ("rw", "auto_rw") else spec.ctx_ro
            self._read_pairs[key] = pick_pair(self.env, preferred, fallback, spec.ctx_what)
        return self._read_pairs[key]

    def _tenant_name(self, tenant_id: str) -> Optional[str]:
        """The configured friendly name of ``tenant_id`` from THIS context's env (None when unnamed)."""
        return tenant_display_name(tenant_id, tenant_name_map(self.env))

    def _absent_pair(self, name: str, tenant_id: str) -> Optional[tuple[str, str]]:
        """``(client_id, token_tenant)`` when SPN discovery recorded the credential pair that
        ``client_for(name, tenant_id)`` would use as permanently absent from that tenant, else
        ``None``. App mode on a direct path only; reads the discovery map, builds no app and
        signs in nowhere (the fan-out pre-skip in ``shared.addons.dispatch`` uses it)."""
        spec = registry.get(name)  # ValueError(f"unknown platform {name!r}")
        if self.auth_mode != "app" or not spec.prebuilt or spec.kind != "msal":
            return None
        path = self.access_path(tenant_id)
        pair = self._read_pair(spec) if path.method == "direct" else None
        if pair is None:
            return None
        from shared.platform import spn_discovery
        return (pair.client_id, path.token_tenant) if spn_discovery.is_absent(pair.client_id, path.token_tenant) else None

    def client_for(self, name: str, tenant_id: str, *, workspace_id: Optional[str] = None) -> Any:
        """A READ client for platform ``name`` authenticated against ``tenant_id``, built
        lazily and cached per ``(name, tenant_id)``. One credential Pair serves every tenant;
        the MSAL app is built on the access path's ``token_tenant`` authority. ``direct`` only:
        a ``lighthouse`` path raises ``tenancy.LighthouseAppOnlyError`` (app-only run) or
        ``LighthouseNotSupportedError`` (signed-in run) before any app or token exists.
        ``ctx.client(name)`` is unaffected. For a tenant with several workspaces the client's
        bound workspace is the first unless ``workspace_id`` names one: then the cache key
        includes it and ``_workspace_id`` is exactly that workspace."""
        spec = registry.get(name)  # ValueError(f"unknown platform {name!r}")
        if not spec.prebuilt:
            raise MissingCredentialsError(
                f"{name} is write-only; use ctx.client({name!r}, write=True)", platform=name
            )
        if spec.kind != "msal":
            raise MissingCredentialsError(f"{name} is not tenant-scoped", platform=name)
        key = (name, tenant_id.lower(), (workspace_id or "").lower())
        if key in self._read_clients:
            return self._read_clients[key]
        path = self.access_path(tenant_id)
        if path.method == "lighthouse":
            if self.auth_mode == "app":
                raise tenancy.LighthouseAppOnlyError(tenant_id, self._tenant_name(tenant_id))
            raise tenancy.LighthouseNotSupportedError(tenant_id, self._tenant_name(tenant_id))
        if self.auth_mode == "interactive":
            public_id = next((v for k in spec.interactive_client_id_keys if (v := self.env.get(k, ""))), "")
            if not public_id:
                raise MissingCredentialsError(
                    "AZURE_CLIENT_ID/DEFENDER_PUBLIC_CLIENT_ID required for interactive auth",
                    platform=name,
                )
            app = get_public_app(path.token_tenant, public_id, self.cfg)
            pair = None
        else:
            pair = self._read_pair(spec)
            if pair is None:
                preferred, fallback = spec.ctx_rw if self.tier in ("rw", "auto_rw") else spec.ctx_ro
                raise MissingCredentialsError(
                    f"no {'/'.join(preferred + fallback)} CLIENT_ID+CLIENT_SECRET pair loaded",
                    platform=name,
                )
            from shared.platform import spn_discovery
            if spn_discovery.is_absent(pair.client_id, path.token_tenant):
                raise tenancy.SpnNotInTenantError(path.token_tenant, tenant_name=self._tenant_name(path.token_tenant))
            app = get_confidential_app(path.token_tenant, pair.client_id, pair.client_secret, self.cfg)
        client = spec.load_client().from_app(self.cfg, app)
        if pair is not None and self.tier == "ro":  # a read tier in app mode; never a write or interactive client
            attach_read_failbacks(client, spec, env=self.env, cfg=self.cfg, tenant_id=path.token_tenant, primary=pair,
                                  app_factory=get_confidential_app,
                                  skip=lambda p: spn_discovery.is_absent(p.client_id, path.token_tenant))
        if any("SENTINEL_WORKSPACE_ID" in k.split("|") for k in spec.required_keys):
            if workspace_id:
                client._workspace_id = workspace_id
            else:
                try:
                    bound = self.workspaces(tenant_id)
                except tenancy.TenancyError:
                    bound = []
                if bound:
                    client._workspace_id = bound[0].workspace_id
        self._read_clients[key] = client
        return client

    def derive_for_workspace(self, ws: tenancy.WorkspaceRef) -> "AddonContext":
        """A lightweight ctx for one fan-out run: same credentials/env/log/progress/job_id and
        shared client caches and ``warnings``, with ``workspace=ws`` and ``sentinel`` bound to
        ``client_for("sentinel", ws.tenant_id, workspace_id=ws.workspace_id)`` (that tenant's own
        token authority). Ownership: the parent owns every client (the derived sentinel lives in
        the parent's read cache); the derived ctx's ``aclose()`` is a no-op. Raises what
        ``client_for`` raises (a Lighthouse path under app-only: ``tenancy.LighthouseAppOnlyError``).
        ``sentinel_arm`` is rebound the same way (that tenant's authority) but only when the parent
        holds one: an addon that never asked for ARM gets no ARM client built for it."""
        sentinel = self.client_for("sentinel", ws.tenant_id, workspace_id=ws.workspace_id)
        arm = self.client_for("sentinel_arm", ws.tenant_id) if self.sentinel_arm is not None else None
        return replace(self, workspace=ws, sentinel=sentinel, sentinel_arm=arm, _derived=True)

    async def for_each_workspace(
        self,
        fn: Callable[[tenancy.WorkspaceRef, Any], Awaitable[Any]],
        *,
        name: str = "sentinel",
        concurrency: int = 4,
    ) -> list[tenancy.TenantResult]:
        """Run ``await fn(ws, client_for(name, ws.tenant_id))`` for every configured workspace
        (at most ``concurrency`` at a time). One failure never suppresses another: each
        workspace yields a ``TenantResult`` (``error`` is one ``describe`` line). Results keep
        workspace order, then an ``ok=False`` result for each explicit tenant that has no
        workspace (``fn`` is not called for it). Raises ``tenancy.TenancyConfigError`` only
        when the workspace config itself is malformed/ambiguous."""
        if concurrency < 1:
            raise ValueError("concurrency must be >= 1")
        label = name.capitalize()
        refs = self.workspaces()
        sem = asyncio.Semaphore(concurrency)

        async def one(ws: tenancy.WorkspaceRef) -> Any:
            async with sem:
                return await fn(ws, self.client_for(name, ws.tenant_id, workspace_id=ws.workspace_id))

        outcomes = await asyncio.gather(*(one(w) for w in refs), return_exceptions=True)
        results: list[tenancy.TenantResult] = []
        for ws, out in zip(refs, outcomes):
            if isinstance(out, BaseException):
                results.append(tenancy.TenantResult(
                    tenant_id=ws.tenant_id, ok=False, value=None,
                    error=tenancy.describe(f"{label} query", error=out, tenant_id=ws.tenant_id),
                    path=ws.access, workspace_id=ws.workspace_id, error_class=type(out).__name__,
                ))
            else:
                results.append(tenancy.TenantResult(
                    tenant_id=ws.tenant_id, ok=True, value=out, path=ws.access,
                    workspace_id=ws.workspace_id,
                ))
        covered = {w.tenant_id.lower() for w in refs}
        for t in self.tenants():
            if t.id.lower() not in covered:
                results.append(tenancy.TenantResult(
                    tenant_id=t.id, ok=False, path=self.access_path(t.id),
                    error=tenancy.describe(f"{label} workspace lookup", tenant_id=t.id, no_workspace=True),
                    error_class="unconfigured",
                ))
        return results

    def require(self, requires: Sequence[str]) -> None:
        """Raise MissingCredentialsError unless every entry is satisfied. An entry is a
        platform name (``client(name)`` semantics) or an any-of group ``"a|b|c"``."""
        for entry in requires:
            names = entry.split("|")
            if len(names) == 1:
                self.client(names[0])
                continue
            reasons = []
            for n in names:
                registry.get(n)  # ValueError(f"unknown platform {n!r}")
                if self._held(n) is not None:
                    break
                try:
                    self.client(n)
                except MissingCredentialsError as exc:
                    reasons.append(str(exc))
            else:
                raise MissingCredentialsError(
                    f"none of {entry} configured: " + "; ".join(reasons))

    def _build_write(self, spec: Any, tenant_id: Optional[str]) -> Any:
        klass = spec.load_client()
        if spec.kind == "msal" and spec.creds_service is not None:
            try:
                app = self.app_for(spec.creds_service, write=True, tenant_id=tenant_id)
            except MissingCredentialsError as exc:
                raise MissingCredentialsError(str(exc), platform=spec.name, write=True) from exc
            return klass.from_app(self.cfg, app)
        res = resolve_write(spec, env=self.env, cfg=self.cfg, tenant_id=tenant_id)
        if res.missing:
            raise MissingCredentialsError(res.missing, platform=spec.name, write=True)
        if spec.kind == "falcon":
            return klass.from_credentials(**res.options)
        app = get_confidential_app(
            res.tenant_id, res.pair.client_id, res.pair.client_secret, self.cfg
        )
        return klass.from_app(self.cfg, app)

    async def ensure_rw(self) -> None:
        """Unlock RW credentials once, via ``self.unlock`` (no-op when it is None)."""
        if self.unlock is None or self._rw_ready:
            return
        await self.unlock()
        self._rw_ready = True
        if self._live_env:
            self.env = dict(os.environ)

    async def aclose(self) -> None:
        if self._derived:
            return  # borrowed clients: the parent ctx closes them once
        held = [
            self._held(n) for n in registry.names() if n in self.__dataclass_fields__
        ]
        held += list(self._extra.values()) + list(self._write_clients.values())
        held += list(self._read_clients.values())
        for c in held:
            close = getattr(c, "aclose", None)
            if close is not None:
                try:
                    await close()
                except Exception:  # noqa: BLE001 — cleanup must never mask the run's outcome
                    self.log.warning("addon context: client close failed", exc_info=True)

    @classmethod
    async def from_env(
        cls,
        cfg: AppConfig,
        *,
        env: Optional[dict] = None,
        hunt_ctx: Optional[HuntContext] = None,
        tier: AddonTier = "ro",
        auth_mode: Literal["app", "interactive"] = "app",
        platforms: Optional[Iterable[str]] = None,
    ) -> "AddonContext":
        """Build an AddonContext from environment variables.

        Pass env={} (empty dict) for a fully offline context with all clients
        None — used in tests. When env=None (the default), os.environ is used.
        No network calls are made during construction.
        tier: credential tier ("ro", "rw", "auto_rw"). RO tier picks RO credentials
        with RW fallback (existing convention). RW/auto_rw tiers pick RW credentials
        with RO fallback.
        auth_mode: "app" uses confidential credentials; "interactive" shares one
        public app across configured Microsoft clients without a client secret.
        platforms: None builds every prebuilt platform; a collection of registry names
        builds only those (an unlisted platform is not resolved, built, warned about or
        listed in ``missing``); () builds none. It never restricts
        ``ctx.client(name, write=True)``.
        """
        if auth_mode not in ("app", "interactive"):
            raise ValueError("auth_mode must be 'app' or 'interactive'")

        declared: Optional[frozenset[str]] = None
        if platforms is not None:
            names = list(platforms)
            for name in names:
                registry.get(name)  # ValueError(f"unknown platform {name!r}")
            declared = frozenset(names)

        live_env = env is None
        e = os.environ if live_env else env
        memo: dict = {}
        built: dict[str, Any] = {}
        missing: dict[str, str] = {}
        for spec in registry.PLATFORMS:
            if not spec.prebuilt or (declared is not None and spec.name not in declared):
                continue
            res = resolve_ctx(
                spec, tier=tier, env=e, cfg=cfg, auth_mode=auth_mode, memo=memo,
                app_factory=get_confidential_app, public_app_factory=get_public_app,
            )
            if res.missing:
                missing[spec.name] = res.missing
            else:
                built[spec.name] = _build_prebuilt(spec, cfg, res, e, failbacks=tier == "ro" and auth_mode == "app")

        typed = {k: v for k, v in built.items() if k in cls.__dataclass_fields__}
        return cls(
            **typed,
            hunt_ctx=hunt_ctx,
            tier=tier,
            cfg=cfg,
            env=dict(e),
            missing=missing,
            auth_mode=auth_mode,
            _extra={k: v for k, v in built.items() if k not in typed},
            _declared=declared,
            _live_env=live_env,
        )
