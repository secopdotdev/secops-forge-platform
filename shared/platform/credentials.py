"""The single credential resolver (spec 2026-10-08 section 3.4, behaviour in 3.6).

Every platform's credentials are chosen here, driven by a ``PlatformSpec`` that is
passed IN as an argument (this module never imports ``registry``). Two failure
styles stay deliberately different:

* ctx style (``resolve_ctx``, ``resolve_write``): never raises, never exits; a
  platform that cannot be built comes back as a ``Resolution`` whose ``missing`` is
  the exact text ``AddonContext`` stores in ``.missing[name]``;
* client style (``resolve_client``): delegates to ``shared.config.resolve_app_credentials``
  / ``getenv_required``, which raise ``SystemExit`` with today's exact messages.

``shared.config`` / ``shared.auth`` are imported lazily inside the functions that need
them. MSAL app builders are INJECTED (``app_factory`` / ``public_app_factory``) rather
than imported, so every existing patch target of the caller's own module-level
``get_confidential_app`` / ``get_public_app`` keeps intercepting.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional

LOG = logging.getLogger("addons")

_DEFENDER_GROUP = "msal_defender"
_FALCON_CLOUD_KEY = "FALCON_CLOUD"
_WORKSPACES_KEY = "SENTINEL_WORKSPACES"  # multi-valued; see _required_option

# The exact ctx-style `missing[name]` texts that cannot be derived from the spec data.
# Keyed by registry name. The msal_defender group's text depends on WHY it failed.
_CTX_MISSING: dict[str, str] = {
    "sentinel": "SENTINEL_RO/DEFENDER pair, tenant id or SENTINEL_WORKSPACE_ID/SENTINEL_WORKSPACES not set",
    "sentinel_arm": "SENTINEL_RO/DEFENDER pair or tenant id not set",
    "falcon": "FALCON_RO/RW CLIENT_ID+CLIENT_SECRET pair not set",
}
_INTERACTIVE_MISSING = (
    "AZURE_TENANT_ID and AZURE_CLIENT_ID/DEFENDER_PUBLIC_CLIENT_ID "
    "required for interactive auth"
)


@dataclass(frozen=True)
class Pair:
    client_id: str
    client_secret: str = field(repr=False)  # never printed: repr/str/tracebacks/assert diffs stay secret-free
    prefix: str


@dataclass(frozen=True)
class Resolution:
    name: str
    # app and options can carry the client secret / API key: kept out of repr/str.
    app: object | None = field(default=None, repr=False)  # MSAL app (confidential, or the shared public app) for kind "msal"; None otherwise
    pair: Pair | None = None           # its repr masks the secret
    tenant_id: str = ""                # "" when absent
    options: Mapping[str, object] = field(default_factory=dict, repr=False)
    missing: str = ""                  # "" when resolved; otherwise the exact text AddonContext stores in .missing[name]


# ── pair helpers ─────────────────────────────────────────────────────────────


def pair_from_env(env: Mapping[str, str], prefix: str, *, strip: bool = False) -> Optional[Pair]:
    """Both ``<prefix>_CLIENT_ID`` and ``<prefix>_CLIENT_SECRET`` non-empty (after
    ``.strip()`` when ``strip=True``; the Pair then carries the STRIPPED values) -> Pair,
    else None. NEVER falls back, NEVER mixes an id from one prefix with a secret from
    another."""
    cid, sec = env.get(f"{prefix}_CLIENT_ID", ""), env.get(f"{prefix}_CLIENT_SECRET", "")
    if strip:
        cid, sec = (cid or "").strip(), (sec or "").strip()
    return Pair(cid, sec, prefix) if cid and sec else None


def require_pair(prefix: str) -> tuple[str, str]:
    """``sys.exit`` style, NO fallback, NO warning: exactly the messages scripts print
    today when they read a single RW pair from ``os.environ``."""
    from shared.config import getenv_required

    return getenv_required(f"{prefix}_CLIENT_ID"), getenv_required(f"{prefix}_CLIENT_SECRET")


def read_api_key(env: Mapping[str, str], key: str) -> str:
    """``env[key].strip()`` or ``""`` — the sanctioned way to read an ``<X>_API_KEY``."""
    return (env.get(key, "") or "").strip()


def pick_pair(
    env: Mapping[str, str],
    preferred: tuple[str, ...],
    fallback: tuple[str, ...],
    what: str,
) -> Optional[Pair]:
    """First prefix with BOTH id and secret set. Never mixes an id from one prefix with a
    secret from another (AF-09). Falling back logs a warning."""
    for prefix in preferred:
        p = pair_from_env(env, prefix)
        if p:
            return p
    for prefix in fallback:
        p = pair_from_env(env, prefix)
        if p:
            LOG.warning(
                "%s: no %s pair loaded — falling back to %s (least-privilege deviation)",
                what,
                "/".join(preferred),
                prefix,
            )
            return p
    return None


def failback_pairs(spec: Any, env: Mapping[str, str], primary: Optional[Pair]) -> list[Pair]:
    """Complete pairs (``pair_from_env``, values stripped) for ``spec.failback_chain`` in order,
    deduped by client id (case-insensitive) and excluding the primary's. An incomplete pair is
    skipped, never mixed with another prefix's value. READS ONLY: callers never use these for writes."""
    seen = {primary.client_id.strip().lower()} if primary else set()
    out: list[Pair] = []
    for prefix in spec.failback_chain:
        p = pair_from_env(env, prefix, strip=True)
        if p and p.client_id.lower() not in seen:
            seen.add(p.client_id.lower())
            out.append(p)
    return out


def read_failback_primary(spec: Any, env: Mapping[str, str]) -> Optional[Pair]:
    """The pair a READ client uses as its PRIMARY when the normal chain found none: the first failback pair that is
    NOT an ``_RW`` app (least privilege). An RW app is only ever a fail-back after an RO attempt, so an
    environment holding only RW pairs yields ``None`` (the client is not built from them)."""
    return next((p for p in failback_pairs(spec, env, None) if not p.prefix.endswith("_RW")), None)


def failback_factories(
    spec: Any,
    *,
    env: Mapping[str, str],
    cfg: Any,
    tenant_id: str,
    primary: Optional[Pair],
    app_factory: Callable,
    skip: Callable[[Pair], bool] = lambda p: False,
) -> list[tuple[str, Callable[[], Any]]]:
    """``[(prefix, build), ...]`` for each failback pair not ``skip``-ped; ``[]`` without a tenant. ``build()``
    makes the MSAL app on call (constructing one does an authority discovery GET), so nothing is built here.
    A locked RW pair is absent from ``env``, so it yields no entry and nothing prompts to unlock."""
    if not (tenant_id or "").strip():
        return []
    return [
        (p.prefix, lambda p=p: app_factory(tenant_id, p.client_id, p.client_secret, cfg))
        for p in failback_pairs(spec, env, primary)
        if not skip(p)
    ]


def attach_read_failbacks(
    client: Any,
    spec: Any,
    *,
    env: Mapping[str, str],
    cfg: Any,
    tenant_id: str,
    primary: Optional[Pair],
    app_factory: Callable,
    skip: Callable[[Pair], bool] = lambda p: False,
) -> None:
    """The one place a READ client gets failback apps (``GraphClient.from_env``, the prebuilt build and
    ``client_for``, the query_runner Defender provider): the graph platform only, apps built lazily on
    ``tenant_id``'s authority at the first 403 that needs them. Write, mail,
    interactive and tier-rw callers never call it."""
    if spec.name != "graph":
        return
    items = failback_factories(spec, env=env, cfg=cfg, tenant_id=tenant_id, primary=primary,
                               app_factory=app_factory, skip=skip)
    if items:
        client.set_failbacks(items, primary_key=primary.prefix if primary else "primary")


# ── small internals ──────────────────────────────────────────────────────────


def _first(env: Mapping[str, str], keys: tuple[str, ...]) -> str:
    """The first non-empty value of ``keys`` in ``env`` (``""`` when none)."""
    for k in keys:
        v = env.get(k, "")
        if v:
            return v
    return ""


def _option_name(key: str) -> str:
    return "workspace_id" if key.endswith("_WORKSPACE_ID") else key.lower()


def _required_label(entry: str) -> str:
    """``"A|B"`` -> ``"A or B"``; a plain key is unchanged."""
    return " or ".join(entry.split("|"))


def _required_option(env: Mapping[str, str], entry: str) -> tuple[str, bool, str]:
    """``(option name, present, value)`` for one ``required_keys`` entry. ``"A|B"`` is any-of:
    the first non-empty key wins and the option is named after the first key. When the winner
    is the multi-valued ``SENTINEL_WORKSPACES`` the value is its first workspace id ("" if the
    list is malformed -- still *present*; ``ctx.workspaces()`` reports the parse error)."""
    keys = entry.split("|")
    for k in keys:
        v = env.get(k, "")
        if v.strip() if k == _WORKSPACES_KEY else v:
            if k == _WORKSPACES_KEY:
                from shared.platform import tenancy  # lazy: tenancy is pure, no cycle

                try:
                    v = tenancy.resolve_workspaces(env)[0].workspace_id
                except (tenancy.TenancyError, IndexError):
                    v = ""
            return _option_name(keys[0]), True, v
    return _option_name(keys[0]), False, ""


def _cloud_base_url(cloud: str) -> str:
    # Lazy: the single copy of the cloud table lives with the Falcon client.
    from shared.platform.falcon import _CLOUD_BASE_URLS

    return _CLOUD_BASE_URLS.get(cloud, _CLOUD_BASE_URLS["us-1"])


def _falcon_options(pair: Pair, cloud: str) -> dict[str, object]:
    return {
        "client_id": pair.client_id,
        "client_secret": pair.client_secret,
        "base_url": _cloud_base_url(cloud),
    }


def _group_key(spec: Any) -> tuple:
    return ("group", spec.group) if spec.group else ("spec", spec.name)


# ── ctx style ────────────────────────────────────────────────────────────────


def _ctx_pair(spec: Any, tier: str, env: Mapping[str, str], memo: dict) -> Optional[Pair]:
    key = ("pair", *_group_key(spec))
    if key not in memo:
        preferred, fallback = spec.ctx_rw if tier in ("rw", "auto_rw") else spec.ctx_ro
        memo[key] = pick_pair(env, preferred, fallback, spec.ctx_what)
    return memo[key]


def _ctx_missing_text(spec: Any, pair: Optional[Pair]) -> str:
    if spec.group == _DEFENDER_GROUP:
        reason = (
            "DEFENDER_RO/RW CLIENT_ID+CLIENT_SECRET pair"
            if not pair
            else "DEFENDER_TENANT_ID/AZURE_TENANT_ID"
        )
        return f"{reason} not set"
    return _CTX_MISSING.get(spec.name, f"{spec.name} not configured")


def _ctx_interactive(spec: Any, env: Mapping[str, str], cfg: Any, memo: dict, public_app_factory: Callable) -> Resolution:
    key = ("interactive", spec.interactive_tenant_keys, spec.interactive_client_id_keys)
    if key not in memo:
        tid = _first(env, spec.interactive_tenant_keys)
        public_id = _first(env, spec.interactive_client_id_keys)
        memo[key] = (tid, public_app_factory(tid, public_id, cfg) if tid and public_id else None)
    tid, app = memo[key]
    if app is None:
        return Resolution(spec.name, missing=_INTERACTIVE_MISSING)
    options: dict[str, object] = {}
    for k in spec.required_keys:
        name, present, v = _required_option(env, k)
        if not present:
            return Resolution(spec.name, tenant_id=tid, missing=f"{_required_label(k)} not set")
        options[name] = v
    return Resolution(spec.name, app=app, tenant_id=tid, options=options)


def _ctx_msal_app(spec: Any, tier: str, env: Mapping[str, str], cfg: Any, memo: dict, app_factory: Callable) -> Resolution:
    pair = _ctx_pair(spec, tier, env, memo)
    tid = _first(env, spec.tenant_keys)
    found = [_required_option(env, k) for k in spec.required_keys]
    options = {name: v for name, _, v in found}
    if pair is None and tier == "ro" and tid and spec.failback_chain:
        # Read failback: this spec alone. NEVER stored in memo: group members stay unconfigured.
        fb = read_failback_primary(spec, env)
        if fb:
            app = app_factory(tid, fb.client_id, fb.client_secret, cfg)
            return Resolution(spec.name, app=app, pair=fb, tenant_id=tid, options=options)
    if not (pair and tid and all(present for _, present, _ in found)):
        return Resolution(spec.name, pair=pair, tenant_id=tid, missing=_ctx_missing_text(spec, pair))
    key = ("app", *_group_key(spec))
    if key not in memo:
        memo[key] = app_factory(tid, pair.client_id, pair.client_secret, cfg)
    return Resolution(spec.name, app=memo[key], pair=pair, tenant_id=tid, options=options)


def _ctx_falcon(spec: Any, tier: str, env: Mapping[str, str], cfg: Any, memo: dict) -> Resolution:
    pair = _ctx_pair(spec, tier, env, memo)
    if not pair:
        return Resolution(spec.name, missing=_ctx_missing_text(spec, pair))
    options = _falcon_options(pair, env.get(_FALCON_CLOUD_KEY, "us-1"))
    if env.get("HUNT_NO_VERIFY_SSL", "").lower() in ("1", "true", "yes"):
        options["ssl_verify"] = False
    proxy = cfg.proxy.https_proxy or env.get("HUNT_PROXY", "")
    if proxy:
        options["proxy"] = {"http": proxy, "https": proxy}
    return Resolution(spec.name, pair=pair, options=options)


def resolve_ctx(
    spec: Any,
    *,
    tier: str,
    env: Mapping[str, str],
    cfg: Any,
    auth_mode: str = "app",
    memo: dict,
    app_factory: Callable,
    public_app_factory: Callable,
) -> Resolution:
    """``AddonContext.from_env`` style: returns a Resolution, never raises, never calls
    ``sys.exit``. ``memo`` is created once per ``from_env`` call: group members and the
    interactive app are resolved once (so a group warns and builds its app once)."""
    if not spec.prebuilt:
        return Resolution(
            spec.name,
            missing=f"{spec.name} is write-only; use ctx.client({spec.name!r}, write=True)",
        )
    if spec.kind == "msal":
        if auth_mode == "interactive":
            return _ctx_interactive(spec, env, cfg, memo, public_app_factory)
        return _ctx_msal_app(spec, tier, env, cfg, memo, app_factory)
    if spec.kind == "falcon":
        return _ctx_falcon(spec, tier, env, cfg, memo)
    return Resolution(spec.name, missing=f"{spec.name} not configured")


# ── client style ─────────────────────────────────────────────────────────────


def resolve_client(
    spec: Any,
    *,
    scope: str = "ro",
    cfg: Any,
    tiers: Optional[list[str]] = None,
    app_factory: Optional[Callable] = None,
) -> Resolution:
    """``<Client>.from_env`` / ``FalconClient.create`` style: raises ``SystemExit`` with
    today's exact messages (they come from ``shared.config``), including the
    ``least-privilege degraded`` warning, which fires only when the resolved prefix ends
    in ``_RW``. Order is today's: credentials, tenant, build the app, then the
    non-credential keys. ``app_factory=None`` resolves everything but builds no app."""
    from shared.config import getenv_required, resolve_app_credentials

    if tiers is not None:
        chain: tuple[str, ...] = tuple(tiers)
    else:
        chain = spec.client_chain_rw if scope != "ro" and spec.client_chain_rw else spec.client_chain
        if not chain:
            return Resolution(spec.name, missing=f"{spec.name} has no client credential chain")

    try:
        client_id, client_secret = resolve_app_credentials(list(chain))
        prefix = next(
            (
                p
                for p in chain
                if os.environ.get(f"{p}_CLIENT_ID", "") == client_id
                and os.environ.get(f"{p}_CLIENT_SECRET", "") == client_secret
            ),
            "",
        )
        pair = Pair(client_id, client_secret, prefix)
    except SystemExit:
        pair = read_failback_primary(spec, os.environ) if tiers is None and scope == "ro" else None
        if pair is None:
            raise  # the ORIGINAL "No complete credential pair" text, unchanged
        client_id, client_secret = pair.client_id, pair.client_secret

    if spec.kind == "falcon":
        cloud = getenv_required(_FALCON_CLOUD_KEY)
        return Resolution(spec.name, pair=pair, options=_falcon_options(pair, cloud))

    tenant_id = getenv_required(*spec.tenant_keys) if spec.tenant_keys else ""
    app = app_factory(tenant_id, client_id, client_secret, cfg) if app_factory is not None else None
    options = {}
    for k in spec.required_keys:
        if "|" in k:  # any-of group: same actionable SystemExit shape as getenv_required
            name, present, v = _required_option(os.environ, k)
            if not present:
                names = " or ".join(repr(x) for x in k.split("|"))
                raise SystemExit(
                    f"[config] Required environment variable {names} is not set.\n"
                    "Set it in your .env file and run: .\\run.ps1"
                )
        else:
            name, v = _option_name(k), getenv_required(k)
        options[name] = v
    return Resolution(spec.name, app=app, pair=pair, tenant_id=tenant_id, options=options)


# ── strict write style ───────────────────────────────────────────────────────


def resolve_write(
    spec: Any,
    *,
    env: Mapping[str, str],
    cfg: Any,
    tenant_id: Optional[str] = None,
) -> Resolution:
    """``ctx.client(name, write=True)``: walks ``spec.write_chain`` with ``pair_from_env``
    (no fallback, no warning, never reads an RO prefix). Credentials are checked before
    the tenant (or, for Falcon, the cloud)."""
    if not spec.write_chain:
        return Resolution(spec.name, missing=f"{spec.name} has no write credentials")
    pair: Optional[Pair] = None
    for prefix in spec.write_chain:
        pair = pair_from_env(env, prefix)
        if pair:
            break
    if pair is None:
        last = spec.write_chain[-1]
        return Resolution(
            spec.name,
            missing=f"{last}_CLIENT_ID/{last}_CLIENT_SECRET not loaded — unlock RW credentials",
        )
    if spec.kind == "falcon":
        cloud = env.get(_FALCON_CLOUD_KEY, "")
        if not cloud:
            return Resolution(spec.name, pair=pair, missing=f"{_FALCON_CLOUD_KEY} not set")
        return Resolution(spec.name, pair=pair, options=_falcon_options(pair, cloud))
    tenant = tenant_id or _first(env, spec.tenant_keys)
    if not tenant:
        return Resolution(
            spec.name,
            pair=pair,
            missing=(" / ".join(spec.tenant_keys) + " not set")
            if spec.tenant_keys
            else f"{spec.name} has no tenant keys",
        )
    return Resolution(spec.name, pair=pair, tenant_id=tenant)
