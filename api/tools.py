"""api/tools.py -- Integration health check routes.

Each probe makes a minimal authenticated request to the real API.
Response bodies never contain tokens, secrets, or raw credential values.
Latency is measured in milliseconds (wall-clock from request start to response).
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from typing import Callable, Coroutine, Optional
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException
from api.pim import _env_tenant_ids
import shared.errors
from shared import troubleshooter
from shared.auth import acquire_token_async, get_confidential_app, remove_confidential_tokens, AuthError
from shared.config import AppConfig, tenant_display_name, tenant_name_map, get_falcon_base_url, load as load_config, resolve_app_credentials, falconpy_base_url
from shared.http import bearer_headers, make_client
from shared.platform import credentials, tenancy
from shared.platform.falcon import FalconClient
from shared.platform.defender import SCOPE as DEFENDER_SCOPE
from shared.platform.graph import SCOPE as GRAPH_SCOPE
from shared.sentinel import LA_SCOPE

LOG = logging.getLogger(__name__)
router = APIRouter()

GRAPH_BASE    = "https://graph.microsoft.com/v1.0"
SENTINEL_BASE = "https://api.loganalytics.io/v1"
DEFENDER_BASE = "https://api.security.microsoft.com/api"

# Load config once at module level to avoid per-request file I/O.
_CFG: AppConfig = load_config()


# Probe error text goes straight into a health tile: ONE line, 'what failed: cause. Fix: action',
# never cut mid-word, never a query string, token or secret.
_DETAIL_MAX = 160
_TRANSLATED_MAX = 200


def _trim_words(text: str, limit: int = _DETAIL_MAX) -> str:
    """Collapse whitespace; if still over ``limit``, cut at a word boundary and add an ellipsis."""
    text = " ".join(str(text).split())
    if len(text) <= limit:
        return text
    cut = text[: limit - 1]
    if text[limit - 1] != " " and " " in cut:       # mid-word: back up to the last space
        cut = cut.rsplit(" ", 1)[0]
    return cut.rstrip(" ,;:.-") + "\u2026"


_HTTP_CAUSE_FIX = {
    401: ("token rejected", "check the app registration tenant, secret and admin consent"),
    404: ("not found", "check the configured workspace/resource id"),
    429: ("rate limited", "retry in a minute"),
}


def _http_detail(status: int, host: str) -> str:
    """'HTTP 403 from <host>: access denied. Fix: ...' -- host only (no path or query)."""
    cause, fix = (tenancy.denied_cause_fix(host) if status == 403 else None) or _HTTP_CAUSE_FIX.get(status) or (
        ("service error", "retry later or check the service health page") if status >= 500
        else ("request failed", "check the app registration and the request")
    )
    return f"HTTP {status} from {host}: {cause}. Fix: {fix}."


def _host_of(url: object) -> str:
    return urlsplit(str(url)).hostname or "the upstream service"


def _describe_error(exc: BaseException, tenant_id: Optional[str] = None) -> str:
    """One clear line for a probe failure: HTTP status -> host-only message; a recognised
    AADSTS/MSAL failure -> the shared troubleshooter translation; else a word-boundary trim."""
    if isinstance(exc, shared.errors.HTTPStatusError):
        return _http_detail(exc.response.status_code, _host_of(exc.response.request.url))
    text = " ".join(str(exc).split()) or type(exc).__name__
    cls = troubleshooter.classify_msal_result({"error": "", "error_description": text})
    if cls is not None and cls != troubleshooter.ErrorClass.UNCLASSIFIED:
        msg = troubleshooter.translate_error(
            cls, tenant_name=tenancy.tenant_label(tenant_id), aadsts_code=troubleshooter.extract_aadsts_code(text))
        return _trim_words(msg, _TRANSLATED_MAX)
    return _trim_words(text)


async def _cc_token(scope: str, tenant_id: Optional[str] = None) -> str:
    """Acquire confidential-client token. Raises AuthError on failure.

    Credentials sourced from env vars following project convention:
    DEFENDER_RO_CLIENT_ID / DEFENDER_RO_CLIENT_SECRET (falls back to _RW).
    For Sentinel, uses SENTINEL_RO_CLIENT_ID/SECRET -> DEFENDER_RO chain.
    For Graph, uses DEFENDER_RO credentials with graph scope.

    ``tenant_id`` lets a caller target one tenant explicitly (boost-032's
    multi-tenant health-probe fan-out); when omitted, falls back to today's
    AZURE_TENANT_ID / DEFENDER_TENANT_ID chain so every existing caller keeps
    working unchanged.
    """
    resolved_tenant = tenant_id or os.environ.get(
        "AZURE_TENANT_ID", os.environ.get("DEFENDER_TENANT_ID", "")
    )
    if not resolved_tenant:
        raise AuthError("AZURE_TENANT_ID (or DEFENDER_TENANT_ID) not set")
    try:
        client_id, client_secret = resolve_app_credentials(["SENTINEL_RO", "DEFENDER_RO", "DEFENDER_RW"])
    except SystemExit as exc:
        raise AuthError(str(exc)) from None
    loop = asyncio.get_running_loop()
    try:
        app = await loop.run_in_executor(
            None, lambda: get_confidential_app(resolved_tenant, client_id, client_secret, _CFG)
        )
    except Exception as e:
        raise AuthError(str(e))
    try:
        return await acquire_token_async(app, [scope])
    except AuthError:
        # Callers bound/translate this text for the health tile (_describe_error); do not
        # cut it here -- a cut string hides the AADSTS code from the translator.
        raise


def _probe_tenant_ids() -> list[str]:
    """Tenants to fan a health probe across (boost-032).

    Returns the parsed AZURE_TENANT_IDS list when non-empty, otherwise a
    single-element list built from today's AZURE_TENANT_ID / DEFENDER_TENANT_ID
    fallback chain, otherwise an empty list when neither is configured.
    Reuses api.pim's own comma-splitter rather than re-implementing a second
    parser with potentially different whitespace/empty-entry handling — the
    exact drift boost-032 is filed against.
    """
    ids = _env_tenant_ids()
    if ids:
        return ids
    fallback = os.environ.get("AZURE_TENANT_ID", os.environ.get("DEFENDER_TENANT_ID", ""))
    return [fallback] if fallback else []


async def _probe_multi_tenant(
    probe_for_tenant: Callable[[Optional[str]], Coroutine[None, None, dict]],
) -> dict:
    """Fan a per-tenant probe function across every configured tenant (boost-032).

    With AZURE_TENANT_IDS unset, this reduces to exactly one call with
    tenant_id=None — identical to today's single-probe behaviour and response
    shape. With multiple tenants configured, the pre-existing top-level keys
    (status/latency_ms/detail) are populated from the FIRST tenant's result
    for backward compatibility with the current dashboard renderer, and every
    tenant's own result is additionally exposed under "tenants" so a caller
    can render one row per tenant. One tenant's failure never suppresses
    another tenant's result.
    """
    tenant_ids = _probe_tenant_ids()
    if not tenant_ids:
        result = await probe_for_tenant(None)
        return {**result, "tenants": [{"tenant_id": None, **result}]}

    entries = [{"tenant_id": tid, **(await probe_for_tenant(tid))} for tid in tenant_ids]
    primary = {k: v for k, v in entries[0].items() if k != "tenant_id"}
    return {**primary, "tenants": entries}


async def _probe_sentinel_workspace(workspace_id: str, token_tenant: Optional[str]) -> dict:
    """Probe ONE workspace with a token whose authority is ``token_tenant``."""
    t0 = time.monotonic()
    try:
        token = await _cc_token(LA_SCOPE, token_tenant)
        async with make_client(_CFG) as client:
            r = await client.post(
                f"{SENTINEL_BASE}/workspaces/{workspace_id}/query",
                headers=bearer_headers(token),
                json={"query": "SecurityAlert | take 1 | count"},
            )
            r.raise_for_status()
            tables = r.json().get("tables", [])
            row_count = tables[0]["rows"][0][0] if tables and tables[0].get("rows") else 0
        ms = round((time.monotonic() - t0) * 1000)
        return {"status": "ok", "latency_ms": ms, "detail": f"{row_count} alerts (sample count)"}
    except AuthError as e:
        return {"status": "auth_error", "latency_ms": None, "detail": _describe_error(e, token_tenant)}
    except Exception as e:
        return {"status": "error", "latency_ms": None, "detail": _describe_error(e, token_tenant)}


def _sentinel_row(tenant_id: Optional[str], workspace_id: Optional[str], result: dict) -> dict:
    return {"tenant_id": tenant_id, "workspace_id": workspace_id, **result}


async def _probe_sentinel_ref(ws: tenancy.WorkspaceRef) -> dict:
    if ws.access.method == "lighthouse":  # Lighthouse is held by signed-in users; this probe is app-only
        return _sentinel_row(ws.tenant_id, ws.workspace_id, {
            "status": "unconfigured", "latency_ms": None,
            "detail": tenancy.describe("Sentinel probe", error=tenancy.LighthouseAppOnlyError(ws.tenant_id)),
        })
    return _sentinel_row(
        ws.tenant_id, ws.workspace_id, await _probe_sentinel_workspace(ws.workspace_id, ws.access.token_tenant))


async def _probe_sentinel() -> dict:
    """One row PER WORKSPACE (SENTINEL_WORKSPACES + legacy SENTINEL_WORKSPACE_ID, resolved by
    shared.platform.tenancy), each probed with a token on its own tenant authority, then one
    ``unconfigured`` row for every configured tenant that has no workspace. Top-level
    status/latency_ms/detail are the first row's, as for the other tiles."""
    try:
        refs = tenancy.resolve_workspaces(os.environ)
    except tenancy.TenancyConfigError as e:  # malformed / ambiguous: one row, the resolver's message
        rows = [_sentinel_row(None, None, {
            "status": "error", "latency_ms": None, "detail": tenancy.describe("Sentinel probe", error=e)})]
    else:
        rows = list(await asyncio.gather(*(_probe_sentinel_ref(w) for w in refs)))
        covered = {w.tenant_id.lower() for w in refs}
        tenants = _probe_tenant_ids()
        for tid in tenants:
            if tid.lower() not in covered:
                rows.append(_sentinel_row(tid, None, {
                    "status": "unconfigured", "latency_ms": None,
                    "detail": tenancy.describe("Sentinel probe", tenant_id=tid, no_workspace=True)}))
        if not rows:  # nothing configured at all
            rows.append(_sentinel_row(None, None, {
                "status": "unconfigured", "latency_ms": None,
                "detail": tenancy.describe("Sentinel probe", no_workspace=True)}))
    primary = {k: v for k, v in rows[0].items() if k not in ("tenant_id", "workspace_id")}
    return {**primary, "tenants": rows}


async def _probe_crowdstrike() -> dict:
    pair = credentials.pair_from_env(os.environ, "FALCON_RO")
    if pair is None:
        return {"status": "unconfigured", "latency_ms": None,
                "detail": "FALCON_RO_CLIENT_ID/SECRET not set"}
    falcon_base = falconpy_base_url(get_falcon_base_url())
    t0 = time.monotonic()
    try:
        falcon = FalconClient.from_credentials(
            client_id=pair.client_id, client_secret=pair.client_secret, base_url=falcon_base,
        )
        body = await falcon.call_raw("Hosts", "query_devices_by_filter", limit=1)
        ms = round((time.monotonic() - t0) * 1000)
        n = len(body.get("resources", []))
        return {"status": "ok", "latency_ms": ms, "detail": f"{n} device(s) sampled"}
    except RuntimeError as e:
        ms = round((time.monotonic() - t0) * 1000)
        m = re.match(r"Falcon \S+ HTTP (\d+)", str(e))
        if m:
            return {"status": "error", "latency_ms": ms,
                    "detail": _http_detail(int(m.group(1)), "Falcon API").replace(
                        "app registration", "API client")}
        return {"status": "error", "latency_ms": ms, "detail": _describe_error(e)}
    except Exception as e:
        return {"status": "error", "latency_ms": None, "detail": _describe_error(e)}


async def _probe_defender_for_tenant(tenant_id: Optional[str]) -> dict:
    t0 = time.monotonic()
    try:
        token = await _cc_token(DEFENDER_SCOPE, tenant_id)
        async with make_client(_CFG) as client:
            r = await client.get(
                f"{DEFENDER_BASE}/alerts?$top=1",
                headers=bearer_headers(token),
            )
        ms = round((time.monotonic() - t0) * 1000)
        if r.status_code in (200, 206):
            return {"status": "ok", "latency_ms": ms, "detail": "alerts endpoint reachable"}
        if r.status_code == 403:
            return {"status": "limited", "latency_ms": ms,
                    "detail": _http_detail(403, _host_of(DEFENDER_BASE))}
        return {"status": "error", "latency_ms": ms,
                "detail": _http_detail(r.status_code, _host_of(DEFENDER_BASE))}
    except AuthError as e:
        return {"status": "auth_error", "latency_ms": None, "detail": _describe_error(e, tenant_id)}
    except Exception as e:
        return {"status": "error", "latency_ms": None, "detail": _describe_error(e, tenant_id)}


async def _probe_defender() -> dict:
    return await _probe_multi_tenant(_probe_defender_for_tenant)


async def _probe_graph_for_tenant(tenant_id: Optional[str]) -> dict:
    t0 = time.monotonic()
    try:
        token = await _cc_token(GRAPH_SCOPE, tenant_id)
        async with make_client(_CFG) as client:
            r = await client.get(
                f"{GRAPH_BASE}/organization?$select=id,displayName",
                headers=bearer_headers(token),
            )
            r.raise_for_status()
            org = r.json().get("value", [{}])[0]
        ms = round((time.monotonic() - t0) * 1000)
        return {"status": "ok", "latency_ms": ms,
                "detail": org.get("displayName", "tenant connected")}
    except AuthError as e:
        return {"status": "auth_error", "latency_ms": None, "detail": _describe_error(e, tenant_id)}
    except Exception as e:
        return {"status": "error", "latency_ms": None, "detail": _describe_error(e, tenant_id)}


async def _probe_graph() -> dict:
    return await _probe_multi_tenant(_probe_graph_for_tenant)


_PROBES = {
    "sentinel":    _probe_sentinel,
    "crowdstrike": _probe_crowdstrike,
    "defender":    _probe_defender,
    "graph":       _probe_graph,
}


@router.post("/test")
async def test_tool(body: dict) -> dict:
    tool = (body.get("tool") or "").lower()
    probe = _PROBES.get(tool)
    if not probe:
        return {"tool": tool, "status": "error", "latency_ms": None,
                "detail": f"unknown tool: {tool}. Valid: {list(_PROBES)}"}
    result = await probe()
    return {"tool": tool, **result}


@router.post("/test-all")
async def test_all() -> dict:
    results = await asyncio.gather(*(p() for p in _PROBES.values()))
    return {tool: res for tool, res in zip(_PROBES.keys(), results)}


def _tool_client_id(tool: str) -> str:
    """Resolve the MSAL client_id whose cached app token backs this tool's probe.

    Only the client_id is needed here (cache eviction, not authentication),
    so we check env vars directly without requiring a complete credential pair.
    """
    if tool == "sentinel":
        return (os.environ.get("SENTINEL_RO_CLIENT_ID")
                or os.environ.get("DEFENDER_RO_CLIENT_ID")
                or os.environ.get("DEFENDER_RW_CLIENT_ID", ""))
    return (os.environ.get("DEFENDER_RO_CLIENT_ID")
            or os.environ.get("DEFENDER_RW_CLIENT_ID", ""))


@router.post("/reset-token/{tool}")
async def reset_token(tool: str) -> dict:
    if tool not in _PROBES:
        raise HTTPException(status_code=404, detail=f"Unknown tool '{tool}'. Valid: {list(_PROBES)}")
    # CrowdStrike uses FalconPy, which authenticates per request with no MSAL cache.
    if tool == "crowdstrike":
        return {"tool": tool, "status": "noop",
                "detail": "FalconPy authenticates per request — no MSAL-cached token to reset."}
    client_id = _tool_client_id(tool)
    if not client_id:
        return {"tool": tool, "status": "noop",
                "detail": "no cached credentials to reset"}
    loop = asyncio.get_running_loop()
    removed = await loop.run_in_executor(None, lambda: remove_confidential_tokens(client_id))
    LOG.info("token reset for %s: %d cached token(s) evicted", tool, removed)
    if removed:
        return {"tool": tool, "status": "reset",
                "detail": f"{removed} cached token(s) cleared; next request will re-authenticate"}
    return {"tool": tool, "status": "noop",
            "detail": "no cached token to reset; next request authenticates normally"}


# ── Health checks (OD-16 = C, OD-19, OD-22): ONE function serves the per-platform buttons, "Run all" and
# the two automatic runs: once after the first RO unlock (RO bundle) and once after the first RW unlock
# (RW bundle) of this server process. Never at start, never on a timer, never an unlock (IOCHANG-01).
_HEALTH_CHECK_LOCK = asyncio.Lock()
_AUTO_RUN_FIRED_RO = False                 # set once per process by on_ro_unlocked(); reset only by a restart
_AUTO_RUN_FIRED_RW = False                 # set once per process by on_rw_unlocked(); reset only by a restart
_LAST_HEALTH_CHECK: Optional[dict] = None  # the displayed results; process memory only; a lock drops its bundle
_USER_AT: Optional[str] = None             # when the signed-in user's stored rows were observed (not part of the response)
_AUTO_TASKS: set = set()
_RUN_TASK: Optional[asyncio.Future] = None  # the batch in flight (single-flight): a lock of any bundle cancels it
_BUNDLES = ("ro", "rw")
_CLEARED = ("Health check results were cleared: credentials were locked. "
            "Fix: unlock RO or RW, then click Run all or a platform test.")


def _unlocked_bundles() -> tuple:
    from api.secrets import ro_is_unlocked, rw_is_unlocked
    return tuple(b for b, up in (("ro", ro_is_unlocked()), ("rw", rw_is_unlocked())) if up)


def _kept_rows(rows: list, up: tuple) -> list:
    """The rows a view may show: a row of a bundle that is not unlocked is never shown."""
    from shared import health_view
    return [r for r in health_view.sanitize_rows(rows) if r.get("bundle") not in _BUNDLES or r["bundle"] in up]


def _cancel_run_in_flight() -> None:
    """A bundle was locked: stop the batch that may still hold its credentials. Its rows are then never stored."""
    global _RUN_TASK
    task, _RUN_TASK = _RUN_TASK, None
    if task is not None and not task.done():
        task.cancel()


def _health_view(rows: list, trigger: Optional[str], at: Optional[str], detail: Optional[str] = None,
                 up: Optional[tuple] = None) -> dict:
    from shared import health_view
    from shared.platform import health_probes
    up = _unlocked_bundles() if up is None else up
    rows = health_view.sanitize_rows(rows)       # a malformed row shows as one fixed "Could not check" row
    tested = {r.get("bundle") for r in rows}
    view = {"ran": bool(rows), "trigger": trigger, "at": at, "products": sorted({r["product"] for r in rows}),
            "results": rows, "summary": _summary(rows), "credentials": health_probes.credential_summary(rows),
            "tiers": {b: ("tested" if b in tested else "not tested" if b in up else "locked") for b in _BUNDLES}}
    if detail:
        view["detail"] = detail
    return view


async def run_health_check(products: list, trigger: str, *, bundles: Optional[tuple] = None,
                           wait: bool = False) -> dict:
    """Run the named platforms' checks once for every UNLOCKED bundle (bundles=None, manual runs) or only
    for the given bundle while it is unlocked (automatic runs). Never unlocks (IOCHANG-01). One run at a
    time: a manual request is refused while one runs, an automatic run waits. One audit line per bundle
    tested is written BEFORE any request."""
    global _LAST_HEALTH_CHECK, _RUN_TASK, _USER_AT
    from dataclasses import asdict
    from datetime import datetime, timezone
    from shared import audit, health_view
    from shared.platform import health_probes, user_probes
    if trigger not in audit.TRIGGERS:       # allow-list at entry: nothing runs and nothing is written
        raise ValueError("Health check not run: the trigger is not an allowed name. Fix: use one of "
                         + ", ".join(audit.TRIGGERS) + ".")

    def wanted() -> tuple:
        up = _unlocked_bundles()
        return up if bundles is None else tuple(b for b in bundles if b in up)

    def not_run(detail: str) -> dict:
        return {"ran": False, "trigger": trigger, "at": None, "products": list(products), "results": [],
                "summary": {}, "credentials": {},
                "tiers": {b: ("locked" if b not in _unlocked_bundles() else "not tested") for b in _BUNDLES},
                "detail": detail}

    locked = ("Health check not run: the credentials it would test are locked. "
              "Fix: unlock RO or RW in the Vault panel, then run it again.")
    if not wanted():
        return not_run(locked)
    if _HEALTH_CHECK_LOCK.locked() and not wait:
        return not_run("Health check not run: another run is in progress. Fix: wait for it to finish.")
    async with _HEALTH_CHECK_LOCK:
        want = wanted()                # re-check after waiting
        if not want:
            return not_run(locked)
        if wait and any(r.get("bundle") in want for r in (_LAST_HEALTH_CHECK or {}).get("results", [])):
            # A run that got the lock first already tested this bundle; one batch, not two.
            return not_run("Automatic health check not run again: this bundle was tested after it was unlocked. "
                           "Fix: none needed; the results are shown.")
        at = datetime.now(timezone.utc).isoformat()
        # The signed-in user's cached token is observed by a run that covers every platform (Run all and both automatic
        # runs) and by every explicit "Run all" click; a one-platform button never does.
        user_too = trigger == "manual-all" or set(products) >= set(health_probes.platforms())
        # The user observation makes authenticated requests too: its own audit line (tier "user") in the SAME append (L-1).
        events = [audit.AuditEvent(event_type="probe", timestamp_utc=at, tier=b, action_id=",".join(sorted(products)),
                                   actor=audit.current_actor(), trigger=trigger)
                  for b in (*want, *((user_probes.USER_BUNDLE,) if user_too else ()))]
        try:
            await asyncio.to_thread(audit.append_audit_events, events)      # ONE write (off the loop): a refused write leaves no line of this run
        except OSError as exc:
            return not_run(f"Health check not run: the audit log could not be written ({type(exc).__name__}). "
                           "Fix: make the .secops-forge folder in your profile writable.")
        run = asyncio.ensure_future(health_probes.run_probes(
            os.environ, _CFG, list(products),
            bundles=(*want, "packager", *((user_probes.USER_BUNDLE,) if user_too else ()))))
        _RUN_TASK = run                    # held while it runs: a lock of any bundle cancels it (I-4)
        try:
            results = await run
        except asyncio.CancelledError:
            if asyncio.current_task().cancelling():
                raise                      # the caller itself was cancelled: propagate
            return not_run("Health check stopped: a credential bundle was locked during the run. "
                           "Fix: unlock RO or RW, then run the check again.")
        finally:
            _RUN_TASK = None
        # Belt and braces: a lock that landed after the probes returned has already cleared its bundle's rows.
        up = _unlocked_bundles()
        new = [asdict(r) for r in results]
        names = tenant_name_map(os.environ)       # a row with no name read gets its configured friendly name
        for r in new:
            if r.get("tenant_id") and not r.get("tenant_name"):
                r["tenant_name"] = tenant_display_name(r["tenant_id"], names)
        old = [r for r in health_view.sanitize_rows((_LAST_HEALTH_CHECK or {}).get("results", []))
               if r.get("credential") != health_view.UNREADABLE_CREDENTIAL]     # a rerun clears the "could not check" row
        fresh_user = any(r.get("bundle") == user_probes.USER_BUNDLE for r in new)   # a rerun replaces, never adds
        kept = [r for r in old if not (fresh_user and r.get("bundle") == user_probes.USER_BUNDLE)
                and (r["product"] not in products or (r.get("bundle") and r["bundle"] not in want
                                                      and r["bundle"] != "packager"))]
        rows = _kept_rows(kept + new, up)
        if not any(r.get("bundle") in _BUNDLES for r in rows):
            _LAST_HEALTH_CHECK = None
            return not_run("Health check results were cleared: credentials were locked during the run. "
                           "Fix: unlock RO or RW, then run it again.")
        if fresh_user:
            _USER_AT = at      # a one-platform run carries the old user rows forward, so they keep their own time
        _LAST_HEALTH_CHECK = _health_view(rows, trigger, at, up=up)
        return _LAST_HEALTH_CHECK


def _summary(rows: list) -> dict:
    """One status per platform for the tiles (worst row of the credentials that OWN the platform; all rows only when
    none does, so DEFENDER_RO's Graph read never paints the Graph tile). The old routes' top-level status/latency_ms/detail.
    Rows of the signed-in user (bundle "user") are skipped: they never colour a platform tile."""
    from shared import health_view
    from shared.platform import health_probes, user_probes
    owner = {c.prefix: c.product for c in health_probes.CREDENTIALS}
    by_product: dict = {}
    for r in health_view.sanitize_rows(rows):
        if r.get("bundle") == user_probes.USER_BUNDLE:      # the signed-in user's rows are a card, never a platform tile
            continue
        by_product.setdefault(r["product"], []).append(r)
    out: dict = {}
    for product, group in by_product.items():
        own = [r for r in group if owner.get(r.get("credential")) == product]
        for r in (own or group):
            cur = out.get(product)
            if cur is None or health_probes.SEVERITY.index(r["status"]) < health_probes.SEVERITY.index(cur["status"]):
                out[product] = {"status": r["status"], "latency_ms": r.get("latency_ms"), "detail": r["detail"]}
    return out


def _log_auto_failure(task: "asyncio.Task") -> None:
    """A background run's exception is logged by its type name only (its text can carry tenant or app names)."""
    if task.cancelled() or task.exception() is None:
        return
    LOG.warning("automatic health check failed: %s. Fix: click Run all in the Tools view.",
                type(task.exception()).__name__)


def _fire_once(bundle: str) -> None:
    try:
        from shared.platform import health_probes
        task = asyncio.get_running_loop().create_task(run_health_check(
            list(health_probes.platforms()), f"auto-first-unlock-{bundle}", bundles=(bundle,), wait=True))
        _AUTO_TASKS.add(task)
        task.add_done_callback(_AUTO_TASKS.discard)
        task.add_done_callback(_log_auto_failure)
    except Exception as exc:  # noqa: BLE001 - never break the unlock response
        LOG.warning("automatic health check not scheduled: %s. Fix: click Run all in the Tools view.",
                    type(exc).__name__)


def on_ro_unlocked() -> None:
    """Called by api/secrets.py after a SUCCESSFUL RO unlock. Tests the RO bundle ONCE per process."""
    global _AUTO_RUN_FIRED_RO
    if _AUTO_RUN_FIRED_RO:
        return
    _AUTO_RUN_FIRED_RO = True
    _fire_once("ro")


def on_rw_unlocked() -> None:
    """Called by api/secrets.py after a SUCCESSFUL RW unlock. Tests the RW bundle ONCE per process."""
    global _AUTO_RUN_FIRED_RW
    if _AUTO_RUN_FIRED_RW:
        return
    _AUTO_RUN_FIRED_RW = True
    _fire_once("rw")


def clear_last_health_check(bundle: Optional[str] = None) -> None:
    """Drop the displayed results of a locked bundle (None = all) and stop a run in flight, which may still hold that
    bundle's credentials. Reads only the RECORDED unlock state: this runs inside a lock, and an idle-expiry check here
    would lock again."""
    global _LAST_HEALTH_CHECK
    from api.secrets import recorded_unlocked_bundles
    _cancel_run_in_flight()
    if _LAST_HEALTH_CHECK is None:
        return
    rows = [] if bundle is None else [r for r in _LAST_HEALTH_CHECK["results"] if r.get("bundle") != bundle]
    if not any(r.get("bundle") in _BUNDLES for r in rows):
        _LAST_HEALTH_CHECK = None
        return
    _LAST_HEALTH_CHECK = _health_view(rows, _LAST_HEALTH_CHECK["trigger"], _LAST_HEALTH_CHECK["at"],
                                      up=recorded_unlocked_bundles())


@router.post("/health-check")
async def health_check_all() -> dict:
    """Test every credential of every unlocked bundle now (operator click only)."""
    from shared.platform import health_probes
    return await run_health_check(list(health_probes.platforms()), "manual-all")


@router.get("/health-check/last")
async def health_check_last() -> dict:
    """The displayed results (no network). Never runs a check. The unlock state is read FIRST: an idle expiry seen
    here locks its bundle (and drops its rows) before any row is read, so no locked bundle's row is served (fix 1)."""
    up = _unlocked_bundles()
    last = _LAST_HEALTH_CHECK
    if last is not None:
        rows = _kept_rows(last["results"], up)
        if any(r.get("bundle") in _BUNDLES for r in rows):
            return _health_view(rows, last["trigger"], last["at"], up=up)
        return _health_view([], None, None, _CLEARED, up=up)
    if not (_AUTO_RUN_FIRED_RO or _AUTO_RUN_FIRED_RW):
        detail = ("Health check has not run yet: no credentials have been unlocked since FORGE started. "
                  "Fix: unlock RO or RW; the first unlock of each runs it once automatically.")
    else:
        detail = _CLEARED
    return _health_view([], None, None, detail, up=up)


@router.post("/health-check/{product}")
async def health_check_one(product: str) -> dict:
    """Test one platform now with every unlocked credential that serves it (operator click only)."""
    from shared.platform import health_probes
    if product not in health_probes.platforms():
        raise HTTPException(status_code=404, detail=f"Health check not run: unknown platform {product!r}. "
                            "Fix: use one of " + ", ".join(health_probes.platforms()) + ".")
    return await run_health_check([product], "manual-platform")


@router.get("/credential-health")
async def credential_health() -> dict:
    """The credential health panel model: every known expiry, one card per tested credential (Enterprise App name,
    status, exact missing permissions, impact), passive token-claim gaps and the displayed health-check results.
    GET only: no probe, no token, no check and no raw value in the response."""
    from datetime import date
    from api.secrets import rw_is_unlocked
    from shared import credential_expiry, health_view, token_claims
    from shared.platform import health_probes, scope_manifest
    # The unlock state is read first: rw_is_unlocked() enforces idle expiry (a lock clears the results and the
    # claims) and health_check_last() drops the rows of a locked bundle. The claims are read after both.
    def client_id_of(spec) -> str:
        """Every credential's client id counts, public apps included (their id is the env key itself)."""
        if spec.kind in ("entra", "falcon"):
            key = f"{spec.prefix}_CLIENT_ID"
        elif spec.kind in ("public", "packaging"):
            key = spec.prefix
        else:
            return ""
        return (os.environ.get(key) or "").strip().lower()

    rw_unlocked = rw_is_unlocked()
    last_run = await health_check_last()
    claimed: dict = {}                  # client id -> the credential prefixes that name it
    for c in health_probes.CREDENTIALS:
        cid = client_id_of(c)
        if cid:
            claimed.setdefault(cid, set()).add(c.prefix)
    prefixes: dict = {}
    for c in health_probes.CREDENTIALS:
        pair = credentials.pair_from_env(os.environ, c.prefix) if c.kind == "entra" else None
        if pair is None:
            continue
        cid = pair.client_id.strip().lower()
        if claimed.get(cid) == {c.prefix}:   # shared with any other credential: no claim is attributed to either
            prefixes[cid] = c.prefix
    by_flow = token_claims.snapshot_by_flow()
    scopes = scope_manifest.scope_status(token_claims.snapshot(), client_prefixes=prefixes, by_flow=by_flow)
    # The MAIL app's own app-only token names (process memory only; a client id shared with another credential
    # is attributed to neither, as above). None = never observed: the O365 section says not-tested.
    mail_cid = (os.environ.get("MAIL_CLIENT_ID") or "").strip().lower()
    graph = token_claims.audience_of("https://graph.microsoft.com/.default")
    seen = [flows["app"] for (aud, cid, _t), flows in by_flow.items()
            if aud == graph and cid == mail_cid and "app" in flows] if prefixes.get(mail_cid) == "MAIL" else []
    return health_view.build_view(
        credential_expiry.expiry_statuses(os.environ, date.today()), scopes, {**last_run, "user_at": _USER_AT},
        rw_unlocked=rw_unlocked, tenant_names=tenant_name_map(os.environ),
        mail_app_names=frozenset.intersection(*seen) if seen else None,   # every tenant holds it
        mail_app_some=frozenset().union(*seen) if seen else None,                                      # at least one does
        expiry_keys={c.prefix: c.expiry_key for c in health_probes.CREDENTIALS if c.expiry_key},
    )
