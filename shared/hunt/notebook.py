"""Notebook presentation and delegated sign-in for addon-backed hunts."""
from __future__ import annotations

import asyncio
import os

from shared.hunt.engine import hunt_row_limit
from shared.sentinel import LA_SCOPE

GRAPH_SCOPE = "https://graph.microsoft.com/.default"


def print_availability(actx) -> None:
    """Show which hunting sources and pivots are available to notebook cells."""
    print("Platform availability")
    print("─" * 60)
    sources = (
        ("CrowdStrike Falcon", "falcon", actx.falcon),
        ("Defender XDR", "graph", actx.graph),
        ("Sentinel / Log Analytics", "sentinel", actx.sentinel),
    )
    for name, key, client in sources:
        enabled = client is not None
        tag = "[ENABLED] " if enabled else "[disabled]"
        suffix = "" if enabled else f"  -- missing: {actx.missing.get(key, '')}"
        print(f"  {tag}  {name}{suffix}")
    print()
    print(f"  Microsoft auth mode : {actx.auth_mode}")
    print(f"  CrowdStrike cloud   : {actx.env.get('FALCON_CLOUD', 'us-1')}")
    print(f"  Result row limit    : {hunt_row_limit(actx)}")

    ctx = actx.hunt_ctx
    print()
    print("Hunt context")
    print("─" * 60)
    if ctx is not None and ctx.window_start is not None and ctx.window_end is not None:
        print(f"  Window  : {ctx.window_start.strftime('%Y-%m-%d %H:%M')} UTC "
              f"-> {ctx.window_end.strftime('%Y-%m-%d %H:%M')} UTC")
    pivots = ctx.active_pivots() if ctx is not None else []
    if pivots:
        for name, value in pivots:
            print(f"  {name:<12}: {value}")
        if ctx.url:
            print(f"  {'domain':<12}: {ctx.domain}")
    else:
        print("  [no pivots set -- all hunts will be skipped]")


async def interactive_login(actx) -> None:
    """Preflight delegated Graph and Log Analytics tokens without blocking the event loop."""
    if actx.auth_mode != "interactive":
        return

    headless = os.environ.get("FORGE_HEADLESS", "").lower() in ("1", "true", "yes")
    requested = []
    if actx.graph is not None:
        requested.append((actx.graph.app, GRAPH_SCOPE))
    if actx.sentinel is not None:
        requested.append((actx.sentinel.app, LA_SCOPE))

    def _login(app, scope):
        accounts = app.get_accounts()
        if accounts:
            cached = app.acquire_token_silent([scope], account=accounts[0])
            if cached and "access_token" in cached:
                return
        if headless:
            raise RuntimeError(
                "AZURE_AUTH_MODE=interactive needs a device-code sign-in, which a "
                "headless run cannot answer. Use AZURE_AUTH_MODE=app for headless runs, "
                "or sign in once interactively first."
            )
        flow = app.initiate_device_flow(scopes=[scope])
        if not flow or "user_code" not in flow or "message" not in flow:
            raise RuntimeError("Device flow failed: response missing required sign-in fields")
        print(flow["message"], flush=True)
        result = app.acquire_token_by_device_flow(flow)
        if not result or "access_token" not in result:
            raise RuntimeError(
                f"Device-code sign-in failed for {scope}: "
                f"{(result or {}).get('error_description', 'unknown error')}"
            )

    seen = set()
    for app, scope in requested:
        key = (id(app), scope)
        if key in seen:
            continue
        seen.add(key)
        await asyncio.to_thread(_login, app, scope)
