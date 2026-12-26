"""Async hunt execution helpers backed by AddonContext platform clients."""
from __future__ import annotations

import contextvars
import functools
import logging
from datetime import timezone
from typing import Awaitable, Callable, Literal

import pandas as pd

from shared.errors import HTTPStatusError, Timeout

LOG = logging.getLogger("threat_hunting")
Frame = tuple[str, str, pd.DataFrame]
_FALCON_BATCH = 100
_HUNT_READ_TIMEOUT_S = 120.0  # hunting queries are slow; cfg's 30 s read timeout is too short
# Per-hunt tally {"attempts": int, "skips": [(source, message)]}, set by @hunt.
_TALLY: contextvars.ContextVar = contextvars.ContextVar("hunt_tally", default=None)


def _tally(key: str, value=None) -> None:
    t = _TALLY.get()
    if t is None:
        return
    if key == "attempts":
        t["attempts"] += 1
    else:
        t["skips"].append(value)


def hunt_row_limit(actx) -> int:
    raw = (actx.env or {}).get("HUNT_ROW_LIMIT", "")
    if str(raw).strip():
        return int(raw)
    return int(actx.cfg.hunt.row_limit) if actx.cfg is not None else 200


def _error_message(exc: HTTPStatusError) -> str:
    try:
        return ((exc.response.json().get("error") or {}).get("message") or exc.response.text)[:140]
    except ValueError:
        return exc.response.text[:140]


async def run_kql(
    actx, platform: Literal["Defender", "Sentinel"], kql: str, source: str
) -> Frame | None:
    client = actx.graph if platform == "Defender" else actx.sentinel
    if client is None:
        return None
    _tally("attempts")
    from shared.http import REQUEST_TIMEOUT

    connect = float(actx.cfg.http.connect_timeout_seconds) if actx.cfg is not None else 10.0
    timeout_token = REQUEST_TIMEOUT.set(Timeout(_HUNT_READ_TIMEOUT_S, connect=connect))
    try:
        if platform == "Defender":
            ctx = actx.hunt_ctx
            if ctx is None or ctx.window_start is None or ctx.window_end is None:
                raise ValueError("Graph hunt window requires a start and end")
            if ctx.window_start.utcoffset() is None or ctx.window_end.utcoffset() is None:
                raise ValueError("Graph hunt window must be timezone-aware")
            start = ctx.window_start.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            end = ctx.window_end.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            df = pd.DataFrame(await client.run_hunting_query(kql, timespan=f"{start}/{end}"))
        else:
            # The API timespan adds a filter to KQL; hunts supply their own window.
            df = pd.DataFrame(await client.run_kql(kql, timespan=None))
    except HTTPStatusError as exc:
        if exc.response.status_code != 400:
            raise
        msg = _error_message(exc)
        _tally("skips", (source, msg))
        print(f"  [SKIP] {source}: {msg}")
        return None
    finally:
        REQUEST_TIMEOUT.reset(timeout_token)
    return platform, source, df


async def _falcon_details(
    actx, service, query_method: str, detail_method: str, id_kw: str, fql: str
) -> pd.DataFrame:
    _tally("attempts")
    ids = await actx.falcon.call(
        service, query_method, filter=fql, limit=hunt_row_limit(actx)
    )
    rows: list[dict] = []
    for offset in range(0, len(ids), _FALCON_BATCH):
        try:
            rows.extend(
                await actx.falcon.call(
                    service, detail_method, **{id_kw: ids[offset:offset + _FALCON_BATCH]}
                )
            )
        except RuntimeError as exc:
            LOG.warning("Falcon %s error: %s", detail_method, exc)
    return pd.DataFrame(rows)


async def falcon_devices_df(actx, fql: str = "") -> pd.DataFrame:
    return await _falcon_details(
        actx, "Hosts", "query_devices_by_filter", "get_device_details_v2", "ids", fql
    )


async def falcon_alerts_df(actx, fql: str = "") -> pd.DataFrame:
    return await _falcon_details(
        actx, "Alerts", "query_alerts_v2", "get_alerts_v2", "composite_ids", fql
    )


def hunt(name: str, primary: str | None = None) -> Callable:
    """Skip missing pivots, report outcomes, and store DataFrames by hunt name."""
    def decorator(fn: Callable[..., Awaitable[pd.DataFrame]]):
        @functools.wraps(fn)
        async def wrapper(
            actx, *, results: dict | None = None, raise_errors: bool = False
        ) -> pd.DataFrame:
            store = results if results is not None else {}
            ctx = actx.hunt_ctx
            if primary and not ctx.has(primary):
                print(f"[SKIP] {name}  (no {primary} pivot)")
                store[name] = pd.DataFrame()
                return store[name]
            if primary is None and not ctx.active_pivots():
                print(f"[SKIP] {name}  (no pivots set)")
                store[name] = pd.DataFrame()
                return store[name]
            tally = {"attempts": 0, "skips": []}
            token = _TALLY.set(tally)
            try:
                df = await fn(actx)
                if raise_errors and tally["attempts"] and len(tally["skips"]) == tally["attempts"]:
                    from shared.addons.dispatch import AddonExecutionError

                    raise AddonExecutionError(
                        f"{name}: every queried source was skipped on HTTP 400 — "
                        + "; ".join(f"{src}: {msg}" for src, msg in tally["skips"])
                    )
                store[name] = df if df is not None else pd.DataFrame()
                print(f"[OK]   {name}: {len(store[name])} row(s)")
            except Exception as exc:
                actx.log.warning("[ERROR] %s: %s", name, exc, exc_info=True)
                print(f"[ERROR] {name}: {exc}")
                store[name] = pd.DataFrame()
                if raise_errors:
                    raise
            finally:
                _TALLY.reset(token)
            return store[name]

        wrapper._hunt_name = name
        wrapper._hunt_primary = primary
        return wrapper

    return decorator
