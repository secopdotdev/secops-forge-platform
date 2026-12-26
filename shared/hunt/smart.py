"""UPN-centric smart search on the shared AddonContext hunting clients.

Single-pivot UPN flow:
  Stage 1 — resolve the primary host via DeviceLogonEvents
  Stage 2 — targeted process/network/file/logon queries against that host
Multi-pivot / no-pivot: no-op (existing RESULTS are used).
"""
from __future__ import annotations

from typing import Dict

from .context import clean_ioc
from .engine import falcon_alerts_df, hunt_row_limit, run_kql
from .normalize import _fmt_hostname


async def resolve_primary_host_for_upn(actx, upn: str) -> str:
    """Query DeviceLogonEvents to find the endpoint a UPN logs into most (Defender).

    Returns the lowercased DeviceName with the highest logon count, or ''.
    Ported from cell-42 _resolve_primary_host_for_upn.
    """
    if actx.graph is None or not upn:
        return ""
    ctx = actx.hunt_ctx
    kql = (
        f"DeviceLogonEvents\n"
        f"| where {ctx.kql_time()}\n"
        f"| where AccountUpn =~ \"{clean_ioc(upn)}\"\n"
        f"| summarize n=count() by DeviceName\n"
        f"| top 1 by n desc"
    )
    try:
        frame = await run_kql(actx, "Defender", kql, "DeviceLogonEvents")
        df = frame[2] if frame is not None else None
        if df is not None and not df.empty and "DeviceName" in df.columns:
            return _fmt_hostname(str(df.iloc[0]["DeviceName"]))
    except Exception as exc:
        actx.log.debug("Primary host resolution failed: %s", exc)
    return ""


async def smart_search(actx, *, results: dict) -> Dict:
    """UPN-centric two-stage smart search. Merges the smart subset into results."""
    ctx = actx.hunt_ctx

    def _ctx_val(attr: str) -> str:
        return str(getattr(ctx, attr, "") or "").strip()

    _active = {k: v for k, v in {
        "upn":      _ctx_val("upn"),
        "hostname": _ctx_val("hostname"),
        "ip":       _ctx_val("ip_address"),
        "hash":     _ctx_val("file_hash"),
    }.items() if v}

    sm_results: Dict = {}
    smart_hostname: str = ""

    async def _run_kql_safe(hunt_key: str, kql: str) -> None:
        if actx.graph is None:
            return
        try:
            frame = await run_kql(actx, "Defender", kql, hunt_key)
            if frame is None:
                return
            _df = frame[2]
            if not _df.empty:
                sm_results[hunt_key] = _df
                print(f"  {hunt_key}: {len(_df)} rows")
        except Exception as _exc:
            actx.log.warning("[smart] %s failed: %s", hunt_key, _exc)

    if len(_active) == 1 and "upn" in _active:
        upn = _active["upn"]
        print(f"[smart-search] UPN-only pivot → {upn}")

        # Stage 1 — resolve primary host from Defender
        print("[smart-search] Stage 1: resolving primary host via DeviceLogonEvents …")
        smart_hostname = await resolve_primary_host_for_upn(actx, upn)
        if smart_hostname:
            print(f"[smart-search] ✓ primary host resolved → {smart_hostname}")
        else:
            print("[smart-search] Primary host unresolvable — UPN-only logon queries will run")

        # Stage 2 — targeted queries
        _time = ctx.kql_time()
        _lim = hunt_row_limit(actx)
        # Sanitize before KQL interpolation: smart_hostname comes from telemetry
        # (attacker-influenceable); upn is analyst-supplied.
        _u = clean_ioc(upn)

        if smart_hostname:
            _h = clean_ioc(smart_hostname)
            print(f"[smart-search] Stage 2: enriched queries for host={smart_hostname!r}  upn={upn!r}")

            await _run_kql_safe("smart:defender:processes", (
                f"DeviceProcessEvents\n"
                f"| where {_time}\n"
                f"| where DeviceName =~ \"{_h}\" or AccountUpn =~ \"{_u}\"\n"
                f"| limit {_lim}\n"
                f"| extend Platform=\"Defender\", HuntSource=\"DeviceProcessEvents\""
            ))
            await _run_kql_safe("smart:defender:network", (
                f"DeviceNetworkEvents\n"
                f"| where {_time}\n"
                f"| where DeviceName =~ \"{_h}\"\n"
                f"| limit {_lim}\n"
                f"| extend Platform=\"Defender\", HuntSource=\"DeviceNetworkEvents\""
            ))
            await _run_kql_safe("smart:defender:logons", (
                f"DeviceLogonEvents\n"
                f"| where {_time}\n"
                f"| where DeviceName =~ \"{_h}\" or AccountUpn =~ \"{_u}\"\n"
                f"| limit {_lim}\n"
                f"| extend Platform=\"Defender\", HuntSource=\"DeviceLogonEvents\""
            ))
            await _run_kql_safe("smart:defender:files", (
                f"DeviceFileEvents\n"
                f"| where {_time}\n"
                f"| where DeviceName =~ \"{_h}\"\n"
                f"| limit {_lim}\n"
                f"| extend Platform=\"Defender\", HuntSource=\"DeviceFileEvents\""
            ))

            # CrowdStrike alerts for resolved hostname
            if actx.falcon is not None:
                try:
                    fql = (f"device.hostname:'{clean_ioc(smart_hostname)}'"
                           f"+{ctx.fql_time('created_timestamp')}")
                    cs_df = await falcon_alerts_df(actx, fql)
                    if not cs_df.empty:
                        cs_df = cs_df.copy()
                        cs_df["Platform"] = "CrowdStrike"
                        cs_df["HuntSource"] = "Alerts"
                        sm_results["smart:crowdstrike:alerts"] = cs_df
                        print(f"  smart:crowdstrike:alerts: {len(cs_df)} rows")
                except Exception as _exc:
                    actx.log.warning("[smart] crowdstrike alerts failed: %s", _exc)

        else:
            print("[smart-search] Stage 2 (UPN-only fallback): logon events only")
            await _run_kql_safe("smart:defender:logons", (
                f"DeviceLogonEvents\n"
                f"| where {_time}\n"
                f"| where AccountUpn =~ \"{_u}\"\n"
                f"| limit {_lim}\n"
                f"| extend Platform=\"Defender\", HuntSource=\"DeviceLogonEvents\""
            ))
            await _run_kql_safe("smart:defender:identity-logons", (
                f"IdentityLogonEvents\n"
                f"| where {_time}\n"
                f"| where AccountUpn =~ \"{_u}\"\n"
                f"| limit {_lim}\n"
                f"| extend Platform=\"Defender\", HuntSource=\"IdentityLogonEvents\""
            ))

        results.update(sm_results)

    elif len(_active) > 1:
        print(f"[smart-search] Multi-pivot ({', '.join(_active)}) — using existing RESULTS")
    else:
        print("[smart-search] No active pivots — run hunt cells above first, then re-run this cell")

    print()
    print(f"[smart-search] RESULTS keys ({len(results)}): {list(results)}")
    if smart_hostname:
        print(f"[smart-search] Primary host: {smart_hostname}")

    return sm_results
