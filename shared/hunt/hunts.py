"""The seven hunt functions, hosted out of the notebook.

Each is `async hunt_xxx(actx, *, results=None) -> DataFrame` on AddonContext.
Bodies preserve the original notebook query text and platform order.
"""
from __future__ import annotations

from .context import clean_ioc
from .engine import falcon_alerts_df, falcon_devices_df, hunt, hunt_row_limit, run_kql
from .results import tag_and_concat


@hunt("Identity / UPN", primary="upn")
async def hunt_identity(actx):
    ctx = actx.hunt_ctx
    row_limit = hunt_row_limit(actx)
    frames = []

    if actx.falcon is not None:
        df_cs = await falcon_alerts_df(actx, ctx.fql_alert_filter())
        if not df_cs.empty:
            upn_lo = ctx.upn.lower()
            ucols = [c for c in df_cs.columns
                     if any(k in c.lower() for k in ("user", "upn", "account"))]
            if ucols:
                mask = df_cs[ucols].apply(
                    lambda col: col.astype(str).str.lower()
                                   .str.contains(upn_lo, regex=False, na=False)
                ).any(axis=1)
                df_cs = df_cs[mask]
        frames.append(("CrowdStrike", "Alerts", df_cs))

    if actx.graph is not None:
        t = ctx.kql_time()
        for table, upn_cols in [
            ("DeviceLogonEvents", ["AccountUpn"]),
            ("IdentityLogonEvents", ["AccountUpn"]),
            ("EmailEvents", ["SenderFromAddress", "RecipientEmailAddress"]),
        ]:
            filt = ctx.kql_filter(upn_cols=upn_cols)
            kql = f"{table}\n| where {t}\n| where {filt}\n| limit {row_limit}"
            f = await run_kql(actx, "Defender", kql, table)
            if f: frames.append(f)

    if actx.sentinel is not None:
        t = ctx.kql_time("TimeGenerated")
        for table, upn_cols in [
            ("SigninLogs", ["UserPrincipalName"]),
            ("AADNonInteractiveUserSignInLogs", ["UserPrincipalName"]),
        ]:
            filt = ctx.kql_filter(upn_cols=upn_cols)
            kql = f"{table}\n| where {t}\n| where {filt}\n| limit {row_limit}"
            f = await run_kql(actx, "Sentinel", kql, table)
            if f: frames.append(f)

    return tag_and_concat(frames)


@hunt("Host", primary="hostname")
async def hunt_host(actx):
    ctx = actx.hunt_ctx
    row_limit = hunt_row_limit(actx)
    frames = []

    if actx.falcon is not None:
        frames.append(("CrowdStrike", "Hosts",  await falcon_devices_df(actx, ctx.fql_device_filter())))
        frames.append(("CrowdStrike", "Alerts", await falcon_alerts_df(actx, ctx.fql_alert_filter())))

    if actx.graph is not None:
        t    = ctx.kql_time()
        filt = ctx.kql_filter(host_cols=["DeviceName"])
        for table in ["DeviceInfo", "DeviceProcessEvents",
                      "DeviceNetworkEvents", "DeviceLogonEvents", "DeviceFileEvents"]:
            kql = f"{table}\n| where {t}\n| where {filt}\n| limit {row_limit}"
            f   = await run_kql(actx, "Defender", kql, table)
            if f: frames.append(f)

    if actx.sentinel is not None:
        t       = ctx.kql_time("TimeGenerated")
        h_clean = clean_ioc(ctx.hostname)
        for table, col in [("SecurityEvent", "Computer"), ("Syslog", "Computer")]:
            filt = f'{col} has "{h_clean}"'
            kql  = f"{table}\n| where {t}\n| where {filt}\n| limit {row_limit}"
            f    = await run_kql(actx, "Sentinel", kql, table)
            if f: frames.append(f)

    return tag_and_concat(frames)


@hunt("URL / Domain", primary="url")
async def hunt_url(actx):
    ctx = actx.hunt_ctx
    row_limit = hunt_row_limit(actx)
    frames = []

    if actx.falcon is not None:
        df_cs = await falcon_alerts_df(actx, ctx.fql_time("created_timestamp"))
        if not df_cs.empty and ctx.domain:
            dom      = ctx.domain.lower()
            str_cols = df_cs.select_dtypes(include="object").columns
            mask     = df_cs[str_cols].apply(
                lambda col: col.astype(str).str.lower()
                               .str.contains(dom, regex=False, na=False)
            ).any(axis=1)
            df_cs = df_cs[mask]
        frames.append(("CrowdStrike", "Alerts", df_cs))

    if actx.graph is not None:
        t    = ctx.kql_time()
        filt = ctx.kql_filter(url_cols=["RemoteUrl", "RemoteDnsName"])
        for table in ["DeviceNetworkEvents", "DeviceEvents"]:
            kql = f"{table}\n| where {t}\n| where {filt}\n| limit {row_limit}"
            f   = await run_kql(actx, "Defender", kql, table)
            if f: frames.append(f)

        dom_clean = clean_ioc(ctx.domain)
        email_kql = (
            f"EmailUrlInfo\n"
            f'| where Url has "{dom_clean}"\n'
            f"| join kind=inner EmailEvents on $left.NetworkMessageId == $right.NetworkMessageId\n"
            f"| where {ctx.kql_time('Timestamp1')}\n"
            f"| limit {row_limit}"
        )
        f = await run_kql(actx, "Defender", email_kql, "EmailUrlInfo+EmailEvents")
        if f: frames.append(f)

    if actx.sentinel is not None:
        t         = ctx.kql_time("TimeGenerated")
        dom_clean = clean_ioc(ctx.domain)
        for table, col in [("DnsEvents", "Name"), ("CommonSecurityLog", "RequestURL")]:
            filt = f'{col} has "{dom_clean}"'
            kql  = f"{table}\n| where {t}\n| where {filt}\n| limit {row_limit}"
            f    = await run_kql(actx, "Sentinel", kql, table)
            if f: frames.append(f)

    return tag_and_concat(frames)


@hunt("IP Address", primary="ip_address")
async def hunt_ip(actx):
    ctx = actx.hunt_ctx
    row_limit = hunt_row_limit(actx)
    frames = []

    if actx.falcon is not None:
        frames.append(("CrowdStrike", "Hosts",  await falcon_devices_df(actx, ctx.fql_device_filter())))
        frames.append(("CrowdStrike", "Alerts", await falcon_alerts_df(actx, ctx.fql_alert_filter())))

    if actx.graph is not None:
        t    = ctx.kql_time()
        filt = ctx.kql_filter(ip_cols=["RemoteIP", "LocalIP"])
        for table in ["DeviceNetworkEvents", "DeviceLogonEvents"]:
            kql = f"{table}\n| where {t}\n| where {filt}\n| limit {row_limit}"
            f   = await run_kql(actx, "Defender", kql, table)
            if f: frames.append(f)

    if actx.sentinel is not None:
        t = ctx.kql_time("TimeGenerated")
        for table, ip_cols in [
            ("SigninLogs",        ["IPAddress"]),
            ("CommonSecurityLog", ["SourceIP", "DestinationIP"]),
        ]:
            filt = ctx.kql_filter(ip_cols=ip_cols)
            kql  = f"{table}\n| where {t}\n| where {filt}\n| limit {row_limit}"
            f    = await run_kql(actx, "Sentinel", kql, table)
            if f: frames.append(f)

    return tag_and_concat(frames)


@hunt("File Hash", primary="file_hash")
async def hunt_hash(actx):
    ctx = actx.hunt_ctx
    row_limit = hunt_row_limit(actx)
    frames = []

    if actx.falcon is not None:
        df_cs = await falcon_alerts_df(actx, ctx.fql_time("created_timestamp"))
        if not df_cs.empty and ctx.file_hash:
            fh       = ctx.file_hash.lower()
            str_cols = df_cs.select_dtypes(include="object").columns
            mask     = df_cs[str_cols].apply(
                lambda col: col.astype(str).str.lower()
                               .str.contains(fh, regex=False, na=False)
            ).any(axis=1)
            df_cs = df_cs[mask]
        frames.append(("CrowdStrike", "Alerts", df_cs))

    if actx.graph is not None:
        t    = ctx.kql_time()
        filt = ctx.kql_filter(hash_cols=["SHA256", "SHA1", "MD5"])
        for table in ["DeviceFileEvents", "DeviceProcessEvents", "DeviceImageLoadEvents"]:
            kql = f"{table}\n| where {t}\n| where {filt}\n| limit {row_limit}"
            f   = await run_kql(actx, "Defender", kql, table)
            if f: frames.append(f)

    if actx.sentinel is not None:
        t        = ctx.kql_time("TimeGenerated")
        fh_clean = clean_ioc(ctx.file_hash)
        for table, col in [
            ("CommonSecurityLog",          "FileHash"),
            ("ThreatIntelligenceIndicator","FileHashValue"),
        ]:
            filt = f'{col} =~ "{fh_clean}"'
            kql  = f"{table}\n| where {t}\n| where {filt}\n| limit {row_limit}"
            f    = await run_kql(actx, "Sentinel", kql, table)
            if f: frames.append(f)

    return tag_and_concat(frames)


@hunt("Alerts Rollup", primary=None)
async def _hunt_alerts_rollup(actx):
    ctx = actx.hunt_ctx
    row_limit = hunt_row_limit(actx)
    frames = []

    if actx.falcon is not None:
        frames.append(("CrowdStrike", "Alerts", await falcon_alerts_df(actx, ctx.fql_alert_filter())))

    if actx.graph is not None:
        t     = ctx.kql_time()
        filt  = ctx.kql_filter_or(
            upn_cols  =["AccountUpn"],
            host_cols =["DeviceName"],
            ip_cols   =["RemoteIP", "LocalIP"],
            hash_cols =["SHA256", "SHA1"],
            url_cols  =["RemoteUrl"],
        )
        kql = (
            f"AlertInfo\n"
            f"| where {t}\n"
            f"| join kind=inner AlertEvidence on AlertId\n"
            f"| where {filt}\n"
            f"| limit {row_limit}"
        )
        f = await run_kql(actx, "Defender", kql, "AlertInfo+AlertEvidence")
        if f: frames.append(f)

    if actx.sentinel is not None:
        t     = ctx.kql_time("TimeGenerated")
        parts = []
        _h  = clean_ioc(ctx.hostname)
        _u  = clean_ioc(ctx.upn)
        _ip = clean_ioc(ctx.ip_address)
        if _h:  parts.append(f'CompromisedEntity has "{_h}"')
        if _u:  parts.append(f'CompromisedEntity has "{_u}"')
        if _ip: parts.append(f'Entities has "{_ip}"')
        s_filt = " or ".join(parts) if parts else "true"
        for table in ["SecurityAlert", "SecurityIncident"]:
            kql = f"{table}\n| where {t}\n| where {s_filt}\n| limit {row_limit}"
            f   = await run_kql(actx, "Sentinel", kql, table)
            if f: frames.append(f)

    return tag_and_concat(frames)


async def hunt_alerts_rollup(actx, *, results: dict | None = None) -> "pd.DataFrame":
    """Alerts rollup across CrowdStrike, Defender and Sentinel for the active pivots."""
    import pandas as pd

    df = await _hunt_alerts_rollup(actx, results=results)
    return df if df is not None else pd.DataFrame()


@hunt("Lateral Movement", primary=None)
async def hunt_lateral_movement(actx):
    ctx = actx.hunt_ctx
    row_limit = hunt_row_limit(actx)
    frames = []

    # CrowdStrike: Lateral Movement + Credential Access tactics. Only host/UPN
    # can be scoped by fql_alert_filter(); otherwise skip (no tenant-wide query).
    if actx.falcon is not None and (ctx.hostname or ctx.upn):
        for _tactic in ("Lateral Movement", "Credential Access"):
            _fql = f"tactic:'{_tactic}'+{ctx.fql_alert_filter()}"
            frames.append(("CrowdStrike", f"Alerts[{_tactic}]",
                           await falcon_alerts_df(actx, _fql)))

    if actx.graph is not None:
        t        = ctx.kql_time()
        ent_filt = ctx.kql_filter(
            host_cols=["DeviceName"],
            upn_cols =["AccountUpn"],
            ip_cols  =["RemoteIP"],
        )
        if ent_filt == "true":
            print("  [INFO] Hunt 7 Defender: no host/user/IP pivot — skipping broad queries")
        else:
            # Network / RDP logons
            f = await run_kql(actx, "Defender", f"""DeviceLogonEvents
| where {t}
| where LogonType in ("Network", "RemoteInteractive", "NetworkCleartext")
| where AccountName !in~ ("SYSTEM","NETWORK SERVICE","LOCAL SERVICE",
                          "ANONYMOUS LOGON","")
| where {ent_filt}
| project Timestamp, DeviceName, AccountName, AccountUpn,
          LogonType, RemoteIP, Protocol, IsLocalAdmin
| limit {row_limit}""",
                         "DeviceLogonEvents[Network]")
            if f: frames.append(f)

            # Admin share SMB connections
            f = await run_kql(actx, "Defender", f"""DeviceNetworkEvents
| where {t}
| where RemotePort == 445
| where {ent_filt}
| project Timestamp, DeviceName, RemoteIP, RemoteUrl,
          InitiatingProcessFileName, InitiatingProcessCommandLine,
          InitiatingProcessAccountUpn
| limit {row_limit}""",
                         "DeviceNetworkEvents[SMB]")
            if f: frames.append(f)

            # WMI / PSExec / service spawns
            f = await run_kql(actx, "Defender", f"""DeviceProcessEvents
| where {t}
| where InitiatingProcessFileName in~ ("WmiPrvSE.exe","psexesvc.exe",
                                        "mmc.exe","services.exe")
    or FileName in~ ("psexec.exe","psexec64.exe","paexec.exe","csexec.exe")
| where {ent_filt}
| project Timestamp, DeviceName, FileName, ProcessCommandLine,
          InitiatingProcessFileName, AccountName, AccountUpn
| limit {row_limit}""",
                         "DeviceProcessEvents[RemoteExec]")
            if f: frames.append(f)

            # Cross-host RDP
            f = await run_kql(actx, "Defender", f"""IdentityLogonEvents
| where {t}
| where LogonType == "RemoteInteractive" and ActionType == "LogonSuccess"
| where {ctx.kql_filter(upn_cols=["AccountUpn"], host_cols=["DeviceName"])}
| project Timestamp, DeviceName, AccountUpn, LogonType, IPAddress, Protocol
| limit {row_limit}""",
                         "IdentityLogonEvents[RDP]")
            if f: frames.append(f)

    # Sentinel: 4624/4648/4672 LogonType 3 (Network) or 10 (RemoteInteractive)
    if actx.sentinel is not None:
        t  = ctx.kql_time("TimeGenerated")
        _h = clean_ioc(ctx.hostname)
        _u = clean_ioc(ctx.upn).split("@")[0]
        _ent_parts = []
        if _h: _ent_parts.append(f'Computer has "{_h}"')
        if _u: _ent_parts.append(f'TargetUserName has "{_u}"')
        if not _ent_parts:
            print("  [INFO] Hunt 7 Sentinel: no host/user pivot — skipping SecurityEvent")
        else:
            _s_filt = " or ".join(_ent_parts)
            f = await run_kql(actx, "Sentinel", f"""SecurityEvent
| where {t}
| where EventID in (4624, 4648, 4672)
| where tostring(LogonType) in ("3", "10")
| where TargetUserName !in~ ("SYSTEM", "-", "ANONYMOUS LOGON", "")
| where {_s_filt}
| project TimeGenerated, Computer, EventID, TargetUserName,
          LogonType, IpAddress, SubjectUserName
| limit {row_limit}""",
                         "SecurityEvent[LateralLogon]")
            if f: frames.append(f)

    return tag_and_concat(frames)


HUNTS = [hunt_identity, hunt_host, hunt_url, hunt_ip, hunt_hash,
         _hunt_alerts_rollup, hunt_lateral_movement]
