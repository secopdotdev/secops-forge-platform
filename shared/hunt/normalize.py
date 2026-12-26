"""Unified normalization: every platform/table row -> one lowercase-hyphen schema.

Pandas-only, no network. Dispatch table _NRM maps (Platform, HuntSource) ->
normalizer; unknown tables fall back to best-effort field extraction.
"""
from __future__ import annotations

import json
from typing import Dict, List, Optional

import pandas as pd


# ── Artifact formatters ──────────────────────────────────────────────────────

def _fmt_hostname(v) -> str:
    return str(v or "").strip().lower().rstrip(".")

def _fmt_upn(v) -> str:
    return str(v or "").strip().lower()

def _fmt_ip(v) -> str:
    return str(v or "").strip()

def _fmt_process(v) -> str:
    """Lowercase basename extracted from any path separator."""
    v = str(v or "").strip().lower()
    for sep in ("\\", "/"):
        if sep in v:
            v = v.rsplit(sep, 1)[-1]
    return v

def _fmt_port(v) -> str:
    try:
        return str(int(float(v)))
    except (TypeError, ValueError):
        return str(v or "").strip()

_SEV_MAP = {
    "critical": "critical", "high": "high",
    "medium":   "medium",   "med":  "medium",
    "low":      "low",      "informational": "info",
    "information": "info",  "warning": "medium",
}

def _fmt_sev(v) -> str:
    return _SEV_MAP.get(str(v or "").strip().lower(), str(v or "").strip().lower())


# ── Row helpers ──────────────────────────────────────────────────────────────

def _g(row: dict, *keys, default: str = "") -> str:
    """First non-blank string value from row[key] candidates."""
    for k in keys:
        v = row.get(k)
        if v is not None and str(v).strip() not in ("", "nan", "None", "NaN"):
            return str(v).strip()
    return default

def _gts(row: dict, *keys) -> Optional[pd.Timestamp]:
    """First parseable UTC timestamp from row[key] candidates."""
    for k in keys:
        v = row.get(k)
        if v:
            try:
                ts = pd.to_datetime(str(v), utc=True, errors="coerce")
                if not pd.isna(ts):
                    return ts
            except Exception:
                pass
    return None

NORM_COLS = [
    "ts", "platform", "event-type", "source-table",
    "hostname", "upn", "source-ip", "dest-ip", "dest-port",
    "process-name", "process-path", "command-line",
    "file-name", "sha256", "severity", "description",
]

def _base() -> dict:
    return dict.fromkeys(NORM_COLS, "")


# ── CrowdStrike normalizers ──────────────────────────────────────────────────

def _norm_cs_hosts(row: dict, tbl: str) -> dict:
    n = _base()
    n.update(platform="crowdstrike", **{"event-type": "endpoint", "source-table": tbl})
    n["ts"]          = _gts(row, "last_seen", "first_seen", "modified_timestamp")
    n["hostname"]    = _fmt_hostname(_g(row, "hostname"))
    n["source-ip"]   = _fmt_ip(_g(row, "local_ip"))
    n["dest-ip"]     = _fmt_ip(_g(row, "external_ip"))
    n["description"] = _g(row, "status")
    return n

def _norm_cs_alerts(row: dict, tbl: str) -> dict:
    n = _base()
    n.update(platform="crowdstrike", **{"event-type": "alert", "source-table": tbl})
    n["ts"] = _gts(row, "created_timestamp", "updated_timestamp")
    device  = row.get("device") or {}
    n["hostname"] = _fmt_hostname(
        (_g(device, "hostname") if isinstance(device, dict) else "")
        or _g(row, "hostname")
    )
    n["upn"]         = _fmt_upn(_g(row, "user_name", "user_id"))
    n["severity"]    = _fmt_sev(_g(row, "severity"))
    n["description"] = _g(row, "name", "display_name", "description")
    behaviors = row.get("behaviors") or []
    if behaviors and isinstance(behaviors, list) and isinstance(behaviors[0], dict):
        b = behaviors[0]
        # FalconPy returns filename or triggering_indicator depending on alert type
        n["process-name"] = _fmt_process(_g(b, "filename", "triggering_indicator"))
        n["command-line"] = _g(b, "cmdline")
        n["source-ip"]    = _fmt_ip(_g(b, "local_ip", "local_address"))
        n["dest-ip"]      = _fmt_ip(_g(b, "remote_ip", "remote_address"))
    return n


# ── Defender normalizers ─────────────────────────────────────────────────────

def _norm_def_deviceinfo(row: dict, tbl: str) -> dict:
    n = _base()
    n.update(platform="defender", **{"event-type": "endpoint", "source-table": tbl})
    n["ts"]          = _gts(row, "Timestamp", "LastSeen")
    n["hostname"]    = _fmt_hostname(_g(row, "DeviceName"))
    n["source-ip"]   = _fmt_ip(_g(row, "PublicIP", "LocalIP"))
    n["description"] = (_g(row, "OSPlatform") + " " + _g(row, "OSVersion")).strip()
    return n

def _norm_def_process(row: dict, tbl: str) -> dict:
    n = _base()
    n.update(platform="defender", **{"event-type": "process", "source-table": tbl})
    n["ts"]           = _gts(row, "Timestamp")
    n["hostname"]     = _fmt_hostname(_g(row, "DeviceName"))
    n["upn"]          = _fmt_upn(_g(row, "AccountUpn", "AccountName"))
    n["process-name"] = _fmt_process(_g(row, "FileName"))
    n["process-path"] = _g(row, "FolderPath")
    n["command-line"] = _g(row, "ProcessCommandLine")
    n["description"]  = _fmt_process(_g(row, "InitiatingProcessFileName"))  # parent
    return n

def _norm_def_network(row: dict, tbl: str) -> dict:
    n = _base()
    n.update(platform="defender", **{"event-type": "network", "source-table": tbl})
    n["ts"]           = _gts(row, "Timestamp")
    n["hostname"]     = _fmt_hostname(_g(row, "DeviceName"))
    n["upn"]          = _fmt_upn(_g(row, "InitiatingProcessAccountUpn",
                                    "InitiatingProcessAccountName"))
    n["source-ip"]    = _fmt_ip(_g(row, "LocalIP"))
    n["dest-ip"]      = _fmt_ip(_g(row, "RemoteIP"))
    n["dest-port"]    = _fmt_port(_g(row, "RemotePort"))
    n["process-name"] = _fmt_process(_g(row, "InitiatingProcessFileName"))
    n["description"]  = _g(row, "ActionType", "Protocol")
    return n

def _norm_def_logon(row: dict, tbl: str) -> dict:
    n = _base()
    n.update(platform="defender", **{"event-type": "logon", "source-table": tbl})
    n["ts"]          = _gts(row, "Timestamp")
    n["hostname"]    = _fmt_hostname(_g(row, "DeviceName", "DestinationDeviceName"))
    n["upn"]         = _fmt_upn(_g(row, "AccountUpn", "AccountName"))
    n["source-ip"]   = _fmt_ip(_g(row, "RemoteIP", "IPAddress", "SourceIPAddress"))
    n["description"] = _g(row, "ActionType", "LogonType", "FailureReason")
    return n

def _norm_def_file(row: dict, tbl: str) -> dict:
    n = _base()
    n.update(platform="defender", **{"event-type": "file", "source-table": tbl})
    n["ts"]           = _gts(row, "Timestamp")
    n["hostname"]     = _fmt_hostname(_g(row, "DeviceName"))
    n["upn"]          = _fmt_upn(_g(row, "InitiatingProcessAccountUpn",
                                    "RequestAccountUpn"))
    n["file-name"]    = _g(row, "FileName", "PreviousFileName").lower()
    n["sha256"]       = _g(row, "SHA256")
    n["process-name"] = _fmt_process(_g(row, "InitiatingProcessFileName"))
    n["description"]  = _g(row, "ActionType")
    return n

def _norm_def_email(row: dict, tbl: str) -> dict:
    n = _base()
    n.update(platform="defender", **{"event-type": "email", "source-table": tbl})
    n["ts"]          = _gts(row, "Timestamp")
    # RecipientEmailAddress is preferred; SenderFromAddress as fallback
    n["upn"]         = _fmt_upn(_g(row, "RecipientEmailAddress", "RecipientAddress",
                                   "SenderFromAddress"))
    n["source-ip"]   = _fmt_ip(_g(row, "SenderIPv4"))
    n["description"] = _g(row, "Subject", "ThreatNames", "DeliveryAction")
    return n


# ── Sentinel normalizers ─────────────────────────────────────────────────────

def _norm_sen_signin(row: dict, tbl: str) -> dict:
    n = _base()
    n.update(platform="sentinel", **{"event-type": "logon", "source-table": tbl})
    n["ts"]        = _gts(row, "TimeGenerated", "CreatedDateTime")
    n["upn"]       = _fmt_upn(_g(row, "UserPrincipalName", "UserId"))
    n["source-ip"] = _fmt_ip(_g(row, "IPAddress"))
    # DeviceDetail can be a dict or a JSON string depending on the workspace schema
    dd = row.get("DeviceDetail") or ""
    if isinstance(dd, dict):
        n["hostname"] = _fmt_hostname(_g(dd, "displayName", "deviceId"))
    elif isinstance(dd, str) and dd.startswith("{"):
        try:
            n["hostname"] = _fmt_hostname(_g(json.loads(dd), "displayName", "deviceId"))
        except Exception:
            pass
    n["description"] = _g(row, "ResultType", "ResultDescription")
    return n

def _norm_sen_security(row: dict, tbl: str) -> dict:
    n = _base()
    eid = _g(row, "EventID")
    n.update(platform="sentinel",
             **{"event-type": "process" if eid == "4688" else "logon",
                "source-table": tbl})
    n["ts"]           = _gts(row, "TimeGenerated")
    n["hostname"]     = _fmt_hostname(_g(row, "Computer"))
    n["upn"]          = _fmt_upn(_g(row, "TargetUserName", "SubjectUserName", "Account"))
    n["source-ip"]    = _fmt_ip(_g(row, "IpAddress"))
    n["process-name"] = _fmt_process(_g(row, "NewProcessName", "Process"))
    n["command-line"] = _g(row, "CommandLine")
    n["description"]  = _g(row, "Activity", "EventID")
    return n

def _norm_sen_syslog(row: dict, tbl: str) -> dict:
    n = _base()
    n.update(platform="sentinel", **{"event-type": "syslog", "source-table": tbl})
    n["ts"]          = _gts(row, "TimeGenerated")
    n["hostname"]    = _fmt_hostname(_g(row, "Computer"))
    n["description"] = _g(row, "SyslogMessage", "ProcessName")[:120]
    return n


# ── Dispatch table ───────────────────────────────────────────────────────────

_NRM: Dict = {
    ("CrowdStrike", "Hosts"):                       _norm_cs_hosts,
    ("CrowdStrike", "Alerts"):                      _norm_cs_alerts,
    ("Defender", "DeviceInfo"):                     _norm_def_deviceinfo,
    ("Defender", "DeviceProcessEvents"):            _norm_def_process,
    ("Defender", "DeviceNetworkEvents"):            _norm_def_network,
    ("Defender", "DeviceLogonEvents"):              _norm_def_logon,
    ("Defender", "IdentityLogonEvents"):            _norm_def_logon,
    ("Defender", "DeviceFileEvents"):               _norm_def_file,
    ("Defender", "EmailEvents"):                    _norm_def_email,
    ("Sentinel", "SigninLogs"):                     _norm_sen_signin,
    ("Sentinel", "AADNonInteractiveUserSignInLogs"): _norm_sen_signin,
    ("Sentinel", "SecurityEvent"):                  _norm_sen_security,
    ("Sentinel", "Syslog"):                         _norm_sen_syslog,
}

def _fallback_norm(platform: str, tbl: str):
    """Handles any table not in _NRM — best-effort field extraction."""
    def _fn(row: dict, t: str) -> dict:
        n = _base()
        n.update(platform=platform.lower(), **{"event-type": "unknown", "source-table": t})
        n["ts"]           = _gts(row, "Timestamp", "TimeGenerated", "created_timestamp", "last_seen")
        n["hostname"]     = _fmt_hostname(_g(row, "DeviceName", "hostname", "Computer", "ComputerName"))
        n["upn"]          = _fmt_upn(_g(row, "AccountUpn", "UserPrincipalName", "user_name", "AccountName"))
        n["source-ip"]    = _fmt_ip(_g(row, "LocalIP", "IPAddress", "local_ip", "SourceIP"))
        n["dest-ip"]      = _fmt_ip(_g(row, "RemoteIP", "DestinationIP", "external_ip"))
        n["dest-port"]    = _fmt_port(_g(row, "RemotePort", "DestinationPort"))
        n["process-name"] = _fmt_process(_g(row, "FileName", "InitiatingProcessFileName", "Process"))
        n["command-line"] = _g(row, "ProcessCommandLine", "CommandLine", "cmdline")
        n["sha256"]       = _g(row, "SHA256", "FileHashValue")
        n["severity"]     = _fmt_sev(_g(row, "Severity", "severity", "AlertSeverity"))
        n["description"]  = _g(row, "ActionType", "Activity", "name", "display_name", "description")
        return n
    return _fn


def annotate_alerts(
    df: "pd.DataFrame",
    ts_bucket: str = "1h",
    desc_chars: int = 50,
) -> "pd.DataFrame":
    """Annotate each alert row with cross-platform correlation metadata.

    Adds three columns to the DataFrame WITHOUT removing any rows:
      _dup_group   : int — group index (rows sharing host+desc_prefix+ts_bucket get the same ID)
      _alert_count : int — total alerts in this group across all platforms
      _platforms   : str — comma-joined sorted unique platform values in this group

    Uses ts floor (not round) to avoid boundary artifacts.
    """
    if df.empty:
        result = df.copy()
        result["_dup_group"] = pd.Series(dtype="int64")
        result["_alert_count"] = pd.Series(dtype="int64")
        result["_platforms"] = pd.Series(dtype="object")
        return result

    result = df.copy()

    # Build grouping key — gracefully fall back if columns are absent
    ts_col = "ts" if "ts" in result.columns else None
    host_col = "hostname" if "hostname" in result.columns else None
    desc_col = "description" if "description" in result.columns else None
    platform_col = "platform" if "platform" in result.columns else None

    key_parts: list = []
    if ts_col:
        result["_ts_bucket"] = pd.to_datetime(result[ts_col], utc=True, errors="coerce").dt.floor(ts_bucket)
        key_parts.append("_ts_bucket")
    if host_col:
        key_parts.append(host_col)
    if desc_col:
        result["_desc_prefix"] = result[desc_col].fillna("").str[:desc_chars]
        key_parts.append("_desc_prefix")

    if not key_parts:
        result["_dup_group"] = 0
        result["_alert_count"] = len(result)
        result["_platforms"] = (
            ", ".join(sorted(result[platform_col].dropna().unique())) if platform_col else ""
        )
        return result.drop(columns=["_ts_bucket", "_desc_prefix"], errors="ignore")

    # Assign integer group IDs
    result["_dup_group"] = result.groupby(key_parts, sort=False).ngroup()

    # Per-group counts
    counts = result.groupby("_dup_group").size().rename("_alert_count")
    result = result.join(counts, on="_dup_group")

    # Per-group platform list
    if platform_col:
        platforms = (
            result.groupby("_dup_group")[platform_col]
            .apply(lambda s: ", ".join(sorted(s.dropna().unique())))
            .rename("_platforms")
        )
        result = result.join(platforms, on="_dup_group")
    else:
        result["_platforms"] = ""

    return result.drop(columns=["_ts_bucket", "_desc_prefix"], errors="ignore")


def correlate_by_identity(
    norm_df: pd.DataFrame,
    *,
    key: str = "upn",
    source_hunt: Optional[str] = None,
    target_hunt: Optional[str] = None,
    window: Optional[str] = None,
) -> pd.DataFrame:
    """Cross-hunt correlation (HUNT-03): pivot from one hunt's identity/email events to
    another hunt's device/session events sharing the same identity key.

    Operates on the output of :func:`normalize_results` (every row already carries the
    unified NORM_COLS schema + ``_hunt``), so no per-platform column-name mapping is
    needed — the correlation is a plain join on the shared ``key`` column (default
    ``"upn"``). This is what lets an analyst pivot "this email sent phishing" -> "this
    device that UPN logged into" without manual cross-referencing: run a phishing hunt
    and a host/identity hunt, normalize both into one ``session.results``-derived frame,
    then call this function.

    Args:
        norm_df: output of ``normalize_results(session.results)``.
        key: identity column to join on. ``"upn"`` covers email->device and
            identity->device correlation (every hunt's rows carry ``upn`` when the
            underlying table exposes one). ``"hostname"`` is also valid for
            device->device correlation across hunts.
        source_hunt: restrict the left side of the join to this ``_hunt`` name (e.g.
            ``"Phishing"``). ``None`` uses all hunts.
        target_hunt: restrict the right side of the join to this ``_hunt`` name (e.g.
            ``"Identity / UPN"``). ``None`` uses all hunts.
        window: optional pandas offset alias (e.g. ``"24h"``) — when given, only pairs
            whose ``ts`` values fall within that window of each other are kept, dropping
            coincidental key matches that are far apart in time.

    Returns:
        DataFrame of joined pairs with every source column suffixed ``_source`` and every
        target column suffixed ``_target``, plus the shared ``key`` column unsuffixed.
        Empty DataFrame (no columns) if there is nothing to correlate. Self-pairs (a row
        matched against itself) are always dropped.
    """
    if norm_df is None or norm_df.empty or key not in norm_df.columns:
        return pd.DataFrame()

    non_blank = norm_df[key].astype(str).str.strip() != ""
    base = pd.DataFrame(norm_df.loc[non_blank]).reset_index(drop=True).copy()
    base["_row_id"] = base.index

    left: pd.DataFrame = base if source_hunt is None else base.loc[base["_hunt"] == source_hunt]
    right: pd.DataFrame = base if target_hunt is None else base.loc[base["_hunt"] == target_hunt]
    if left.empty or right.empty:
        return pd.DataFrame()

    merged: pd.DataFrame = left.merge(right, on=key, suffixes=("_source", "_target"))
    # Drop self-pairs: the same underlying row matched against itself.
    merged = merged.loc[merged["_row_id_source"] != merged["_row_id_target"]]
    merged = merged.drop(columns=["_row_id_source", "_row_id_target"])

    if window and not merged.empty:
        ts_source = pd.to_datetime(merged["ts_source"], utc=True, errors="coerce")
        ts_target = pd.to_datetime(merged["ts_target"], utc=True, errors="coerce")
        delta = (ts_target - ts_source).abs()
        merged = merged.loc[delta <= pd.Timedelta(window)]

    return merged.reset_index(drop=True)


def normalize_results(results: dict) -> pd.DataFrame:
    """Convert all RESULTS DataFrames to the unified schema.

    Returns a DataFrame with NORM_COLS columns plus '_hunt'.
    Timestamps in 'ts' column are UTC-aware pandas Timestamps.
    """
    rows = []
    for hunt_name, df in results.items():
        if df is None or df.empty or "Platform" not in df.columns:
            continue
        for _, row in df.iterrows():
            plat = str(row.get("Platform", ""))
            tbl  = str(row.get("HuntSource", ""))
            fn   = _NRM.get((plat, tbl), _fallback_norm(plat, tbl))
            n    = fn(row.to_dict(), tbl)
            n["_hunt"] = hunt_name
            rows.append(n)
    if not rows:
        return pd.DataFrame(columns=NORM_COLS + ["_hunt"])
    out = pd.DataFrame(rows)
    out["ts"] = pd.to_datetime(out["ts"], utc=True, errors="coerce")
    return out
