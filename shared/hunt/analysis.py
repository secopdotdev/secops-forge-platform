"""Cross-platform analysis renderers: first/last seen, timeline, pivot expander.

Extracted from notebook cells 36/37/38. IPython is imported lazily inside
render_timeline so this module imports cleanly in a headless environment.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Optional

import pandas as pd

if TYPE_CHECKING:
    from IPython.display import HTML
    from .context import HuntContext


# ══ First/Last Seen (cell 36) ═════════════════════════════════════════════════

_ALL_TS_COLS = [
    "Timestamp", "TimeGenerated", "created_timestamp",
    "timestamp", "last_seen", "updated_timestamp",
]


def _first_ts(df: pd.DataFrame) -> Optional[pd.Timestamp]:
    for c in _ALL_TS_COLS:
        if c in df.columns:
            s = pd.to_datetime(df[c], errors="coerce", utc=True).dropna()
            if not s.empty:
                return s.min()
    return None


def _last_ts(df: pd.DataFrame) -> Optional[pd.Timestamp]:
    for c in _ALL_TS_COLS:
        if c in df.columns:
            s = pd.to_datetime(df[c], errors="coerce", utc=True).dropna()
            if not s.empty:
                return s.max()
    return None


def first_last_seen(results: dict) -> Optional[pd.DataFrame]:
    """Per-hunt, per-platform event boundaries. Prints the INCIDENT WINDOW banner
    and cross-platform overlap; returns the boundaries DataFrame (or None)."""
    _fls_rows = []
    for _hunt_name, _df in results.items():
        if _df.empty or "Platform" not in _df.columns:
            continue
        for _plat in _df["Platform"].unique():
            _sub = _df[_df["Platform"] == _plat]
            _first = _first_ts(_sub)
            _last  = _last_ts(_sub)
            if _first is None or _last is None:
                continue
            _span_m = round((_last - _first).total_seconds() / 60, 1)
            _fls_rows.append({
                "Hunt":      _hunt_name,
                "Platform":  _plat,
                "Events":    len(_sub),
                "First Seen": _first.strftime("%Y-%m-%d %H:%M:%S"),
                "Last Seen":  _last.strftime("%Y-%m-%d %H:%M:%S"),
                "Span (min)": _span_m,
            })

    if not _fls_rows:
        print("No timestamped results — run hunt cells first.")
        return None

    _fls_df = (
        pd.DataFrame(_fls_rows)
          .sort_values("First Seen")
          .reset_index(drop=True)
    )

    _all_first = [r["First Seen"] for r in _fls_rows]
    _all_last  = [r["Last Seen"]  for r in _fls_rows]
    if _all_first:
        _g_first = pd.Timestamp(min(_all_first), tz="UTC")
        _g_last  = pd.Timestamp(max(_all_last),  tz="UTC")
        _g_span  = (_g_last - _g_first).total_seconds() / 3600
        print(f"╔══ INCIDENT WINDOW {'═'*45}")
        print(f"║  First signal  : {_g_first.strftime('%Y-%m-%d %H:%M:%S UTC')}")
        print(f"║  Last signal   : {_g_last.strftime('%Y-%m-%d %H:%M:%S UTC')}")
        print(f"║  Total span    : {_g_span:.1f} hours  "
              f"({int(_g_span*60)} min)")
        print(f"╚{'═'*63}")
        print()

    _cross = (
        _fls_df.groupby("Hunt")["Platform"]
               .apply(lambda s: sorted(s.tolist()))
               .reset_index()
               .rename(columns={"Platform": "Platforms"})
    )
    _cross = _cross[_cross["Platforms"].apply(len) > 1]
    if not _cross.empty:
        print("\nCross-platform signal overlap:")
        for _, _row in _cross.iterrows():
            print(f"  {_row['Hunt']:<35}  {' + '.join(_row['Platforms'])}")

    return _fls_df


# ══ Timeline visualization (cell 37) ══════════════════════════════════════════

_PLAT_STYLE = {
    "CrowdStrike": ("background:#b71c1c;color:#fff", "CS"),
    "Defender":    ("background:#0d47a1;color:#fff", "DEF"),
    "Sentinel":    ("background:#e65100;color:#fff", "SEN"),
}
_TACTIC_COLOR = {
    "Lateral Movement":   "#ff6f00",
    "Credential Access":  "#6a1b9a",
    "Execution":          "#d32f2f",
    "Persistence":        "#1565c0",
    "Discovery":          "#2e7d32",
    "Defense Evasion":    "#37474f",
    "Collection":         "#00838f",
    "Exfiltration":       "#880e4f",
    "Command and Control":"#4e342e",
    "Impact":             "#c62828",
}
_TS_NORM_ORDER = [
    "Timestamp", "TimeGenerated", "created_timestamp",
    "timestamp", "last_seen", "updated_timestamp", "_Timestamp",
]
_ENTITY_COLS = [
    "DeviceName", "hostname", "ComputerName", "AccountName",
    "AccountUpn", "user_name", "FileName", "RemoteIP", "IPAddress",
]
_TACTIC_COLS = ["tactic", "Category", "TacticName", "technique_name"]


def _normalize_events(results: dict) -> pd.DataFrame:
    rows = []
    for hunt_name, df in results.items():
        if df.empty or "Platform" not in df.columns:
            continue
        ts_col = next((c for c in _TS_NORM_ORDER if c in df.columns), None)
        for _, row in df.iterrows():
            ts = None
            if ts_col:
                try:
                    ts = pd.to_datetime(row[ts_col], utc=True, errors="coerce")
                    if pd.isna(ts):
                        ts = None
                except Exception:
                    pass
            entity = next(
                (str(row[c]).strip() for c in _ENTITY_COLS
                 if c in row.index and str(row.get(c, "")).strip() not in ("", "nan")),
                "",
            )
            tactic = next(
                (str(row[c]).strip() for c in _TACTIC_COLS
                 if c in row.index and str(row.get(c, "")).strip() not in ("", "nan")),
                "",
            )
            rows.append({
                "_ts":      ts,
                "Platform": row.get("Platform", ""),
                "Source":   row.get("HuntSource", ""),
                "Hunt":     hunt_name,
                "Entity":   entity[:50],
                "Tactic":   tactic[:35],
            })
    if not rows:
        return pd.DataFrame()
    df = pd.DataFrame(rows)
    df = df.dropna(subset=["_ts"]).sort_values("_ts").reset_index(drop=True)
    return df


def render_timeline(results: dict, max_events: int = 200) -> "HTML":
    from IPython.display import HTML
    norm = _normalize_events(results)
    if norm.empty:
        return HTML("<p><em>No timestamped events — run hunt cells first.</em></p>")

    norm = norm.head(max_events)
    t0    = norm["_ts"].min()
    t_end = norm["_ts"].max()
    span  = max((t_end - t0).total_seconds(), 1)

    def _row_html(ev):
        pstyle, pabbr = _PLAT_STYLE.get(ev["Platform"], ("background:#546e7a;color:#fff", "?"))
        elapsed   = (ev["_ts"] - t0).total_seconds()
        rel       = f"T+{int(elapsed//3600):02d}:{int((elapsed%3600)//60):02d}:{int(elapsed%60):02d}"
        abs_t     = ev["_ts"].strftime("%m-%d %H:%M:%S")
        pct       = max(elapsed / span * 100, 0.5)
        tc        = _TACTIC_COLOR.get(ev["Tactic"], "#9e9e9e")
        tactic_td = (f'<span style="color:{tc};font-size:.82em;font-weight:600">{ev["Tactic"]}</span>'
                     if ev["Tactic"] else "")
        bar_style = pstyle.replace("color:#fff", "")
        return (
            f'<tr style="border-bottom:1px solid #eceff1">'
            f'<td style="font-family:monospace;font-size:.82em;white-space:nowrap;padding:3px 8px;color:#78909c">{abs_t}</td>'
            f'<td style="font-family:monospace;font-size:.78em;padding:3px 8px;color:#b0bec5">{rel}</td>'
            f'<td style="padding:3px 6px"><span style="{pstyle};padding:1px 6px;border-radius:3px;font-size:.8em;font-weight:700">{pabbr}</span></td>'
            f'<td style="font-size:.82em;padding:3px 8px;max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{ev["Source"]}</td>'
            f'<td style="font-size:.82em;padding:3px 8px;color:#1a237e;max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{ev["Entity"]}</td>'
            f'<td style="padding:3px 8px">{tactic_td}</td>'
            f'<td style="padding:3px 6px;width:220px">'
            f'<div style="background:#eceff1;border-radius:3px;height:7px">'
            f'<div style="{bar_style};width:{pct:.1f}%;height:7px;border-radius:3px;min-width:3px"></div>'
            f'</div></td>'
            f'</tr>'
        )

    rows_html = "".join(_row_html(r) for _, r in norm.iterrows())
    active_plats = norm["Platform"].unique()
    legend = " &nbsp; ".join(
        f'<span style="{s};padding:1px 8px;border-radius:3px;font-size:.85em">{n}</span>'
        for n, (s, _) in _PLAT_STYLE.items() if n in active_plats
    )
    span_label = f"{t0.strftime('%Y-%m-%d %H:%M')} → {t_end.strftime('%Y-%m-%d %H:%M')} UTC"
    n_events = len(norm)
    truncated = f"  <span style='color:#ef9a9a'>(first {max_events} of more)</span>" if n_events == max_events else ""

    return HTML(f"""
<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;border:1px solid #cfd8dc;border-radius:6px;overflow:hidden">
  <div style="background:#263238;color:#eceff1;padding:10px 16px;display:flex;align-items:center;justify-content:space-between">
    <b style="font-size:1.05em">&#x23F1; Threat Hunt Timeline</b>
    <span style="font-size:.83em;color:#90a4ae">{n_events} events{truncated} &nbsp;|&nbsp; {span_label}</span>
  </div>
  <div style="padding:6px 14px 6px;background:#37474f">{legend}</div>
  <div style="max-height:520px;overflow-y:auto">
    <table style="width:100%;border-collapse:collapse">
      <thead style="position:sticky;top:0;background:#eceff1;z-index:1">
        <tr>
          <th style="text-align:left;padding:5px 8px;font-size:.8em;color:#546e7a;font-weight:600">UTC Time</th>
          <th style="text-align:left;padding:5px 8px;font-size:.8em;color:#546e7a;font-weight:600">Relative</th>
          <th style="text-align:left;padding:5px 8px;font-size:.8em;color:#546e7a;font-weight:600">Src</th>
          <th style="text-align:left;padding:5px 8px;font-size:.8em;color:#546e7a;font-weight:600">Table / Source</th>
          <th style="text-align:left;padding:5px 8px;font-size:.8em;color:#546e7a;font-weight:600">Entity</th>
          <th style="text-align:left;padding:5px 8px;font-size:.8em;color:#546e7a;font-weight:600">Tactic</th>
          <th style="text-align:left;padding:5px 8px;font-size:.8em;color:#546e7a;font-weight:600">Progress</th>
        </tr>
      </thead>
      <tbody>{rows_html}</tbody>
    </table>
  </div>
</div>
""")


# ══ Pivot Expander (cell 38) ══════════════════════════════════════════════════

def expand_from_results(results: dict, ctx: "HuntContext") -> None:
    """Scan all result DataFrames for related entities and print copy-pasteable
    KQL/FQL pivots. Excludes the current pivot values (from ctx)."""
    _hosts  = set()
    _users  = set()
    _ips    = set()
    _hashes = set()

    _HOST_COLS  = {"DeviceName", "Computer", "hostname", "ComputerName",
                   "device_name"}
    _USER_COLS  = {"AccountUpn", "AccountName", "UserPrincipalName", "TargetUserName",
                   "user_name"}
    _IP_COLS    = {"RemoteIP", "LocalIP", "IPAddress", "IpAddress",
                   "SourceIP", "DestinationIP"}
    _HASH_COLS  = {"SHA256", "SHA1", "MD5", "FileHashValue", "FileHash"}
    _NOISE_ACCT = {"SYSTEM", "-", "ANONYMOUS LOGON", "LOCAL SERVICE",
                   "NETWORK SERVICE", "", "nan"}

    for df in results.values():
        if df.empty:
            continue
        for col in _HOST_COLS & set(df.columns):
            _hosts.update(str(v).strip() for v in df[col].dropna())
        for col in _USER_COLS & set(df.columns):
            _users.update(str(v).strip() for v in df[col].dropna())
        for col in _IP_COLS & set(df.columns):
            _ips.update(str(v).strip() for v in df[col].dropna())
        for col in _HASH_COLS & set(df.columns):
            _hashes.update(str(v).strip() for v in df[col].dropna())

    _hosts  -= ({ctx.hostname, ""} | _NOISE_ACCT)
    _users  -= ({ctx.upn, ""} | _NOISE_ACCT)
    _ips    -= {ctx.ip_address, "", "127.0.0.1", "::1"}
    _hashes -= {ctx.file_hash, ""}

    def _blk(items, n=8):
        return sorted(items)[:n], len(items) > n

    print("=" * 68)
    print("PIVOT EXPANDER — Related entities discovered in hunt results")
    print("=" * 68)

    if not any((_hosts, _users, _ips, _hashes)):
        print("  No related entities found.  Run hunt cells first.")
        return

    if _hosts:
        shown, more = _blk(_hosts)
        extra = f"  (+{len(_hosts)-len(shown)} more)" if more else ""
        print(f"\n  [HOSTS] {len(_hosts)}{extra}")
        for h in shown: print(f"    {h}")
        kql_list = ", ".join(f'"{h}"' for h in shown[:6])
        print(f"\n  KQL expansion → DeviceName in~ ({kql_list})")
        print(f"  FQL expansion → hostname:'{shown[0]}' (pivot each host separately)")

    if _users:
        shown, more = _blk(_users)
        extra = f"  (+{len(_users)-len(shown)} more)" if more else ""
        print(f"\n  [USERS] {len(_users)}{extra}")
        for u in shown: print(f"    {u}")
        kql_list = ", ".join(f'"{u}"' for u in shown[:6])
        print(f"\n  KQL expansion → AccountUpn in~ ({kql_list})")

    if _ips:
        shown, more = _blk(_ips)
        extra = f"  (+{len(_ips)-len(shown)} more)" if more else ""
        print(f"\n  [IPs] {len(_ips)}{extra}")
        for ip in shown: print(f"    {ip}")
        kql_list = ", ".join(f'"{ip}"' for ip in shown[:6])
        print(f"\n  KQL expansion → RemoteIP in ({kql_list})")
        print(f"  FQL expansion → (local_ip:'{shown[0]}',external_ip:'{shown[0]}')")

    if _hashes:
        shown, more = _blk(_hashes)
        extra = f"  (+{len(_hashes)-len(shown)} more)" if more else ""
        print(f"\n  [HASHES] {len(_hashes)}{extra}")
        for h in shown: print(f"    {h}")
        kql_list = ", ".join(f'"{h}"' for h in shown[:4])
        print(f"\n  KQL expansion → SHA256 in~ ({kql_list})")

    print("\n" + "─" * 68)
    print("  Set HOSTNAME / UPN / IP_ADDRESS / FILE_HASH at top and re-run,")
    print("  or call a specific hunt function directly with a new FQL/KQL filter.")
    print("=" * 68)
