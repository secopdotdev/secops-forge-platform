"""HTML artifact-table renderer (notebook cell 44).

Normalizes RESULTS and displays three collapsible tables (Endpoint / Network /
Logon). IPython is imported lazily inside render_artifact_tables so the module
imports headless.
"""
from __future__ import annotations

import html as _html
from typing import List, cast

import pandas as pd

from .normalize import normalize_results

# ── Badge / style constants ───────────────────────────────────────────────────

_PLATFORM_COLORS = {
    "crowdstrike": ("#c1261d", "#fff"),
    "defender":    ("#0078d4", "#fff"),
    "sentinel":    ("#f7630c", "#fff"),
}

_SEV_BADGE_COLORS = {
    "critical": ("#c1261d", "#fff"),
    "high":     ("#d83b01", "#fff"),
    "medium":   ("#ca5010", "#fff"),
    "low":      ("#107c10", "#fff"),
    "info":     ("#605e5c", "#fff"),
}

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5}

_BADGE = (
    "display:inline-block;padding:1px 6px;border-radius:3px;"
    "font-size:11px;font-weight:600;white-space:nowrap"
)

_ROW_BASE = "border-bottom:1px solid #edebe9;vertical-align:top"


# ── Cell / badge helpers ──────────────────────────────────────────────────────

def _pbadge(platform: str) -> str:
    bg, fg = _PLATFORM_COLORS.get(str(platform).lower(), ("#323130", "#fff"))
    label  = str(platform).upper()[:3]
    return f'<span style="{_BADGE};background:{bg};color:{fg}">{label}</span>'


def _sbadge(severity: str) -> str:
    if not severity:
        return ""
    bg, fg = _SEV_BADGE_COLORS.get(str(severity).lower(), ("#8a8886", "#fff"))
    return f'<span style="{_BADGE};background:{bg};color:{fg}">{str(severity).upper()}</span>'


def _ts_cell(ts) -> str:
    try:
        if pd.isna(ts):
            raise ValueError
        s = pd.Timestamp(ts).strftime("%Y-%m-%d %H:%M")
    except Exception:
        s = str(ts or "")[:16]
    if not s.strip():
        return '<td style="color:#8a8886">—</td>'
    return f'<td style="white-space:nowrap;font-family:monospace;font-size:11px">{s}</td>'


def _cell(v, mono: bool = False, max_len: int = 60, dim: bool = False) -> str:
    s = str(v or "").strip()
    if not s or s in ("nan", "None", "NaN"):
        return '<td style="color:#8a8886">—</td>'
    esc = _html.escape(s)
    if len(esc) > max_len:
        full = _html.escape(s)
        esc  = f'<abbr title="{full}">{_html.escape(s[:max_len])}…</abbr>'
    style = ""
    if mono:
        style += "font-family:monospace;font-size:11px;"
    if dim:
        style += "color:#8a8886;"
    return f'<td style="{style}">{esc}</td>'


def _table_wrap(title: str, header_color: str, rows_html: str,
                col_names: List[str], n: int, icon: str = "📋") -> str:
    th = "".join(f"<th style='padding:4px 8px'>{c}</th>" for c in col_names)
    return (
        f'<details open style="margin-bottom:20px">'
        f'<summary style="cursor:pointer;font-size:15px;font-weight:600;'
        f'border-left:4px solid {header_color};padding-left:8px;margin-bottom:6px">'
        f'{icon} {_html.escape(title)}'
        f' <span style="font-weight:400;color:#8a8886">({n} rows)</span>'
        f'</summary>'
        f'<div style="overflow-x:auto">'
        f'<table style="border-collapse:collapse;font-size:13px;width:100%;min-width:800px">'
        f'<thead><tr style="background:{header_color};color:#fff;text-align:left">'
        f'{th}</tr></thead>'
        f'<tbody>{rows_html}</tbody>'
        f'</table></div></details>'
    )


# ── Per-row renderers ─────────────────────────────────────────────────────────

def _endpoint_row(r) -> str:
    sev = str(r.get("severity", "")).lower()
    bg  = "#fff2f0" if sev in ("critical", "high") else "#fff"
    return (
        f'<tr style="background:{bg};{_ROW_BASE}">'
        + _ts_cell(r.get("ts"))
        + f'<td style="padding:3px 8px">{_pbadge(r.get("platform",""))}</td>'
        + _cell(r.get("event-type", ""), dim=True)
        + _cell(r.get("hostname", ""), mono=True)
        + _cell(r.get("upn", ""), mono=True, max_len=40)
        + _cell(r.get("process-name", ""), mono=True, max_len=30)
        + _cell(r.get("command-line", ""), mono=True, max_len=70)
        + _cell(r.get("file-name", ""), mono=True, max_len=30)
        + f'<td style="padding:3px 8px">{_sbadge(sev)}</td>'
        + _cell(r.get("description", ""), max_len=60)
        + "</tr>"
    )


def _network_row(r) -> str:
    return (
        f'<tr style="{_ROW_BASE}">'
        + _ts_cell(r.get("ts"))
        + f'<td style="padding:3px 8px">{_pbadge(r.get("platform",""))}</td>'
        + _cell(r.get("hostname", ""), mono=True)
        + _cell(r.get("source-ip", ""), mono=True)
        + _cell(r.get("dest-ip", ""), mono=True)
        + _cell(r.get("dest-port", ""), mono=True)
        + _cell(r.get("process-name", ""), mono=True, max_len=30)
        + _cell(r.get("upn", ""), mono=True, max_len=35)
        + _cell(r.get("description", ""), max_len=60)
        + "</tr>"
    )


def _logon_row(r) -> str:
    desc   = str(r.get("description", "")).lower()
    failed = "fail" in desc or "logonfailed" in desc or "incorrect" in desc
    bg     = "#fff8f0" if failed else "#fff"
    return (
        f'<tr style="background:{bg};{_ROW_BASE}">'
        + _ts_cell(r.get("ts"))
        + f'<td style="padding:3px 8px">{_pbadge(r.get("platform",""))}</td>'
        + _cell(r.get("hostname", ""), mono=True)
        + _cell(r.get("upn", ""), mono=True, max_len=40)
        + _cell(r.get("source-ip", ""), mono=True)
        + _cell(r.get("description", ""), max_len=80)
        + "</tr>"
    )


# ── Main renderer ─────────────────────────────────────────────────────────────

_ENDPOINT_TYPES = frozenset({"process", "file", "alert", "endpoint",
                              "unknown", "syslog", "email"})
_NETWORK_TYPES  = frozenset({"network"})
_LOGON_TYPES    = frozenset({"logon"})


def render_artifact_tables(results: dict) -> None:
    """Normalize RESULTS and display HTML artifact tables in the notebook."""
    from IPython.display import HTML, display as _disp
    df         = normalize_results(results)
    html_parts: List[str] = []

    if df.empty:
        _disp(HTML("<p style='color:#8a8886;font-style:italic'>"
                   "No results to render — run hunt cells above first.</p>"))
        return

    def _sev_sort(sub: pd.DataFrame) -> pd.DataFrame:
        sub = sub.copy()
        sub["_o"] = sub["severity"].map(lambda v: _SEV_ORDER.get(str(v).lower(), 5))
        sub = sub.sort_values(["_o", "ts"], na_position="last").drop(columns="_o")
        return sub

    def _ts_sort(sub: pd.DataFrame) -> pd.DataFrame:
        return sub.sort_values("ts", na_position="last")

    # Table 1 — Endpoint Activity
    ep = _sev_sort(cast(pd.DataFrame, df[df["event-type"].isin(list(_ENDPOINT_TYPES))]))
    if not ep.empty:
        html_parts.append(_table_wrap(
            "Endpoint Activity", "#c1261d",
            "".join(_endpoint_row(r) for _, r in ep.iterrows()),
            ["Time", "Plat", "Type", "Hostname", "UPN",
             "Process", "Command Line", "File", "Sev", "Description"],
            len(ep), "⚡"
        ))

    # Table 2 — Network Traffic
    net = _ts_sort(cast(pd.DataFrame, df[df["event-type"].isin(list(_NETWORK_TYPES))]))
    if not net.empty:
        html_parts.append(_table_wrap(
            "Network Traffic", "#0078d4",
            "".join(_network_row(r) for _, r in net.iterrows()),
            ["Time", "Plat", "Hostname", "Source IP", "Dest IP",
             "Port", "Process", "UPN", "Description"],
            len(net), "🌐"
        ))

    # Table 3 — Logon Events
    lgn = _ts_sort(cast(pd.DataFrame, df[df["event-type"].isin(list(_LOGON_TYPES))]))
    if not lgn.empty:
        html_parts.append(_table_wrap(
            "Logon Events", "#f7630c",
            "".join(_logon_row(r) for _, r in lgn.iterrows()),
            ["Time", "Plat", "Hostname", "UPN", "Source IP", "Description"],
            len(lgn), "🔑"
        ))

    if html_parts:
        _disp(HTML("".join(html_parts)))
    else:
        _disp(HTML("<p style='color:#8a8886;font-style:italic'>"
                   "No classified events to render.</p>"))
