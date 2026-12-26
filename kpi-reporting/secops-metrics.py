#!/usr/bin/env python3
# NOTE: live-run status: see "What has and has not been run live" in README.md.
"""secops-metrics — Aggregate SOC KPIs across three platforms into a trackable report.

Read-only. Computes a snapshot of current-window KPIs across Microsoft Sentinel, Defender XDR,
and CrowdStrike Falcon; appends the snapshot to a tidy long-format history CSV; and
renders an executive markdown showing each KPI with its delta vs. the previous snapshot. No
database, no write scope, no dry-run (read-only). Each platform fetch degrades gracefully — a
missing cred / API error skips THAT plane with a warning, never aborting the whole report.

KPIs: alert/incident volume by platform+severity; open-vs-closed; Sentinel MTTD (detection
latency = CreatedTime - FirstActivityTime), MTTR (ClosedTime - CreatedTime over closed
incidents), true-positive rate; CS detection volume; optional
vuln-SLA from the latest vuln-report-results CSV.

Environment variables (all REUSED — no new secrets):
    Sentinel:    SENTINEL_WORKSPACE_ID (+ DEFENDER_RO_* / SENTINEL_RO_* per shared.sentinel)
    Defender:    DEFENDER_RO_CLIENT_ID/SECRET, DEFENDER_TENANT_ID  (Alert.Read.All on /api/alerts)
    CrowdStrike: FALCON_RO_CLIENT_ID/SECRET, FALCON_CLOUD (+ CS_BASE_URL override)

Output:
    secops-metrics-results-{ts}.csv  (snapshot)   + history CSV (--history-csv, accumulates)
    secops-metrics-{ts}.md           (exec summary with deltas)  (--output-md)

Usage:
    python secops-metrics.py
    python secops-metrics.py --hours 168 --platforms sentinel,defender --output-md report.md
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import shutil
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

import pandas as pd


from shared.addons.cli import execute
from shared.addons.context import AddonContext
from shared.cli import run_script
from shared.io import write_results_csv
from shared.platform.falcon import FalconClient  # noqa: F401 (re-exported for tests)
from shared.platform.sentinel import SentinelClient  # noqa: F401 (re-exported for tests)
from shared.result import MetricResultRow

LOG = logging.getLogger(__name__)

_STEM = "secops-metrics"
_ALL_PLATFORMS = ("sentinel", "defender", "crowdstrike")
_HISTORY_DEFAULT = "secops-metrics-history.csv"
# Tidy long-format columns (history append + delta group-by depend on this exact order).
_COLS = ["snapshot_utc", "platform", "metric", "dimension", "value", "unit"]


# ---------------------------------------------------------------------------
# Time / parsing (pure)
# ---------------------------------------------------------------------------

def _parse_iso(value: Any) -> datetime | None:
    if not value:
        return None
    s = str(value).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _hours_between(later: datetime | None, earlier: datetime | None) -> float | None:
    if later is None or earlier is None:
        return None
    return (later - earlier).total_seconds() / 3600.0


def _mean(values: list[float]) -> float | None:
    return round(sum(values) / len(values), 3) if values else None


# ---------------------------------------------------------------------------
# Pure KPI computation
# ---------------------------------------------------------------------------

def _sev_bucket(value: Any) -> str:
    s = str(value or "").strip().lower()
    return s or "unknown"


def _volume_rows(
    platform: str, items: Iterable[dict[str, Any]], sev_key: str,
    snapshot: str, metric: str = "alert_volume",
) -> list[MetricResultRow]:
    """One count row per severity bucket + a total row."""
    counts: dict[str, int] = {}
    total = 0
    for it in items:
        counts[_sev_bucket(it.get(sev_key))] = counts.get(_sev_bucket(it.get(sev_key)), 0) + 1
        total += 1
    rows = [MetricResultRow.ok(snapshot_utc=snapshot, platform=platform, metric=metric,
                               dimension=sev, value=float(n), unit="count")
            for sev, n in sorted(counts.items())]
    rows.append(MetricResultRow.ok(snapshot_utc=snapshot, platform=platform, metric=metric,
                                   dimension="total", value=float(total), unit="count"))
    return rows


def _incident_metrics(incidents: list[dict[str, Any]], snapshot: str) -> list[MetricResultRow]:
    """MTTD / MTTR / TP-rate over Sentinel incidents (ALREADY deduped via KQL arg_max).

    MTTD = mean(CreatedTime - FirstActivityTime) hours.  MTTR = mean(ClosedTime - CreatedTime)
    hours over closed incidents.  TP-rate = TruePositive / (closed incidents with non-empty
    Classification).
    """
    mttd_vals: list[float] = []
    mttr_vals: list[float] = []
    classified = 0
    true_pos = 0
    for inc in incidents:
        created = _parse_iso(inc.get("CreatedTime"))
        first = _parse_iso(inc.get("FirstActivityTime"))
        closed = _parse_iso(inc.get("ClosedTime"))
        d = _hours_between(created, first)
        if d is not None and d >= 0:
            mttd_vals.append(d)
        if closed is not None:
            r = _hours_between(closed, created)
            if r is not None and r >= 0:
                mttr_vals.append(r)
            classification = str(inc.get("Classification", "") or "").strip()
            if classification:
                classified += 1
                if classification == "TruePositive":
                    true_pos += 1
    tp_rate = round(true_pos / classified, 3) if classified else None
    return [
        MetricResultRow.ok(snapshot_utc=snapshot, platform="sentinel",
                           metric="mttd_detection_latency_hours", value=_mean(mttd_vals), unit="hours"),
        MetricResultRow.ok(snapshot_utc=snapshot, platform="sentinel",
                           metric="mttr_hours", value=_mean(mttr_vals), unit="hours"),
        MetricResultRow.ok(snapshot_utc=snapshot, platform="sentinel",
                           metric="tp_rate", value=tp_rate, unit="ratio"),
    ]


def _build_incident_kql(hours: int) -> str:
    """SecurityIncident is an AUDIT table — collapse to latest-per-incident with arg_max FIRST."""
    return (
        f"SecurityIncident | where TimeGenerated > ago({int(hours)}h) "
        "| summarize arg_max(TimeGenerated, *) by IncidentNumber "
        "| project IncidentNumber, CreatedTime, FirstActivityTime, ClosedTime, Status, "
        "Severity, Classification"
    )


# ---------------------------------------------------------------------------
# History + delta markdown (pure)
# ---------------------------------------------------------------------------

def _row_dicts(rows: list[MetricResultRow]) -> list[dict[str, Any]]:
    out = []
    for r in rows:
        out.append({"snapshot_utc": r.snapshot_utc, "platform": r.platform, "metric": r.metric,
                    "dimension": r.dimension, "value": "" if r.value is None else r.value,
                    "unit": r.unit})
    return out


def _append_history(rows: list[MetricResultRow], history_csv: str) -> None:
    """Append the snapshot's tidy rows to the history CSV (create with header if absent)."""
    path = Path(history_csv)
    path.parent.mkdir(parents=True, exist_ok=True)
    dicts = _row_dicts(rows)
    df_new = pd.DataFrame(dicts, columns=_COLS)
    if path.exists() and path.stat().st_size > 0:
        df = pd.concat([pd.read_csv(path, dtype=str), df_new], ignore_index=True)
    else:
        df = df_new
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".csv.tmp")
    try:
        with os.fdopen(fd, "w", newline="", encoding="utf-8") as f:
            df.to_csv(f, index=False)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _load_history(history_csv: str) -> list[dict[str, str]]:
    path = Path(history_csv)
    if not path.exists():
        return []
    df = pd.read_csv(path, dtype=str)
    return df.fillna("").to_dict(orient="records")


def _previous_snapshot(history: list[dict[str, str]], current_snapshot: str) -> dict[tuple, float]:
    """Map (platform, metric, dimension) -> value for the most recent snapshot BEFORE current."""
    snapshots = sorted({h["snapshot_utc"] for h in history if h["snapshot_utc"] < current_snapshot})
    if not snapshots:
        return {}
    prev = snapshots[-1]
    out: dict[tuple, float] = {}
    for h in history:
        if h["snapshot_utc"] != prev:
            continue
        try:
            out[(h["platform"], h["metric"], h["dimension"])] = float(h["value"])
        except (ValueError, TypeError):
            pass
    return out


def _render_markdown(rows: list[MetricResultRow], prev: dict[tuple, float], skipped: list[str]) -> str:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [f"# SecOps Metrics — {ts}", "",
             "| platform | metric | dimension | value | Δ vs prev |",
             "|---|---|---|---|---|"]
    for r in rows:
        val = "" if r.value is None else f"{r.value:g}"
        key = (r.platform, r.metric, r.dimension)
        delta = ""
        if r.value is not None and key in prev:
            d = r.value - prev[key]
            arrow = "↑" if d > 0 else ("↓" if d < 0 else "→")
            delta = f"{arrow} {d:+g}"
        lines.append(f"| {r.platform} | {r.metric} | {r.dimension or '—'} | {val} | {delta or '—'} |")
    if skipped:
        lines += ["", "## Skipped platforms", *[f"- {s}" for s in skipped]]
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Vuln SLA (optional — newest vuln-report-results CSV)
# ---------------------------------------------------------------------------

def _vuln_sla_rows(snapshot: str, search_dir: str = ".") -> list[MetricResultRow]:
    files = sorted(Path(search_dir).glob("vuln-report-results-*.csv"),
                   key=lambda p: p.stat().st_mtime, reverse=True)
    if not files:
        return []
    df = pd.read_csv(files[0], dtype=str).fillna("")
    sev_col = next((c for c in df.columns if c.lower() == "severity"), None)
    if sev_col is None:
        return []
    sevs = df[sev_col].str.lower()
    crit = int((sevs == "critical").sum())
    high = int((sevs == "high").sum())
    return [
        MetricResultRow.ok(snapshot_utc=snapshot, platform="all", metric="vuln_open",
                           dimension="critical", value=float(crit), unit="count"),
        MetricResultRow.ok(snapshot_utc=snapshot, platform="all", metric="vuln_open",
                           dimension="high", value=float(high), unit="count"),
    ]


# ---------------------------------------------------------------------------
# Per-platform fetchers (graceful — each returns [] + a skip note on failure)
# ---------------------------------------------------------------------------

async def _safe(name: str, coro, skipped: list[str]) -> list[MetricResultRow]:
    try:
        return await coro
    except Exception as exc:  # graceful degradation: one dead plane never aborts the report
        LOG.warning("%s metrics skipped: %s", name, exc)
        skipped.append(f"{name}: skipped ({exc})")
        return []


async def _fetch_sentinel(sentinel: Any, hours: int, snapshot: str) -> list[MetricResultRow]:
    # Fetch incidents with MTTD/MTTR/TP metrics
    incident_kql = _build_incident_kql(hours)
    incidents = await sentinel.run_kql(incident_kql, timespan=f"PT{hours}H")

    # Fetch alerts for volume metrics
    alert_kql = (
        f"SecurityAlert | where TimeGenerated > ago({int(hours)}h) "
        "| summarize arg_max(TimeGenerated, *) by SystemAlertId "
        "| project AlertSeverity, Status"
    )
    alerts = await sentinel.run_kql(alert_kql, timespan=f"PT{hours}H")

    rows = _incident_metrics(incidents, snapshot)
    rows += _volume_rows("sentinel", alerts, "AlertSeverity", snapshot)
    return rows


async def _fetch_defender(defender: Any, hours: int, snapshot: str) -> list[MetricResultRow]:
    window = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    alerts = await defender.paginate(
        "/api/alerts",
        odata_filter=f"createdDateTime ge {window}",
    )
    return _volume_rows("defender", alerts, "severity", snapshot)


_CS_BATCH = 50  # get_alerts_v2 default limit per API call


async def _fetch_cs(falcon: Any, start: str) -> list[dict[str, Any]]:
    """Fetch CrowdStrike alerts via FalconClient.

    Uses FalconClient.paginate_alerts() to list alert IDs, then fetches
    full alert details in batches via falcon.call(Alerts, 'get_alerts_v2', ...).
    Replaces the legacy decommissioned detection service class (2025-09-30).
    """
    # Use FQL filter for alerts in the time window; FalconClient.paginate_alerts handles pagination
    fql_filter = f"created_timestamp:>'{start}'"
    ids: list[str] = []

    # FalconClient.paginate_alerts is an async generator; collect all IDs
    async for alert_id in falcon.paginate_alerts(fql_filter=fql_filter):
        ids.append(alert_id)

    if not ids:
        return []

    # Fetch alert details in batches (API limit is ~50 per call for get_alerts_v2)
    from shared.platform.falcon import Alerts
    results: list[dict[str, Any]] = []
    for i in range(0, len(ids), _CS_BATCH):
        chunk = ids[i : i + _CS_BATCH]
        alerts = await falcon.call(Alerts, "get_alerts_v2", composite_ids=chunk)
        results.extend(alerts or [])
    return results


async def _fetch_cs_platform(falcon: Any, hours: int, snapshot: str) -> list[MetricResultRow]:
    """Fetch CrowdStrike metrics via FalconClient (async)."""
    start = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    alerts = await _fetch_cs(falcon, start)
    return _volume_rows("crowdstrike", alerts, "max_severity_displayname", snapshot, "detection_volume")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Aggregate SOC KPIs across all platforms (read-only).")
    p.add_argument("--hours", type=int, default=168, help="Window in hours (default 168 = 7d)")
    p.add_argument("--platforms", default=",".join(_ALL_PLATFORMS),
                   help="Comma subset of sentinel,defender,crowdstrike")
    p.add_argument("--history-csv", default=_HISTORY_DEFAULT, help="Tidy long-format history CSV")
    p.add_argument("--output-csv", metavar="PATH", help="Snapshot CSV path")
    p.add_argument("--output-md", metavar="PATH", help="Executive markdown path")
    return p.parse_args(argv)


# Registry platform name each CLI "plane" maps to (for the ctx build).
_PLANE_TO_PLATFORM = {"sentinel": "sentinel", "defender": "defender", "crowdstrike": "falcon"}


def _platforms_for(planes: set[str]) -> tuple[str, ...]:
    """The prebuilt read platforms the selected CLI planes use."""
    return tuple(_PLANE_TO_PLATFORM[p] for p in _ALL_PLATFORMS if p in planes and p in _PLANE_TO_PLATFORM)


async def run(
    ctx: AddonContext, *, hours: int, planes: frozenset[str],
) -> tuple[list[MetricResultRow], list[str], str]:
    """Aggregate KPI rows across the selected planes via the ctx-built clients.

    Each plane degrades gracefully (missing client / API error -> skip note, never an
    abort) through ``_safe``. ``ctx.client(name)`` is resolved just-in-time per plane
    (inside the try) so a MissingCredentialsError for one plane is caught and recorded
    as a skip, not raised out of run().
    """
    snapshot = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    skipped: list[str] = []
    rows: list[MetricResultRow] = []

    if "sentinel" in planes:
        try:
            sentinel = ctx.client("sentinel")
        except Exception as exc:  # noqa: BLE001 — graceful degradation, same as _safe
            LOG.warning("sentinel metrics skipped: %s", exc)
            skipped.append(f"sentinel: skipped ({exc})")
        else:
            rows += await _safe("sentinel", _fetch_sentinel(sentinel, hours, snapshot), skipped)
    if "defender" in planes:
        try:
            defender = ctx.client("defender")
        except Exception as exc:  # noqa: BLE001
            LOG.warning("defender metrics skipped: %s", exc)
            skipped.append(f"defender: skipped ({exc})")
        else:
            rows += await _safe("defender", _fetch_defender(defender, hours, snapshot), skipped)
    if "crowdstrike" in planes:
        try:
            falcon = ctx.client("falcon")
        except Exception as exc:  # noqa: BLE001
            LOG.warning("crowdstrike metrics skipped: %s", exc)
            skipped.append(f"crowdstrike: skipped ({exc})")
        else:
            rows += await _safe("crowdstrike", _fetch_cs_platform(falcon, hours, snapshot), skipped)
    rows += _vuln_sla_rows(snapshot)
    return rows, skipped, snapshot


async def main(cfg: Any) -> int:
    args = _parse_args()
    planes = {p.strip() for p in args.platforms.split(",") if p.strip() in _ALL_PLATFORMS}

    def _finish(result: tuple[list[MetricResultRow], list[str], str]) -> int:
        rows, skipped, snapshot = result

        # history (read previous BEFORE appending current) + outputs
        history = _load_history(args.history_csv)
        prev = _previous_snapshot(history, snapshot)
        _append_history(rows, args.history_csv)
        markdown = _render_markdown(rows, prev, skipped)

        out_csv = write_results_csv(rows, _STEM)
        if args.output_csv:
            final = Path(args.output_csv)
            final.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(out_csv), str(final))
            out_csv = final
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d-%H-%M")
        md_path = Path(args.output_md) if args.output_md else Path.cwd() / f"{_STEM}-{ts}.md"
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(markdown, encoding="utf-8")

        print(f"{len(rows)} metric row(s); {len(skipped)} plane(s) skipped -> {out_csv} + {md_path}")
        return 0  # read-only: per-plane errors are skips, not exit-1

    return await execute(
        run,
        tier="ro",
        params={"hours": args.hours, "planes": frozenset(planes)},
        platforms=_platforms_for(planes),
        cfg=cfg,
        finish=_finish,
    )


if __name__ == "__main__":
    raise SystemExit(run_script(main))
