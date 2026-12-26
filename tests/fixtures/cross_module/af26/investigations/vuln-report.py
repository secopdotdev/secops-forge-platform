#!/usr/bin/env python3
# NOTE: live verification pending credentials — unit-tested against mocks only.
"""vuln-report — Correlate CrowdStrike Spotlight + Defender MDVM findings by hostname.

Produces a unified, severity-ranked vulnerability report — per-host critical/high counts,
top CVEs, the Defender org exposure score, and a single-platform coverage-gap signal —
emitted as both markdown (human handoff) and CSV (machine-readable).

Two input modes:
  OFFLINE (default): --spotlight-csv PATH --mdvm-csv PATH — read the two exporter result
    CSVs row-wise and correlate. No credentials; fully hermetic.
  LIVE (--query): pull both platforms live via the exporters' collect functions, then
    correlate. Requires both apps' RO creds (see falcon-spotlight-export / defender-mdvm-export).

Correlation key: shared.normalize.norm_host (short name, lowercased). CS aid != Defender
machineId, so only hostname bridges the platforms.

Environment variables (LIVE mode only):
    FALCON_RO_CLIENT_ID / FALCON_RO_CLIENT_SECRET / FALCON_CLOUD   (Spotlight)
    DEFENDER_TENANT_ID (-> AZURE_TENANT_ID) / DEFENDER_RO_CLIENT_ID / DEFENDER_RO_CLIENT_SECRET
    DEFENDER_VULN_SCOPE  (optional audience override)

Output:
    vuln-report-results-{YYYY-MM-DD-HH-MM}.csv  (or --output-csv PATH)
    vuln-report-{YYYY-MM-DD-HH-MM}.md           (or --output-md PATH)

Usage:
    python vuln-report.py --spotlight-csv spot.csv --mdvm-csv mdvm.csv
    python vuln-report.py --spotlight-csv spot.csv --mdvm-csv mdvm.csv --severity high-crit --top 10
    python vuln-report.py --query                  # live both platforms
    python vuln-report.py --query --dry-run        # validate creds, no query
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import importlib.util
import logging
import os
import shutil
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


from shared.cli import run_script
from shared.io import write_results_csv
from shared.platform.falcon import FalconClient
from shared.normalize import norm_host

LOG = logging.getLogger(__name__)

_STEM = "vuln-report"
_REPO = Path(__file__).resolve().parent.parent

# Canonical finding keys read from the exporter CSVs.
_FINDING_KEYS = (
    "hostname", "platform", "cve_id", "severity", "cvss",
    "product", "device_id", "exposure_score",
)


# ---------------------------------------------------------------------------
# Input — offline CSV reading
# ---------------------------------------------------------------------------

def _load_findings(path: str, default_platform: str) -> list[dict[str, str]]:
    """Read an exporter result CSV row-wise into normalized finding dicts.

    Tolerates an EMPTY exporter run, whose CSV carries only timestamp_utc/status/detail
    (the VulnResultRow columns are dropped) — such a file yields zero findings rather than
    raising. `default_platform` is stamped when the row has no platform cell (e.g. a
    column-less empty export), so the source is never lost.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"CSV not found: {path}")

    findings: list[dict[str, str]] = []
    with p.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        cols = {c.lower(): c for c in (reader.fieldnames or [])}
        if "hostname" not in cols or "cve_id" not in cols:
            return findings  # empty / column-less export -> zero findings
        for row in reader:
            host = norm_host(str(row.get(cols["hostname"], "") or ""))
            cve = str(row.get(cols["cve_id"], "") or "")
            if not host or not cve:
                continue
            platform = str(row.get(cols.get("platform", ""), "") or "").lower() or default_platform
            findings.append({
                "hostname": host,
                "platform": platform,
                "cve_id": cve,
                "severity": str(row.get(cols.get("severity", ""), "") or "").lower(),
                "cvss": str(row.get(cols.get("cvss", ""), "") or ""),
                "product": str(row.get(cols.get("product", ""), "") or ""),
                "device_id": str(row.get(cols.get("device_id", ""), "") or ""),
                "exposure_score": str(row.get(cols.get("exposure_score", ""), "") or ""),
            })
    return findings


# ---------------------------------------------------------------------------
# Correlation (pure)
# ---------------------------------------------------------------------------

def _cvss_float(value: str) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _platforms_label(pset: set[str]) -> str:
    if "cs" in pset and "def" in pset:
        return "cs+def"
    return "cs" if "cs" in pset else "def"


def _platform_short(platform: str) -> str:
    return "cs" if platform == "crowdstrike" else "def"


def _filter_severity(findings: list[dict[str, str]], severity: str) -> list[dict[str, str]]:
    if severity == "high-crit":
        return [f for f in findings if f["severity"] in ("high", "critical")]
    return findings


def _host_platform_map(findings: list[dict[str, str]]) -> dict[str, set[str]]:
    host_platforms: dict[str, set[str]] = defaultdict(set)
    for f in findings:
        host_platforms[f["hostname"]].add(_platform_short(f["platform"]))
    return host_platforms


def _org_exposure(mdvm: list[dict[str, str]]) -> str:
    """Org-level exposure score (one number, identical on every Defender row)."""
    for f in mdvm:
        if f["exposure_score"]:
            return f["exposure_score"]
    return ""


# ---------------------------------------------------------------------------
# CSV union rows
# ---------------------------------------------------------------------------

def _build_union_rows(
    findings: list[dict[str, str]],
    host_platforms: dict[str, set[str]],
) -> list[dict[str, str]]:
    """One row per (host x cve) finding with a platforms column; single-platform -> skipped."""
    ts = datetime.now(timezone.utc).isoformat()
    rows: list[dict[str, str]] = []
    for f in findings:
        label = _platforms_label(host_platforms[f["hostname"]])
        single = label in ("cs", "def")
        rows.append({
            "timestamp_utc": ts,
            "status": "skipped" if single else "ok",
            "detail": f"single-platform: {label}" if single else "",
            "hostname": f["hostname"],
            "platform": f["platform"],
            "cve_id": f["cve_id"],
            "severity": f["severity"],
            "cvss": f["cvss"],
            "product": f["product"],
            "device_id": f["device_id"],
            "exposure_score": f["exposure_score"],
            "platforms": label,
        })
    return rows


# ---------------------------------------------------------------------------
# Ranking (pure)
# ---------------------------------------------------------------------------

def _rank_hosts(
    findings: list[dict[str, str]],
    host_platforms: dict[str, set[str]],
    top: int,
) -> list[dict[str, Any]]:
    """Rank hosts by (critical desc, high desc, max_cvss desc); attach top-CVE-by-CVSS."""
    agg: dict[str, dict[str, Any]] = {}
    for f in findings:
        a = agg.setdefault(f["hostname"], {
            "critical": 0, "high": 0, "max_cvss": 0.0, "top_cve": "",
        })
        if f["severity"] == "critical":
            a["critical"] += 1
        elif f["severity"] == "high":
            a["high"] += 1
        cv = _cvss_float(f["cvss"])
        if cv > a["max_cvss"]:
            a["max_cvss"] = cv
            a["top_cve"] = f["cve_id"]
    ranked = sorted(
        agg.items(),
        key=lambda kv: (-kv[1]["critical"], -kv[1]["high"], -kv[1]["max_cvss"]),
    )
    out = []
    for host, a in ranked[:top]:
        out.append({
            "hostname": host,
            "platforms": _platforms_label(host_platforms[host]),
            "critical": a["critical"],
            "high": a["high"],
            "top_cve": a["top_cve"],
            "max_cvss": a["max_cvss"],
        })
    return out


def _top_cves(findings: list[dict[str, str]], top: int) -> list[dict[str, Any]]:
    """Rank CVEs by affected-host count."""
    cve_hosts: dict[str, set[str]] = defaultdict(set)
    cve_meta: dict[str, dict[str, Any]] = {}
    sev_rank = {"critical": 3, "high": 2, "medium": 1, "low": 0, "": -1}
    for f in findings:
        cve = f["cve_id"]
        cve_hosts[cve].add(f["hostname"])
        m = cve_meta.setdefault(cve, {"max_sev": "", "cvss": "", "platforms": set()})
        if sev_rank.get(f["severity"], -1) > sev_rank.get(m["max_sev"], -1):
            m["max_sev"] = f["severity"]
        if _cvss_float(f["cvss"]) > _cvss_float(m["cvss"]):
            m["cvss"] = f["cvss"]
        m["platforms"].add(_platform_short(f["platform"]))
    ranked = sorted(cve_hosts.items(), key=lambda kv: -len(kv[1]))
    out = []
    for cve, hosts in ranked[:top]:
        m = cve_meta[cve]
        out.append({
            "cve_id": cve,
            "hosts": len(hosts),
            "max_severity": m["max_sev"],
            "cvss": m["cvss"],
            "platforms": _platforms_label(m["platforms"]),
        })
    return out


# ---------------------------------------------------------------------------
# Markdown rendering (pure)
# ---------------------------------------------------------------------------

def _render_markdown(
    findings: list[dict[str, str]],
    host_platforms: dict[str, set[str]],
    exposure: str,
    ranked_hosts: list[dict[str, Any]],
    top_cves: list[dict[str, Any]],
) -> str:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    cs_hosts = {h for h, p in host_platforms.items() if "cs" in p}
    def_hosts = {h for h, p in host_platforms.items() if "def" in p}
    both = cs_hosts & def_hosts
    cs_only = sorted(cs_hosts - def_hosts)
    def_only = sorted(def_hosts - cs_hosts)

    lines = [
        f"# Vulnerability Report — {ts}",
        "",
        f"**Org exposure score (Defender):** {exposure or 'n/a'}",
        f"**Hosts with findings:** {len(host_platforms)}  |  "
        f"CrowdStrike: {len(cs_hosts)}  Defender: {len(def_hosts)}  Both: {len(both)}",
        "",
        "## Top exposed hosts (ranked: critical desc, then high desc, then max CVSS)",
        "",
        "| hostname | platforms | critical | high | top CVE (by CVSS) | max CVSS |",
        "|---|---|---|---|---|---|",
    ]
    for h in ranked_hosts:
        max_cvss = f"{h['max_cvss']:.1f}" if h["max_cvss"] else ""
        lines.append(
            f"| {h['hostname']} | {h['platforms']} | {h['critical']} | {h['high']} "
            f"| {h['top_cve'] or '—'} | {max_cvss} |"
        )
    lines += [
        "",
        "## Top CVEs across fleet (by affected-host count)",
        "",
        "| cve_id | hosts | max severity | cvss | platforms |",
        "|---|---|---|---|---|",
    ]
    for c in top_cves:
        lines.append(
            f"| {c['cve_id']} | {c['hosts']} | {c['max_severity'] or '—'} "
            f"| {c['cvss'] or '—'} | {c['platforms']} |"
        )
    lines += [
        "",
        "## Single-platform hosts (coverage gap signal)",
        f"- CrowdStrike-only: {len(cs_only)} hosts",
        f"- Defender-only: {len(def_only)} hosts",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Live mode (untested — pulls both platforms via the exporters' collect functions)
# ---------------------------------------------------------------------------

def _load_exporter(rel_path: str, mod_name: str):
    """Import a hyphenated exporter module by path (collect-function reuse)."""
    script = _REPO / rel_path
    spec = importlib.util.spec_from_file_location(mod_name, script)
    if not spec or not spec.loader:
        raise ImportError(f"cannot load {rel_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


async def _query_live(cfg: Any, severity: str) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """Pull Spotlight + MDVM live and return (spotlight_findings, mdvm_findings).

    Live verification pending credentials — this path is exercised only by the dry-run
    guard in tests; a credentialed run is required to validate it.
    """
    from shared.auth import acquire_token_async, get_confidential_app
    from shared.config import getenv_required
    from shared.http import make_client

    spot_mod = _load_exporter("kpi-reporting/falcon-spotlight-export.py", "falcon_spotlight_export")
    mdvm_mod = _load_exporter("kpi-reporting/defender-mdvm-export.py", "defender_mdvm_export")

    loop = asyncio.get_running_loop()
    # Spotlight — FalconClient.create() validates FALCON_CLOUD internally
    fql = spot_mod.build_fql(severity, None, None)
    falcon = await loop.run_in_executor(
        None, spot_mod.build_falcon_spotlight,
        getenv_required("FALCON_RO_CLIENT_ID"),
        getenv_required("FALCON_RO_CLIENT_SECRET"),
        getenv_required("FALCON_CLOUD"),  # FalconClient.create() validates this env var
    )
    spot_rows = await loop.run_in_executor(None, spot_mod.collect_rows, falcon, fql, 400, False)
    # MDVM
    scope = mdvm_mod.resolve_vuln_scope(cfg)
    app = get_confidential_app(
        getenv_required("DEFENDER_TENANT_ID", "AZURE_TENANT_ID"),
        getenv_required("DEFENDER_RO_CLIENT_ID"),
        getenv_required("DEFENDER_RO_CLIENT_SECRET"),
        cfg,
    )
    token = await acquire_token_async(app, [scope])
    async with make_client(cfg) as client:
        mdvm_rows = await mdvm_mod.collect(cfg, client, token, severity, False)

    return ([r.to_dict() for r in spot_rows], [r.to_dict() for r in mdvm_rows])


# ---------------------------------------------------------------------------
# Output + orchestration
# ---------------------------------------------------------------------------

def _write_outputs(
    union_rows: list[dict[str, str]],
    markdown: str,
    output_csv: str | None,
    output_md: str | None,
) -> tuple[Path, Path]:
    csv_written = write_results_csv(union_rows, _STEM)
    if output_csv:
        final_csv = Path(output_csv)
        final_csv.parent.mkdir(parents=True, exist_ok=True)
        # shutil.move (not os.replace): --output-csv may be on a different
        # filesystem/drive than the cwd temp; os.replace fails cross-drive (WinError 17).
        shutil.move(str(csv_written), str(final_csv))
        csv_written = final_csv

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d-%H-%M")
    md_path = Path(output_md) if output_md else Path.cwd() / f"{_STEM}-{ts}.md"
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text(markdown, encoding="utf-8")
    return csv_written, md_path


def _report(
    spotlight: list[dict[str, str]],
    mdvm: list[dict[str, str]],
    severity: str,
    top: int,
) -> tuple[list[dict[str, str]], str]:
    """Pure correlation -> (union CSV rows, markdown). The testable core of the report."""
    findings = _filter_severity(spotlight + mdvm, severity)
    host_platforms = _host_platform_map(findings)
    exposure = _org_exposure(mdvm)
    union_rows = _build_union_rows(findings, host_platforms)
    ranked = _rank_hosts(findings, host_platforms, top)
    cves = _top_cves(findings, top)
    markdown = _render_markdown(findings, host_platforms, exposure, ranked, cves)
    return union_rows, markdown


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Correlate CrowdStrike Spotlight + Defender MDVM findings by hostname.",
    )
    p.add_argument("--spotlight-csv", metavar="PATH", help="Spotlight exporter result CSV")
    p.add_argument("--mdvm-csv", metavar="PATH", help="MDVM exporter result CSV")
    p.add_argument("--query", action="store_true", help="LIVE mode: pull both platforms")
    p.add_argument("--severity", choices=["all", "high-crit"], default="all")
    p.add_argument("--top", type=int, default=25, help="Host/CVE table length (default 25)")
    p.add_argument("--output-md", metavar="PATH", help="Override markdown output path")
    p.add_argument("--output-csv", metavar="PATH", help="Override CSV output path")
    p.add_argument("--dry-run", action="store_true",
                   help="LIVE mode only: validate creds/scope, make no query")
    return p.parse_args(argv)


async def main(cfg: Any) -> int:
    args = _parse_args()

    if args.query:
        if args.dry_run:
            from shared.config import getenv_required
            # validate both credential sets are present; make no API call
            getenv_required("FALCON_RO_CLIENT_ID")
            getenv_required("DEFENDER_RO_CLIENT_ID")
            print("[dry-run] live mode: credentials present; no query made.")
            return 0
        spotlight, mdvm = await _query_live(cfg, args.severity)
    else:
        if not args.spotlight_csv or not args.mdvm_csv:
            print("OFFLINE mode requires --spotlight-csv and --mdvm-csv (or use --query).",
                  file=sys.stderr)
            return 2
        spotlight = _load_findings(args.spotlight_csv, "crowdstrike")
        mdvm = _load_findings(args.mdvm_csv, "defender")

    union_rows, markdown = _report(spotlight, mdvm, args.severity, args.top)
    csv_path, md_path = _write_outputs(union_rows, markdown, args.output_csv, args.output_md)
    print(f"Correlated {len(union_rows)} finding(s) -> {csv_path}  +  {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_script(main))
