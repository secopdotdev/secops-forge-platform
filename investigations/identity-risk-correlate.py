#!/usr/bin/env python3
# NOTE: live-run status: see "What has and has not been run live" in README.md.
"""identity-risk-correlate — Unify CS IDP + MDI + Entra identity risk by UPN.

Joins three identity-security planes by lowercased UPN into one per-identity risk view:
  - CrowdStrike Falcon Identity Protection risk (reuses falcon-identity-detections.py)
  - Microsoft Defender for Identity alerts (reuses defender-identity-alerts.py)
  - Microsoft Entra ID Protection riskyUsers + riskDetections (Graph)
Emits a CorrelatedIdentityRow CSV + a SOC-readable markdown brief. Computes planes_flagging
(cross-plane corroboration) and composite_risk (high if any plane high OR >=2 planes flag).

Graceful degradation: a plane excluded via --platforms, or whose creds are absent in live mode,
is SKIPPED with a provenance note — the run never hard-fails on a missing plane.

Auth (LIVE mode): FALCON_RO_* (CS IDP) + DEFENDER_RO_* / DEFENDER_TENANT_ID (Graph: MDI alerts +
Entra riskyUsers/riskDetections). Graph token audience is the GRAPH default.

Permissions:
    identity-protection-graphql:write   (Falcon — CS IDP)
    SecurityAlert.Read.All              (Graph — MDI alerts_v2)
    IdentityRiskyUser.Read.All          (Graph — riskyUsers)
    IdentityRiskEvent.Read.All          (Graph — riskDetections)

Output:
    identity-risk-correlate-results-{ts}.csv   (or --output-csv PATH)
    identity-risk-correlate-{ts}.md            (or --output-md PATH)

Usage:
    python identity-risk-correlate.py --spotlight-... (LIVE: --query implied by default planes)
    python identity-risk-correlate.py --platforms cs,mdi
    python identity-risk-correlate.py --dry-run
"""
from __future__ import annotations

import argparse
import asyncio
import importlib.util
import logging
import os
import shutil
import sys
from collections import defaultdict
from pathlib import Path
from datetime import datetime, timezone
from typing import Any, NoReturn

from shared.addons.context import AddonContext
from shared.cli import run_script
from shared.config import getenv_required
from shared.config import load as load_config
from shared.errors import MissingCredentialsError
from shared.io import write_results_csv
from shared.platform import registry
from shared.platform.credentials import resolve_client
from shared.platform.graph import GraphClient
from shared.result import CorrelatedIdentityRow, IdentityResultRow

LOG = logging.getLogger(__name__)

_STEM = "identity-risk-correlate"
_REPO = Path(__file__).resolve().parent.parent
_ALL_PLANES = ("cs", "mdi", "entra")


def _platforms_for(planes: set[str]) -> tuple[str, ...]:
    """The prebuilt read platforms the selected planes use (all planes == ("graph", "falcon"))."""
    return (("graph",) if planes & {"mdi", "entra"} else ()) + (("falcon",) if "cs" in planes else ())
_SEV_RANK = {"high": 3, "medium": 2, "low": 1, "informational": 1, "none": 0, "": 0}


# ---------------------------------------------------------------------------
# Correlation (pure — directly unit-tested)
# ---------------------------------------------------------------------------

def _norm_upn(upn: Any) -> str:
    return str(upn or "").strip().lower()


def _flags(level: str) -> bool:
    """A plane 'flags' an identity when its normalized risk is non-none/non-empty."""
    return _SEV_RANK.get(level, 0) > 0


def _composite_risk(levels: list[str], planes_flagging: int) -> str:
    """high if any plane high OR >=2 planes flag; else medium; else low; else none."""
    if any(lvl == "high" for lvl in levels) or planes_flagging >= 2:
        return "high"
    if any(lvl == "medium" for lvl in levels):
        return "medium"
    if any(lvl in ("low", "informational") for lvl in levels):
        return "low"
    return "none"


def _correlate(
    cs_rows: list[IdentityResultRow],
    mdi_rows: list[IdentityResultRow],
    entra_risky: list[dict[str, Any]],
    entra_detections: list[dict[str, Any]],
    min_severity: str = "medium",
) -> list[CorrelatedIdentityRow]:
    """Join the three planes by lowercased UPN -> one CorrelatedIdentityRow per identity.

    Pure: takes already-fetched plane data, returns the filtered unified view. Identities
    whose composite_risk is below min_severity are dropped from the output.
    """
    upns: set[str] = set()

    cs_by: dict[str, tuple[str, float | None, str]] = {}
    for r in cs_rows:
        u = _norm_upn(r.upn)
        if not u:
            continue
        upns.add(u)
        prev = cs_by.get(u)
        if prev is None or _SEV_RANK.get(r.risk_level, 0) > _SEV_RANK.get(prev[0], 0):
            cs_by[u] = (r.risk_level, r.risk_score, r.last_seen)

    mdi_by: dict[str, list[IdentityResultRow]] = defaultdict(list)
    for r in mdi_rows:
        u = _norm_upn(r.upn)
        if not u:
            continue
        upns.add(u)
        mdi_by[u].append(r)

    entra_risky_by: dict[str, tuple[str, str]] = {}
    for d in entra_risky:
        u = _norm_upn(d.get("upn"))
        if not u:
            continue
        upns.add(u)
        entra_risky_by[u] = (
            str(d.get("risk_level", "") or "").lower(),
            str(d.get("risk_state", "") or ""),
        )

    entra_det_by: dict[str, list[str]] = defaultdict(list)
    for d in entra_detections:
        u = _norm_upn(d.get("upn"))
        if not u:
            continue
        upns.add(u)
        et = str(d.get("risk_event_type", "") or "")
        if et:
            entra_det_by[u].append(et)

    rows: list[CorrelatedIdentityRow] = []
    for u in sorted(upns):
        cs_level, cs_score, cs_seen = cs_by.get(u, ("", None, ""))

        mdi_list = mdi_by.get(u, [])
        mdi_count = len(mdi_list)
        mdi_top, mdi_level = "", ""
        if mdi_list:
            top = max(mdi_list, key=lambda r: _SEV_RANK.get(r.risk_level, 0))
            mdi_top, mdi_level = top.detection_type, top.risk_level

        entra_level, entra_state = entra_risky_by.get(u, ("", ""))
        det_types = ";".join(sorted(set(entra_det_by.get(u, []))))

        cs_flag = _flags(cs_level)
        mdi_flag = mdi_count > 0
        entra_flag = _flags(entra_level) or bool(det_types)
        planes = int(cs_flag) + int(mdi_flag) + int(entra_flag)

        composite = _composite_risk([cs_level, mdi_level, entra_level], planes)

        seens = [cs_seen] + [r.last_seen for r in mdi_list]
        last_seen = max((s for s in seens if s), default="")

        if _SEV_RANK.get(composite, 0) < _SEV_RANK.get(min_severity, 2):
            continue

        rows.append(CorrelatedIdentityRow.ok(
            upn=u,
            cs_risk_level=cs_level,
            cs_risk_score=cs_score,
            mdi_alert_count=mdi_count,
            mdi_top_alert=mdi_top,
            entra_risk_level=entra_level,
            entra_state=entra_state,
            entra_detection_types=det_types,
            planes_flagging=planes,
            composite_risk=composite,
            last_seen=last_seen,
        ))
    return rows


# ---------------------------------------------------------------------------
# Markdown (pure)
# ---------------------------------------------------------------------------

def _render_markdown(rows: list[CorrelatedIdentityRow], skipped: list[str]) -> str:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    corroborated = sum(1 for r in rows if r.planes_flagging >= 2)
    cs_only = sum(1 for r in rows
                  if r.cs_risk_level and r.mdi_alert_count == 0 and not r.entra_risk_level)
    mdi_only = sum(1 for r in rows
                   if r.mdi_alert_count > 0 and not r.cs_risk_level and not r.entra_risk_level)
    ordered = sorted(
        rows, key=lambda r: (-_SEV_RANK.get(r.composite_risk, 0), -r.planes_flagging),
    )

    lines = [
        f"# Identity Risk Correlation -- {ts}",
        "",
        f"## Cross-plane high-risk identities ({len(rows)})",
        "",
        "| UPN | Composite | Planes | CS score | MDI alerts | Entra |",
        "|-----|-----------|--------|----------|------------|-------|",
    ]
    for r in ordered:
        cs_score = "" if r.cs_risk_score is None else f"{r.cs_risk_score:g}"
        mdi = f"{r.mdi_alert_count}" + (f" ({r.mdi_top_alert})" if r.mdi_top_alert else "")
        entra = "/".join(p for p in (r.entra_risk_level, r.entra_state) if p) or "--"
        lines.append(
            f"| {r.upn} | {r.composite_risk.upper()} | {r.planes_flagging}/3 "
            f"| {cs_score or '--'} | {mdi} | {entra} |"
        )
    lines += [
        "",
        "## Summary",
        f"Identities flagged: {len(rows)}  |  Corroborated (>=2 planes): {corroborated}  |  "
        f"CS-only: {cs_only}  |  MDI-only: {mdi_only}",
    ]
    if skipped:
        lines += ["", "## Skipped planes", *[f"- {s}" for s in skipped]]
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Live fetch (untested beyond dry-run — pulls each selected plane)
# ---------------------------------------------------------------------------

def _load_module(rel_path: str, mod_name: str):
    spec = importlib.util.spec_from_file_location(mod_name, _REPO / rel_path)
    if not spec or not spec.loader:
        raise ImportError(f"cannot load {rel_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


async def _odata_values(graph_client: GraphClient, path: str) -> list[dict[str, Any]]:
    """Page a Graph collection via GraphClient. Returns [] on error."""
    out: list[dict[str, Any]] = []
    try:
        async for item in graph_client.paginate(path):
            out.append(item)
    except Exception as e:
        LOG.warning("Graph %s error: %s", path, e)
    return out


async def run(
    ctx: Any, planes: set[str], hours: int, min_severity: str,
) -> tuple[list[IdentityResultRow], list[IdentityResultRow],
           list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Fetch the selected planes on ``ctx.falcon`` / ``ctx.graph``.

    A plane whose client is ``None`` is skipped with a provenance note (not fatal): the run never
    hard-fails on a missing plane. Query failures propagate.
    """

    cs_rows: list[IdentityResultRow] = []
    mdi_rows: list[IdentityResultRow] = []
    entra_risky: list[dict[str, Any]] = []
    entra_detections: list[dict[str, Any]] = []
    skipped: list[str] = []

    if "cs" in planes:
        if ctx.falcon is not None:
            cs_mod = _load_module("investigations/falcon-identity-detections.py",
                                  "falcon_identity_detections")
            cs_rows = await cs_mod.collect(ctx.falcon, min_severity, 500)
        else:
            skipped.append("cs: skipped (FALCON_RO creds absent)")

    needs_graph = ("mdi" in planes or "entra" in planes)
    if needs_graph and ctx.graph is not None:
        graph_client = ctx.graph
        if "mdi" in planes:
            mdi_mod = _load_module("investigations/defender-identity-alerts.py",
                                   "defender_identity_alerts")
            flt = mdi_mod.build_filter(hours, None, None)
            mdi_rows = await mdi_mod.collect(graph_client, flt)
        if "entra" in planes:
            ru = await _odata_values(graph_client, "/identityProtection/riskyUsers")
            entra_risky = [
                {"upn": u.get("userPrincipalName"), "risk_level": u.get("riskLevel"),
                 "risk_state": u.get("riskState")} for u in ru
            ]
            rd = await _odata_values(graph_client, "/identityProtection/riskDetections")
            entra_detections = [
                {"upn": d.get("userPrincipalName"), "risk_event_type": d.get("riskEventType")}
                for d in rd
            ]
    elif needs_graph:
        skipped.append("mdi/entra: skipped (DEFENDER_RO creds absent)")

    return cs_rows, mdi_rows, entra_risky, entra_detections, skipped


def _replay_missing(exc: MissingCredentialsError, cfg: Any) -> NoReturn:
    """Re-run the client-style resolver that produced today's SystemExit text; always ends in it."""
    if exc.platform and not exc.write:
        resolve_client(registry.get(exc.platform), scope="ro", cfg=cfg)
    raise SystemExit(str(exc))


def _apply_cli_gates(ctx: AddonContext, cfg: Any, planes: set[str]) -> None:
    """Keep the CLI's plane gating: a plane runs only when its RO ``*_CLIENT_ID`` variable is set
    (RW-only credentials never enabled one), and a set-but-unresolvable pair still exits with the
    old constructors' text (the Falcon and Graph pairs are replayed through the client-style resolver,
    FALCON_CLOUD is required after the Falcon pair as FalconClient.create did). The Falcon client is
    the ctx-built one (the addon's), so HUNT_NO_VERIFY_SSL and the proxy apply.
    """
    try:
        if "cs" in planes:
            if os.getenv("FALCON_RO_CLIENT_ID"):
                ctx.client("falcon")
                getenv_required("FALCON_CLOUD")
            else:
                ctx.falcon = None
        if "mdi" in planes or "entra" in planes:
            if os.getenv("DEFENDER_RO_CLIENT_ID"):
                ctx.client("graph")
            else:
                ctx.graph = None
    except MissingCredentialsError as exc:
        _replay_missing(exc, cfg)


def _ro_gated_planes(planes: set[str]) -> set[str]:
    """Drop a plane from the ctx build when its RO ``*_CLIENT_ID`` is absent — RW-only
    credentials never enable a CLI plane (``_apply_cli_gates`` nulls it back out anyway), so
    building its client first just logs a misleading RW-fallback warning and leaves an
    unclosed client. Does not affect which planes `_apply_cli_gates`/`run()` see — only what
    the ctx build actually constructs."""
    gated = set(planes)
    if not os.getenv("FALCON_RO_CLIENT_ID"):
        gated.discard("cs")
    if not os.getenv("DEFENDER_RO_CLIENT_ID"):
        gated -= {"mdi", "entra"}
    return gated


async def _query_live(
    cfg: Any, planes: set[str], hours: int, min_severity: str,
) -> tuple[list[IdentityResultRow], list[IdentityResultRow],
           list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """CLI entry for the live path: build the context for exactly the declared platforms, apply the
    CLI's credential gating, run ``run(ctx)``, always close the context."""
    ctx = await AddonContext.from_env(
        cfg, tier="ro", platforms=_platforms_for(_ro_gated_planes(planes)),
    )
    try:
        _apply_cli_gates(ctx, cfg, planes)
        return await run(ctx, planes, hours, min_severity)
    finally:
        await ctx.aclose()


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def _write_outputs(
    rows: list[CorrelatedIdentityRow], markdown: str,
    output_csv: str | None, output_md: str | None,
) -> tuple[Path, Path]:
    csv_written = write_results_csv(rows, _STEM)
    if output_csv:
        final = Path(output_csv)
        final.parent.mkdir(parents=True, exist_ok=True)
        # shutil.move (not os.replace): --output-csv may be on a different
        # filesystem/drive than the cwd temp; os.replace fails cross-drive (WinError 17).
        shutil.move(str(csv_written), str(final))
        csv_written = final
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d-%H-%M")
    md_path = Path(output_md) if output_md else Path.cwd() / f"{_STEM}-{ts}.md"
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text(markdown, encoding="utf-8")
    return csv_written, md_path


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Correlate CS IDP + MDI + Entra identity risk by UPN.",
    )
    p.add_argument("--hours", type=int, default=24, help="Window for MDI + Entra (default 24)")
    p.add_argument("--min-severity", choices=["low", "medium", "high"], default="medium")
    p.add_argument("--platforms", default="cs,mdi,entra",
                   help="Comma subset of cs,mdi,entra (default all three)")
    p.add_argument("--output-csv", metavar="PATH")
    p.add_argument("--output-md", metavar="PATH")
    p.add_argument("--dry-run", action="store_true",
                   help="Validate selected planes' creds, make no API call")
    return p.parse_args(argv)


def _selected_planes(raw: str) -> set[str]:
    return {p.strip() for p in raw.split(",") if p.strip() in _ALL_PLANES}


async def main(cfg: Any) -> int:
    args = _parse_args()
    planes = _selected_planes(args.platforms)
    if not planes:
        print(f"--platforms produced no valid planes. Valid: {','.join(_ALL_PLANES)}",
              file=sys.stderr)
        return 2

    if args.dry_run:
        notes = []
        if "cs" in planes:
            notes.append("cs: " + ("creds present" if os.getenv("FALCON_RO_CLIENT_ID") else "creds ABSENT"))
        if "mdi" in planes or "entra" in planes:
            notes.append("mdi/entra: " + ("creds present" if os.getenv("DEFENDER_RO_CLIENT_ID") else "creds ABSENT"))
        print(f"[dry-run] planes={sorted(planes)} - {'; '.join(notes)}; no query made.")
        return 0

    cs_rows, mdi_rows, entra_risky, entra_detections, skipped = await _query_live(
        cfg, planes, args.hours, args.min_severity,
    )
    for p in _ALL_PLANES:
        if p not in planes:
            skipped.append(f"{p}: skipped (excluded via --platforms)")

    rows = _correlate(cs_rows, mdi_rows, entra_risky, entra_detections, args.min_severity)
    markdown = _render_markdown(rows, skipped)
    csv_path, md_path = _write_outputs(rows, markdown, args.output_csv, args.output_md)
    print(f"Correlated {len(rows)} identity(ies) -> {csv_path}  +  {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_script(main))
