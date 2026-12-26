#!/usr/bin/env python3
# NOTE: live verification pending credentials — unit-tested against mocks only.
"""run-campaign — Dispatch a campaign-composite (multi-stage) threat hunt (HUNT-04).

Runs a 2-stage campaign hunt (phishing -> persistence, scoped to affected identities via
workflows/campaigns.py) across platforms, writes the normalized CSV for each stage, and
optionally exports a merged chronological timeline as .xlsx (--export-xlsx).

Read-only (hunts are queries — no --dry-run). Reuses run-hunt.py's per-platform executors
(same credentials, same environment variables — no new env vars for this script).

Environment variables (reused; only the platforms you run need theirs):
    Defender AH:  DEFENDER_RO_CLIENT_ID/SECRET, DEFENDER_TENANT_ID, DEFENDER_BASE_URL
    Sentinel:     SENTINEL_WORKSPACE_ID (+ SENTINEL_RO_* -> DEFENDER_RO_* fallback)

Usage:
    python run-campaign.py --campaign phishing-to-persistence
    python run-campaign.py --campaign phishing-to-persistence --hours 72 \\
        --export-xlsx campaign-timeline.xlsx
"""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent

from shared.cli import run_script  # noqa: E402
from shared.xlsx_export import write_timeline_xlsx  # noqa: E402
from workflows._harness import PLATFORMS  # noqa: E402
from workflows.campaigns import build_timeline, run_phishing_to_persistence  # noqa: E402

# Reuse run-hunt.py's per-platform executor builders (single-source-of-truth for how each
# platform is queried — no duplicated auth/transport code).
import importlib.util as _ilu  # noqa: E402

_run_hunt_spec = _ilu.spec_from_file_location("run_hunt_cli", _HERE / "run-hunt.py")
assert _run_hunt_spec and _run_hunt_spec.loader
_run_hunt_mod = _ilu.module_from_spec(_run_hunt_spec)
_run_hunt_spec.loader.exec_module(_run_hunt_mod)
_build_executors = _run_hunt_mod._build_executors
_write_csv = _run_hunt_mod._write_csv

_CAMPAIGNS = {"phishing-to-persistence": run_phishing_to_persistence}


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Dispatch a campaign-composite threat hunt.")
    p.add_argument("--campaign", required=True, choices=sorted(_CAMPAIGNS),
                   help="Campaign name.")
    p.add_argument("--platforms", default=",".join(PLATFORMS),
                   help="Comma subset of defender,sentinel,crowdstrike")
    p.add_argument("--hours", type=int, default=24, help="Look-back window for BOTH stages")
    p.add_argument("--output-dir", metavar="DIR", default=".",
                   help="Directory for the per-stage CSVs (default: cwd)")
    p.add_argument("--export-xlsx", metavar="PATH",
                   help="Also write a merged chronological timeline .xlsx to PATH")
    return p.parse_args(argv)


async def main(cfg: Any) -> int:
    args = _parse_args()
    platforms = [p.strip() for p in args.platforms.split(",") if p.strip() in PLATFORMS]
    executors = _build_executors(cfg)

    run_campaign = _CAMPAIGNS[args.campaign]
    phishing_rows, persistence_rows, persistence_scoped, summary = await run_campaign(
        {"hours": args.hours}, platforms, executors,
    )

    out_dir = Path(args.output_dir)
    phishing_csv = _write_csv(phishing_rows, str(out_dir / f"campaign-{args.campaign}-phishing.csv"))
    persistence_csv = _write_csv(
        persistence_scoped, str(out_dir / f"campaign-{args.campaign}-persistence-scoped.csv"),
    )

    print(f"campaign={summary['campaign']} ({summary['mitre']})")
    print(f"  phishing:    {summary['phishing_total']} row(s) {summary['phishing_by_platform']} -> {phishing_csv}")
    print(f"  persistence: {summary['persistence_total']} row(s) total, "
          f"{summary['persistence_scoped_to_campaign']} scoped to campaign -> {persistence_csv}")
    print(f"  affected accounts: {summary['affected_accounts'] or '(none)'}")

    if args.export_xlsx:
        timeline = build_timeline(phishing_rows, persistence_scoped)
        xlsx_path = write_timeline_xlsx(timeline, args.export_xlsx, sheet_name="Campaign Timeline")
        print(f"  timeline xlsx: {len(timeline)} row(s) -> {xlsx_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(run_script(main))
