#!/usr/bin/env python3
"""shift-handoff-brief — Generate a detection brief for the last N hours across all platforms.

Environment variables:
    FALCON_RO_CLIENT_ID         Optional. CrowdStrike read-only OAuth2 client ID; falls back to FALCON_RW_CLIENT_ID.
    FALCON_RO_CLIENT_SECRET     Optional. Falls back to FALCON_RW_CLIENT_SECRET.
    FALCON_CLOUD                Required. us-1 | us-2 | eu-1 | us-gov-1
    DEFENDER_RO_CLIENT_ID       Optional. Defender read-only app; falls back to DEFENDER_RW_CLIENT_ID.
    DEFENDER_RO_CLIENT_SECRET   Optional. Falls back to DEFENDER_RW_CLIENT_SECRET.
    DEFENDER_TENANT_ID          Required. AAD tenant ID

Usage:
    python shift-handoff-brief.py --hours 8
    python shift-handoff-brief.py --hours 12 --output html --output-file brief.html
    python shift-handoff-brief.py --hours 4 --output markdown
"""
from __future__ import annotations

import argparse
import asyncio
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

from shared.addons.cli import execute
from shared.config import load as load_config, ensure_secrets_loaded
from shared.errors import MissingCredentialsError
from shared.platform.defender import DefenderClient

LOG = logging.getLogger(__name__)

DEFAULT_HOURS  = 8


# ---------------------------------------------------------------------------
# Defender
# ---------------------------------------------------------------------------

async def _fetch_defender_alerts(
    defender: DefenderClient,
    start_iso: str,
) -> list[dict]:
    alerts = await defender.paginate(
        "/api/alerts",
        odata_filter=f"severity in ('High','Critical') and createdDateTime ge {start_iso}",
        select="id,title,severity,status,createdDateTime,computerDnsName,assignedTo",
    )
    return [
        {
            "platform":    "Defender",
            "hostname":    a.get("computerDnsName", ""),
            "severity":    a.get("severity", ""),
            "description": a.get("title", ""),
            "tactic":      "",
            "technique":   "",
            "timestamp":   a.get("createdDateTime", ""),
        }
        for a in alerts
    ]


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def _render_markdown(
    cs: list[dict],
    df_alerts: list[dict],
    hours: int,
    generated_at: str,
) -> str:
    lines = [
        f"# Shift Handoff Brief — {generated_at} UTC (last {hours}h)",
        "",
        f"**Defender High+ alerts:** {len(df_alerts)}  |  "
        f"**CrowdStrike High+ detections:** {len(cs)}",
        "",
    ]

    lines.append("## CrowdStrike Detections")
    if cs:
        for d in cs:
            lines.append(f"- `{d['hostname']}` [{d['severity']}] {d['description']} — {d['timestamp']}")
    else:
        lines.append("_No High/Critical detections in window._")

    lines += ["", "## Microsoft Defender Alerts"]
    if df_alerts:
        for a in df_alerts:
            lines.append(f"- `{a['hostname']}` [{a['severity']}] {a['description']} — {a['timestamp']}")
    else:
        lines.append("_No High/Critical alerts in window._")

    return "\n".join(lines)


def _render_html(md: str) -> str:
    rows = md.splitlines()
    html: list[str] = ["<html><body><pre>"]
    html.extend(rows)
    html.append("</pre></body></html>")
    return "\n".join(html)


def _render_text(md: str) -> str:
    return md.replace("**", "").replace("_", "").replace("`", "").replace("#", "")


# ---------------------------------------------------------------------------
# run(ctx, **params) — shared addon/CLI entry point
# ---------------------------------------------------------------------------

async def run(ctx, *, hours: int = 8) -> list[dict]:
    """Generate a shift-handoff detection brief using the ctx-built clients.

    Both platforms (falcon, defender) are accessed directly via
    ``ctx.falcon``/``ctx.defender`` (never ``ctx.client(...)``) to preserve the
    graceful per-platform degradation: a client that IS present but whose CALL fails
    is caught and logged, contributing an empty section rather than failing the whole
    brief -- this is not a missing-credential case. Raises MissingCredentialsError only
    when both clients are None (offline / no credentials at all).
    """
    if ctx.falcon is None and ctx.defender is None:
        raise MissingCredentialsError(
            "shift-handoff-brief: no platform credentials configured "
            "(need at least one of Falcon or Defender)"
        )

    loop = asyncio.get_running_loop()
    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=hours)
    start_iso = start.strftime("%Y-%m-%dT%H:%M:%SZ")

    cs_detects: list[dict] = []
    df_alerts: list[dict] = []

    if ctx.falcon is not None:
        try:
            def _cs_sync() -> list:
                # FalconPy owns its token lifecycle — reuse auth_object, no new OAuth2 flow.
                # "Detects" is resolved by name via the real falconpy package (see
                # shared/platform/falcon.py's FalconClient.service docstring) — this module
                # never imports falconpy.Detects directly (decommissioned from this module's
                # own exclusive Alerts usage).
                falcon = ctx.falcon.service("Detects")
                ids_resp = falcon.query_detects(
                    filter=(
                        f"created_timestamp:>'{start_iso}'"
                        " + max_severity_displayname:['High','Critical']"
                    ),
                    limit=50,
                )
                ids = (ids_resp.get("body") or {}).get("resources", [])
                if not ids:
                    return []
                detail_resp = falcon.get_detect_summaries(body={"ids": ids})
                detections = (detail_resp.get("body") or {}).get("resources", [])
                results: list = []
                for d in detections:
                    behaviors = d.get("behaviors", [])
                    device = d.get("device", {})
                    first_b = behaviors[0] if behaviors else {}
                    results.append({
                        "platform": "CrowdStrike",
                        "hostname": device.get("hostname", ""),
                        "severity": d.get("max_severity_displayname", ""),
                        "description": first_b.get("description", ""),
                        "tactic": first_b.get("tactic", ""),
                        "technique": first_b.get("technique", ""),
                        "timestamp": d.get("created_timestamp", ""),
                    })
                return results

            cs_detects = await loop.run_in_executor(None, _cs_sync)
        except Exception:
            ctx.log.warning("shift-handoff-brief: CrowdStrike plane fetch failed", exc_info=True)
            cs_detects = []

    if ctx.defender is not None:
        try:
            df_alerts = await _fetch_defender_alerts(ctx.defender, start_iso)
        except Exception:
            ctx.log.warning("shift-handoff-brief: Defender plane fetch failed", exc_info=True)
            df_alerts = []

    generated_at = now.strftime("%Y-%m-%d %H:%M")
    md = _render_markdown(cs_detects, df_alerts, hours, generated_at)
    return [{"markdown": md, "cs_count": len(cs_detects),
             "defender_count": len(df_alerts)}]


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Generate a shift-handoff detection brief.")
    p.add_argument("--hours", type=int, default=DEFAULT_HOURS, help="Look-back window (default 8)")
    p.add_argument("--output", choices=["markdown", "html", "text"], default="markdown")
    p.add_argument("--output-file", metavar="PATH", help="Write to file instead of stdout")
    return p.parse_args()


async def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)-7s  %(message)s")
    args = _parse_args()
    await ensure_secrets_loaded()
    cfg = load_config()

    def _finish(result: list[dict]) -> int:
        md = result[0]["markdown"] if result else ""

        if args.output == "html":
            output = _render_html(md)
        elif args.output == "text":
            output = _render_text(md)
        else:
            output = md

        if args.output_file:
            Path(args.output_file).write_text(output, encoding="utf-8")
            print(f"Brief written to {args.output_file}")
        else:
            print(output)

        return 0

    return await execute(
        run,
        tier="ro",
        params={"hours": args.hours},
        platforms=("defender", "falcon"),
        cfg=cfg,
        finish=_finish,
    )


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped.")
        raise SystemExit(0)
