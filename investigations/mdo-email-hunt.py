#!/usr/bin/env python3
# NOTE: live-run status: see "What has and has not been run live" in README.md.
"""mdo-email-hunt — Hunt Defender for Office 365 email via Advanced Hunting (read-only).

Hunts email across the Advanced Hunting EmailEvents table, pivoting through EmailUrlInfo
(--url) and EmailAttachmentInfo (--sha256) joined on NetworkMessageId, by sender / recipient /
subject / url / attachment-hash → EmailHuntResultRow CSV.

SECURITY: every untrusted selector is passed through shared.kql.escape_kql_literal before
interpolation, so a value can never break out of its KQL string literal (binding decision #5).
At least one selector is REQUIRED — an unbounded "dump everything" hunt is refused.

Auth/query: Advanced Hunting POST via DefenderClient (DEFENDER_RO credentials) with
AdvancedHunting.Read.All scope. Supports regional base-URL override via DEFENDER_BASE_URL.

Environment variables (via DefenderClient.from_env):
    DEFENDER_RO_CLIENT_ID / DEFENDER_RO_CLIENT_SECRET   Required.
    DEFENDER_TENANT_ID    Required (falls back to AZURE_TENANT_ID).
    DEFENDER_BASE_URL     Optional. AH host (default https://api.security.microsoft.com;
                                    read DEFENDER_BASE_URL for regional AH override).

Permission (also used by defender-poll-to-csv.py):
    AdvancedHunting.Read.All  (cfg.defender.scope token)

CSV columns (EmailHuntResultRow):
    timestamp_utc, status, detail, network_message_id, timestamp_utc_event, sender,
    recipient, subject, url, verdict, threat_types

Output:
    mdo-email-hunt-results-{YYYY-MM-DD-HH-MM}.csv  (or --output-csv PATH)

Usage:
    python mdo-email-hunt.py --sender evil@bad.com
    python mdo-email-hunt.py --subject "invoice" --hours 72
    python mdo-email-hunt.py --url phish.example --recipient ceo@corp.com

NOTE: --include-post-delivery (join EmailPostDeliveryEvents for ZAP/remediation actions) is
DEFERRED to a follow-up — not exposed as a no-op flag.
"""
from __future__ import annotations

import argparse
import logging
import os
import shutil
from pathlib import Path
from typing import Any, Iterable

from shared.addons.cli import ExitMap, OutputSpec, execute
from shared.cli import run_script
from shared.io import write_results_csv
from shared.kql import escape_kql_literal
from shared.platform.defender import DefenderClient
from shared.result import EmailHuntResultRow

LOG = logging.getLogger(__name__)

_STEM = "mdo-email-hunt"
_SELECTORS = ("sender", "recipient", "subject", "url", "sha256")


# ---------------------------------------------------------------------------
# KQL construction (pure — every selector escaped)
# ---------------------------------------------------------------------------

def _build_kql(args: argparse.Namespace) -> str:
    """Assemble the AH query. Pivots through EmailUrlInfo (--url) / EmailAttachmentInfo (--sha256)
    when those selectors are present; otherwise hunts EmailEvents directly. ALL selectors escaped."""
    win = f"ago({int(args.hours)}h)"
    limit = int(args.limit)

    # EmailEvents predicates (sender/recipient/subject)
    ee_clauses: list[str] = []
    if args.sender:
        s = escape_kql_literal(args.sender)
        ee_clauses.append(f'(SenderFromAddress =~ "{s}" or SenderMailFromAddress =~ "{s}")')
    if args.recipient:
        ee_clauses.append(f'RecipientEmailAddress =~ "{escape_kql_literal(args.recipient)}"')
    if args.subject:
        ee_clauses.append(f'Subject has "{escape_kql_literal(args.subject)}"')
    ee_where = " and ".join(ee_clauses) if ee_clauses else "true"

    project = (
        "| project Timestamp, NetworkMessageId, SenderFromAddress, RecipientEmailAddress, "
        "Subject, Url, DeliveryAction, LatestDeliveryLocation, ThreatTypes, DetectionMethods"
    )

    if args.url:
        u = escape_kql_literal(args.url)
        return (
            f"let win = {win};\n"
            f'EmailUrlInfo | where Timestamp > win and (Url has "{u}" or UrlDomain =~ "{u}")\n'
            f"| join kind=inner (EmailEvents | where Timestamp > win and {ee_where}) on NetworkMessageId\n"
            f"{project}\n| order by Timestamp desc | limit {limit}"
        )
    if args.sha256:
        h = escape_kql_literal(args.sha256)
        return (
            f"let win = {win};\n"
            f'EmailAttachmentInfo | where Timestamp > win and (SHA256 =~ "{h}" or SHA1 =~ "{h}")\n'
            f"| join kind=inner (EmailEvents | where Timestamp > win and {ee_where}) on NetworkMessageId\n"
            f"{project}\n| order by Timestamp desc | limit {limit}"
        )
    return (
        f"EmailEvents | where Timestamp > {win} and {ee_where}\n"
        f"{project}\n| order by Timestamp desc | limit {limit}"
    )


# ---------------------------------------------------------------------------
# Mapping (pure)
# ---------------------------------------------------------------------------

def _map_email(ev: dict[str, Any]) -> EmailHuntResultRow:
    action = str(ev.get("DeliveryAction", "") or "")
    location = str(ev.get("LatestDeliveryLocation", "") or ev.get("DeliveryLocation", "") or "")
    verdict = " / ".join(p for p in (action, location) if p)
    threats = str(ev.get("ThreatTypes", "") or "")
    methods = str(ev.get("DetectionMethods", "") or "")
    threat_types = f"{threats} ({methods})" if threats and methods else threats
    return EmailHuntResultRow.ok(
        network_message_id=str(ev.get("NetworkMessageId", "") or ""),
        timestamp_utc_event=str(ev.get("Timestamp", "") or ""),
        sender=str(ev.get("SenderFromAddress", "") or ""),
        recipient=str(ev.get("RecipientEmailAddress", "") or ""),
        subject=str(ev.get("Subject", "") or ""),
        url=str(ev.get("Url", "") or ""),
        verdict=verdict,
        threat_types=threat_types,
    )


# ---------------------------------------------------------------------------
# Collection (async — AH POST via DefenderClient)
# ---------------------------------------------------------------------------

async def _hunt(defender: DefenderClient, kql: str) -> list[EmailHuntResultRow]:
    try:
        results = await defender.run_hunting_query(kql)
        if not results:
            LOG.info("0 emails matched.")
        return [_map_email(ev) for ev in results]
    except Exception as e:
        return [EmailHuntResultRow.error(detail=f"AH error: {str(e)[:200]}")]


# ---------------------------------------------------------------------------
# Output + entry point
# ---------------------------------------------------------------------------

def _write_rows(rows: Iterable[EmailHuntResultRow], output_csv: str | None) -> Path:
    written = write_results_csv(rows, _STEM)
    if output_csv:
        final = Path(output_csv)
        final.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(written), str(final))
        return final
    return written


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Hunt Defender for Office 365 email via Advanced Hunting (read-only).",
    )
    p.add_argument("--sender", help="Sender address (SenderFromAddress or SenderMailFromAddress)")
    p.add_argument("--recipient", help="Recipient address (RecipientEmailAddress)")
    p.add_argument("--subject", help="Subject substring (Subject has ...)")
    p.add_argument("--url", help="URL or domain (pivots through EmailUrlInfo)")
    p.add_argument("--sha256", help="Attachment hash (EmailAttachmentInfo; matches SHA256 or SHA1)")
    p.add_argument("--hours", type=int, default=24, help="Look-back window (default 24)")
    p.add_argument("--limit", type=int, default=1000, help="Row cap (default 1000)")
    p.add_argument("--output-csv", metavar="PATH", help="Override output CSV path")
    args = p.parse_args(argv)
    if not any(getattr(args, sel) for sel in _SELECTORS):
        p.error("at least one of --sender/--recipient/--subject/--url/--sha256 is required")
    return args


def _hunt_client(ctx: Any) -> tuple[Any, bool]:
    """The Defender client for the hunt, and whether this call built (and so must close) it.

    DefenderClient.from_env honoured DEFENDER_BASE_URL / DEFENDER_VULN_SCOPE; the ctx-built client
    carries neither, so when either is set a copy on the same MSAL app is built with them (note 7).
    With neither set the prebuilt ``ctx.defender`` is used as is.
    """
    base_client = ctx.client("defender")
    scope = os.environ.get("DEFENDER_VULN_SCOPE")
    base = os.environ.get("DEFENDER_BASE_URL")
    if scope is None and base is None:
        return base_client, False
    return DefenderClient.from_app(ctx.cfg, base_client.app, scope=scope, base=base), True


async def run(
    ctx: Any,
    *,
    sender: str = "",
    recipient: str = "",
    subject: str = "",
    url: str = "",
    sha256: str = "",
    hours: int = 24,
    limit: int = 1000,
) -> list[dict[str, Any]]:
    """Hunt MDO email via Advanced Hunting (shared by the CLI and the FORGE addon).

    At least one selector is required: an unbounded "dump everything" hunt is refused (``[]``,
    before any client is touched). A missing Defender credential raises MissingCredentialsError
    (via ctx.client) -- never an empty list.
    """
    if not any((sender, recipient, subject, url, sha256)):
        return []
    kql = _build_kql(argparse.Namespace(
        sender=sender or None, recipient=recipient or None, subject=subject or None,
        url=url or None, sha256=sha256 or None, hours=hours, limit=limit,
    ))

    LOG.info("Hunting MDO email (last %dh)", hours)
    defender, owned = _hunt_client(ctx)
    try:
        rows = await _hunt(defender, kql)
    finally:
        if owned:
            await defender.aclose()
    return [r.to_dict() for r in rows]


async def main(cfg: Any) -> int:
    args = _parse_args()
    return await execute(
        run,
        tier="ro",
        params={
            "sender": args.sender, "recipient": args.recipient, "subject": args.subject,
            "url": args.url, "sha256": args.sha256, "hours": args.hours, "limit": args.limit,
        },
        platforms=("defender",),
        cfg=cfg,
        output=OutputSpec(
            stem=_STEM,
            output_csv=args.output_csv,
            writer=_write_rows,
            announce="Wrote {n} row(s) ({ok} ok, {errors} error) -> {path}",
        ),
        exit_map=ExitMap(),
    )


if __name__ == "__main__":
    raise SystemExit(run_script(main))
