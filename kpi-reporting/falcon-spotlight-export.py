#!/usr/bin/env python3
# NOTE: live-run status: see "What has and has not been run live" in README.md.
"""falcon-spotlight-export — Export CrowdStrike Spotlight vulnerabilities to CSV (read-only).

Pulls open Spotlight vulnerability findings (one row per host x CVE), hydrating each
finding with its host_info / cve / remediation facets, and writes a timestamped CSV via
the shared typed-row helpers.

Environment variables:
    FALCON_RO_CLIENT_ID       Required. OAuth2 client ID (read-only app)
    FALCON_RO_CLIENT_SECRET   Required. OAuth2 client secret
    FALCON_CLOUD              Required. us-1 | us-2 | eu-1 | us-gov-1 (default us-1)

Permissions needed on the FALCON_RO app registration (in addition to the existing
Alerts/Hosts read scopes):
    Vulnerabilities: Read    (spotlight-vulnerabilities:read)

CSV columns (VulnResultRow):
    timestamp_utc, status, detail, hostname, platform, cve_id, severity, cvss,
    product, device_id, exposure_score

Output:
    falcon-spotlight-export-results-{YYYY-MM-DD-HH-MM}.csv  (or --output-csv PATH)

Usage:
    python falcon-spotlight-export.py
    python falcon-spotlight-export.py --severity high-crit --since-days 7
    python falcon-spotlight-export.py --filter "status:!'closed'+cve.exprt_rating:'HIGH'"
    python falcon-spotlight-export.py --dry-run
"""
from __future__ import annotations

import argparse
import logging
import shutil
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator


from shared.addons.cli import ExitMap, OutputSpec, execute
from shared.cli import run_script
from shared.config import getenv_required
from shared.io import write_results_csv
from shared.normalize import norm_host
from shared.platform.falcon import FalconClient, SpotlightVulnerabilities
from shared.result import VulnResultRow

LOG = logging.getLogger(__name__)

_STEM = "falcon-spotlight-export"
_PLATFORM = "crowdstrike"

# query_vulnerabilities/get_vulnerabilities both cap a page/hydrate batch at 400.
_MAX_PAGE = 400
_FACETS = ["host_info", "cve", "remediation"]


# ---------------------------------------------------------------------------
# FQL construction (pure — directly unit-tested)
# ---------------------------------------------------------------------------

def build_fql(severity: str, since_days: int | None, raw_filter: str | None) -> str:
    """Build the Spotlight FQL filter.

    A filter is REQUIRED by query_vulnerabilities and FQL wildcards (`*`) are
    unsupported, so we always emit a concrete base predicate. `--filter` is a raw
    override that replaces the built filter entirely.
    """
    if raw_filter:
        return raw_filter
    parts = ["status:!'closed'"]
    if severity == "high-crit":
        parts.append("cve.severity:['HIGH','CRITICAL']")
    if since_days:
        since = (
            datetime.now(timezone.utc) - timedelta(days=since_days)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        parts.append(f"created_timestamp:>'{since}'")
    return "+".join(parts)  # FQL AND


def _batched(seq: list[str], n: int) -> Iterator[list[str]]:
    """Yield successive n-sized chunks (itertools.batched is 3.12+; repo floor is 3.13)."""
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


# ---------------------------------------------------------------------------
# Entity -> row mapping (pure — directly unit-tested)
# ---------------------------------------------------------------------------

def _map_entity(entity: dict[str, Any]) -> VulnResultRow:
    """Map one hydrated Spotlight vulnerability entity (with facets) to a VulnResultRow.

    ASSUMPTION A2 (spec, unverified against a live response): the facet subfield names
    below — host_info.hostname, cve.id, cve.severity, cve.base_score,
    apps[].product_name_version — are best-effort. Every access is a defensive .get()
    chain so a missing/renamed field yields "" rather than a KeyError; confirm the names
    against a real get_vulnerabilities response at the first credentialed run.
    """
    host_info = entity.get("host_info") or {}
    cve = entity.get("cve") or {}
    apps = entity.get("apps") or []

    product = ""
    if isinstance(apps, list) and apps:
        first = apps[0] or {}
        if isinstance(first, dict):
            product = str(first.get("product_name_version", "") or "")

    return VulnResultRow.ok(
        platform=_PLATFORM,
        hostname=norm_host(str(host_info.get("hostname", "") or "")),
        cve_id=str(cve.get("id", "") or ""),
        severity=str(cve.get("severity", "") or "").lower(),
        cvss=str(cve.get("base_score", "") or ""),
        product=product,
        device_id=str(entity.get("aid", "") or ""),
        exposure_score="",  # Spotlight exposes no org exposure score (Defender-only)
    )


# ---------------------------------------------------------------------------
# Collection (async — uses FalconClient)
# ---------------------------------------------------------------------------

async def collect_rows(
    client: FalconClient,
    fql: str,
    limit: int,
    dry_run: bool,
) -> list[VulnResultRow]:
    """Run the two-step query -> hydrate pagination loop and map entities to rows.

    Async to use FalconClient's async interface. On a query/hydrate API error,
    records a single error row and stops the affected leg rather than raising,
    so the caller can still write a result CSV and exit non-zero.
    """
    if dry_run:
        return [VulnResultRow.dry_run(detail=fql, platform=_PLATFORM)]

    page_size = max(1, min(limit, _MAX_PAGE))
    rows: list[VulnResultRow] = []
    total: int | None = None
    collected = 0
    page_num = 0

    try:
        _t0 = time.monotonic()
        async for body in client.pages(
            "SpotlightVulnerabilities", "query_vulnerabilities",
            next_cursor=lambda body: (((body.get("meta") or {}).get("pagination")) or {}).get("after"),
            advance=lambda kw, cursor: {**kw, "after": cursor},
            filter=fql, limit=page_size, after=None,
        ):
            page_num += 1
            LOG.info("query_vulnerabilities page %d took %.1fs", page_num, time.monotonic() - _t0)

            pagination = (body.get("meta") or {}).get("pagination") or {}
            total = int(pagination.get("total", 0) or 0)
            ids = body.get("resources") or []
            LOG.info("page %d: total=%d ids=%d collected_so_far=%d", page_num, total, len(ids), collected)
            if not ids:
                break
            collected += len(ids)

            for chunk in _batched(ids, _MAX_PAGE):
                _t1 = time.monotonic()
                try:
                    ent_body = await client.call_raw(
                        SpotlightVulnerabilities, "get_vulnerabilities",
                        ids=chunk, facet=_FACETS,
                    )
                except RuntimeError as e:
                    rows.append(VulnResultRow.error(detail=str(e), platform=_PLATFORM))
                    continue

                LOG.info("get_vulnerabilities page %d chunk(%d) took %.1fs",
                          page_num, len(chunk), time.monotonic() - _t1)
                for entity in (ent_body.get("resources") or []):
                    rows.append(_map_entity(entity))

            if collected >= total:
                break
            _t0 = time.monotonic()
    except RuntimeError as e:
        rows.append(VulnResultRow.error(detail=str(e), platform=_PLATFORM))
        return rows

    return rows


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def _write_rows(rows: Iterable[VulnResultRow], output_csv: str | None) -> Path:
    """Write rows via the shared timestamped writer; rename to --output-csv if given.

    Reuses write_results_csv for the canonical serialization (typed rows, canonical
    column order) and atomically moves the result onto the explicit path when one is
    requested, rather than duplicating the serialization logic.
    """
    written = write_results_csv(rows, _STEM)
    if output_csv:
        final = Path(output_csv)
        final.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(written), str(final))
        return final
    return written


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Export CrowdStrike Spotlight vulnerabilities to CSV (read-only).",
    )
    p.add_argument("--severity", choices=["all", "high-crit"], default="all",
                   help="all (default) or high-crit (HIGH/CRITICAL only)")
    p.add_argument("--since-days", type=int, metavar="N",
                   help="Only findings created in the last N days")
    p.add_argument("--filter", metavar="FQL",
                   help="Raw FQL override — replaces the built filter entirely")
    p.add_argument("--limit", type=int, default=_MAX_PAGE,
                   help=f"Page size (default {_MAX_PAGE}, max {_MAX_PAGE})")
    p.add_argument("--output-csv", metavar="PATH", help="Override output CSV path")
    p.add_argument("--dry-run", action="store_true",
                   help="Build FQL + auth, print the planned query, make NO API call")
    return p.parse_args(argv)


async def run(
    ctx: Any,
    *,
    severity: str = "all",
    since_days: int | None = 30,
    raw_filter: str | None = None,
    limit: int = _MAX_PAGE,
    dry_run: bool = False,
) -> list[dict[str, Any]]:
    """Export Spotlight vulnerability rows (shared by the CLI and the FORGE addon)."""
    fql = build_fql(severity, since_days, raw_filter)

    if dry_run:
        LOG.info("[dry-run] planned FQL: %s", fql)
        rows = await collect_rows(None, fql, limit, dry_run=True)
    else:
        client = ctx.client("falcon")
        LOG.info("Querying Spotlight with FQL: %s", fql)
        rows = await collect_rows(client, fql, limit, False)
    return [r.to_dict() for r in rows]


async def _run_cli(ctx: Any, **params: Any) -> list[dict[str, Any]]:
    """CLI wrapper over the ctx-built Falcon client (the one the addon uses, so HUNT_NO_VERIFY_SSL and
    the proxy apply). It replays the old FalconClient.create order: credential pair (execute replays
    the SystemExit text), then FALCON_CLOUD (the prebuilt ctx.falcon defaults to us-1)."""
    if not params.get("dry_run"):
        ctx.client("falcon")
        getenv_required("FALCON_CLOUD")
    return await run(ctx, **params)


async def main(cfg: Any) -> int:  # cfg unused: credentials read from env
    args = _parse_args()
    return await execute(
        _run_cli,
        tier="ro",
        params={
            "severity": args.severity,
            "since_days": args.since_days,
            "raw_filter": args.filter,
            "limit": args.limit,
            "dry_run": args.dry_run,
        },
        platforms=("falcon",),
        cfg=cfg,
        env={} if args.dry_run else None,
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
