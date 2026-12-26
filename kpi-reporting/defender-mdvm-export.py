#!/usr/bin/env python3
# NOTE: live-run status: see "What has and has not been run live" in README.md.
"""defender-mdvm-export — Export Defender Vulnerability Management findings to CSV (read-only).

Pulls Defender Vulnerability Management (MDVM) findings (one row per host x CVE), enriched
with hostname, CVSS, and the org exposure score via three OData joins, and writes a
timestamped CSV via the shared typed-row helpers.

CRITICAL — token audience: the MDVM/MDE Vulnerability + Score APIs are hosted at
api.security.microsoft.com but require a token issued for the LEGACY WindowsDefenderATP
resource (api.securitycenter.microsoft.com). A mismatched audience returns 403 even with
correct permissions. The scope therefore defaults to securitycenter (overridable via
DEFENDER_VULN_SCOPE) while the endpoint host reuses cfg.defender.base_url.

Environment variables:
    DEFENDER_TENANT_ID        Required (falls back to AZURE_TENANT_ID)
    DEFENDER_RO_CLIENT_ID     Required. RO confidential-client app
    DEFENDER_RO_CLIENT_SECRET Required.
    DEFENDER_VULN_SCOPE       Optional. Token audience override
                              (default https://api.securitycenter.microsoft.com/.default)

Permissions needed on the DEFENDER_RO app (application-type, admin consent), granted under
the WindowsDefenderATP API:
    Vulnerability.Read.All    (machinesVulnerabilities + vulnerabilities)
    Machine.Read.All          (machines host-name join)
    Score.Read.All            (exposureScore — a DISTINCT permission)

CSV columns (VulnResultRow):
    timestamp_utc, status, detail, hostname, platform, cve_id, severity, cvss,
    product, device_id, exposure_score

Output:
    defender-mdvm-export-results-{YYYY-MM-DD-HH-MM}.csv  (or --output-csv PATH)

Usage:
    python defender-mdvm-export.py
    python defender-mdvm-export.py --severity high-crit
    python defender-mdvm-export.py --no-host-join          # raw export, breaks correlation
    python defender-mdvm-export.py --dry-run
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
from shared.platform.defender import DefenderClient
from shared.io import write_results_csv
from shared.normalize import norm_host
from shared.result import VulnResultRow

LOG = logging.getLogger(__name__)

_STEM = "defender-mdvm-export"
_PLATFORM = "defender"
_DEFAULT_VULN_SCOPE = "https://api.securitycenter.microsoft.com/.default"

_MAX_ODATA_PAGES = 2000


# ---------------------------------------------------------------------------
# Scope resolution (the load-bearing token-audience fact)
# ---------------------------------------------------------------------------

def resolve_vuln_scope(cfg: Any) -> str:
    """Resolve the MDVM token audience: env override wins over the config default.

    NEVER returns cfg.defender.scope — that audience (security.microsoft.com) is correct for
    AdvancedHunting but is rejected (403) by the Vulnerability/Score APIs.

    NOTE: DefenderConfig does not yet define vuln_scope; getattr provides a graceful fallback
    to _DEFAULT_VULN_SCOPE. Once shared/config.py adds defender.vuln_scope, the getattr is
    already wired to pick it up. Flag: DefenderConfig should add vuln_scope alongside scope.
    """
    return (
        os.getenv("DEFENDER_VULN_SCOPE")
        or getattr(getattr(cfg, "defender", None), "vuln_scope", "")
        or _DEFAULT_VULN_SCOPE
    )




# ---------------------------------------------------------------------------
# Row building (pure — directly unit-tested)
# ---------------------------------------------------------------------------

def _build_rows(
    spine: list[dict[str, Any]],
    host_by_id: dict[str, str],
    cvss_by_cve: dict[str, str],
    score: str,
    no_host_join: bool,
) -> list[VulnResultRow]:
    """Map machinesVulnerabilities spine rows + the three joins to VulnResultRows."""
    rows: list[VulnResultRow] = []
    for r in spine:
        machine_id = str(r.get("machineId", "") or "")
        if no_host_join:
            hostname = machine_id
        else:
            hostname = host_by_id.get(machine_id, machine_id)
        cve_id = str(r.get("cveId", "") or "")
        product = " ".join(
            f'{r.get("productVendor", "") or ""} '
            f'{r.get("productName", "") or ""} '
            f'{r.get("productVersion", "") or ""}'.split()
        )
        rows.append(VulnResultRow.ok(
            platform=_PLATFORM,
            hostname=hostname,
            cve_id=cve_id,
            severity=str(r.get("severity", "") or "").lower(),
            cvss=cvss_by_cve.get(cve_id, ""),
            product=product,
            device_id=machine_id,
            exposure_score=score,
        ))
    return rows


# ---------------------------------------------------------------------------
# Collection (async orchestration of the four endpoints)
# ---------------------------------------------------------------------------

async def collect(
    defender_client: DefenderClient,
    severity: str,
    no_host_join: bool,
) -> list[VulnResultRow]:
    """Run the four MDVM legs (host/cvss/score joins + spine) and build rows.

    On any HTTP error records a single error row rather than raising, so main can still
    write a result CSV and exit non-zero.
    """
    flt = "severity in ('High','Critical')" if severity == "high-crit" else None
    try:
        host_by_id: dict[str, str] = {}
        if not no_host_join:
            machines = await defender_client.paginate(
                "/machines", select="id,computerDnsName", max_pages=_MAX_ODATA_PAGES,
            )
            host_by_id = {
                str(m.get("id", "") or ""): norm_host(str(m.get("computerDnsName", "") or ""))
                for m in machines
            }
        cves = await defender_client.paginate(
            "/vulnerabilities", select="id,cvssV3,severity", max_pages=_MAX_ODATA_PAGES,
        )
        cvss_by_cve = {
            str(c.get("id", "") or ""): str(c.get("cvssV3", "") or "") for c in cves
        }
        score_resp = await defender_client.get("/exposureScore")
        score_resp.raise_for_status()
        score = str(score_resp.json().get("score", "") or "")
        spine = await defender_client.paginate(
            "/vulnerabilities/machinesVulnerabilities", odata_filter=flt, max_pages=_MAX_ODATA_PAGES,
        )
    except Exception as exc:
        return [VulnResultRow.error(detail=f"MDVM query failed: {exc}", platform=_PLATFORM)]

    return _build_rows(spine, host_by_id, cvss_by_cve, score, no_host_join)


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def _write_rows(rows: Iterable[VulnResultRow], output_csv: str | None) -> Path:
    """Write via the shared timestamped writer; atomically move to --output-csv if given."""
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
        description="Export Defender Vulnerability Management findings to CSV (read-only).",
    )
    p.add_argument("--severity", choices=["all", "high-crit"], default="all",
                   help="all (default) or high-crit (High/Critical only)")
    p.add_argument("--no-host-join", action="store_true",
                   help="Skip the machines host-name join (hostname=machineId; breaks correlation)")
    p.add_argument("--output-csv", metavar="PATH", help="Override output CSV path")
    p.add_argument("--dry-run", action="store_true",
                   help="Resolve scope + build URLs, make NO API call")
    return p.parse_args(argv)


async def run(
    ctx: Any,
    *,
    severity: str = "all",
    no_host_join: bool = False,
    dry_run: bool = False,
) -> list[dict[str, Any]]:
    """Export Defender MDVM rows (shared by the CLI and the FORGE addon)."""
    scope = resolve_vuln_scope(ctx.cfg)

    if dry_run:
        LOG.info("[dry-run] token audience: %s  base: %s", scope, ctx.cfg.defender.base_url)
        rows: list[VulnResultRow] = [
            VulnResultRow.dry_run(detail=f"scope={scope}", platform=_PLATFORM)
        ]
    else:
        LOG.info("Querying MDVM (audience=%s)", scope)
        # The MDVM endpoints need the securitycenter audience, not the prebuilt client's
        # security.microsoft.com scope: same MSAL app, MDVM scope (+ DEFENDER_BASE_URL, as
        # DefenderClient.from_env honoured it).
        base_client = ctx.client("defender")
        client = DefenderClient.from_app(
            ctx.cfg, base_client.app, scope=scope, base=os.environ.get("DEFENDER_BASE_URL"),
        )
        try:
            rows = await collect(client, severity, no_host_join)
        finally:
            await client.aclose()
    return [r.to_dict() for r in rows]


async def main(cfg: Any) -> int:
    args = _parse_args()
    return await execute(
        run,
        tier="ro",
        params={
            "severity": args.severity,
            "no_host_join": args.no_host_join,
            "dry_run": args.dry_run,
        },
        platforms=("defender",),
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
