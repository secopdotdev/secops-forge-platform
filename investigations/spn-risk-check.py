#!/usr/bin/env python3
"""spn-risk-check — Service-principal / workload-identity risk detection for ITDR (HUNT-06).

Fetches Microsoft Graph service-principal, app-role-assignment, client-secret, and
workload-identity federated-credential data for the given app(s), scores each against
shared.spn_risk's three risk patterns (overly-broad app role, secret with no/far-future
expiry, federated credential with an untrusted issuer or overly-broad subject), and writes
one CSV row per finding.

SPN part of HUNT-06 only — ADCS ESC1-ESC8 certificate-escalation detection is explicitly
out of scope (see REQUIREMENTS.md's Out-of-Scope table); nothing in this script touches
certificate templates/AD CS.

Read-only (Graph reads only — no writes, no --execute flag needed).

Environment variables:
    DEFENDER_RO_CLIENT_ID       Optional. Read-only app; falls back to DEFENDER_RW_CLIENT_ID.
    DEFENDER_RO_CLIENT_SECRET   Optional. Falls back to DEFENDER_RW_CLIENT_SECRET.
    DEFENDER_TENANT_ID          Required. AAD tenant ID (falls back to AZURE_TENANT_ID)

Permissions needed on the DEFENDER_RO app registration (NEW — not required by the other
scripts sharing this app; grant in addition to their existing permissions):
    Application.Read.All    Read app registrations, service principals, credentials
                             (application permission, admin consent required)

CSV input columns (--input-csv):
    app_id    Application (client) ID

Usage:
    python spn-risk-check.py --app-ids 11111111-1111-1111-1111-111111111111
    python spn-risk-check.py --input-csv apps.csv --output-csv spn-risk.csv
    python spn-risk-check.py --app-ids <id> --trusted-issuer-prefix https://login.microsoftonline.com/<tenant>/
"""
from __future__ import annotations

import argparse
import asyncio
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from shared.addons.cli import execute
from shared.config import load as load_config, getenv_required, ensure_secrets_loaded
from shared.io import load_csv_column, write_results_csv
from shared.platform.graph import GraphClient
from shared.spn_risk import DEFAULT_TRUSTED_ISSUER_PREFIXES, score_service_principal

LOG = logging.getLogger(__name__)

_STEM = "spn-risk-check"


# ---------------------------------------------------------------------------
# Graph fetches (read-only)
# ---------------------------------------------------------------------------

async def get_service_principal(graph_client: GraphClient, app_id: str) -> dict[str, Any] | None:
    """Return the servicePrincipal object for an application (client) ID, or None."""
    resp = await graph_client.get(
        "/servicePrincipals",
        params={"$filter": f"appId eq '{app_id}'"},
    )
    resp.raise_for_status()
    value = resp.json().get("value", [])
    return value[0] if value else None


async def get_application(graph_client: GraphClient, app_id: str) -> dict[str, Any] | None:
    """Return the application object (carries passwordCredentials) for an app (client) ID."""
    resp = await graph_client.get(
        "/applications",
        params={"$filter": f"appId eq '{app_id}'"},
    )
    resp.raise_for_status()
    value = resp.json().get("value", [])
    return value[0] if value else None


async def get_app_role_assignments(graph_client: GraphClient, sp_object_id: str) -> list[dict[str, Any]]:
    resp = await graph_client.get(f"/servicePrincipals/{sp_object_id}/appRoleAssignments")
    resp.raise_for_status()
    return resp.json().get("value", [])


async def get_federated_credentials(graph_client: GraphClient, application_object_id: str) -> list[dict[str, Any]]:
    resp = await graph_client.get(
        f"/applications/{application_object_id}/federatedIdentityCredentials"
    )
    resp.raise_for_status()
    return resp.json().get("value", [])


async def resolve_role_value(
    graph_client: GraphClient, resource_id: str, app_role_id: str,
    cache: dict[str, dict[str, str]],
) -> str:
    """Resolve an appRoleAssignment's (resourceId, appRoleId) pair to the human-readable
    role string (e.g. 'Directory.ReadWrite.All') by reading the RESOURCE SP's own
    declared appRoles list. Cached per resource_id within one script run."""
    if resource_id not in cache:
        resp = await graph_client.get(
            f"/servicePrincipals/{resource_id}",
            params={"$select": "appRoles"},
        )
        resp.raise_for_status()
        roles = resp.json().get("appRoles", [])
        cache[resource_id] = {r.get("id", ""): r.get("value", "") for r in roles}
    return cache[resource_id].get(app_role_id, "")


async def collect_risk_inputs(
    graph_client: GraphClient, app_id: str,
    role_cache: dict[str, dict[str, str]],
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]] | None:
    """Fetch everything needed to score one app: (sp, resolved_assignments, password_creds,
    federated_creds). Returns None if the app_id does not resolve to a service principal."""
    sp = await get_service_principal(graph_client, app_id)
    if sp is None:
        return None

    raw_assignments = await get_app_role_assignments(graph_client, sp["id"])
    resolved_assignments = []
    for a in raw_assignments:
        role_value = await resolve_role_value(
            graph_client, a.get("resourceId", ""), a.get("appRoleId", ""), role_cache,
        )
        resolved_assignments.append({**a, "role_value": role_value})

    application = await get_application(graph_client, app_id)
    password_credentials = (application or {}).get("passwordCredentials", [])
    federated_credentials: list[dict[str, Any]] = []
    if application and application.get("id"):
        federated_credentials = await get_federated_credentials(graph_client, application["id"])

    return sp, resolved_assignments, password_credentials, federated_credentials


# ---------------------------------------------------------------------------
# run(ctx, **params) — shared addon/CLI entry point
# ---------------------------------------------------------------------------

async def run(
    ctx,
    *,
    app_ids: str = "",
    input_csv: str = "",
    trusted_issuer_prefixes: tuple[str, ...] = (),
) -> list[dict]:
    """Score service principals / workload identities for ITDR risk patterns.

    ``ctx.graph`` is the sole platform dependency (``platforms=("graph",)``); a missing
    Graph credential raises MissingCredentialsError via ``ctx.client("graph")`` — this
    script has no prior offline/no-creds special-case to preserve (unlike
    risky-user-check.py), so there is no behavior to carry over here.
    """
    graph_client = ctx.client("graph")

    trusted_issuers = DEFAULT_TRUSTED_ISSUER_PREFIXES | frozenset(trusted_issuer_prefixes)

    if app_ids:
        ids = [a.strip() for a in app_ids.split(",") if a.strip()]
    elif input_csv:
        ids = load_csv_column(input_csv, "app_id")
    else:
        ids = []

    rows: list[dict] = []
    timestamp = datetime.now(timezone.utc).isoformat()
    role_cache: dict[str, dict[str, str]] = {}

    for app_id in ids:
        try:
            collected = await collect_risk_inputs(graph_client, app_id, role_cache)
        except Exception as exc:
            LOG.warning("Graph fetch failed for app_id=%s: %s", app_id, exc)
            rows.append({
                "app_id": app_id, "display_name": "", "risk_level": "error",
                "pattern": "", "severity": "", "detail": f"fetch failed: {exc}",
                "why": "", "timestamp_utc": timestamp,
            })
            continue

        if collected is None:
            rows.append({
                "app_id": app_id, "display_name": "", "risk_level": "not-found",
                "pattern": "", "severity": "", "detail": "no service principal found for this app_id",
                "why": "", "timestamp_utc": timestamp,
            })
            continue

        sp, assignments, password_creds, federated_creds = collected
        result = score_service_principal(
            sp,
            app_role_assignments=assignments,
            password_credentials=password_creds,
            federated_credentials=federated_creds,
            trusted_issuer_prefixes=trusted_issuers,
        )

        if not result.findings:
            rows.append({
                "app_id": result.app_id, "display_name": result.display_name,
                "risk_level": "none", "pattern": "", "severity": "", "detail": "",
                "why": "", "timestamp_utc": timestamp,
            })
        for finding in result.findings:
            rows.append({
                "app_id": result.app_id, "display_name": result.display_name,
                "risk_level": result.risk_level, "pattern": finding.pattern,
                "severity": finding.severity, "detail": finding.detail,
                "why": finding.why, "timestamp_utc": timestamp,
            })

    return rows


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Score service principals / workload identities for ITDR risk patterns.",
    )
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--app-ids", help="Comma-separated application (client) IDs")
    src.add_argument("--input-csv", metavar="PATH", help="CSV with app_id column")
    p.add_argument("--trusted-issuer-prefix", action="append", dest="trusted_issuer_prefixes",
                   metavar="URL_PREFIX",
                   help="Additional trusted federated-credential issuer URL prefix "
                        "(repeatable). Extends the built-in default set.")
    p.add_argument("--output-csv", metavar="PATH")
    return p.parse_args()


async def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)-7s  %(message)s")
    args = _parse_args()
    await ensure_secrets_loaded()
    cfg = load_config()

    if args.app_ids:
        app_ids = [a.strip() for a in args.app_ids.split(",") if a.strip()]
    else:
        app_ids = load_csv_column(args.input_csv, "app_id")

    def _finish(rows: list[dict]) -> int:
        out_path = write_results_csv(rows, _STEM, output_path=Path(args.output_csv) if args.output_csv else None)
        print(f"Results written to {out_path}")

        high = sum(1 for r in rows if r.get("severity") == "high")
        medium = sum(1 for r in rows if r.get("severity") == "medium")
        print(f"Checked {len(app_ids)} app(s)  |  High findings: {high}  |  Medium findings: {medium}")
        return 0

    return await execute(
        run,
        tier="ro",
        params={
            "app_ids": ",".join(app_ids),
            "input_csv": "",
            "trusted_issuer_prefixes": tuple(args.trusted_issuer_prefixes or []),
        },
        platforms=("graph",),
        cfg=cfg,
        finish=_finish,
    )


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped.")
        raise SystemExit(0)
