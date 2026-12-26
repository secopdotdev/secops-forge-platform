#!/usr/bin/env python3
# NOTE: live verification pending credentials — unit-tested against mocks only.
"""falcon-identity-detections — Export CrowdStrike Identity Protection risk (GraphQL) to CSV.

Queries Falcon Identity Protection (GraphQL) for risky USER entities and their risk factors,
mapping each entity to one IdentityResultRow, and writes a timestamped CSV.

Auth: FalconPy owns its own OAuth2 lifecycle — NOT routed through shared/auth.

Environment variables:
    FALCON_RO_CLIENT_ID       Required. OAuth2 client ID (read-only app)
    FALCON_RO_CLIENT_SECRET   Required. OAuth2 client secret
    FALCON_CLOUD              Required. us-1 | us-2 | eu-1 | us-gov-1 (default us-1)

Permission/scope: the Falcon API client needs ONLY `identity-protection-graphql:write`.
This is the SOLE scope that authorizes the IDP GraphQL endpoint; `identity-protection-
entities:read` is for the unrelated REST sensor methods. The `:write` name is a CrowdStrike
naming artifact — the queries here are READ-ONLY GraphQL reads issuing no mutating
operations, so granting it to the FALCON_RO client is correct and not a privilege elevation.

CSV columns (IdentityResultRow):
    timestamp_utc, status, detail, upn, source_platform, risk_level, risk_score,
    detection_type, last_seen, entity_id

Output:
    falcon-identity-detections-results-{YYYY-MM-DD-HH-MM}.csv  (or --output-csv PATH)

Usage:
    python falcon-identity-detections.py
    python falcon-identity-detections.py --min-severity high --max-entities 200
    python falcon-identity-detections.py --dry-run
"""
from __future__ import annotations

import argparse
import logging
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


from shared.cli import run_script
from shared.io import write_results_csv
from shared.platform.falcon import FalconClient
from shared.result import IdentityResultRow

LOG = logging.getLogger(__name__)

_STEM = "falcon-identity-detections"
_PLATFORM = "crowdstrike-idp"
_PAGE = 100
_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

# GraphQL document for risky USER entities. The envelope (entities/nodes/pageInfo) is
# CONFIRMED against FalconPy IDP docs; the risk-bearing fields are ASSUMPTION (the FalconPy
# docs only demonstrate display-name retrieval) — see spec Grounding §CrowdStrike. A wrong
# field name returns a GraphQL errors[] array, which collect treats as a FATAL schema-mismatch.
_QUERY = """
query RiskyIdentities($after: Cursor, $first: Int) {
  entities(types: [USER], archived: false, first: $first, after: $after) {
    nodes {
      entityId                                          # ASSUMPTION: id field name
      primaryDisplayName
      secondaryDisplayName
      riskScore                                         # ASSUMPTION
      riskScoreSeverity                                 # ASSUMPTION
      riskFactors { type score severity }              # ASSUMPTION
      emailAddresses                                    # ASSUMPTION
      accounts {
        ... on ActiveDirectoryAccountDescriptor {
          domain                                        # CONFIRMED
          samAccountName                                # ASSUMPTION
        }
      }
    }
    pageInfo { hasNextPage endCursor }                  # CONFIRMED
  }
}
""".strip()


# ---------------------------------------------------------------------------
# Severity / mapping (pure — directly unit-tested)
# ---------------------------------------------------------------------------

def _bucketize(risk_score: float | None) -> str:
    """Fallback risk_level from a numeric score when riskScoreSeverity is absent."""
    if risk_score is None:
        return ""
    if risk_score >= 70:
        return "high"
    if risk_score >= 40:
        return "medium"
    return "low"


def _derive_upn(entity: dict[str, Any]) -> str:
    """UPN = first emailAddresses entry, else samAccountName@domain, lowercased.

    Note: UPN normalization is .lower() (a principal/email) — NOT norm_host (which strips the
    domain; wrong for UPNs).
    """
    emails = entity.get("emailAddresses") or []
    if isinstance(emails, list) and emails:
        return str(emails[0] or "").strip().lower()
    accounts = entity.get("accounts") or []
    if isinstance(accounts, list) and accounts:
        first = accounts[0] or {}
        if isinstance(first, dict):
            sam = str(first.get("samAccountName", "") or "")
            domain = str(first.get("domain", "") or "")
            if sam and domain:
                return f"{sam}@{domain}".strip().lower()
            if sam:
                return sam.strip().lower()
    return ""


def _map_entity(entity: dict[str, Any]) -> IdentityResultRow:
    """Map one IDP entity node to an IdentityResultRow.

    ASSUMPTION (spec): riskScore/riskScoreSeverity/riskFactors/emailAddresses/samAccountName
    are unconfirmed schema fields — every access is a defensive .get() chain so a missing
    value yields ""/None (a wrong field NAME instead surfaces as a fatal GraphQL errors[]).
    """
    raw_score = entity.get("riskScore")
    try:
        risk_score: float | None = float(raw_score) if raw_score is not None else None
    except (TypeError, ValueError):
        risk_score = None

    severity = str(entity.get("riskScoreSeverity", "") or "").lower()
    risk_level = severity if severity in _SEVERITY_RANK else _bucketize(risk_score)

    factors = entity.get("riskFactors") or []
    types = [
        str(f.get("type", "") or "")
        for f in factors
        if isinstance(f, dict) and f.get("type")
    ]
    detection_type = ";".join(types) if types else "identity-risk"

    return IdentityResultRow.ok(
        upn=_derive_upn(entity),
        source_platform=_PLATFORM,
        risk_level=risk_level,
        risk_score=risk_score,
        detection_type=detection_type,
        last_seen=datetime.now(timezone.utc).isoformat(),
        entity_id=str(entity.get("entityId", "") or ""),
    )


# ---------------------------------------------------------------------------
# Collection
# ---------------------------------------------------------------------------

async def collect(falcon: FalconClient, min_severity: str, max_entities: int) -> list[IdentityResultRow]:
    """Paginate the GraphQL entities connection and map nodes to rows.

    A non-empty body["errors"] is the SCHEMA-MISMATCH signal — record one error row, stop, and
    let the caller exit non-zero. This converts the unverified-schema risk into a loud,
    first-run-visible failure instead of silent empty output. A non-200 status is also an error.
    """
    from falconpy import IdentityProtection

    rows: list[IdentityResultRow] = []
    after: str | None = None
    collected = 0
    threshold = _SEVERITY_RANK.get(min_severity, 2)

    while collected < max_entities:
        first = min(_PAGE, max_entities - collected)
        try:
            body = await falcon.call_raw(
                IdentityProtection, "graphql",
                query=_QUERY, variables={"after": after, "first": first}
            )
        except RuntimeError as e:
            # FalconClient already handled non-2xx status codes and extracted errors
            rows.append(IdentityResultRow.error(
                detail=f"IDP GraphQL error: {e}",
                source_platform=_PLATFORM,
            ))
            return rows

        errors = body.get("errors")
        if errors:
            detail = "; ".join(
                str(e.get("message", e)) if isinstance(e, dict) else str(e) for e in errors
            )
            rows.append(IdentityResultRow.error(
                detail=f"schema field mismatch — confirm IDP GraphQL schema: {detail}",
                source_platform=_PLATFORM,
            ))
            return rows

        entities = ((body.get("data") or {}).get("entities") or {})
        nodes = entities.get("nodes") or []
        for node in nodes:
            row = _map_entity(node)
            if _SEVERITY_RANK.get(row.risk_level, 0) >= threshold:
                rows.append(row)
        collected += len(nodes)

        page_info = entities.get("pageInfo") or {}
        if not page_info.get("hasNextPage") or not nodes:
            break
        after = page_info.get("endCursor")
        if not after:
            break

    return rows


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def _write_rows(rows: Iterable[IdentityResultRow], output_csv: str | None) -> Path:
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
        description="Export CrowdStrike Identity Protection risk (GraphQL) to CSV (read-only).",
    )
    p.add_argument("--min-severity", choices=["low", "medium", "high"], default="medium",
                   help="Client-side filter on normalized risk_level (default medium)")
    # NOTE: --include-detections (per-entity detections/timeline connection) is DEFERRED.
    # The detections root field is a deep unconfirmed schema ASSUMPTION (spec Grounding); a
    # safe best-effort implementation needs a SEPARATE GraphQL query with isolated, non-fatal
    # error handling (so a wrong field name returns empty instead of tripping the main query's
    # fatal schema-mismatch guard). Deferred to a credentialed follow-up that can introspect
    # the live IDP schema. The MVP exports the reliable entities + riskScore/riskFactors surface.
    p.add_argument("--max-entities", type=int, default=500, help="Pagination cap (default 500)")
    p.add_argument("--output-csv", metavar="PATH", help="Override output CSV path")
    p.add_argument("--dry-run", action="store_true",
                   help="Build query + auth, make NO API call")
    return p.parse_args(argv)


async def main(cfg: Any) -> int:
    args = _parse_args()

    if args.dry_run:
        LOG.info("[dry-run] IDP GraphQL query prepared; min-severity=%s", args.min_severity)
        rows: list[IdentityResultRow] = [
            IdentityResultRow.dry_run(
                source_platform=_PLATFORM,
                detail=f"min-severity={args.min_severity} max-entities={args.max_entities}",
            )
        ]
    else:
        falcon = FalconClient.create("ro")
        LOG.info("Querying Falcon Identity Protection (min-severity=%s)", args.min_severity)
        rows = await collect(falcon, args.min_severity, args.max_entities)

    out_path = _write_rows(rows, args.output_csv)
    ok = sum(1 for r in rows if r.status == "ok")
    errors = sum(1 for r in rows if r.status == "error")
    print(f"Wrote {len(rows)} row(s) ({ok} ok, {errors} error) -> {out_path}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(run_script(main))
