#!/usr/bin/env python3
"""disable-entra-user — Disable or re-enable Microsoft Entra user accounts.

Environment variables:
    GRAPH_RW_CLIENT_ID       Required. App registration with user-management write scope
    GRAPH_RW_CLIENT_SECRET   Required. Client secret
    DEFENDER_TENANT_ID       Required. AAD tenant ID (falls back to AZURE_TENANT_ID)

Permissions needed on GRAPH_RW app registration (admin consent required):
    User.EnableDisableAccount.All    Disable / re-enable user accounts

CSV input columns (--input-csv):
    upn        User principal name (e.g. user@domain.com)
    user_id    Azure AD object ID (GUID) — used when upn column is absent

Usage:
    python disable-entra-user.py --upn compromised@corp.com --action disable
    python disable-entra-user.py --input-csv users.csv --action enable
    python disable-entra-user.py --upn user@corp.com --action disable --dry-run
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from shared.errors import HTTPStatusError, RequestError

from shared.addons.context import AddonContext, MissingCredentialsError
from shared.config import load as load_config, getenv_required, ensure_secrets_loaded
from shared.secrets import unlock_rw
from shared.auth import acquire_token_async, AuthError
from shared.http import make_client, bearer_headers, retry_send
from shared.io import load_csv_column, write_results_csv
from shared.platform.graph import GraphClient
from shared.progress import report
from shared.resolve import (
    ResolvedIdentity,
    ResolveError,
    ResolveResult,
    build_user_providers,
    require_unique,
    resolve_user,
)

LOG = logging.getLogger(__name__)

GRAPH_BASE  = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
_STEM       = "disable-entra-user"

# An Azure AD object id (GUID) supplied directly via --user-id / CSV user_id is already
# a native, unambiguous target -- shared.resolve's Graph provider matches on
# userPrincipalName/mail, not on the object id itself, so a bare GUID is treated as
# already-resolved rather than round-tripped through a lookup it cannot satisfy.
_GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


# ---------------------------------------------------------------------------
# Graph operations
# ---------------------------------------------------------------------------

async def _set_account_enabled(
    client: GraphClient,
    token: str,
    user_id: str,
    upn: str,
    enabled: bool,
    dry_run: bool,
) -> dict:
    timestamp = datetime.now(timezone.utc).isoformat()
    action = "enable" if enabled else "disable"
    if dry_run:
        print(f"  [dry-run] Would {action} user: {upn} ({user_id})")
        return {
            "input_value": upn, "user_id": user_id, "upn": upn,
            "action": action, "status": "dry-run", "detail": "", "timestamp_utc": timestamp,
        }
    try:
        # Use retry_send for explicit header control
        http_client = client._client if isinstance(client, GraphClient) else client
        resp = await retry_send(
            http_client, "patch",
            f"{GRAPH_BASE}/users/{user_id}",
            headers=bearer_headers(token),
            json={"accountEnabled": enabled},
        )
        if resp.status_code == 204:
            return {
                "input_value": upn, "user_id": user_id, "upn": upn,
                "action": action, "status": "ok", "detail": "", "timestamp_utc": timestamp,
            }
        return {
            "input_value": upn, "user_id": user_id, "upn": upn,
            "action": action, "status": "error",
            "detail": f"HTTP {resp.status_code}: {resp.text[:200]}",
            "timestamp_utc": timestamp,
        }
    except RequestError as exc:
        return {
            "input_value": upn, "user_id": user_id, "upn": upn,
            "action": action, "status": "error", "detail": str(exc), "timestamp_utc": timestamp,
        }


async def _resolve_user_at_submit(
    raw: str, is_upn: bool, fallback_tenant_id: str,
) -> tuple[str, str, str]:
    """Resolve one raw identifier to (user_id, tenant_id, error) -- SUBMIT-only (RES-01).

    A raw --user-id already matching an Azure AD object-id (GUID) form short-circuits to
    itself in the caller-supplied/env tenant (see `_GUID_RE`). Everything else (UPN,
    email, username) is resolved cross-tenant via `shared.resolve` (RO-only lookup,
    RES-07) and gated by `require_unique(destructive=True)` -- ambiguous / zero-match /
    partial-failure searches raise a `ResolveError` whose message becomes `error`,
    never an auto-picked destructive target (RES-06).
    """
    if not is_upn and _GUID_RE.match(raw):
        return raw, fallback_tenant_id, ""
    providers = build_user_providers()
    try:
        result = await resolve_user(raw, providers=providers)
        ident = require_unique(result, destructive=True)
    except ResolveError as exc:
        return "", "", str(exc)
    return ident.native_id, ident.tenant_id, ""


# ---------------------------------------------------------------------------
# SUBMIT core — callable in-process (addon) or via closure (main/CLI)
# ---------------------------------------------------------------------------

async def submit_account_changes(
    ctx,
    inputs: list[tuple[str, bool]],
    action: str,
    fallback_tenant_id: str,
) -> list[dict]:
    """Resolve and apply account enable/disable changes for every input.

    Extracted from main() so the AddonSpec can call it in-process without
    unlock_rw() or getpass(). Both main() (CLI) and the addon's run() pass an
    AddonContext: main() builds one directly and sets ctx.unlock = unlock_rw;
    the FORGE server already wires the addon's ctx with its own unlock/ensure_rw
    before SUBMIT dispatch. ctx.client("graph", write=True, tenant_id=...) is the
    one credential-building seam for both callers -- MissingCredentialsError
    (GRAPH_RW creds absent entirely) propagates freely and fails the WHOLE run,
    since every tenant would hit the identical missing-credential wall.

    Resolution runs BEFORE ctx.ensure_rw() is awaited (least privilege, RES-07):
    a target that fails to resolve never triggers the RW credential unlock, and
    an entirely-failed resolve (``resolved`` ends up empty) returns before ever
    calling ctx.ensure_rw(). Progress is emitted via shared.progress.report()
    (JSON line for CLI, in-process sink for FORGE addon dispatch).

    One shared.platform.graph.GraphClient per RESOLVED tenant, matching MAIN
    exactly -- a resolved identity is never re-derived from ambient env at
    act-time (RES-04, no TOCTOU); the tenant the write executes in is exactly
    the tenant the resolver returned.
    """
    enabled = action == "enable"
    resolved: list[tuple[str, str, str, str]] = []   # (raw, upn_hint, user_id, tenant_id)
    rows: list[dict] = []
    for raw, is_upn in inputs:
        user_id, tenant_id, err = await _resolve_user_at_submit(raw, is_upn, fallback_tenant_id)
        if err:
            LOG.error("Refusing to %s %s: %s", action, raw, err)
            rows.append({
                "input_value": raw, "user_id": "", "upn": raw if is_upn else "",
                "action": action, "status": "error", "detail": err,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "target_id": raw,
            })
            report(raw, "error", err[:200])
            continue
        resolved.append((raw, raw if is_upn else "", user_id, tenant_id))

    if not resolved:
        return rows

    # RES-07: at least one input resolved -- only now may the RW unlock trigger.
    # ctx.ensure_rw() is idempotent (a no-op once already unlocked) and also a
    # no-op when ctx.unlock is None (the FORGE server already unlocked RW before
    # dispatching this addon's SUBMIT run).
    await ctx.ensure_rw()

    # Per-tenant lazy-loaded bearer-TOKEN cache: tenant_id -> (GraphClient, token),
    # SUCCESS ONLY. ctx.client("graph", write=True, tenant_id=...) already caches
    # the built CLIENT OBJECT per (name, tenant_id) inside ctx._write_clients, but
    # it does not itself acquire or cache a bearer token -- re-acquiring _token()
    # for every user of the same tenant would regress "ONE token acquisition per
    # tenant on the success path" (RES-05), so that cache lives here instead.
    # Iterate through resolved in ORIGINAL ORDER (preserving input order in
    # output). A failed setup (client build OR token acquisition) is NEVER
    # cached: the next user of that tenant retries setup from scratch instead of
    # inheriting a stale error (previously a single transient failure poisoned
    # every later user of the tenant). The caller (main()/the addon framework)
    # owns closing ctx's clients via ctx.aclose().
    tenant_tokens: dict[str, tuple[GraphClient, str]] = {}

    for raw, upn_hint, user_id, tenant_id in resolved:
        setup_error: Exception | None = None
        # Lazy-load this tenant's token on first encounter (or after a prior
        # failed attempt for this tenant, since failure is never cached). A
        # MissingCredentialsError here (GRAPH_RW creds absent entirely) is
        # intentionally NOT caught -- it propagates and fails the whole run.
        if tenant_id not in tenant_tokens:
            try:
                graph_client = ctx.client("graph", write=True, tenant_id=tenant_id)
                # Force the lazy httpx.AsyncClient open now (once per tenant) --
                # _set_account_enabled reaches into client._client directly (see
                # below) rather than through GraphClient.patch(), since the latter
                # would re-acquire a token on every call and defeat the per-tenant
                # token cache above.
                graph_client._http()
                # AF-21: acquire a real bearer token from the GraphClient itself --
                # the "" literal previously here meant every live PATCH carried an
                # empty Authorization header and 401'd. Acquired once per tenant here,
                # reused for every user below.
                token = await graph_client._token()
                tenant_tokens[tenant_id] = (graph_client, token)
            except (HTTPStatusError, AuthError) as exc:
                setup_error = exc

        # Single row-emission site (fixes duplication)
        if setup_error is not None:
            # Tenant setup failed; emit error row for THIS user only
            timestamp = datetime.now(timezone.utc).isoformat()
            row = {
                "input_value": raw, "user_id": user_id, "upn": upn_hint,
                "action": action, "status": "error",
                "detail": str(setup_error)[:200], "timestamp_utc": timestamp,
            }
        else:
            # Tenant setup succeeded (now or previously); execute the change
            graph_client, token = tenant_tokens[tenant_id]
            row = await _set_account_enabled(
                graph_client, token, user_id, upn_hint or user_id, enabled, False,
            )

        # Emit row (always in input order due to iterating resolved in order)
        rows.append({**row, "target_id": raw})
        print(f"  [{row['status']}] {row.get('upn') or row.get('user_id', '')}")
        report(raw, row["status"], (row.get("detail") or "")[:200])

    return rows


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Disable or re-enable Entra user accounts.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--upn", help="Comma-separated UPNs")
    src.add_argument("--user-id", help="Comma-separated Azure AD object IDs")
    src.add_argument("--input-csv", metavar="PATH", help="CSV with upn or user_id column")
    p.add_argument("--action", choices=["disable", "enable"], required=True)
    p.add_argument("--tenant-id", help="Override tenant ID (defaults to DEFENDER_TENANT_ID)")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--output-csv", metavar="PATH")
    return p.parse_args()


async def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)-7s  %(message)s")
    args = _parse_args()
    enabled = args.action == "enable"

    # Build input: list of (raw_value, is_upn)
    inputs: list[tuple[str, bool]] = []
    if args.upn:
        inputs = [(v.strip(), True) for v in args.upn.split(",") if v.strip()]
    elif args.user_id:
        inputs = [(v.strip(), False) for v in args.user_id.split(",") if v.strip()]
    elif args.input_csv:
        try:
            inputs = [(v, True) for v in load_csv_column(args.input_csv, "upn")]
        except ValueError:
            try:
                inputs = [(v, False) for v in load_csv_column(args.input_csv, "user_id")]
            except ValueError:
                raise SystemExit("CSV must have a 'upn' or 'user_id' column.")

    if not inputs:
        print("No users to process.", file=sys.stderr)
        return 1

    print(f"Action: {args.action}  |  Users: {len(inputs)}  |  Dry-run: {args.dry_run}")

    # PAUSE: STAGE is ALWAYS credential-free and unresolved (RES-01/D1) -- including
    # --upn/CSV-upn input, which previously still ran a live, single-tenant Graph
    # lookup even under --dry-run. Resolution runs only at SUBMIT below.
    if args.dry_run:
        timestamp = datetime.now(timezone.utc).isoformat()
        rows = [
            {"input_value": raw, "user_id": raw, "upn": raw, "action": args.action,
             "status": "dry-run", "detail": "", "timestamp_utc": timestamp}
            for raw, _ in inputs
        ]
        out = write_results_csv(rows, _STEM, output_path=Path(args.output_csv) if args.output_csv else None)
        print(f"Results written to {out}")
        return 0

    await ensure_secrets_loaded()
    cfg = load_config()
    fallback_tenant_id = args.tenant_id or getenv_required("DEFENDER_TENANT_ID", "AZURE_TENANT_ID")

    # Build an AddonContext directly -- no execute() dispatch, since this script's
    # STAGE-resolve-then-SUBMIT control flow (RO-only cross-tenant resolution must
    # finish before any RW unlock trigger, RES-07) doesn't fit execute()'s one-shot
    # params model (same precedent as falcon-contain-device.py). platforms=() means
    # from_env() builds nothing and touches no credential at construction time.
    ctx = await AddonContext.from_env(cfg, tier="rw", platforms=())
    ctx.unlock = unlock_rw

    # SUBMIT: delegate to submit_account_changes — RO-only cross-tenant resolution runs
    # BEFORE ctx.ensure_rw() is awaited (least privilege, RES-07). Progress is emitted
    # via shared.progress.report() for each target.
    try:
        rows = await submit_account_changes(ctx, inputs, args.action, fallback_tenant_id)
    except MissingCredentialsError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    finally:
        await ctx.aclose()

    out_path = write_results_csv(
        rows, _STEM,
        output_path=Path(args.output_csv) if args.output_csv else None,
    )
    print(f"Results written to {out_path}")

    errors = sum(1 for r in rows if r["status"] == "error")
    return 1 if errors else 0


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped.")
        raise SystemExit(0)
