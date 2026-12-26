#!/usr/bin/env python3
# NOTE: live-run status: see "What has and has not been run live" in README.md.
"""netbox-sentinel-push — Push NetBox IPAM data into Microsoft Sentinel (Logs Ingestion API).

Fetches NetBox ip-address records (read-only) and ingests them as a curated IP-enrichment
custom table (`NetBoxIPAM_CL`) in a Log Analytics workspace, so SOC analysts can join live
security events against authoritative IP -> device / owner / role / site context.

Ingestion uses the **Logs Ingestion API** via the `azure-monitor-ingestion` SDK
(`LogsIngestionClient`). The legacy HTTP Data Collector API is deprecated (support ends
2026-09-14) and is deliberately NOT used. The SDK owns its own token lifecycle (like the
FalconPy scripts), so this script bypasses `shared/auth`.

SAFETY: ingestion is append-only (low blast radius), so live push is the default; pass
`--dry-run` to fetch + map + preview WITHOUT uploading.

Environment variables:
    NETBOX_URL                        Required. Base URL, e.g. https://netbox.example.com
    NETBOX_RO_API_KEY                 Required. Read-only NetBox API token (Token auth).
    NETBOX_PAGE_SIZE                  Optional. Pagination page size (default: config 100).
    SENTINEL_DCE_URI                  Required. Data Collection Endpoint logs-ingestion URI.
    SENTINEL_DCR_IMMUTABLE_ID         Required. Data Collection Rule immutableId.
    SENTINEL_INGEST_STREAM            Required. Stream name, e.g. Custom-NetBoxIPAM_CL.
    SENTINEL_INGEST_AUTO_RW_CLIENT_ID      Required. Write-scope Entra app (client) ID (AUTO_RW tier).
    SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET  Required. Entra app client secret (AUTO_RW tier).
    SENTINEL_INGEST_TENANT_ID         Optional. Tenant GUID; falls back to AZURE_TENANT_ID.

Azure prerequisites (admin actions — documented, not automated by this script):
    - A custom table `NetBoxIPAM_CL` in the Log Analytics workspace with the columns below.
    - A Data Collection Rule (DCR) + Data Collection Endpoint (DCE) routing the stream to it.
    - The Entra app granted the **Monitoring Metrics Publisher** role on the DCR.
    (Sovereign clouds: this MVP targets public Azure; for Gov/China pass credential_scopes.)

Custom table schema (NetBoxIPAM_CL):
    TimeGenerated (datetime), Address, IPAddress, DnsName, Status, Role, Tenant, Site,
    AssignedDevice, AssignedInterface, Vrf, Description, Tags, NetBoxId

Output:
    netbox-sentinel-push-results-{YYYY-MM-DD-HH-MM}.csv  (run summary)

Usage:
    python netbox-sentinel-push.py --dry-run            # preview, no upload
    python netbox-sentinel-push.py                      # live push
    python netbox-sentinel-push.py --limit 50 --dry-run # cap records (testing)
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
from datetime import datetime, timezone
from typing import Any


from shared.addons.cli import execute
from shared.config import load as load_config, getenv_required, ensure_secrets_loaded
from shared.http import make_client
from shared.secrets import load_auto_rw
from shared.io import write_results_csv
from shared.netbox import build_headers, clean_base_url, fetch_all

_STEM = "netbox-sentinel-push"
_IP_ENDPOINT = "ipam/ip-addresses"
# Public-cloud Azure Monitor ingestion audience. Sovereign clouds differ (e.g. monitor.azure.us).
_MONITOR_SCOPE = "https://monitor.azure.com/.default"


# ---------------------------------------------------------------------------
# Mapping (pure — directly unit-tested)
# ---------------------------------------------------------------------------

def _nested(rec: dict[str, Any], *path: str) -> Any:
    """Walk a chain of dict keys, returning None if any link is missing/!dict."""
    cur: Any = rec
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def _map_ip_record(rec: dict[str, Any], ts: str) -> dict[str, Any]:
    """Map one NetBox ip-address record to a curated NetBoxIPAM_CL row.

    Defensive: NetBox serialization is sparse, so every nested lookup degrades to "" / None
    rather than raising. `Address` is the CIDR; `IPAddress` is the host portion (join key).
    """
    address = rec.get("address") or ""
    ip_only = address.split("/", 1)[0] if address else ""
    tags = rec.get("tags") or []
    tag_names = ",".join(
        t.get("name", "") for t in tags if isinstance(t, dict) and t.get("name")
    )
    return {
        "TimeGenerated": ts,
        "Address": address,
        "IPAddress": ip_only,
        "DnsName": rec.get("dns_name") or "",
        "Status": _nested(rec, "status", "value") or "",
        "Role": _nested(rec, "role", "value") or "",
        "Tenant": _nested(rec, "tenant", "name") or "",
        "Site": _nested(rec, "assigned_object", "device", "site", "name") or "",
        "AssignedDevice": _nested(rec, "assigned_object", "device", "name") or "",
        "AssignedInterface": _nested(rec, "assigned_object", "name") or "",
        "Vrf": _nested(rec, "vrf", "name") or "",
        "Description": rec.get("description") or "",
        "Tags": tag_names,
        "NetBoxId": rec.get("id"),
    }


# ---------------------------------------------------------------------------
# Ingestion (SDK boundary — seam for tests; sync, called via run_in_executor)
# ---------------------------------------------------------------------------

def _make_ingestion_client(dce_uri: str, tenant_id: str, client_id: str, client_secret: str) -> Any:
    """Build a LogsIngestionClient with a ClientSecretCredential (lazy SDK import).

    Lazily imports the Azure SDK so the module loads (and tests run) without the package
    installed; tests patch this factory to inject a mock client.
    """
    from azure.identity import ClientSecretCredential
    from azure.monitor.ingestion import LogsIngestionClient

    credential = ClientSecretCredential(
        tenant_id=tenant_id, client_id=client_id, client_secret=client_secret
    )
    return LogsIngestionClient(
        endpoint=dce_uri, credential=credential, credential_scopes=[_MONITOR_SCOPE]
    )


def _upload(client: Any, rule_id: str, stream: str, records: list[dict[str, Any]]) -> tuple[int, int, list[str]]:
    """Upload records via the SDK; return (sent, failed, error_details).

    Routes per-chunk failures through an on_error callback (so a partial failure does not
    abort the whole run) and counts the failed logs the callback reports.
    """
    failed_count = 0
    errors: list[str] = []

    def on_error(err: Any) -> None:
        nonlocal failed_count
        failed_logs = getattr(err, "failed_logs", None) or []
        failed_count += len(failed_logs)
        errors.append(str(getattr(err, "error", err)))

    client.upload(rule_id=rule_id, stream_name=stream, logs=records, on_error=on_error)
    return len(records) - failed_count, failed_count, errors


# ---------------------------------------------------------------------------
# CLI / main
# ---------------------------------------------------------------------------

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Push NetBox IPAM data into Microsoft Sentinel.")
    p.add_argument("--dry-run", action="store_true",
                   help="Fetch + map + preview without uploading.")
    p.add_argument("--limit", type=int, help="Cap the number of records (testing).")
    p.add_argument("--page-size", type=int, help="Override NetBox pagination page size.")
    p.add_argument("--url", help="Override NETBOX_URL.")
    return p.parse_args(argv)


def _summary_row(status: str, detail: str, sent: int, failed: int) -> dict[str, Any]:
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "status": status,
        "detail": detail,
        "records_sent": sent,
        "records_failed": failed,
    }


async def run(
    ctx,
    *,
    dry_run: bool = False,
    limit: int | None = None,
    url: str | None = None,
    page_size: int | None = None,
) -> list[dict]:
    """Fetch NetBox ip-address records and push them into Sentinel (shared by the CLI
    and the netbox-sentinel-push addon).

    NetBox fetch stays script-local (N-1) — no ctx.client() call for NetBox. Dry-run
    returns BEFORE any RW unlock; a live push calls ``ctx.ensure_rw()`` first.
    """
    cfg = ctx.cfg
    base_url = clean_base_url(url or getenv_required("NETBOX_URL"))
    token = getenv_required("NETBOX_RO_API_KEY")
    resolved_page_size = page_size or int(
        os.environ.get("NETBOX_PAGE_SIZE", str(cfg.netbox.page_size))
    )

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    headers = build_headers(token)

    async with make_client(cfg) as client:
        raw = await fetch_all(client, base_url, _IP_ENDPOINT, headers, resolved_page_size)

    if limit is not None:
        raw = raw[: max(0, limit)]

    records = [_map_ip_record(r, ts) for r in raw]

    if not records:
        print("No NetBox ip-address records to push.", file=sys.stderr)
        return [_summary_row("ok", "no records", 0, 0)]

    if dry_run:
        sample = records[0]
        print(f"[dry-run] {len(records)} record(s) would be pushed to "
              f"{os.environ.get('SENTINEL_INGEST_STREAM', '<stream>')}. Sample: {sample}")
        return [_summary_row("dry-run", f"{len(records)} record(s) previewed", 0, 0)]

    await ctx.ensure_rw()
    dce_uri = getenv_required("SENTINEL_DCE_URI")
    rule_id = getenv_required("SENTINEL_DCR_IMMUTABLE_ID")
    stream = getenv_required("SENTINEL_INGEST_STREAM")
    client_id = getenv_required("SENTINEL_INGEST_AUTO_RW_CLIENT_ID")
    client_secret = getenv_required("SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET")
    tenant_id = getenv_required("SENTINEL_INGEST_TENANT_ID", "AZURE_TENANT_ID")

    loop = asyncio.get_running_loop()
    try:
        ingestion = _make_ingestion_client(dce_uri, tenant_id, client_id, client_secret)
        sent, failed, errors = await loop.run_in_executor(
            None, _upload, ingestion, rule_id, stream, records
        )
    except Exception as exc:  # noqa: BLE001 — surface any SDK/auth/transport failure as a result row
        detail = f"upload failed: {type(exc).__name__}: {exc}"
        print(detail, file=sys.stderr)
        return [_summary_row("error", detail, 0, len(records))]

    detail = f"pushed {sent}/{len(records)} to {stream}"
    if errors:
        detail += f"; {len(errors)} chunk error(s): {errors[0]}"
    status = "ok" if failed == 0 else "error"
    return [_summary_row(status, detail, sent, failed)]


async def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    await ensure_secrets_loaded()
    cfg = load_config()

    def _finish(rows: list[dict]) -> int:
        row = rows[0]
        out = write_results_csv(rows, _STEM)
        if row["detail"].startswith("pushed "):
            print(f"{row['detail']} -> {out}")
        return 1 if row["status"] == "error" else 0

    return await execute(
        run,
        tier="auto_rw",
        unlock=load_auto_rw,
        unlock_at="lazy",
        params={
            "dry_run": args.dry_run,
            "limit": args.limit,
            "url": args.url,
            "page_size": args.page_size,
        },
        platforms=(),
        cfg=cfg,
        finish=_finish,
    )


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped by user.")
        raise SystemExit(0)
