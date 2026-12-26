"""Read-only Graph hunting validation of a translated query file."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from shared.errors import HTTPStatusError
from shared.platform.graph import GraphClient

SCOPING_COLUMNS = frozenset({"TenantId", "OrganizationId", "OrgId", "AccountObjectId", "AccountSid", "RecipientEmailAddress"})


def _without_translator_header(query: str) -> str:
    lines = query.splitlines()
    while lines and lines[0].lstrip().startswith(("// VERDICT:", "// WARNING:")):
        lines.pop(0)
    return "\n".join(lines)


async def validate_target_query(graph: GraphClient, row: dict, query: str, tenant_id: str) -> dict:
    """Record schema evidence bound to the exact local file and target tenant."""
    if graph is None:
        raise ValueError("Graph client is required for target validation")
    if not tenant_id:
        raise ValueError("target tenant is required for validation")
    digest = hashlib.sha256(query.encode("utf-8")).hexdigest()
    if row.get("query_sha256") != digest:
        raise ValueError("query digest mismatch before target validation")
    evidence = {
        "tenant_id": tenant_id,
        "query_sha256": digest,
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "schema_columns": [],
        "warnings": [],
        "detail": "",
    }
    try:
        result = await graph.run_hunting_query_with_schema(
            _without_translator_header(query), timespan="PT1H")
    except HTTPStatusError as exc:
        if exc.response.status_code != 400:
            raise
        return {**evidence, "state": "query_error", "detail": "Graph rejected hunting query (HTTP 400)"}
    if not isinstance(result, dict) or not isinstance(result.get("schema"), list):
        raise ValueError("Graph hunting response has no schema")
    schema = result["schema"]
    if any(not isinstance(column, dict) or not isinstance(column.get("name"), str) for column in schema):
        raise ValueError("Graph hunting response has invalid schema column")
    columns = [column["name"] for column in schema]
    warnings = []
    if not {"Timestamp", "TimeGenerated"}.intersection(columns):
        warnings.append("event_time_missing")
    if "ReportId" not in columns:
        warnings.append("report_id_missing")
    if "DeviceId" not in columns:
        warnings.append("device_id_missing")
    if not SCOPING_COLUMNS.intersection(columns):
        warnings.append("scoping_column_missing")
    return {**evidence, "state": "schema_warning" if warnings else "validated",
            "schema_columns": columns[:100], "warnings": warnings}
