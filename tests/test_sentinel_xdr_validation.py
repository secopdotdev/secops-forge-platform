"""Target hunting validation evidence and failure handling."""
import hashlib
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest

from shared.sentinel_xdr.validation import validate_target_query


def _row(query):
    return {"translation_verdict": "EXACT", "query_sha256": hashlib.sha256(query.encode()).hexdigest()}


@pytest.mark.asyncio
async def test_zero_result_schema_binds_digest_and_warns_on_missing_columns():
    query = "// VERDICT: EXACT\nDeviceEvents | take 0"
    graph = SimpleNamespace(run_hunting_query_with_schema=AsyncMock(return_value={
        "schema": [{"name": "Timestamp"}, {"name": "ReportId"}], "results": []}))
    evidence = await validate_target_query(graph, _row(query), query, "tenant-a")
    assert evidence["state"] == "schema_warning"
    assert evidence["tenant_id"] == "tenant-a"
    assert evidence["query_sha256"] == _row(query)["query_sha256"]
    assert evidence["schema_columns"] == ["Timestamp", "ReportId"]
    assert evidence["warnings"] == ["device_id_missing", "scoping_column_missing"]
    graph.run_hunting_query_with_schema.assert_awaited_once_with("DeviceEvents | take 0", timespan="PT1H")


@pytest.mark.asyncio
async def test_missing_event_time_and_identifiers_warns():
    query = "DeviceEvents | project Name"
    graph = SimpleNamespace(run_hunting_query_with_schema=AsyncMock(return_value={"schema": [{"name": "Name"}], "results": []}))
    evidence = await validate_target_query(graph, _row(query), query, "tenant-a")
    assert evidence["state"] == "schema_warning"
    assert "event_time_missing" in evidence["warnings"]
    assert "report_id_missing" in evidence["warnings"]
    assert "device_id_missing" in evidence["warnings"]
    assert "scoping_column_missing" in evidence["warnings"]


@pytest.mark.asyncio
@pytest.mark.parametrize("missing,expected", [
    ("ReportId", "report_id_missing"),
    ("DeviceId", "device_id_missing"),
    ("TenantId", "scoping_column_missing"),
])
async def test_each_missing_identifier_or_scoping_column_is_visible(missing, expected):
    query = "DeviceEvents | take 0"
    columns = ["Timestamp", "ReportId", "DeviceId", "TenantId"]
    graph = SimpleNamespace(run_hunting_query_with_schema=AsyncMock(return_value={
        "schema": [{"name": column} for column in columns if column != missing], "results": []}))
    evidence = await validate_target_query(graph, _row(query), query, "tenant-a")
    assert evidence["state"] == "schema_warning"
    assert evidence["warnings"] == [expected]


@pytest.mark.asyncio
async def test_complete_schema_is_validated():
    query = "DeviceEvents | take 0"
    graph = SimpleNamespace(run_hunting_query_with_schema=AsyncMock(return_value={
        "schema": [{"name": name} for name in ("Timestamp", "ReportId", "DeviceId", "TenantId")],
        "results": []}))
    evidence = await validate_target_query(graph, _row(query), query, "tenant-a")
    assert evidence["state"] == "validated"
    assert evidence["warnings"] == []


@pytest.mark.asyncio
async def test_unknown_table_400_is_bounded_query_error_without_query_text():
    query = "SecretTable | take 0"
    request = httpx.Request("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery")
    response = httpx.Response(400, request=request, json={"error": {"message": query}})
    graph = SimpleNamespace(run_hunting_query_with_schema=AsyncMock(side_effect=httpx.HTTPStatusError(query, request=request, response=response)))
    evidence = await validate_target_query(graph, _row(query), query, "tenant-a")
    assert evidence["state"] == "query_error"
    assert query not in str(evidence)
    assert len(evidence["detail"]) <= 300


@pytest.mark.asyncio
async def test_digest_mismatch_refuses_network_call():
    graph = SimpleNamespace(run_hunting_query_with_schema=AsyncMock())
    with pytest.raises(ValueError, match="digest"):
        await validate_target_query(graph, _row("one"), "two", "tenant-a")
    graph.run_hunting_query_with_schema.assert_not_awaited()


@pytest.mark.asyncio
async def test_malformed_schema_fails_validation_run():
    query = "DeviceEvents | take 0"
    graph = SimpleNamespace(run_hunting_query_with_schema=AsyncMock(return_value={"schema": "bad"}))
    with pytest.raises(ValueError, match="schema"):
        await validate_target_query(graph, _row(query), query, "tenant-a")
