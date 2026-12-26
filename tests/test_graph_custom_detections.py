"""Graph custom detection beta and hunting response contracts."""

import json
from unittest.mock import AsyncMock

import httpx
import pytest

from shared.config import AppConfig
from shared.platform.graph import GraphClient


def _client(monkeypatch, handler):
    client = GraphClient(AppConfig())
    transport_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(client, "_token", AsyncMock(return_value="graph-token"))
    monkeypatch.setattr(client, "_http", lambda: transport_client)
    return client, transport_client


@pytest.mark.asyncio
async def test_list_detection_rules_follows_beta_next_link(monkeypatch):
    seen = []

    def handler(request):
        seen.append(str(request.url))
        assert request.headers["Authorization"] == "Bearer graph-token"
        if len(seen) == 1:
            return httpx.Response(200, json={"value": [{"id": "one"}], "@odata.nextLink":
                "https://graph.microsoft.com/beta/security/rules/detectionRules?$skiptoken=two"})
        return httpx.Response(200, json={"value": [{"id": "two"}]})

    client, http = _client(monkeypatch, handler)
    try:
        assert await client.list_detection_rules() == [{"id": "one"}, {"id": "two"}]
        assert seen == [
            "https://graph.microsoft.com/beta/security/rules/detectionRules",
            "https://graph.microsoft.com/beta/security/rules/detectionRules?$skiptoken=two",
        ]
    finally:
        await http.aclose()


@pytest.mark.asyncio
async def test_get_detection_rule_quotes_id_and_only_404_is_missing(monkeypatch):
    status = 200

    def handler(request):
        assert str(request.url) == "https://graph.microsoft.com/beta/security/rules/detectionRules/a%2Fb"
        assert request.headers["Authorization"] == "Bearer graph-token"
        return httpx.Response(status, json={"id": "a/b"})

    client, http = _client(monkeypatch, handler)
    try:
        assert await client.get_detection_rule("a/b") == {"id": "a/b"}
        status = 404
        assert await client.get_detection_rule("a/b") is None
        for status in (401, 403, 409):
            with pytest.raises(httpx.HTTPStatusError):
                await client.get_detection_rule("a/b")
    finally:
        await http.aclose()


@pytest.mark.asyncio
async def test_create_detection_rule_posts_json_with_graph_bearer(monkeypatch):
    payload = {"id": "rule-1", "status": "disabled"}

    def handler(request):
        assert request.method == "POST"
        assert str(request.url) == "https://graph.microsoft.com/beta/security/rules/detectionRules"
        assert request.headers["Authorization"] == "Bearer graph-token"
        assert json.loads(request.content) == payload
        return httpx.Response(201, json={"id": "rule-1"})

    client, http = _client(monkeypatch, handler)
    try:
        assert await client.create_detection_rule(payload) == {"id": "rule-1"}
    finally:
        await http.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403, 409])
async def test_create_detection_rule_raises_graph_error(monkeypatch, status):
    client, http = _client(monkeypatch, lambda request: httpx.Response(status, json={"error": "denied"}))
    try:
        with pytest.raises(httpx.HTTPStatusError):
            await client.create_detection_rule({"id": "rule-1"})
    finally:
        await http.aclose()


@pytest.mark.asyncio
async def test_create_detection_rule_requires_201(monkeypatch):
    client, http = _client(monkeypatch, lambda request: httpx.Response(200, json={"id": "rule-1"}))
    try:
        with pytest.raises(ValueError, match="expected 201"):
            await client.create_detection_rule({"id": "rule-1"})
    finally:
        await http.aclose()


@pytest.mark.asyncio
async def test_hunting_query_preserves_schema_and_exact_query(monkeypatch):
    kql = "DeviceEvents\n| take 0"

    def handler(request):
        assert str(request.url) == "https://graph.microsoft.com/v1.0/security/runHuntingQuery"
        assert request.headers["Authorization"] == "Bearer graph-token"
        assert json.loads(request.content) == {"Query": kql, "Timespan": "PT3H"}
        return httpx.Response(200, json={"schema": [{"name": "Timestamp", "type": "DateTime"}], "results": []})

    client, http = _client(monkeypatch, handler)
    try:
        assert await client.run_hunting_query_with_schema(kql, "PT3H") == {
            "schema": [{"name": "Timestamp", "type": "DateTime"}], "results": []}
    finally:
        await http.aclose()


@pytest.mark.asyncio
async def test_hunting_query_rejects_missing_schema(monkeypatch):
    client, http = _client(monkeypatch, lambda request: httpx.Response(200, json={"results": []}))
    try:
        with pytest.raises(ValueError, match="no schema"):
            await client.run_hunting_query_with_schema("DeviceEvents | take 0")
    finally:
        await http.aclose()


@pytest.mark.asyncio
async def test_hunting_query_defaults_to_one_hour(monkeypatch):
    def handler(request):
        assert json.loads(request.content) == {"Query": "DeviceEvents | take 0", "Timespan": "PT1H"}
        return httpx.Response(200, json={"schema": [], "results": []})

    client, http = _client(monkeypatch, handler)
    try:
        assert await client.run_hunting_query_with_schema("DeviceEvents | take 0") == {
            "schema": [], "results": []}
    finally:
        await http.aclose()
