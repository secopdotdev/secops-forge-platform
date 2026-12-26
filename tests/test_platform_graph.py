from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from shared.config import AppConfig


class TestGraphClientFromEnv:
    def test_from_env_reads_defender_ro_credential_convention(self, monkeypatch):
        monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "cid")
        monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "csecret")
        monkeypatch.setenv("DEFENDER_TENANT_ID", "tid")
        from shared.platform.graph import GraphClient

        with patch("shared.platform.graph.get_confidential_app") as mock_app:
            mock_app.return_value = MagicMock()
            client = GraphClient.from_env(AppConfig())
            mock_app.assert_called_once()
            _, kwargs = mock_app.call_args
            assert mock_app.call_args[0][0] == "tid"
            assert mock_app.call_args[0][1] == "cid"
            assert mock_app.call_args[0][2] == "csecret"


class TestGraphClientListRiskyUsers:
    async def test_paginates_riskyusers_endpoint(self):
        from shared.platform.graph import GraphClient

        cfg = AppConfig()
        client = GraphClient(cfg)
        client._app = MagicMock()
        client._client = MagicMock()

        async def fake_paginate(*args, **kwargs):
            for item in [{"id": "u1", "riskLevel": "high"}, {"id": "u2", "riskLevel": "medium"}]:
                yield item

        with patch.object(client, "_token", new=AsyncMock(return_value="tok")), \
             patch("shared.platform.graph.paginate_graph", new=fake_paginate):
            users = [u async for u in client.list_risky_users(min_risk="medium")]
            assert users == [{"id": "u1", "riskLevel": "high"}, {"id": "u2", "riskLevel": "medium"}]


class TestGraphClientRunHuntingQuery:
    async def test_posts_kql_and_returns_rows(self):
        from shared.platform.graph import GraphClient

        cfg = AppConfig()
        client = GraphClient(cfg)
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        resp.json = MagicMock(return_value={"results": [{"a": 1}]})
        with patch.object(client, "post", new=AsyncMock(return_value=resp)) as mock_post:
            rows = await client.run_hunting_query("DeviceEvents | take 1")
            mock_post.assert_awaited_once_with(
                "/security/runHuntingQuery",
                json={"Query": "DeviceEvents | take 1", "Timespan": "P30D"},
            )
            assert rows == [{"a": 1}]

    async def test_uses_graph_scope_and_graph_hunting_endpoint(self):
        from shared.platform.graph import GraphClient

        requests = []

        def respond(request):
            requests.append(request)
            return httpx.Response(200, json={"results": [{"DeviceName": "ws-1"}]})

        client = GraphClient(AppConfig())
        client._app = object()
        client._client = httpx.AsyncClient(transport=httpx.MockTransport(respond))
        try:
            with patch(
                "shared.platform.graph.acquire_token_async",
                new=AsyncMock(return_value="graph-token"),
            ) as acquire:
                rows = await client.run_hunting_query(
                    "DeviceInfo | take 1",
                    timespan="2025-01-01T01:02:03Z/2025-02-15T04:05:06Z",
                )
            acquire.assert_awaited_once_with(client._app, ["https://graph.microsoft.com/.default"])
            assert rows == [{"DeviceName": "ws-1"}]
            assert len(requests) == 1
            assert str(requests[0].url) == "https://graph.microsoft.com/v1.0/security/runHuntingQuery"
            assert requests[0].headers["Authorization"] == "Bearer graph-token"
            assert json.loads(requests[0].content) == {
                "Query": "DeviceInfo | take 1",
                "Timespan": "2025-01-01T01:02:03Z/2025-02-15T04:05:06Z",
            }
        finally:
            await client.aclose()


    async def test_timespan_none_omits_timespan_key(self):
        """timespan=None sends only the Query key — no Timespan at all.

        Distinct from timespan="" (falsy but not None), which must still be
        sent through unchanged per run_hunting_query's contract.
        """
        from shared.platform.graph import GraphClient

        cfg = AppConfig()
        client = GraphClient(cfg)
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        resp.json = MagicMock(return_value={"results": []})
        with patch.object(client, "post", new=AsyncMock(return_value=resp)) as mock_post:
            await client.run_hunting_query("DeviceEvents | take 1", timespan=None)
            mock_post.assert_awaited_once_with(
                "/security/runHuntingQuery",
                json={"Query": "DeviceEvents | take 1"},
            )

    async def test_timespan_empty_string_is_sent_unchanged(self):
        """timespan="" (falsy, not None) is still sent — only None omits the key."""
        from shared.platform.graph import GraphClient

        cfg = AppConfig()
        client = GraphClient(cfg)
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        resp.json = MagicMock(return_value={"results": []})
        with patch.object(client, "post", new=AsyncMock(return_value=resp)) as mock_post:
            await client.run_hunting_query("DeviceEvents | take 1", timespan="")
            mock_post.assert_awaited_once_with(
                "/security/runHuntingQuery",
                json={"Query": "DeviceEvents | take 1", "Timespan": ""},
            )


class TestGraphClientUpdateAlert:
    async def test_patches_alerts_v2_endpoint(self):
        from shared.platform.graph import GraphClient

        cfg = AppConfig()
        client = GraphClient(cfg)
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        with patch.object(client, "patch", new=AsyncMock(return_value=resp)) as mock_patch:
            await client.update_alert("alert-1", status="resolved")
            mock_patch.assert_awaited_once_with(
                "/security/alerts_v2/alert-1", json={"status": "resolved"}
            )


class TestGraphClientListIncidents:
    """Characterizes GraphClient.list_incidents(filter_expr="", *, top=None,
    expand=None, limit=None) per spec 2026-10-08 §4.4."""

    @staticmethod
    def _client_with_transport(responder):
        from shared.platform.graph import GraphClient

        client = GraphClient(AppConfig())
        client._app = object()
        client._client = httpx.AsyncClient(transport=httpx.MockTransport(responder))
        return client

    async def test_sends_prefer_header_on_first_and_later_pages(self):
        requests: list[httpx.Request] = []

        def respond(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if len(requests) == 1:
                return httpx.Response(200, json={
                    "value": [{"id": "1"}],
                    "@odata.nextLink": "https://graph.microsoft.com/v1.0/security/incidents?$skiptoken=p2",
                })
            return httpx.Response(200, json={"value": [{"id": "2"}]})

        client = self._client_with_transport(respond)
        try:
            with patch(
                "shared.platform.graph.acquire_token_async",
                new=AsyncMock(return_value="tok"),
            ):
                incidents = [i async for i in client.list_incidents()]
        finally:
            await client.aclose()

        assert [i["id"] for i in incidents] == ["1", "2"]
        assert len(requests) == 2
        for req in requests:
            assert "include-unknown-enum-members" in req.headers["Prefer"]

    async def test_limit_stops_early_without_fetching_the_next_page(self):
        requests: list[httpx.Request] = []

        def respond(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return httpx.Response(200, json={
                "value": [{"id": "1"}, {"id": "2"}],
                "@odata.nextLink": "https://graph.microsoft.com/v1.0/security/incidents?$skiptoken=p2",
            })

        client = self._client_with_transport(respond)
        try:
            with patch(
                "shared.platform.graph.acquire_token_async",
                new=AsyncMock(return_value="tok"),
            ):
                incidents = [i async for i in client.list_incidents(limit=1)]
        finally:
            await client.aclose()

        assert [i["id"] for i in incidents] == ["1"]
        assert len(requests) == 1, "limit=1 must never fetch a second page"

    async def test_filter_top_expand_build_expected_params(self):
        requests: list[httpx.Request] = []

        def respond(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return httpx.Response(200, json={"value": []})

        client = self._client_with_transport(respond)
        try:
            with patch(
                "shared.platform.graph.acquire_token_async",
                new=AsyncMock(return_value="tok"),
            ):
                [i async for i in client.list_incidents(
                    "status eq 'active'", top=10, expand="alerts",
                )]
        finally:
            await client.aclose()

        assert len(requests) == 1
        query = dict(httpx.QueryParams(requests[0].url.query.decode()))
        assert query == {"$filter": "status eq 'active'", "$top": "10", "$expand": "alerts"}

    async def test_no_filter_top_expand_omits_those_params(self):
        requests: list[httpx.Request] = []

        def respond(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return httpx.Response(200, json={"value": []})

        client = self._client_with_transport(respond)
        try:
            with patch(
                "shared.platform.graph.acquire_token_async",
                new=AsyncMock(return_value="tok"),
            ):
                [i async for i in client.list_incidents()]
        finally:
            await client.aclose()

        assert len(requests) == 1
        assert requests[0].url.query == b""


class TestGraphClientGetIncidentAlerts:
    """Characterizes GraphClient.get_incident_alerts(incident_id) per spec 2026-10-08 §4.4."""

    @staticmethod
    def _client_with_transport(responder):
        from shared.platform.graph import GraphClient

        client = GraphClient(AppConfig())
        client._app = object()
        client._client = httpx.AsyncClient(transport=httpx.MockTransport(responder))
        return client

    async def test_returns_alerts_with_no_continuation(self):
        def respond(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"id": "29", "alerts": [{"id": "a"}]})

        client = self._client_with_transport(respond)
        try:
            with patch(
                "shared.platform.graph.acquire_token_async",
                new=AsyncMock(return_value="tok"),
            ):
                alerts = await client.get_incident_alerts("29")
        finally:
            await client.aclose()

        assert alerts == [{"id": "a"}]

    async def test_follows_nested_alerts_continuation_same_origin(self):
        requests: list[httpx.Request] = []

        def respond(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if len(requests) == 1:
                return httpx.Response(200, json={
                    "id": "29",
                    "alerts": [{"id": "a"}],
                    "alerts@odata.nextLink": "https://graph.microsoft.com/v1.0/security/incidents/29/alerts?$skiptoken=p2",
                })
            return httpx.Response(200, json={"value": [{"id": "b"}, {"id": "c"}]})

        client = self._client_with_transport(respond)
        try:
            with patch(
                "shared.platform.graph.acquire_token_async",
                new=AsyncMock(return_value="tok"),
            ):
                alerts = await client.get_incident_alerts("29")
        finally:
            await client.aclose()

        assert [a["id"] for a in alerts] == ["a", "b", "c"]
        assert len(requests) == 2

    async def test_foreign_nested_nextlink_raises_pagination_error(self):
        from shared.pagination import PaginationError

        requests: list[httpx.Request] = []

        def respond(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return httpx.Response(200, json={
                "id": "29",
                "alerts": [{"id": "a"}],
                "alerts@odata.nextLink": "https://evil.example.com/alerts?next=1",
            })

        client = self._client_with_transport(respond)
        try:
            with patch(
                "shared.platform.graph.acquire_token_async",
                new=AsyncMock(return_value="tok"),
            ):
                with pytest.raises(PaginationError):
                    await client.get_incident_alerts("29")
        finally:
            await client.aclose()

        assert len(requests) == 1, "a foreign nested link must never be followed"

    async def test_429_then_200_on_second_page_returns_all_alerts(self, monkeypatch):
        import asyncio

        sleep_calls: list[float] = []

        async def _fake_sleep(seconds: float) -> None:
            sleep_calls.append(seconds)

        monkeypatch.setattr(asyncio, "sleep", _fake_sleep)

        requests: list[httpx.Request] = []

        def respond(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if len(requests) == 1:
                return httpx.Response(200, json={
                    "id": "29",
                    "alerts": [{"id": "a"}],
                    "alerts@odata.nextLink": "https://graph.microsoft.com/v1.0/security/incidents/29/alerts?$skiptoken=p2",
                })
            if len(requests) == 2:
                return httpx.Response(
                    429, headers={"Retry-After-Ms": "50"}, json={"error": "throttled"},
                )
            return httpx.Response(200, json={"value": [{"id": "b"}]})

        client = self._client_with_transport(respond)
        try:
            with patch(
                "shared.platform.graph.acquire_token_async",
                new=AsyncMock(return_value="tok"),
            ):
                alerts = await client.get_incident_alerts("29")
        finally:
            await client.aclose()

        assert [a["id"] for a in alerts] == ["a", "b"]
        assert len(requests) == 3, "the 429 must be retried, not given up on"
        assert sleep_calls, "retry_send must actually back off between the 429 and the retry"


class TestGraphClientFromApp:
    def test_from_app_sets_app_and_returns_new_instance(self):
        from shared.platform.graph import GraphClient

        cfg = AppConfig()
        fake_app = object()
        client = GraphClient.from_app(cfg, fake_app)

        assert isinstance(client, GraphClient)
        assert client.app is fake_app
        assert client._client is None  # lazy -- no HTTP client opened yet


class TestToolkitDefenderProviderTimespanLayer:
    """Characterizes query_runner.providers._toolkit.ToolkitDefenderProvider's
    "timespan or None" conversion, which sits ABOVE GraphClient.run_hunting_query's
    own None-vs-empty-string distinction: both a falsy "" and an explicit None at
    this layer must omit the "Timespan" key, because ToolkitDefenderProvider
    converts any falsy timespan to None before handing it to run_hunting_query.
    """

    @staticmethod
    def _requests_with_transport():
        requests = []

        def respond(request):
            requests.append(request)
            return httpx.Response(200, json={"results": []})

        return requests, httpx.MockTransport(respond)

    async def test_p7d_timespan_is_forwarded(self):
        from query_runner.providers._toolkit import ToolkitDefenderProvider

        requests, transport = self._requests_with_transport()
        provider = ToolkitDefenderProvider("tid", "cid", "secret", AppConfig())
        with (
            patch("query_runner.providers._toolkit.get_confidential_app", return_value=object()),
            patch(
                "shared.platform.graph.acquire_token_async",
                new=AsyncMock(return_value="tok"),
            ),
            patch("shared.platform.base.make_client", return_value=httpx.AsyncClient(transport=transport)),
        ):
            await provider("DeviceEvents | take 1", timespan="P7D")

        assert len(requests) == 1
        assert json.loads(requests[0].content) == {"Query": "DeviceEvents | take 1", "Timespan": "P7D"}

    async def test_none_timespan_omits_key(self):
        from query_runner.providers._toolkit import ToolkitDefenderProvider

        requests, transport = self._requests_with_transport()
        provider = ToolkitDefenderProvider("tid", "cid", "secret", AppConfig())
        with (
            patch("query_runner.providers._toolkit.get_confidential_app", return_value=object()),
            patch(
                "shared.platform.graph.acquire_token_async",
                new=AsyncMock(return_value="tok"),
            ),
            patch("shared.platform.base.make_client", return_value=httpx.AsyncClient(transport=transport)),
        ):
            await provider("DeviceEvents | take 1", timespan=None)

        assert len(requests) == 1
        assert json.loads(requests[0].content) == {"Query": "DeviceEvents | take 1"}

    async def test_empty_string_timespan_also_omits_key(self):
        """At THIS layer, "" is converted to None before reaching GraphClient —
        unlike a direct GraphClient.run_hunting_query(timespan="") call, which
        sends the key through unchanged (see TestGraphClientRunHuntingQuery)."""
        from query_runner.providers._toolkit import ToolkitDefenderProvider

        requests, transport = self._requests_with_transport()
        provider = ToolkitDefenderProvider("tid", "cid", "secret", AppConfig())
        with (
            patch("query_runner.providers._toolkit.get_confidential_app", return_value=object()),
            patch(
                "shared.platform.graph.acquire_token_async",
                new=AsyncMock(return_value="tok"),
            ),
            patch("shared.platform.base.make_client", return_value=httpx.AsyncClient(transport=transport)),
        ):
            await provider("DeviceEvents | take 1", timespan="")

        assert len(requests) == 1
        assert json.loads(requests[0].content) == {"Query": "DeviceEvents | take 1"}
