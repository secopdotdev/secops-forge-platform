from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest


class TestFalconClientCreate:
    def test_create_reads_scope_prefixed_env_vars(self, monkeypatch):
        monkeypatch.setenv("FALCON_RW_CLIENT_ID", "fcid")
        monkeypatch.setenv("FALCON_RW_CLIENT_SECRET", "fsecret")
        monkeypatch.setenv("FALCON_CLOUD", "us-1")
        from shared.platform.falcon import FalconClient

        with patch("shared.platform.falcon.OAuth2") as mock_oauth:
            mock_oauth.return_value = MagicMock()
            client = FalconClient.create("rw")
            mock_oauth.assert_called_once_with(
                client_id="fcid", client_secret="fsecret", base_url="https://api.crowdstrike.com"
            )


class TestFalconClientCall:
    async def test_call_returns_resources_on_2xx(self):
        from shared.platform.falcon import FalconClient

        client = FalconClient.__new__(FalconClient)
        client._auth = MagicMock()

        svc_instance = MagicMock()
        svc_instance.some_method = MagicMock(
            return_value={"status_code": 200, "body": {"resources": ["r1", "r2"], "errors": []}}
        )
        service_class = MagicMock(return_value=svc_instance)

        result = await client.call(service_class, "some_method", filter="x")
        assert result == ["r1", "r2"]

    async def test_call_raises_runtimeerror_on_non_2xx(self):
        from shared.platform.falcon import FalconClient

        client = FalconClient.__new__(FalconClient)
        client._auth = MagicMock()

        svc_instance = MagicMock()
        svc_instance.some_method = MagicMock(
            return_value={
                "status_code": 403,
                "body": {"resources": [], "errors": [{"code": 403, "message": "forbidden"}]},
            }
        )
        service_class = MagicMock(return_value=svc_instance)

        with pytest.raises(RuntimeError, match="forbidden"):
            await client.call(service_class, "some_method")


class TestFalconClientPaginateAlerts:
    async def test_uses_alerts_not_deprecated_detects(self):
        """Regression guard: FalconClient must import falconpy.Alerts, never
        the decommissioned falconpy.Detects (CrowdStrike retired it on
        2025-09-30)."""
        import shared.platform.falcon as falcon_mod

        assert hasattr(falcon_mod, "Alerts")
        assert not hasattr(falcon_mod, "Detects")


class TestFalconClientReExports:
    def test_spotlight_vulnerabilities_re_exported(self):
        """Regression guard: FalconClient must re-export SpotlightVulnerabilities
        for use by falcon-spotlight-export.py and other callers."""
        import shared.platform.falcon as falcon_mod

        assert hasattr(falcon_mod, "SpotlightVulnerabilities")


def _bare_client():
    from shared.platform.falcon import FalconClient

    client = FalconClient.__new__(FalconClient)
    client._auth = MagicMock()
    return client


class TestFalconClientByName:
    async def test_call_resolves_service_name(self, monkeypatch):
        import falconpy

        svc_instance = MagicMock()
        svc_instance.query = MagicMock(
            return_value={"status_code": 200, "body": {"resources": ["h1"]}}
        )
        fake_hosts = MagicMock(spec=type, return_value=svc_instance)
        monkeypatch.setattr(falconpy, "Hosts", fake_hosts)
        client = _bare_client()

        assert await client.call("Hosts", "query", filter="x") == ["h1"]
        fake_hosts.assert_called_once_with(auth_object=client._auth)

    async def test_call_raw_resolves_service_name(self, monkeypatch):
        import falconpy

        svc_instance = MagicMock()
        svc_instance.graphql = MagicMock(
            return_value={"status_code": 200, "body": {"data": {"k": 1}}}
        )
        monkeypatch.setattr(falconpy, "IdentityProtection", MagicMock(spec=type, return_value=svc_instance))
        assert await _bare_client().call_raw("IdentityProtection", "graphql") == {"data": {"k": 1}}

    def test_service_resolves_name(self, monkeypatch):
        import falconpy

        fake = MagicMock(spec=type)
        monkeypatch.setattr(falconpy, "Alerts", fake)
        client = _bare_client()
        client.service("Alerts")
        fake.assert_called_once_with(auth_object=client._auth)

    async def test_unknown_name_raises_valueerror(self):
        client = _bare_client()
        with pytest.raises(ValueError, match="unknown falconpy service 'Nope'") as ei:
            await client.call("Nope", "x")
        assert str(ei.value) == "unknown falconpy service 'Nope'"
        with pytest.raises(ValueError, match="unknown falconpy service 'Nope'"):
            client.service("Nope")


class TestFalconClientPages:
    @staticmethod
    def _client(bodies):
        from unittest.mock import AsyncMock

        client = _bare_client()
        client.call_raw = AsyncMock(side_effect=bodies)
        return client

    async def test_yields_bodies_and_advances_kwargs(self):
        client = self._client([{"c": "a"}, {"c": "b"}, {"c": None}])
        got = [
            b async for b in client.pages(
                "Svc", "op", next_cursor=lambda b: b["c"],
                advance=lambda kw, cur: {**kw, "after": cur}, after=None, limit=5,
            )
        ]
        assert got == [{"c": "a"}, {"c": "b"}, {"c": None}]
        calls = client.call_raw.call_args_list
        assert [c.kwargs["after"] for c in calls] == [None, "a", "b"]
        assert all(c.args == ("Svc", "op") and c.kwargs["limit"] == 5 for c in calls)

    async def test_stops_on_falsy_cursor(self):
        client = self._client([{"c": ""}])
        got = [b async for b in client.pages("S", "o", next_cursor=lambda b: b["c"], advance=lambda kw, c: kw)]
        assert got == [{"c": ""}]
        assert client.call_raw.call_count == 1

    async def test_repeated_cursor_raises(self):
        from shared.pagination import PaginationError

        client = self._client([{"c": "a"}, {"c": "a"}, {"c": "z"}])
        with pytest.raises(PaginationError):
            async for _ in client.pages("S", "o", next_cursor=lambda b: b["c"], advance=lambda kw, c: kw):
                pass

    async def test_max_pages_exceeded_raises(self):
        from shared.pagination import PaginationError

        client = self._client([{"c": str(i)} for i in range(10)])
        got = []
        with pytest.raises(PaginationError, match="max_pages"):
            async for b in client.pages(
                "S", "o", next_cursor=lambda b: b["c"], advance=lambda kw, c: kw, max_pages=3,
            ):
                got.append(b)
        assert len(got) == 3


class TestFalconClientFromCredentials:
    @staticmethod
    def _build(**kw):
        from shared.platform.falcon import FalconClient

        with patch("shared.platform.falcon.OAuth2") as oauth:
            client = FalconClient.from_credentials(client_id="i", client_secret="s", **kw)
        return client, oauth

    def test_us2_cloud_maps_base_url(self):
        client, oauth = self._build(cloud="us-2")
        oauth.assert_called_once_with(
            client_id="i", client_secret="s", base_url="https://api.us-2.crowdstrike.com"
        )
        assert client.auth is oauth.return_value

    def test_unknown_cloud_falls_back_to_us1(self):
        _, oauth = self._build(cloud="mars-9")
        assert oauth.call_args.kwargs["base_url"] == "https://api.crowdstrike.com"

    def test_default_cloud_is_us1(self):
        _, oauth = self._build()
        assert oauth.call_args.kwargs["base_url"] == "https://api.crowdstrike.com"

    def test_explicit_base_url_wins_and_is_unchanged(self):
        _, oauth = self._build(cloud="us-2", base_url="https://raw.example/x")
        assert oauth.call_args.kwargs["base_url"] == "https://raw.example/x"

    def test_ssl_verify_and_proxy_only_when_given(self):
        _, bare = self._build()
        assert "ssl_verify" not in bare.call_args.kwargs
        assert "proxy" not in bare.call_args.kwargs
        proxy = {"http": "http://p:1", "https": "http://p:1"}
        _, full = self._build(ssl_verify=False, proxy=proxy)
        assert full.call_args.kwargs["ssl_verify"] is False
        assert full.call_args.kwargs["proxy"] == proxy


class TestFalconClientAclose:
    async def test_aclose_is_idempotent(self):
        client = _bare_client()
        await client.aclose()
        await client.aclose()
        assert client._closed is True


class TestFalconClientPaginate:
    async def test_paginate_uses_named_service_style_and_kwargs(self):
        """paginate() resolves the service by name and passes style/page_size/fql through."""
        import falconpy

        calls = []

        class _FakeHosts:
            def __init__(self, auth_object):
                pass

            def query_devices_by_filter_scroll(self, **kw):
                calls.append(kw)
                return {"body": {"resources": ["h"], "meta": {"pagination": {"offset": ""}}}}

        with patch.object(falconpy, "Hosts", _FakeHosts):
            out = [
                x async for x in _bare_client().paginate(
                    "Hosts", "query_devices_by_filter_scroll",
                    style="scroll", page_size=7, fql_filter="f",
                )
            ]
        assert out == ["h"]
        assert calls == [{"limit": 7, "filter": "f"}]

    async def test_paginate_resolves_other_services_by_name(self):
        """paginate() calls the named service's op, not a fixed one (Alerts, offset style)."""
        import falconpy

        calls = []

        class _FakeAlerts:
            def __init__(self, auth_object):
                pass

            def query_alerts_v2(self, **kw):
                calls.append(kw)
                return {"body": {"resources": ["a1"], "meta": {"pagination": {"total": 1, "offset": 0}}}}

        with patch.object(falconpy, "Alerts", _FakeAlerts):
            out = [
                x async for x in _bare_client().paginate(
                    "Alerts", "query_alerts_v2", style="offset", page_size=5, fql_filter="g",
                )
            ]
        assert out == ["a1"]
        assert calls == [{"limit": 5, "filter": "g", "offset": 0}]
