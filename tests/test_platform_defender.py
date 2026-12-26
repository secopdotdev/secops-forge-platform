from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

from shared.config import AppConfig


class TestDefenderClientScopeIsolation:
    def test_defender_scope_and_base_differ_from_graph(self):
        from shared.platform.defender import DefenderClient
        from shared.platform.graph import GraphClient

        assert DefenderClient._base != GraphClient._base
        assert DefenderClient._scope != GraphClient._scope
        assert DefenderClient._base == "https://api.security.microsoft.com"
        assert DefenderClient._scope == "https://api.security.microsoft.com/.default"


class TestDefenderClientIsolateMachine:
    async def test_posts_isolate_endpoint_with_comment(self):
        from shared.platform.defender import DefenderClient

        cfg = AppConfig()
        client = DefenderClient(cfg)
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        resp.json = MagicMock(return_value={"id": "action-1", "status": "Pending"})
        with patch.object(client, "post", new=AsyncMock(return_value=resp)) as mock_post:
            result = await client.isolate_machine("machine-1", comment="incident IR-42")
            mock_post.assert_awaited_once_with(
                "/api/machines/machine-1/isolate",
                json={"Comment": "incident IR-42", "IsolationType": "Full"},
            )
            assert result == {"id": "action-1", "status": "Pending"}


class TestDefenderClientRunHuntingQuery:
    async def test_posts_advancedqueries_run(self):
        from shared.platform.defender import DefenderClient

        cfg = AppConfig()
        client = DefenderClient(cfg)
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        resp.json = MagicMock(return_value={"Results": [{"a": 1}]})
        with patch.object(client, "post", new=AsyncMock(return_value=resp)) as mock_post:
            rows = await client.run_hunting_query("DeviceEvents | take 1")
            mock_post.assert_awaited_once_with(
                "/api/advancedqueries/run", json={"Query": "DeviceEvents | take 1"}
            )
            assert rows == [{"a": 1}]


class TestDefenderClientGetMachineById:
    async def test_gets_machine_by_id_endpoint(self):
        from shared.platform.defender import DefenderClient

        cfg = AppConfig()
        client = DefenderClient(cfg)
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        resp.json = MagicMock(return_value={"id": "abc123", "computerDnsName": "host1"})
        with patch.object(client, "get", new=AsyncMock(return_value=resp)) as mock_get:
            result = await client.get_machine_by_id("abc123")
            mock_get.assert_awaited_once_with("/api/machines/abc123")
            assert result == {"id": "abc123", "computerDnsName": "host1"}


class TestDefenderClientRegionalBaseUrlOverride:
    def test_from_env_reads_defender_base_url_override(self, monkeypatch):
        monkeypatch.setenv("DEFENDER_BASE_URL", "https://api-us.security.microsoft.com")
        monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "cid")
        monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "csecret")
        monkeypatch.setenv("DEFENDER_TENANT_ID", "tid")
        from shared.platform.defender import DefenderClient
        with patch("shared.platform.defender.get_confidential_app"):
            client = DefenderClient.from_env(AppConfig())
            assert client._base == "https://api-us.security.microsoft.com"

    def test_from_env_defaults_to_class_base_when_unset(self, monkeypatch):
        monkeypatch.delenv("DEFENDER_BASE_URL", raising=False)
        monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "cid")
        monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "csecret")
        monkeypatch.setenv("DEFENDER_TENANT_ID", "tid")
        from shared.platform.defender import DefenderClient
        with patch("shared.platform.defender.get_confidential_app"):
            client = DefenderClient.from_env(AppConfig())
            assert client._base == "https://api.security.microsoft.com"


class TestDefenderClientFromApp:
    def test_from_app_sets_app_and_returns_new_instance(self):
        from shared.platform.defender import DefenderClient

        cfg = AppConfig()
        fake_app = object()
        client = DefenderClient.from_app(cfg, fake_app)

        assert isinstance(client, DefenderClient)
        assert client.app is fake_app


class TestDefenderClientFromAppOverrides:
    def test_scope_override(self):
        from shared.platform.defender import DefenderClient

        c = DefenderClient.from_app(AppConfig(), object(), scope="S")
        assert c._scope == "S"

    def test_default_scope_and_base_untouched(self):
        from shared.platform.defender import DefenderClient

        app = object()
        c = DefenderClient.from_app(AppConfig(), app)
        assert c._scope == DefenderClient._scope
        assert c._base == DefenderClient._base
        assert c._app is app

    def test_base_override(self):
        from shared.platform.defender import DefenderClient

        c = DefenderClient.from_app(AppConfig(), object(), base="B")
        assert c._base == "B"

    def test_from_env_still_applies_env_overrides(self, monkeypatch):
        from shared.platform.defender import DefenderClient

        monkeypatch.setenv("DEFENDER_BASE_URL", "https://example.base")
        monkeypatch.setenv("DEFENDER_VULN_SCOPE", "https://example.scope/.default")
        monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "cid")
        monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "sec")
        monkeypatch.setenv("DEFENDER_TENANT_ID", "tid")
        with patch("shared.platform.defender.get_confidential_app", return_value=object()):
            c = DefenderClient.from_env(AppConfig())
        assert c._base == "https://example.base"
        assert c._scope == "https://example.scope/.default"

    def test_empty_string_scope_is_applied(self):
        from shared.platform.defender import DefenderClient

        assert DefenderClient.from_app(AppConfig(), object(), scope="")._scope == ""

    def test_empty_string_base_is_applied(self):
        from shared.platform.defender import DefenderClient

        assert DefenderClient.from_app(AppConfig(), object(), base="")._base == ""
