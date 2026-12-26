from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

from shared.config import AppConfig


class TestSentinelClientRunKql:
    async def test_delegates_to_shared_sentinel_query_workspace(self):
        from shared.platform.sentinel import SentinelClient

        cfg = AppConfig()
        client = SentinelClient(cfg)
        client._workspace_id = "ws-1"
        client._client = MagicMock()

        with patch.object(client, "_token", new=AsyncMock(return_value="tok")), \
             patch("shared.platform.sentinel.query_workspace", new=AsyncMock(return_value=[{"a": 1}])) as mock_qw:
            rows = await client.run_kql("SigninLogs | take 1", timespan="P1D")
            mock_qw.assert_awaited_once_with(
                client._client, "tok", "ws-1", "SigninLogs | take 1", timespan="P1D"
            )
            assert rows == [{"a": 1}]


class TestSentinelClientFromEnv:
    def test_from_env_reads_workspace_and_credential_fallback_chain(self, monkeypatch):
        monkeypatch.setenv("SENTINEL_WORKSPACE_ID", "ws-9")
        monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "cid")
        monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "csecret")
        monkeypatch.setenv("DEFENDER_TENANT_ID", "tid")
        from shared.platform.sentinel import SentinelClient

        with patch("shared.platform.sentinel.get_confidential_app") as mock_app:
            mock_app.return_value = MagicMock()
            client = SentinelClient.from_env(AppConfig())
            assert client._workspace_id == "ws-9"
            mock_app.assert_called_once()


class TestSentinelClientFromApp:
    def test_from_app_sets_app_leaves_workspace_id_empty(self):
        from shared.platform.sentinel import SentinelClient

        cfg = AppConfig()
        fake_app = object()
        client = SentinelClient.from_app(cfg, fake_app)

        assert isinstance(client, SentinelClient)
        assert client.app is fake_app
        assert client.workspace_id == ""  # from_app never sets workspace_id -- caller's job
