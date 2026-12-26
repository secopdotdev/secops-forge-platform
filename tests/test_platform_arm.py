from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

from shared.config import AppConfig


class TestArmClientPaginate:
    async def test_delegates_to_paginate_arm(self):
        from shared.platform.arm import ArmClient

        cfg = AppConfig()
        client = ArmClient(cfg)
        client._client = MagicMock()

        async def fake_paginate_arm(*args, **kwargs):
            yield {"id": "r1"}

        with patch.object(client, "_token", new=AsyncMock(return_value="tok")), \
             patch("shared.platform.arm.paginate_arm", new=fake_paginate_arm):
            items = [i async for i in client.paginate("/subscriptions/x/resources")]
            assert items == [{"id": "r1"}]


class TestArmClientQueryResourceGraph:
    async def test_posts_resourcegraph_query(self):
        from shared.platform.arm import ArmClient

        cfg = AppConfig()
        client = ArmClient(cfg)
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        resp.json = MagicMock(return_value={"data": [{"id": "res-1"}]})
        with patch.object(client, "post", new=AsyncMock(return_value=resp)) as mock_post:
            rows = await client.query_resource_graph("Resources | take 1", ["sub-1"])
            mock_post.assert_awaited_once_with(
                "/providers/Microsoft.ResourceGraph/resources?api-version=2021-03-01",
                json={"query": "Resources | take 1", "subscriptions": ["sub-1"]},
            )
            assert rows == [{"id": "res-1"}]


class TestArmClientFromApp:
    def test_from_app_sets_app_and_returns_new_instance(self):
        from shared.platform.arm import ArmClient

        cfg = AppConfig()
        fake_app = object()
        client = ArmClient.from_app(cfg, fake_app)

        assert isinstance(client, ArmClient)
        assert client.app is fake_app
