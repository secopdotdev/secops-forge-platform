"""CLI target validation is opt in and passes the RO context client."""
import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest


@pytest.mark.asyncio
async def test_cli_validate_target_passes_graph_and_tenant(monkeypatch, tmp_path):
    path = Path(__file__).resolve().parents[1] / "utilities/sentinel-analytics-bridge.py"
    spec = importlib.util.spec_from_file_location("sentinel_bridge_cli", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(sys, "argv", [str(path), "--validate-target", "--output-dir", str(tmp_path / "run")])
    monkeypatch.setattr(module, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(module, "getenv_required", lambda name: name)
    graph = object()
    ctx = SimpleNamespace(sentinel_arm=object(), graph=graph, tenant_id=lambda: "tenant-a",
                          aclose=AsyncMock())
    monkeypatch.setattr(module.AddonContext, "from_env", AsyncMock(return_value=ctx))
    monkeypatch.setattr(module, "bridge_rules", AsyncMock(return_value={"summary": {"translated": 0, "errors": 0}, "rules": []}))
    assert await module.main() == 0
    assert module.bridge_rules.await_args.kwargs == {"graph": graph, "target_tenant_id": "tenant-a"}
