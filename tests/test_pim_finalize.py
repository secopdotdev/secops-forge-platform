"""Unit tests for _finalize_contexts (azure-pim-requestor.py).

Verifies that both the activation and cancel paths in main() collect results
into all_results and close HTTP clients — the bug was that the cancel path
omitted this step, leaving the results table empty and leaking clients.
"""
from __future__ import annotations

import importlib.util
import pathlib
import sys as _sys

import pytest
from unittest.mock import AsyncMock, MagicMock

# Load the hyphenated script via importlib (same pattern as test_cap_duration.py).
_SCRIPT = pathlib.Path(__file__).parent.parent / "utilities" / "azure-pim-requestor.py"
_spec = importlib.util.spec_from_file_location("azure_pim_requestor", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
_sys.modules.setdefault("azure_pim_requestor", _mod)
_spec.loader.exec_module(_mod)

_TenantContext = _mod._TenantContext
_finalize_contexts = _mod._finalize_contexts


def _make_ctx(tenant_id: str, results: list, name: str = "") -> _TenantContext:
    """Build a minimal _TenantContext with a mock client and pre-populated results."""
    client = MagicMock()
    client.aclose = AsyncMock()
    name_map = {tenant_id.lower(): name} if name else {}
    return _TenantContext(
        tenant_id=tenant_id,
        client=client,
        pim=MagicMock(),
        results=results,
        name_map=name_map,
    )


@pytest.mark.asyncio
async def test_finalize_collects_results_into_all_results():
    """Results from each context must be appended to all_results."""
    ctx1 = _make_ctx("tid-1", [{"role": "Reader", "scope": "/", "status": "cancelled"}], name="T1")
    ctx2 = _make_ctx("tid-2", [{"role": "Contributor", "scope": "/subs/x", "status": "already-inactive"}])

    all_results: list = []
    await _finalize_contexts([ctx1, ctx2], all_results)

    assert len(all_results) == 2
    roles = {r["role"] for r in all_results}
    assert roles == {"Reader", "Contributor"}


@pytest.mark.asyncio
async def test_finalize_tags_tenant_label_on_results():
    """_tag_results should stamp a 'tenant' key using the name_map when available."""
    ctx = _make_ctx("aabbccdd-1234-1234-1234-aabbccddeeff", [{"role": "Owner", "scope": "/"}], name="Acme")

    all_results: list = []
    await _finalize_contexts([ctx], all_results)

    # tag_results uses the friendly name from name_map
    assert all_results[0].get("tenant") == "Acme"


@pytest.mark.asyncio
async def test_finalize_closes_all_clients():
    """aclose() must be awaited on every client regardless of result content."""
    ctx1 = _make_ctx("t1", [{"role": "A", "scope": "/", "status": "cancelled"}])
    ctx2 = _make_ctx("t2", [{"role": "B", "scope": "/", "status": "cancelled"}])

    await _finalize_contexts([ctx1, ctx2], [])

    ctx1.client.aclose.assert_awaited_once()
    ctx2.client.aclose.assert_awaited_once()


@pytest.mark.asyncio
async def test_finalize_swallows_aclose_error_and_continues():
    """A failing aclose() on one client must not prevent the next client from closing."""
    ctx_bad = _make_ctx("bad", [{"role": "X", "scope": "/", "status": "error"}])
    ctx_bad.client.aclose = AsyncMock(side_effect=RuntimeError("socket gone"))
    ctx_good = _make_ctx("good", [{"role": "Y", "scope": "/", "status": "cancelled"}])

    all_results: list = []
    # Must not raise
    await _finalize_contexts([ctx_bad, ctx_good], all_results)

    assert len(all_results) == 2
    ctx_good.client.aclose.assert_awaited_once()


@pytest.mark.asyncio
async def test_finalize_empty_contexts_is_noop():
    """Empty context list must leave all_results unchanged and not raise."""
    all_results: list = [{"role": "existing", "scope": "/", "status": "ok"}]
    await _finalize_contexts([], all_results)
    assert len(all_results) == 1
