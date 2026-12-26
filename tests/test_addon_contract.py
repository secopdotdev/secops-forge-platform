"""Contract every discovered addon must satisfy — the gate that keeps a new addon from
shipping a fake/no-op write path (AF-03) or a non-JSON-safe result (AF-06)."""
import json

import pytest

from shared.addons.context import AddonContext
from shared.addons.dispatch import call_addon
from shared.addons.registry import discover_addon_tree
from shared.addons.serialize import to_action_payload

ADDONS = discover_addon_tree(strict=True)
RW = [a for a in ADDONS if a.tier in ("rw", "auto_rw")]


def _sample_input(a):
    if a.input is None:
        return None
    if a.input.kind == "tokens":
        return "host-a"
    cols = a.input.id_columns
    if a.input.kind == "frozen_csv":
        return ",".join(cols) + "\n" + ",".join(["00000000-0000-0000-0000-000000000001", "1"][: len(cols)]) + "\n"
    return f"{cols[0]}\n{'a' * 40}\n"


def _required_params(a):
    out = {}
    for p in a.params:
        if p.required:
            out[p.name] = p.choices[0] if p.choices else ("1" if p.type == "int" else "x")
    return out


@pytest.fixture(autouse=True)
def _no_unlock(monkeypatch):
    import shared.secrets as s

    async def boom(*a, **k):
        raise AssertionError("addon called unlock_rw()")
    monkeypatch.setattr(s, "unlock_rw", boom)


@pytest.mark.asyncio
@pytest.mark.parametrize("addon", RW, ids=lambda a: a.id)
async def test_rw_submit_offline_never_reports_ok(addon):
    try:
        result = await call_addon(addon, AddonContext(env={}), params=_required_params(addon),
                                  dry_run=False, input_text=_sample_input(addon),
                                  script_text="Get-Date" if addon.script else None)
    except Exception:
        return  # failing loudly is correct
    rows = to_action_payload(result)["rows"]
    assert rows, f"{addon.id}: SUBMIT with no credentials returned [] — silent no-op"
    assert all(r.get("status") != "ok" for r in rows), f"{addon.id}: reported ok with no credentials"


@pytest.mark.asyncio
@pytest.mark.parametrize("addon", [a for a in RW if a.input is not None], ids=lambda a: a.id)
async def test_input_addon_stage_rows_carry_target_id(addon, monkeypatch):
    try:
        result = await call_addon(addon, AddonContext(env={}), params=_required_params(addon),
                                  dry_run=True, input_text=_sample_input(addon),
                                  script_text="Get-Date" if addon.script else None)
    except Exception:
        pytest.skip(f"{addon.id}: STAGE needs RO credentials offline (raises loudly — acceptable)")
    for r in to_action_payload(result)["rows"]:
        assert r.get("target_id"), f"{addon.id}: STAGE row without target_id"


def test_every_chain_carries_an_id_column_the_target_accepts():  # OD-2
    import api.actions as act
    for src, chains in act._CHAINS.items():
        for c in chains:
            target = act._ALL_SPECS_BY_ID[c.target]
            assert target.input is not None, f"{src}->{c.target}: target has no InputSpec"
            assert set(c.target_columns) & set(target.input.id_columns), \
                f"{src}->{c.target}: chain columns {c.target_columns} carry none of {target.input.id_columns}"


@pytest.mark.asyncio
async def test_risky_user_check_rows_always_populate_an_id(monkeypatch):  # OD-2 producer side
    """A riskyUser with a blank userPrincipalName (deleted/guest user) must still carry user_id,
    and the chain carries both columns, so disable-entra-user never 422s on a producer row."""
    import api.actions as act
    from unittest.mock import AsyncMock, MagicMock

    chain = next(c for c in act._CHAINS["risky-user-check"] if c.target == "disable-entra-user")
    assert set(chain.source_columns) == {"upn", "user_id"}
    import sys
    addon = {a.id: a for a in ADDONS}["risky-user-check"]
    mod = sys.modules[addon.run.__module__]._module

    # Mock GraphClient.list_risky_users to yield test data
    test_users = [
        {"userPrincipalName": "", "id": "1111", "riskLevel": "high"},
        {"userPrincipalName": "a@x.com", "id": "", "riskLevel": "high"},
        {"userPrincipalName": "", "id": "", "riskLevel": "high"}
    ]

    async def mock_list_risky_users(**kwargs):
        for user in test_users:
            yield user

    mock_graph = MagicMock()
    mock_graph.list_risky_users = mock_list_risky_users
    mock_graph.__aenter__ = AsyncMock(return_value=mock_graph)
    mock_graph.__aexit__ = AsyncMock(return_value=None)

    rows = await mod.check_risky_users(mock_graph, [], all_risky=True, include_sentinel=False)
    assert all(r["upn"] or r["user_id"] for r in rows), "producer emitted a row with no id"


@pytest.mark.asyncio
@pytest.mark.parametrize("addon", [a for a in ADDONS if a.tier == "ro"], ids=lambda a: a.id)
async def test_ro_offline_result_is_json_safe(addon):
    try:
        result = await call_addon(addon, AddonContext(env={}), params=_required_params(addon))
    except Exception:
        return
    json.dumps(to_action_payload(result), allow_nan=False)
