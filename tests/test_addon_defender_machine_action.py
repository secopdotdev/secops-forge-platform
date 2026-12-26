"""Tests for the defender-machine-action AddonSpec."""
import asyncio
import sys
import types
from unittest.mock import AsyncMock, MagicMock, create_autospec

import pytest

from shared.addons.context import AddonContext
from shared.addons.dispatch import call_addon
from shared.addons.registry import discover_addon_tree
from shared.platform.defender import DefenderClient
from shared.result import MachineActionResultRow

ID40 = "a" * 40


def test_defender_machine_action_addon_registered():
    from shared.addons.registry import discover_addon_tree
    addons = {a.id: a for a in discover_addon_tree()}
    assert "defender-machine-action" in addons
    assert addons["defender-machine-action"].category == "response"
    assert addons["defender-machine-action"].tier == "rw"


def test_defender_machine_action_offline_returns_empty_list():
    from shared.addons.registry import discover_addon_tree
    from shared.addons.context import AddonContext
    from shared.config import load as load_config
    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    # ctx.defender is None — must return []
    result = asyncio.run(addons["defender-machine-action"].run(ctx, action="isolate"))
    assert result == []


def test_defender_machine_action_dry_run_returns_preview():
    from shared.addons.registry import discover_addon_tree
    from shared.addons.context import AddonContext
    from shared.config import load as load_config
    import unittest.mock as mock
    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    ctx.defender = mock.MagicMock()
    result = asyncio.run(
        addons["defender-machine-action"].run(
            ctx, dry_run=True, action="scan", scan_type="Full"
        )
    )
    assert isinstance(result, list)
    assert len(result) == 1
    assert result[0]["status"] == "dry-run"
    assert result[0]["action"] == "scan"


# ---------------------------------------------------------------------------
# Further tests: in-process core via call_addon
# ---------------------------------------------------------------------------

def _addon():
    return {a.id: a for a in discover_addon_tree()}["defender-machine-action"]


def _m():
    return sys.modules[_addon().run.__module__]


@pytest.mark.asyncio
async def test_submit_requires_comment():
    from shared.addons.inputs import AddonInputError
    with pytest.raises(AddonInputError, match="comment"):
        await call_addon(_addon(), AddonContext(), params={"action": "isolate"}, dry_run=False,
                         input_text="device_id\n" + "a" * 40 + "\n")


@pytest.mark.asyncio
async def test_submit_keys_rows_on_raw_target(monkeypatch):
    m = _m()

    async def resolve(pairs, action):
        return [("host-a", "b" * 40, "")], [MachineActionResultRow.error(device_id="host-z", action=action, detail="none")]

    async def execute(cfg, resolved, action, comment, **kw):
        return [MachineActionResultRow(device_id=n, action=action, status="ok", detail="") for _, n, _ in resolved]
    monkeypatch.setattr(m._module, "resolve_machine_targets", resolve)
    monkeypatch.setattr(m._module, "execute_machine_actions", execute)
    ctx = AddonContext(env={"DEFENDER_RW_CLIENT_ID": "i", "DEFENDER_RW_CLIENT_SECRET": "s",
                            "DEFENDER_TENANT_ID": "t"})
    monkeypatch.setattr(ctx, "app_for", lambda *a, **k: object())
    rows = await call_addon(_addon(), ctx, params={"action": "isolate", "comment": "IR-1"},
                            dry_run=False, input_text="hostname\nhost-a\nhost-z\n")
    assert {r["target_id"]: r["status"] for r in rows} == {"host-a": "ok", "host-z": "error"}


@pytest.mark.asyncio
async def test_submit_credentialed_uses_real_defender_client(monkeypatch):
    """Credentialed-branch regression guard (AF-19 global-constraints rule): the
    restored incident-response/defender-machine-action.py's execute_machine_actions()
    builds a DefenderClient(cfg) and sets `_app = app` internally — a wrapper that
    still passed the old (client, token, ...) shape, or a stale _run_action() arity,
    would raise TypeError deep inside asyncio.gather(..., return_exceptions=True),
    which execute_machine_actions swallows into a per-row "unexpected error" instead
    of a loud failure. This test exercises the REAL resolve_machine_targets() and
    execute_machine_actions() (never patches either) against a
    create_autospec(DefenderClient) whose .post/.get are faked as the real
    submit -> poll(Succeeded) HTTP edge, and asserts an "ok" row plus exactly one
    submit + one poll call.
    """
    m = _m()
    calls = []

    mock_defender = create_autospec(DefenderClient, instance=True)
    mock_defender.aclose = AsyncMock()

    async def _fake_post(path, *, json=None):
        calls.append(("post", path))
        resp = MagicMock()
        resp.status_code = 201
        resp.text = ""
        resp.json.return_value = {"id": "action-1"}
        return resp

    async def _fake_get(path, **kwargs):
        calls.append(("get", path))
        resp = MagicMock()
        resp.status_code = 200
        resp.text = ""
        resp.json.return_value = {"status": "Succeeded"}
        return resp

    mock_defender.post = AsyncMock(side_effect=_fake_post)
    mock_defender.get = AsyncMock(side_effect=_fake_get)
    # Patch the GLOBAL DefenderClient.from_app (not m._module.DefenderClient):
    # the addon now builds its write client via ctx.client("defender", write=True),
    # which resolves the class lazily through the platform registry
    # (importlib.import_module("shared.platform.defender")) -- the SAME class
    # object as DefenderClient, but never the addon module's own (now-unused for
    # this path) name binding.
    monkeypatch.setattr(DefenderClient, "from_app", lambda cfg, app: mock_defender)

    ctx = AddonContext(env={"DEFENDER_RW_CLIENT_ID": "i", "DEFENDER_RW_CLIENT_SECRET": "s",
                            "DEFENDER_TENANT_ID": "t"})
    app_for_calls = []

    def fake_app_for(service, *, write, tenant_id=None):
        app_for_calls.append((service, write))
        return object()  # skip real MSAL app build
    monkeypatch.setattr(ctx, "app_for", fake_app_for)

    rows = await call_addon(_addon(), ctx, params={"action": "isolate", "comment": "IR-1"},
                            dry_run=False, input_text=f"device_id\n{ID40}\n")

    assert calls == [("post", f"/machines/{ID40}/isolate"), ("get", "/machineactions/action-1")]
    assert {r["target_id"]: r["status"] for r in rows} == {ID40: "ok"}
    mock_defender.aclose.assert_awaited_once()
    assert app_for_calls == [("DEFENDER", True)]  # RW write credential tier


# ---------------------------------------------------------------------------
# Fix round 1: main()'s SUBMIT loop must delegate to execute_machine_actions(),
# not re-implement submit/poll/progress inline (a prior version had both --
# silent-drift risk).
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_main_submit_delegates_to_execute_machine_actions(monkeypatch, tmp_path):
    """incident-response/defender-machine-action.py's main() (CLI path) must call
    the SAME execute_machine_actions() core the addon wrapper uses, passing the
    client built via ctx.client("defender", write=True) via the `defender=` kwarg
    -- never a second, hand-rolled submit/poll/progress loop. Spied with
    create_autospec (the real signature), never a bare lambda, so an
    arity/kwarg-name regression fails loudly instead of silently matching.

    Retargeted (R-14) off the pre-migration DefenderClient.from_env(...) patch
    target: main() now builds its write client via AddonContext + ctx.client(),
    which resolves to AddonContext.app_for(...) -> DefenderClient.from_app(...)
    (same class object as mod.DefenderClient -- the registry loads it lazily
    from the same module), never DefenderClient.from_env(...).
    """
    mod = _m()._module
    sentinel_defender = object()

    monkeypatch.setattr(mod.DefenderClient, "from_app", lambda cfg, app: sentinel_defender)
    monkeypatch.setattr(AddonContext, "app_for",
                        lambda self, service, *, write, tenant_id=None: object())
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())

    spy = create_autospec(mod.execute_machine_actions)

    async def _spy_result(*a, **k):
        return [mod.MachineActionResultRow.ok(device_id=ID40, action="scan")]
    spy.side_effect = _spy_result
    monkeypatch.setattr(mod, "execute_machine_actions", spy)
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "x.csv")
    monkeypatch.setattr("sys.argv", [
        "defender-machine-action.py", "--action", "scan", "--device-ids", ID40,
        "--comment", "x", "--execute", "--yes",
    ])

    cfg = types.SimpleNamespace(defender=types.SimpleNamespace())
    rc = await mod.main(cfg)

    assert rc == 0
    spy.assert_awaited_once()
    _, kwargs = spy.call_args
    assert kwargs.get("defender") is sentinel_defender, (
        "main() must pass the open DefenderClient.from_env(...) client into "
        "execute_machine_actions(defender=...), not build/use a second one"
    )
    # Never both: an app= AND a defender= would mean main() built its own
    # second client instead of reusing the injected one.
    assert kwargs.get("app") is None


@pytest.mark.asyncio
async def test_execute_machine_actions_never_closes_an_injected_client():
    """The `defender=` (injected/caller-owned) path must NOT call .aclose() --
    only the `app=` (function-owns-the-client) path may. Exercises the REAL
    execute_machine_actions() against a create_autospec(DefenderClient) whose
    .post/.get are faked as a real submit -> poll(Succeeded) edge."""
    mod = _m()._module

    mock_defender = create_autospec(DefenderClient, instance=True)
    mock_defender.aclose = AsyncMock()

    async def _fake_post(path, *, json=None):
        resp = MagicMock()
        resp.status_code = 201
        resp.text = ""
        resp.json.return_value = {"id": "action-1"}
        return resp

    async def _fake_get(path, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.text = ""
        resp.json.return_value = {"status": "Succeeded"}
        return resp

    mock_defender.post = AsyncMock(side_effect=_fake_post)
    mock_defender.get = AsyncMock(side_effect=_fake_get)

    rows = await mod.execute_machine_actions(
        None, [(ID40, ID40, "")], "isolate", "x",
        isolation_type=None, scan_type=None, poll_timeout=300, concurrency=1,
        defender=mock_defender,
    )

    assert [r.status for r in rows] == ["ok"]
    mock_defender.aclose.assert_not_awaited()


@pytest.mark.asyncio
async def test_execute_machine_actions_raises_typeerror_when_both_defender_and_app_given():
    mod = _m()._module
    mock_defender = create_autospec(DefenderClient, instance=True)
    with pytest.raises(TypeError):
        await mod.execute_machine_actions(
            None, [(ID40, ID40, "")], "isolate", "x",
            isolation_type=None, scan_type=None, poll_timeout=300, concurrency=1,
            defender=mock_defender, app=object(),
        )


@pytest.mark.asyncio
async def test_execute_machine_actions_raises_typeerror_when_neither_defender_nor_app_given():
    mod = _m()._module
    with pytest.raises(TypeError):
        await mod.execute_machine_actions(
            None, [(ID40, ID40, "")], "isolate", "x",
            isolation_type=None, scan_type=None, poll_timeout=300, concurrency=1,
        )
