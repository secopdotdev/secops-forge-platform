"""Server-side PIM justification maximum (500 chars): one shared validator, 422 before any network call."""
from __future__ import annotations

import asyncio
import importlib.util
import pathlib
import subprocess
import sys
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import api.pim as pim
from shared.pim_engine import MAX_JUSTIFICATION_CHARS, justification_error
from tests.test_api_pim import _fake_act, client, tmp_settings  # noqa: F401  (fixtures)


def _detail(n: int) -> str:
    return (f"Justification too long: {n} of 500 characters. "
            "Fix: shorten it to 500 characters or fewer.")


_REPO = pathlib.Path(__file__).resolve().parent.parent
_REAL_LOCAL = _REPO / "config.local.toml"


def _stat(path):
    try:
        st = path.stat()
        return (st.st_mtime_ns, st.st_size)
    except FileNotFoundError:
        return None


@pytest.fixture(scope="module", autouse=True)
def _real_config_untouched():
    """Guard: nothing in this file may touch the operator's real config.local.toml."""
    before = _stat(_REAL_LOCAL)
    yield
    assert _stat(_REAL_LOCAL) == before, "test file modified the real config.local.toml"


@pytest.fixture(autouse=True)
def _isolate_schedule_io(tmp_path, monkeypatch):
    """Config writes go to a temp root; the scheduled-task script and any spawn are faked/blocked."""
    monkeypatch.setattr("shared.config._repo_root", lambda: tmp_path)
    fake_sched = MagicMock(return_value=None)
    monkeypatch.setattr(pim, "_run_pim_schedule", fake_sched)

    def _no_spawn(*a, **k):
        raise AssertionError(f"unexpected process spawn: {a[:1]}")

    monkeypatch.setattr(subprocess, "run", _no_spawn)
    monkeypatch.setattr(subprocess, "Popen", _no_spawn)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _no_spawn)
    monkeypatch.setattr(asyncio, "create_subprocess_shell", _no_spawn)
    return fake_sched


ROLE = {"id": "entra|rdef-secrdr|/"}


def test_constant_and_validator():
    assert MAX_JUSTIFICATION_CHARS == 500
    assert justification_error(None) is None
    assert justification_error("x" * 500) is None
    assert justification_error("x" * 501) == _detail(501)
    assert justification_error("  " + "x" * 500 + "  ") is None  # stripped length
    assert justification_error("SOC shift") is None  # no server minimum
    assert justification_error("") is None and justification_error("  ") is None
    assert justification_error(5) is not None and justification_error(["a"]) is not None
    assert "x" * 50 not in (justification_error("x" * 600) or "")  # text never echoed


@pytest.mark.parametrize("confirm", [False, True])
async def test_activate_500_accepted(client, confirm):
    fake = _fake_act()
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)):
        r = await client.post("/api/pim/activate", json={
            "justification": "a" * 500, "roles": [ROLE], "confirm": confirm})
    assert r.status_code in (200, 202)


@pytest.mark.parametrize("confirm", [False, True])
@pytest.mark.parametrize("n", [501, 3000])
async def test_activate_too_long_422_before_network(client, confirm, n):
    with patch.object(pim, "_activator", AsyncMock(return_value=_fake_act())) as act:
        r = await client.post("/api/pim/activate", json={
            "justification": "a" * n, "roles": [ROLE], "confirm": confirm})
    assert r.status_code == 422
    assert r.json()["detail"] == _detail(n)
    act.assert_not_awaited()


async def test_activate_unicode_counted_as_characters(client):
    ok = "\U0001F600" * 500  # 500 characters, 2000 UTF-8 bytes
    with patch.object(pim, "_activator", AsyncMock(return_value=_fake_act())):
        r = await client.post("/api/pim/activate", json={"justification": ok, "roles": [ROLE]})
        assert r.status_code == 200
        r = await client.post("/api/pim/activate", json={"justification": ok + "é", "roles": [ROLE]})
    assert r.status_code == 422 and r.json()["detail"] == _detail(501)


@pytest.mark.parametrize("confirm", [False, True])
async def test_padding_is_stripped_and_forwarded_stripped(client, confirm):
    fake = _fake_act()
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)) as act:
        r = await client.post("/api/pim/activate", json={
            "justification": " " * 50 + "a" * 500 + " " * 50, "roles": [ROLE], "confirm": confirm})
        assert r.status_code in (200, 202)
        if confirm:  # let the background job run to its activator call
            import asyncio
            for _ in range(50):
                if act.await_args_list:
                    break
                await asyncio.sleep(0.05)
    sent = {c.kwargs["justification"] for c in act.await_args_list if "justification" in c.kwargs}
    assert sent and all(x == "a" * 500 for x in sent)
    with patch.object(pim, "_activator", AsyncMock(return_value=fake)) as act:
        r = await client.post("/api/pim/activate", json={
            "justification": " " * 50 + "a" * 501 + " " * 50, "roles": [ROLE], "confirm": confirm})
    assert r.status_code == 422 and r.json()["detail"] == _detail(501)
    act.assert_not_awaited()


async def test_ir_padding_forwarded_stripped(client):
    with patch.object(pim, "_activate_set", AsyncMock(return_value={"results": []})) as aset:
        r = await client.post("/api/pim/activate-ir", json={"justification": "  " + "a" * 500 + "  "})
    assert r.status_code == 200
    assert aset.await_args.args[0] == "a" * 500


async def test_deactivate_too_long_422_zero_calls(client):
    with patch.object(pim, "_activator", AsyncMock(return_value=_fake_act())) as act, \
         patch.object(pim, "_list_active_all_tenants", AsyncMock(return_value=([], []))) as lst:
        r = await client.post("/api/pim/deactivate", json={"ids": ["x"], "justification": "a" * 501})
    assert r.status_code == 422 and r.json()["detail"] == _detail(501)
    act.assert_not_awaited()
    lst.assert_not_awaited()


async def test_deactivate_padding_forwarded_stripped(client):
    with patch.object(pim, "_activator", AsyncMock(return_value=_fake_act())) as act:
        r = await client.post("/api/pim/deactivate", json={
            "ids": ["x"], "justification": " " * 20 + "a" * 500 + " " * 20})
    assert r.status_code != 422
    sent = [c.kwargs["justification"] for c in act.await_args_list if "justification" in c.kwargs]
    assert sent and all(x == "a" * 500 for x in sent)


async def test_empty_and_whitespace_unchanged(client):
    for text in ("", "   "):
        r = await client.post("/api/pim/activate", json={"justification": text, "roles": []})
        assert r.status_code == 422 and r.json()["detail"] == "justification is required"
        r = await client.post("/api/pim/activate-ir", json={"justification": text})
        assert r.status_code == 422 and r.json()["detail"] == "justification is required"
    r = await client.post("/api/pim/activate", json={"roles": []})  # missing: pydantic 422, as today
    assert r.status_code == 422 and isinstance(r.json()["detail"], list)


async def test_short_justification_accepted_no_server_minimum(client):
    with patch.object(pim, "_activator", AsyncMock(return_value=_fake_act())):
        r = await client.post("/api/pim/activate", json={"justification": "SOC shift", "roles": [ROLE]})
    assert r.status_code == 200


@pytest.mark.parametrize("confirm", [False, True])
async def test_activate_ir(client, confirm):
    with patch.object(pim, "_activator", AsyncMock(return_value=_fake_act())) as act:
        r = await client.post("/api/pim/activate-ir", json={"justification": "a" * 501, "confirm": confirm})
        assert r.status_code == 422 and r.json()["detail"] == _detail(501)
        act.assert_not_awaited()
        r = await client.post("/api/pim/activate-ir", json={"justification": "a" * 500, "confirm": confirm})
    assert r.status_code == 200


async def test_settings_default_justification(client):
    r = await client.put("/api/pim/settings", json={"default_justification": "a" * 501})
    assert r.status_code == 422 and r.json()["detail"] == _detail(501)
    r = await client.get("/api/pim/settings")
    assert r.json()["default_justification"] != "a" * 501  # nothing persisted
    r = await client.put("/api/pim/settings", json={"default_justification": "a" * 500})
    assert r.status_code == 200 and r.json()["default_justification"] == "a" * 500
    r = await client.put("/api/pim/settings", json={"default_justification": 7})
    assert r.status_code == 422
    r = await client.put("/api/pim/settings", json={"ir_duration_hours": 2})  # missing: as today
    assert r.status_code == 200
    r = await client.get("/api/pim/settings")
    assert r.json()["max_justification_chars"] == 500


async def test_schedule_justification(client):
    r = await client.put("/api/pim/schedule", json={
        "enabled": False, "time": "08:00", "justification": "a" * 501})
    assert r.status_code == 422 and r.json()["detail"] == _detail(501)


def _store_default(path, text):
    import json
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"default_justification": text}), encoding="utf-8")


async def test_settings_stores_stripped_default(client):
    r = await client.put("/api/pim/settings", json={"default_justification": "  " + "a" * 500 + "  "})
    assert r.status_code == 200 and r.json()["default_justification"] == "a" * 500


async def test_settings_grandfathered_over_limit_default(client, tmp_settings):
    long = "b" * 900
    _store_default(tmp_settings, long)
    g = (await client.get("/api/pim/settings")).json()
    assert g["default_justification"] == long and g["default_justification_too_long"] is True
    # full-body PUT echoing the stored default while changing another key: allowed, value kept
    r = await client.put("/api/pim/settings", json={"default_justification": long, "ir_duration_hours": 2})
    assert r.status_code == 200 and r.json()["default_justification"] == long
    assert r.json()["ir_duration_hours"] == 2
    # a NEW over-limit value is rejected, stored one untouched
    r = await client.put("/api/pim/settings", json={"default_justification": "c" * 901})
    assert r.status_code == 422 and r.json()["detail"] == _detail(901)
    assert (await client.get("/api/pim/settings")).json()["default_justification"] == long
    # shortening works and clears the flag
    r = await client.put("/api/pim/settings", json={"default_justification": "short enough"})
    assert r.status_code == 200 and r.json()["default_justification_too_long"] is False
    assert (await client.get("/api/pim/settings")).json()["default_justification_too_long"] is False


async def test_schedule_valid_goes_to_temp_root_with_stripped_value(client, tmp_path, _isolate_schedule_io):
    r = await client.put("/api/pim/schedule", json={
        "enabled": False, "time": "08:00", "justification": "  " + "a" * 500 + "  "})
    assert r.status_code == 200
    assert ("a" * 500) in (tmp_path / "config.local.toml").read_text(encoding="utf-8")
    assert _stat(_REAL_LOCAL) == _stat(_REAL_LOCAL)  # real file guarded by the module fixture
    assert _isolate_schedule_io.called  # the fake ran, not the real script


# --- CLI / scheduled-task entry (single choke point: main of the requestor) ----------------

_SCRIPT = _REPO / "utilities" / "azure-pim-requestor.py"
_spec = importlib.util.spec_from_file_location("azure_pim_requestor_jlimit", _SCRIPT)
_cli = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("azure_pim_requestor_jlimit", _cli)
_spec.loader.exec_module(_cli)


@pytest.fixture
def cli_main(tmp_path, monkeypatch):
    """Run the real main() against a temp config root and a fake activator; no dotenv, no network."""
    from shared.config import load as real_load
    monkeypatch.setattr(_cli, "load_bootstrap_identity", lambda: None)
    monkeypatch.setattr(_cli, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(_cli, "load_config", lambda: real_load(tmp_path))
    for var in ("PIM_JUSTIFICATION",):
        monkeypatch.delenv(var, raising=False)
    fake_auth = AsyncMock(side_effect=RuntimeError("stop-after-gate"))
    monkeypatch.setattr(_cli, "_auth_tenant", fake_auth)
    monkeypatch.setattr(_cli, "PIMActivator", MagicMock())

    async def run(*argv):
        monkeypatch.setattr(sys, "argv", ["azure-pim-requestor.py", *argv])
        return await _cli.main()  # past the gate main() reports the faked auth failure itself

    run.auth = fake_auth
    run.activator = _cli.PIMActivator
    return run


@pytest.mark.parametrize("n", [501, 900])
async def test_cli_rejects_too_long_one_line_no_azure(cli_main, capsys, n):
    rc = await cli_main("--justification", "a" * n)
    assert rc == 2
    err = capsys.readouterr().err
    assert err.strip() == _detail(n) and "\n" not in err.strip()
    cli_main.auth.assert_not_awaited()
    cli_main.activator.assert_not_called()


async def test_cli_scheduled_stored_value_via_env_default_rejected(cli_main, monkeypatch, capsys):
    monkeypatch.setenv("PIM_JUSTIFICATION", "z" * 900)  # the default the scheduled task replays
    assert await cli_main() == 2
    assert capsys.readouterr().err.strip() == _detail(900)
    cli_main.auth.assert_not_awaited()


@pytest.mark.parametrize("text", ["a" * 500, "SOC shift", "  " + "a" * 500 + "  "])
async def test_cli_accepts_up_to_500_and_short(cli_main, text):
    rc = await cli_main("--justification", text)
    assert rc != 2 and cli_main.auth.await_count == 1  # gate passed; reached the (fake) auth phase
    assert cli_main.auth.await_args.args[0].justification == text.strip()


def test_cli_gate_does_not_block_cancel_with_an_over_limit_stored_default():
    ns = MagicMock(justification="a" * 900, cancel=True)
    assert _cli._justification_gate(ns) is None


def test_cli_gate_still_blocks_a_non_cancel_over_limit_value():
    ns = MagicMock(justification="a" * 900, cancel=False)
    assert _cli._justification_gate(ns) == 2


def test_cli_gate_strips_what_is_sent():
    ns = MagicMock(justification="  " + "a" * 500 + "  ")
    assert _cli._justification_gate(ns) is None and ns.justification == "a" * 500
