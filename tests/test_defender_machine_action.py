"""Tests for incident-response/defender-machine-action.py.

Hermetic — retry_send + auth + unlock_rw mocked. Coverage: exact _ACTION_SPEC path casing,
securitycenter scope assertion, dry-run default (no API call), stop-quarantine-without-sha1
(error, no submit), submit->poll(Succeeded)->ok, poll timeout, non-2xx submit.
"""
from __future__ import annotations

import importlib.util
import types
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, create_autospec

import pytest

from shared.addons.context import AddonContext
from shared.platform.defender import DefenderClient


def _import_module():
    script = (
        Path(__file__).resolve().parent.parent / "incident-response" / "defender-machine-action.py"
    )
    spec = importlib.util.spec_from_file_location("defender_machine_action", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_module()


class _FakeResp:
    def __init__(self, payload, status_code=200, text=""):
        self._payload = payload
        self.status_code = status_code
        self.text = text

    def json(self):
        return self._payload


def _cfg():
    return types.SimpleNamespace(defender=types.SimpleNamespace())


# Realistic 40-char hex MDE device IDs for fixtures
_DEV1 = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
_DEV2 = "b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3"


# ---------------------------------------------------------------------------
# Action spec — exact casing
# ---------------------------------------------------------------------------

def test_action_spec_exact_path_casing(mod):
    assert mod._ACTION_SPEC["scan"].path == "/runAntiVirusScan"
    assert mod._ACTION_SPEC["stop-quarantine"].path == "/StopAndQuarantineFile"   # capital S
    assert mod._ACTION_SPEC["collect-package"].path == "/collectInvestigationPackage"
    assert mod._ACTION_SPEC["stop-quarantine"].needs_sha1 is True


def test_build_body_per_action(mod):
    assert mod._build_body("isolate", "c", "Selective", "Quick", "")["IsolationType"] == "Selective"
    assert mod._build_body("scan", "c", "Full", "Full", "")["ScanType"] == "Full"
    assert mod._build_body("stop-quarantine", "c", "Full", "Quick", "ABC")["Sha1"] == "ABC"
    assert mod._build_body("unisolate", "c", "Full", "Quick", "") == {"Comment": "c"}


# ---------------------------------------------------------------------------
# Lifecycle (_run_action)
# ---------------------------------------------------------------------------

async def test_run_action_success(mod):
    mock_defender = AsyncMock()
    calls = []

    async def fake_post(path, *, json):
        calls.append(("post", path))
        return _FakeResp({"id": "ma1", "status": "Pending"}, status_code=201)

    async def fake_get(path, **kwargs):
        calls.append(("get", path))
        return _FakeResp({"status": "Succeeded"})

    mock_defender.post = fake_post
    mock_defender.get = fake_get
    row = await mod._run_action(mock_defender, "d1", "isolate", {"Comment": "c"}, 300)
    assert row.status == "ok"
    assert row.machine_action_id == "ma1"
    assert row.action_status == "Succeeded"
    assert calls[0][0] == "post" and calls[1][0] == "get"


async def test_run_action_poll_timeout(mod):
    mock_defender = AsyncMock()

    async def fake_post(path, *, json):
        return _FakeResp({"id": "ma1"}, status_code=201)

    async def fake_get(path, **kwargs):
        return _FakeResp({"status": "InProgress"})   # never terminal

    mock_defender.post = fake_post
    mock_defender.get = fake_get
    row = await mod._run_action(mock_defender, "d1", "isolate", {"Comment": "c"}, 0)
    assert row.status == "error"
    assert row.action_status == "TimeOut"
    assert "last status InProgress" in row.detail


async def test_run_action_submit_non_2xx_verbatim(mod):
    mock_defender = AsyncMock()

    async def fake_post(path, *, json):
        return _FakeResp({}, status_code=400, text="Cannot unisolate device because Isolate action: ma9")

    mock_defender.post = fake_post
    row = await mod._run_action(mock_defender, "d1", "unisolate", {"Comment": "c"}, 300)
    assert row.status == "error"
    assert "Isolate action: ma9" in row.detail   # blocking-action message surfaced verbatim


# ---------------------------------------------------------------------------
# main() — dry-run default, scope, stop-quarantine sha1
# ---------------------------------------------------------------------------

def _patch_auth(mod, monkeypatch):
    """Patch the RW credential + write-client boundary for main()'s SUBMIT path.

    Retargeted (R-14) off DefenderClient.from_env(...): main() now builds its
    AddonContext directly and calls ctx.client("defender", write=True), which
    resolves to AddonContext.app_for(...) -> DefenderClient.from_app(...) (never
    DefenderClient.from_env). Patches AddonContext.app_for (class-level, skips a
    real MSAL/network app build -- the same "skip real MSAL app build" pattern
    already established for the addon-level tests) and the GLOBAL
    DefenderClient.from_app so ctx.client(...) constructs a safe fake instead.
    Returns the fake defender so callers can further configure .post/.get.
    """
    monkeypatch.setenv("DEFENDER_TENANT_ID", "t")
    monkeypatch.setenv("DEFENDER_RW_CLIENT_ID", "c")
    monkeypatch.setenv("DEFENDER_RW_CLIENT_SECRET", "s")
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())

    monkeypatch.setattr(
        AddonContext, "app_for",
        lambda self, service, *, write, tenant_id=None: object(),  # skip real MSAL app build
    )
    fake_defender = create_autospec(DefenderClient, instance=True)
    fake_defender.aclose = AsyncMock()
    monkeypatch.setattr(mod.DefenderClient, "from_app", lambda cfg, app: fake_defender)
    return fake_defender


async def test_dry_run_is_default_no_api_call(mod, monkeypatch, tmp_path):
    """Retargeted (R-14): main() no longer calls DefenderClient.from_env at all
    (it builds an AddonContext + ctx.client("defender", write=True) instead), so
    the "no auth in dry-run" guard is asserted at AddonContext.app_for() -- the
    real boundary dry-run must never reach."""
    captured = {}
    monkeypatch.setattr(mod, "write_results_csv",
                        lambda rows, stem: captured.update(rows=list(rows)) or (tmp_path / "x.csv"))

    mock_app_for = MagicMock(side_effect=AssertionError("no auth in dry-run"))
    monkeypatch.setattr(AddonContext, "app_for", mock_app_for)

    monkeypatch.setattr("sys.argv", [
        "defender-machine-action.py", "--action", "isolate", "--device-ids", f"{_DEV1},{_DEV2}", "--comment", "x",
    ])
    rc = await mod.main(_cfg())
    assert rc == 0
    assert [r.status for r in captured["rows"]] == ["dry-run", "dry-run"]
    # AddonContext.app_for() must never be called in dry-run mode
    mock_app_for.assert_not_called()


async def test_execute_uses_defender_client_context(mod, monkeypatch, tmp_path):
    """Retargeted (R-14): main() builds its write client via
    ctx.client("defender", write=True) rather than
    DefenderClient.from_env(...).__aenter__(); _run_action is patched directly
    (the real intercept point execute_machine_actions calls), so the exact
    defender object built underneath doesn't matter here -- only that main()
    reaches the SUBMIT path end-to-end (rc == 0)."""
    _patch_auth(mod, monkeypatch)

    monkeypatch.setattr(mod, "_run_action",
                        AsyncMock(return_value=mod.MachineActionResultRow.ok(device_id=_DEV1, action="scan")))
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "x.csv")
    monkeypatch.setattr("sys.argv", [
        "defender-machine-action.py", "--action", "scan", "--device-ids", _DEV1,
        "--comment", "x", "--execute", "--yes",
    ])
    rc = await mod.main(_cfg())
    assert rc == 0


async def test_stop_quarantine_without_sha1_errors_no_submit(mod, monkeypatch, tmp_path):
    _patch_auth(mod, monkeypatch)
    run = AsyncMock()
    monkeypatch.setattr(mod, "_run_action", run)   # must NOT be called (no submit)
    captured = {}
    monkeypatch.setattr(mod, "write_results_csv",
                        lambda rows, stem: captured.update(rows=list(rows)) or (tmp_path / "x.csv"))
    monkeypatch.setattr("sys.argv", [
        "defender-machine-action.py", "--action", "stop-quarantine", "--device-ids", _DEV1,
        "--comment", "x", "--execute", "--yes",
    ])
    rc = await mod.main(_cfg())
    assert rc == 1
    assert captured["rows"][0].status == "error"
    assert "requires sha1" in captured["rows"][0].detail
    run.assert_not_awaited()   # never submitted


async def test_execute_hex_device_id_skips_shared_resolve(mod, monkeypatch, tmp_path):
    """A raw 40-hex device id is already a native Defender machine id -- shared.resolve
    must never be invoked for it (its provider searches by hostname, not by id)."""
    _patch_auth(mod, monkeypatch)
    monkeypatch.setattr(mod, "_run_action",
                        AsyncMock(return_value=mod.MachineActionResultRow.ok(device_id=_DEV1, action="isolate")))
    monkeypatch.setattr(mod, "build_device_providers",
                        MagicMock(side_effect=AssertionError("must not resolve a raw hex device id")))
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "x.csv")
    monkeypatch.setattr("sys.argv", [
        "defender-machine-action.py", "--action", "isolate", "--device-ids", _DEV1,
        "--comment", "x", "--execute", "--yes",
    ])
    rc = await mod.main(_cfg())
    assert rc == 0


async def test_execute_hostname_resolves_then_acts_on_resolved_native_id(mod, monkeypatch, tmp_path):
    """A hostname/FQDN input is resolved via shared.resolve at SUBMIT and the action
    fires against the RESOLVED native device id, not the raw hostname (RES-04)."""
    _patch_auth(mod, monkeypatch)
    monkeypatch.setattr(mod, "build_device_providers", lambda: [])

    ident = mod.ResolvedIdentity(platform="defender", tenant_id="t-a", tenant_name="Alpha",
                                 native_id=_DEV1, label="win-01.corp.com")

    async def fake_resolve_device(identifier, *, providers):
        assert identifier == "win-01.corp.com"
        return mod.ResolveResult(identifier=identifier, matched=[ident], searched=["defender/Alpha"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)
    run_action = AsyncMock(return_value=mod.MachineActionResultRow.ok(device_id=_DEV1, action="isolate"))
    monkeypatch.setattr(mod, "_run_action", run_action)
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "x.csv")
    monkeypatch.setattr("sys.argv", [
        "defender-machine-action.py", "--action", "isolate", "--device-ids", "win-01.corp.com",
        "--comment", "x", "--execute", "--yes",
    ])
    rc = await mod.main(_cfg())
    assert rc == 0
    run_action.assert_awaited_once()
    await_args = run_action.await_args
    assert await_args is not None and await_args.args[1] == _DEV1   # resolved native id (args[0] is defender, args[1] is device_id)


async def test_execute_ambiguous_hostname_aborts_no_destructive_call(mod, monkeypatch, tmp_path):
    """require_unique refuses on >1 match -- the destructive machine action must never fire."""
    _patch_auth(mod, monkeypatch)
    monkeypatch.setattr(mod, "build_device_providers", lambda: [])
    a = mod.ResolvedIdentity(platform="defender", tenant_id="t-a", tenant_name="Alpha", native_id=_DEV1, label="web-01")
    b = mod.ResolvedIdentity(platform="defender", tenant_id="t-b", tenant_name="Bravo", native_id=_DEV2, label="web-01")

    async def fake_resolve_device(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=[a, b], searched=["defender/Alpha", "defender/Bravo"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)
    run_action = AsyncMock(side_effect=AssertionError("must not act on an ambiguous resolve"))
    monkeypatch.setattr(mod, "_run_action", run_action)
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock(side_effect=AssertionError("must not unlock RW")))
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "x.csv")
    monkeypatch.setattr("sys.argv", [
        "defender-machine-action.py", "--action", "isolate", "--device-ids", "web-01",
        "--comment", "x", "--execute", "--yes",
    ])
    rc = await mod.main(_cfg())
    assert rc == 1
    run_action.assert_not_awaited()


async def test_execute_requires_comment(mod, monkeypatch, tmp_path):
    """--execute without --comment must be refused (rc=2) before any unlock/auth.

    Retargeted (R-14): main() no longer calls DefenderClient.from_env at all --
    the "must not auth" guard is asserted at AddonContext.app_for()."""
    unlock = AsyncMock()
    monkeypatch.setattr(mod, "unlock_rw", unlock)
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())

    mock_app_for = MagicMock(side_effect=AssertionError("must not auth"))
    monkeypatch.setattr(AddonContext, "app_for", mock_app_for)

    monkeypatch.setattr("sys.argv", [
        "defender-machine-action.py", "--action", "isolate", "--device-ids", _DEV1,
        "--execute", "--yes",
        # no --comment
    ])
    rc = await mod.main(_cfg())
    assert rc == 2
    unlock.assert_not_awaited()   # refused before unlock


# ---------------------------------------------------------------------------
# Script imports DefenderClient
# ---------------------------------------------------------------------------

class TestUsesDefenderClient:
    def test_module_imports_defender_client(self):
        source = Path("incident-response/defender-machine-action.py").read_text(encoding="utf-8")
        assert "from shared.platform.defender import DefenderClient" in source


# ---------------------------------------------------------------------------
# gap: DefenderClient must use DEFENDER_RW credentials, not RO
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_main_defender_requests_rw_credentials(mod, monkeypatch, tmp_path):
    """defender-machine-action's SUBMIT path must build its write client via
    ctx.client("defender", write=True) -- i.e. AddonContext.app_for("DEFENDER",
    write=True) -- which reads DEFENDER_RW_CLIENT_ID/SECRET only, with no RO
    fallback (Machine.Isolate is a write-scope grant; the default RO-first
    resolution would silently 403 on any write operation).

    Retargeted (R-14) off the pre-migration DefenderClient.from_env(tiers=[...])
    patch target, which main() no longer calls directly after the
    AddonContext/ctx.client() migration -- same invariant, asserted
    at AddonContext.app_for(), mirroring the established addon-test pattern
    (app_for_calls == [("DEFENDER", True)]).
    """
    app_for_calls: list[tuple] = []

    def _spy_app_for(self, service, *, write, tenant_id=None):
        app_for_calls.append((service, write))
        return object()  # sentinel MSAL app; never used for a real call

    fake_defender = create_autospec(DefenderClient, instance=True)
    fake_defender.aclose = AsyncMock()
    fake_defender.post = AsyncMock(return_value=_FakeResp({"id": "action-1", "status": "Succeeded"}, status_code=201))
    fake_defender.get = AsyncMock(return_value=_FakeResp({"status": "Succeeded"}))

    monkeypatch.setattr(AddonContext, "app_for", _spy_app_for)
    monkeypatch.setattr(mod.DefenderClient, "from_app", lambda cfg, app: fake_defender)
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "write_results_csv",
                        lambda rows, stem: tmp_path / "x.csv")
    monkeypatch.setattr("sys.argv", [
        "defender-machine-action.py", "--action", "isolate",
        "--device-ids", _DEV1, "--execute", "--yes", "--comment", "test",
    ])
    await mod.main(_cfg())
    assert app_for_calls == [("DEFENDER", True)], (
        f"defender-machine-action must build its write client via "
        f"ctx.client('defender', write=True); got {app_for_calls!r}"
    )
