"""In-app server controls: /api/server/terminal and /api/server/restart.

Hermetic: subprocess.Popen is patched so nothing is actually spawned. Asserts the
command shape and detach flags, not real process behavior.
"""
from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

import api.server as srv


# ── terminal ────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_terminal_dev_mode_opens_powershell_new_console():
    # No installed root -> dev branch: a PowerShell at the repo root, new console window.
    with mock.patch.object(srv, "_installed_root", return_value=None), \
         mock.patch.object(srv.subprocess, "Popen") as popen:
        out = await srv.open_terminal()
    assert out == {"status": "ok"}
    cmd = popen.call_args.args[0]
    assert cmd[0] == "powershell.exe"
    assert popen.call_args.kwargs["creationflags"] & srv._CREATE_NEW_CONSOLE


@pytest.mark.asyncio
async def test_devmode_terminal_command_has_execution_policy_bypass():
    """Dev-mode argv must include -ExecutionPolicy Bypass, matching the installed-mode
    branch, or the dev-mode spawn is policy-blocked (TD-13). Asserts the argv flag only --
    NOT that the spawned process survives (that is 02-05's manual process-tree check)."""
    with mock.patch.object(srv, "_installed_root", return_value=None):
        cmd = srv._terminal_command()
    assert "-ExecutionPolicy" in cmd, f"dev-mode argv missing -ExecutionPolicy: {cmd!r}"
    idx = cmd.index("-ExecutionPolicy")
    assert cmd[idx + 1] == "Bypass", f"-ExecutionPolicy not immediately followed by Bypass: {cmd!r}"


@pytest.mark.asyncio
async def test_terminal_installed_mode_runs_launch_shell(tmp_path):
    # Installed root present -> run the shipped START-SHELL.ps1 with the bundled python on PATH.
    app = tmp_path
    (app / "python").mkdir()
    (app / "python" / "python.exe").write_text("")
    with mock.patch.object(srv, "_installed_root", return_value=app), \
         mock.patch.object(srv.subprocess, "Popen") as popen:
        await srv.open_terminal()
    cmd = popen.call_args.args[0]
    assert cmd[0] == "powershell.exe"
    assert cmd[-1].endswith("START-SHELL.ps1")


@pytest.mark.asyncio
async def test_terminal_spawn_failure_returns_500():
    with mock.patch.object(srv.subprocess, "Popen", side_effect=OSError("boom")):
        with pytest.raises(srv.HTTPException) as ei:
            await srv.open_terminal()
    assert ei.value.status_code == 500


# ── restart ─────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_restart_spawns_detached_relauncher_with_pid_and_port(
    monkeypatch: pytest.MonkeyPatch, tmp_path,
):
    # Pin the port inputs explicitly. Without this the assertion is order-dependent: an
    # earlier test in the session can leave SERVER_PORT set, or a real published
    # forge-port.json can exist on the developer's machine, and either silently changes
    # the port this command is built with.
    monkeypatch.delenv("SERVER_PORT", raising=False)
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    with mock.patch.object(srv.subprocess, "Popen") as popen, \
         mock.patch.object(srv.os, "getpid", return_value=4321):
        out = await srv.restart_server()
    assert out == {"status": "restarting"}
    cmd = popen.call_args.args[0]
    assert Path(cmd[1]).name == "_relaunch.py"
    # Port comes from shared.forge_port (SERVER_PORT > published file > DEFAULT_PORT),
    # not a hard-coded literal -- fix-100 made the live port variable, so pinning 8765 here
    # would only assert a value that no longer means anything.
    from shared.forge_port import DEFAULT_PORT
    assert cmd[2:4] == ["--pid", "4321"]
    assert cmd[4] == "--port"
    assert int(cmd[5]) == DEFAULT_PORT
    flags = popen.call_args.kwargs["creationflags"]
    assert flags & srv._DETACHED_PROCESS
    assert flags & srv._CREATE_NEW_PROCESS_GROUP


@pytest.mark.asyncio
async def test_restart_spawn_failure_returns_500():
    with mock.patch.object(srv.subprocess, "Popen", side_effect=OSError("nope")):
        with pytest.raises(srv.HTTPException) as ei:
            await srv.restart_server()
    assert ei.value.status_code == 500


@pytest.mark.asyncio
async def test_restart_refuses_when_relaunch_helper_missing():
    # Helper absent -> refuse BEFORE spawning, so the running server is never killed.
    with mock.patch.object(srv, "_relaunch_script", return_value=Path("does-not-exist.py")), \
         mock.patch.object(srv.subprocess, "Popen") as popen:
        with pytest.raises(srv.HTTPException) as ei:
            await srv.restart_server()
    assert ei.value.status_code == 500
    popen.assert_not_called()  # critical: we must NOT have killed the server
