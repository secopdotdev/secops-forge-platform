"""api/server.py -- in-app FORGE server controls.

Two operator affordances surfaced as buttons in the web UI:
  - POST /api/server/terminal : open the backend SecOps Shell in a new window.
  - POST /api/server/restart  : cycle the API server via a detached relauncher.

Both spawn DETACHED child processes so they outlive the request (and, for restart,
the server itself). Nothing here blocks the event loop -- Popen returns immediately.
"""
from __future__ import annotations

import logging
import os
import subprocess
import sys
from pathlib import Path

from fastapi import APIRouter, HTTPException

LOG = logging.getLogger(__name__)
router = APIRouter()

_REPO_ROOT = Path(__file__).resolve().parent.parent

# Windows process-creation flags (literals so the module imports on any platform; this app
# is Windows-only at runtime). NEW_CONSOLE: a visible terminal window. DETACHED + NEW_GROUP:
# fully detached, no console, survives the parent being killed (the restart relauncher).
_CREATE_NEW_CONSOLE = 0x00000010
_DETACHED_PROCESS = 0x00000008
_CREATE_NEW_PROCESS_GROUP = 0x00000200


def _installed_root() -> Path | None:
    """The installer {app} dir when running the packaged build, else None.

    Packaged layout is {app}\\toolkit\\ (repo root == toolkit), with the bundled runtime at
    {app}\\python\\python.exe and START-SHELL.ps1 at {app}. Same heuristic as server.py.
    """
    app = _REPO_ROOT.parent
    return app if (app / "python" / "python.exe").is_file() else None


def _bundled_python() -> str:
    """The Python that should run the relaunched server: bundled runtime when installed,
    else this interpreter (dev .venv)."""
    app = _installed_root()
    if app is not None:
        return str(app / "python" / "python.exe")
    return sys.executable


def _terminal_command() -> list[str]:
    """PowerShell command to open a backend SecOps Shell in a new window."""
    app = _installed_root()
    if app is not None:
        # Installed: run the shipped launcher (puts the bundled python/jupyter on PATH).
        # -NoExit keeps the OUTER PowerShell interactive after START-SHELL.ps1 returns, so the
        # new console is a usable prompt (with the toolkit env the script set) EVEN IF the
        # script's own nested `& powershell -NoExit` fails to attach to the new console's window
        # station -- the fix-023 "empty console" symptom. Matches the dev-mode branch below,
        # which already passes -NoExit. (fix-023)
        return ["powershell.exe", "-ExecutionPolicy", "Bypass", "-NoProfile", "-NoExit",
                "-File", str(app / "START-SHELL.ps1")]
    # Dev: a PowerShell at the repo root, venv activated if present. -ExecutionPolicy Bypass
    # matches the installed-mode branch above -- without it the dev-mode spawn is policy-blocked.
    activate = _REPO_ROOT / ".venv" / "Scripts" / "Activate.ps1"
    inner = (f". '{activate}'; " if activate.exists() else "") + f"Set-Location '{_REPO_ROOT}'"
    return ["powershell.exe", "-ExecutionPolicy", "Bypass", "-NoExit", "-NoProfile",
            "-Command", inner]


def _relaunch_script() -> Path:
    return _REPO_ROOT / "_relaunch.py"


def _restart_command() -> list[str]:
    """Detached relauncher: kill THIS server's PID, wait for the port to free, start fresh."""
    # Hand over the port THIS process actually bound, not an assumed default: after
    # fix-100 the server may legitimately be serving on a fallback candidate, and the
    # relauncher must wait for that port to free, not the default one.
    from shared.forge_port import (
        DEFAULT_PORT,
        configured_port,
        read_published_port,
    )

    port = configured_port() or read_published_port() or DEFAULT_PORT
    return [_bundled_python(), str(_relaunch_script()),
            "--pid", str(os.getpid()), "--port", str(port)]


def _spawn(cmd: list[str], *, flags: int) -> None:
    """Spawn a detached child; never blocks. Raises OSError on failure (caller -> 500)."""
    subprocess.Popen(cmd, cwd=str(_REPO_ROOT), creationflags=flags,  # noqa: S603 (fixed argv)
                     close_fds=True)


@router.post("/terminal")
async def open_terminal() -> dict[str, str]:
    """Open the backend SecOps Shell in a new console window."""
    try:
        _spawn(_terminal_command(), flags=_CREATE_NEW_CONSOLE)
    except OSError as exc:
        LOG.error("open_terminal failed: %r", exc)
        raise HTTPException(status_code=500, detail=f"Could not open terminal: {exc}")
    return {"status": "ok"}


@router.post("/restart")
async def restart_server() -> dict[str, str]:
    """Cycle the API server. Spawns a fully-detached relauncher (kill-this-pid -> wait for
    the port -> start a fresh server.py) and returns immediately; this process is then torn
    down by the relauncher. The UI polls /api/health and reloads once it answers again."""
    # Fail BEFORE the relauncher would kill us: a missing helper would leave the server dead
    # with no way back. Refuse up front so the running server stays up.
    if not _relaunch_script().is_file():
        raise HTTPException(status_code=500,
                            detail="restart helper (_relaunch.py) is missing; server left running")
    try:
        _spawn(_restart_command(), flags=_DETACHED_PROCESS | _CREATE_NEW_PROCESS_GROUP)
    except OSError as exc:
        LOG.error("restart_server failed: %r", exc)
        raise HTTPException(status_code=500, detail=f"Could not restart server: {exc}")
    return {"status": "restarting"}
