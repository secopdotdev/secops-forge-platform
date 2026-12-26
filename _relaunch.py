"""_relaunch.py -- detached FORGE restart helper.

Spawned fully detached by `api/server.py` POST /api/server/restart. Kills the old server
(one specific PID), waits for the port to free, then starts a fresh `server.py`. Pure
stdlib; touches only the single PID it is handed -- never a broad process sweep.

The new server is launched with SECOPS_NO_BROWSER=1: the operator already has the UI open
(it polls /api/health and reloads itself), so we must not pop a second browser tab.
"""
from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

# shared.forge_port is itself pure stdlib, so this does not break the "pure stdlib" contract
# above -- it only adds the shared port-resolution vocabulary (fix-100).
from shared.forge_port import (  # noqa: E402  (path must be set before this import)
    DEFAULT_PORT as _DEFAULT_PORT,
    configured_port as _configured_port,
    read_published_port as _read_published_port,
)

_CREATE_NEW_CONSOLE = 0x00000010


def _port_free(port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.3)
    try:
        sock.connect(("127.0.0.1", port))
        return False
    except OSError:
        return True
    finally:
        sock.close()


def main() -> int:
    ap = argparse.ArgumentParser(description="Restart the FORGE server.")
    ap.add_argument("--pid", type=int, required=True, help="PID of the old server to stop")
    # Port precedence: explicit SERVER_PORT > the port the live server actually published
    # > the compiled-in default. The published file matters because the running server may
    # have fallen off the default onto a fallback candidate (fix-100); waiting for the
    # WRONG port to free would return instantly and race the fresh server's bind.
    _default_port = _configured_port() or _read_published_port() or _DEFAULT_PORT
    ap.add_argument("--port", type=int, default=_default_port, help="port to wait for to free")
    args = ap.parse_args()

    here = Path(__file__).resolve().parent
    server = here / "server.py"

    # 1. Stop the old server -- one specific PID, force-killed.
    subprocess.run(["taskkill", "/PID", str(args.pid), "/F"], capture_output=True)  # noqa: S603,S607

    # 2. Wait for the port to free (cap ~15s) before the fresh server tries to bind.
    for _ in range(60):
        if _port_free(args.port):
            break
        time.sleep(0.25)

    # 3. Start a fresh server; no browser (the operator's existing tab self-reloads).
    env = dict(os.environ, SECOPS_NO_BROWSER="1")
    subprocess.Popen([sys.executable, str(server)], cwd=str(here),  # noqa: S603
                     env=env, creationflags=_CREATE_NEW_CONSOLE)
    return 0


if __name__ == "__main__":
    sys.exit(main())
