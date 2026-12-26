"""V3: /api/health gains `python` and `runtime` additively; `status` and `version` are unchanged."""
from __future__ import annotations

import os
import platform
import subprocess
import sys
from pathlib import Path

from httpx import ASGITransport, AsyncClient

import server


async def _get():
    async with AsyncClient(transport=ASGITransport(app=server.app), base_url="http://test") as c:
        return (await c.get("/api/health")).json()


async def test_health_carries_python_and_runtime_and_keeps_the_contract():
    data = await _get()
    assert data["status"] == "ok" and data["version"] == server._VERSION
    assert data["python"] == platform.python_version()
    assert data["runtime"] in {"installed", "dev"}


ROOT = Path(__file__).resolve().parent.parent


def _runtime_in_fresh_process(*, frozen=False, env_flag=None) -> str:
    """Import server in a clean interpreter under one shipping shape and return its /api/health `runtime`."""
    pre = f"import sys\nsys.path.insert(0, {str(ROOT)!r})\n"
    if frozen:
        pre += f"sys.frozen = True\nsys._MEIPASS = {str(ROOT)!r}\n"
    code = pre + "import server\nprint(server._RUNTIME_INFO['runtime'])"
    env = {k: v for k, v in os.environ.items() if k != "SECOPS_INSTALLED"}
    if env_flag is not None:
        env["SECOPS_INSTALLED"] = env_flag
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, env=env,
                         cwd=str(ROOT), timeout=120)
    assert out.returncode == 0, out.stderr[-800:]
    return out.stdout.strip().splitlines()[-1]


def test_runtime_plain_checkout_is_dev():
    assert _runtime_in_fresh_process() == "dev"


def test_runtime_installed_flag_is_installed():
    assert _runtime_in_fresh_process(env_flag="1") == "installed"


def test_runtime_frozen_onefile_is_portable():
    assert _runtime_in_fresh_process(frozen=True) == "portable"
    assert _runtime_in_fresh_process(frozen=True, env_flag="1") == "portable"
