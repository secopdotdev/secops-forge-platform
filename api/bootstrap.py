"""api/bootstrap.py -- Bootstrap subprocess runner with SSE output streaming.

Each step runs the actual command in the repo venv and streams stdout/stderr
line-by-line to the browser as Server-Sent Events.

SSE event format (JSON on each `data:` line):
  {"type": "start",  "steps": [5,6,7]}
  {"type": "start",  "step": 5, "label": "requirements"}
  {"type": "out",    "step": 5, "msg": "Requirement already satisfied: ..."}
  {"type": "ok"|"error", "step": 5, "code": 0}
  {"type": "done"}

Installed-mode behaviour (no .venv present — e.g. the packaged .exe):
  All steps use sys.executable (the bundled WinPython) instead of .venv/python.exe.
  Step 5 (requirements install) uses --no-index --find-links wheels/ so packages are
  sourced from the bundled wheel cache rather than PyPI.
"""
from __future__ import annotations

import asyncio
import json
import logging
import sys
from pathlib import Path
from typing import AsyncIterator

from fastapi import APIRouter
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

LOG = logging.getLogger(__name__)
router = APIRouter()

_REPO_ROOT  = Path(__file__).resolve().parent.parent
_VENV_PY    = _REPO_ROOT / ".venv" / "Scripts" / "python.exe"
_INSTALLED  = not _VENV_PY.exists()
_PYTHON     = _VENV_PY if not _INSTALLED else Path(sys.executable)
_WHEELS_DIR = _REPO_ROOT / "wheels"

_PIP_INSTALL: list[str] = (
    [str(_PYTHON), "-m", "pip", "install",
     "--no-index", "--find-links", str(_WHEELS_DIR),
     "-r", "requirements.txt", "--quiet"]
    if _INSTALLED and _WHEELS_DIR.exists()
    else [str(_PYTHON), "-m", "pip", "install", "-r", "requirements.txt", "--quiet"]
)

_STEP_MAP = {
    "full":  [1, 2, 3, 4, 5, 6, 7],
    "deps":  [5],
    "ping":  [7],
    "force": [1, 2, 3, 4, 5, 6, 7],
}

_STEP_CMDS: dict[int, tuple[list[str], str]] = {
    1: ([str(_PYTHON), "-c", "import sys; print('Python', sys.version.split()[0])"],
        "Python version check"),
    2: ([str(_PYTHON), "-m", "venv", "--help"],
        "venv module available"),
    3: ([str(_PYTHON), "-c", "import sys; print('prefix:', sys.prefix)"],
        "Python environment"),
    4: ([str(_PYTHON), "-m", "pip", "install", "--upgrade", "pip", "--quiet"],
        "pip upgrade"),
    5: (_PIP_INSTALL,
        "requirements install"),
    6: ([str(_PYTHON), "-c",
         "import py7zr; print('py7zr OK:', py7zr.__version__)"],
        "vault tooling check"),
    7: ([str(_PYTHON), "run.py", "--ping-only"],
        "integration ping"),
}


async def _run_step(n: int) -> AsyncIterator[str]:
    entry = _STEP_CMDS.get(n)
    if entry is None:
        yield f"data: {json.dumps({'type': 'error', 'step': n, 'msg': 'unknown step'})}\n\n"
        return
    cmd, label = entry
    yield f"data: {json.dumps({'type': 'start', 'step': n, 'label': label})}\n\n"
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(_REPO_ROOT),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        assert proc.stdout is not None  # guaranteed by stdout=PIPE
        async for raw_line in proc.stdout:
            text = raw_line.decode("utf-8", errors="replace").rstrip()
            if text:
                yield f"data: {json.dumps({'type': 'out', 'step': n, 'msg': text})}\n\n"
        await proc.wait()
        ev_type = "ok" if proc.returncode == 0 else "error"
        yield f"data: {json.dumps({'type': ev_type, 'step': n, 'code': proc.returncode})}\n\n"
    except Exception as exc:
        LOG.warning("Bootstrap step %d failed to launch: %s: %s", n, type(exc).__name__, exc)
        yield f"data: {json.dumps({'type': 'error', 'step': n, 'msg': str(exc)})}\n\n"


async def _stream(steps: list[int]) -> AsyncIterator[str]:
    yield f"data: {json.dumps({'type': 'start', 'steps': steps})}\n\n"
    for n in steps:
        async for event in _run_step(n):
            yield event
    yield f"data: {json.dumps({'type': 'done'})}\n\n"


class BootstrapRequest(BaseModel):
    mode: str = "full"
    steps: list[int] = []


@router.post("/run")
async def run_bootstrap(req: BootstrapRequest) -> StreamingResponse:
    steps = req.steps or _STEP_MAP.get(req.mode, [5, 6, 7])
    return StreamingResponse(
        _stream(steps),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
