"""api/hunt.py -- Jupyter notebook management with SSE papermill streaming."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import secrets
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import AsyncIterator, Optional, TypedDict
from urllib.parse import quote

import httpx
from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

LOG = logging.getLogger(__name__)
router = APIRouter()

_REPO_ROOT  = Path(__file__).resolve().parent.parent
# Installed mode (the packaged .exe) has no .venv -- use the bundled interpreter and run
# jupyter/papermill as modules (`python -m ...`). Mirrors api/bootstrap.py's _INSTALLED path.
# Without this, the FORGE "Launch Hunt Notebooks" / run-hunt features fail in the installed
# app ("papermill not found") even though both are present in the bundled runtime.
_VENV_PY    = _REPO_ROOT / ".venv" / "Scripts" / "python.exe"
_PYTHON     = str(_VENV_PY) if _VENV_PY.exists() else sys.executable
_OUTPUTS    = _REPO_ROOT / "docs" / "notebook-outputs"

_NB_CACHE: list[dict] = []

# Explicit kernel name passed to papermill so it can resolve a kernel instead of failing
# (TD-12). MUST match the metadata.kernelspec name stamped by
# threat-hunting/build_notebook.py::_kernelspec() -- that stamp and this override are the
# two halves of the fix and must agree.
_KERNEL_NAME = "python3"

# ── Single shared JupyterLab server (one per FORGE process) ──────────────────────
# Spawning a separate `jupyter` process per click raced N servers on port 8888; boot ONE
# lab server and open each notebook as a tab in it. Lazy + lock-guarded.
class _JLState(TypedDict):
    proc: Optional[asyncio.subprocess.Process]
    token: Optional[str]
    port: Optional[int]


_JL: _JLState = {"proc": None, "token": None, "port": None}
_JL_LOCK = asyncio.Lock()


def _free_port(start: int = 8888, span: int = 20) -> int:
    """First bindable localhost TCP port in [start, start+span)."""
    for port in range(start, start + span):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise HTTPException(status_code=503, detail="No free port for Jupyter")


def _jl_alive() -> bool:
    proc = _JL["proc"]
    return proc is not None and proc.returncode is None


async def _jl_reachable(port: int, timeout: float = 1.0) -> bool:
    """True once the lab server answers on /api (returns 403/200 even pre-auth, never 5xx)."""
    try:
        async with httpx.AsyncClient(timeout=timeout) as c:
            r = await c.get(f"http://127.0.0.1:{port}/api")
            return r.status_code < 500
    except Exception as exc:  # noqa: BLE001 - liveness probe; any failure == not (yet) reachable
        LOG.debug("_jl_reachable(%s): %s", port, exc)
        return False


def _jl_terminate() -> None:
    """Best-effort kill of the tracked Jupyter process and reset state (never raises)."""
    proc = _JL["proc"]
    if proc is not None and proc.returncode is None:
        try:
            proc.terminate()
        except ProcessLookupError:
            pass
    _JL.update(proc=None, token=None, port=None)


_DRAIN_TASKS: set = set()
_WARNED_KERNELSPECS: set[str] = set()  # names already reported this server run


def _warn_stale_kernelspecs() -> None:
    """Warn ONCE per kernelspec per server run about user kernelspecs whose interpreter is gone.

    A stale spec (e.g. a deleted venv) surfaces in JupyterLab as 'Error Starting Kernel: [WinError 2]'.
    Only an absolute/relative interpreter path that does not exist counts (a bare ``python`` is resolved
    by the kernel launcher). Shows NAMES only, never paths; deletes nothing; never raises.
    """
    try:
        from jupyter_client.kernelspec import KernelSpecManager

        stale = []
        for name, path in KernelSpecManager().find_kernel_specs().items():
            try:
                argv = json.loads((Path(path) / "kernel.json").read_text(encoding="utf-8")).get("argv") or []
                exe = str(argv[0]) if argv else ""
                missing = bool(exe) and ("/" in exe or "\\" in exe) and not Path(exe).exists()
            except Exception:  # noqa: BLE001 - one malformed spec must not abort the scan
                continue
            if missing and name not in _WARNED_KERNELSPECS:
                stale.append(name)
        if not stale:
            return
        _WARNED_KERNELSPECS.update(stale[:5])  # unshown names stay un-warned: they appear on a later launch
        clean = [re.sub(r"[^A-Za-z0-9._-]", "_", n) for n in stale[:5]]
        shown = ", ".join(f"'{n}'" for n in clean) + (f" and {len(stale) - 5} more" if len(stale) > 5 else "")
        LOG.warning(
            "Jupyter kernelspec %s points at a missing interpreter: python path not found. "
            "Fix: remove it with jupyter kernelspec remove <name>", shown,
        )
    except Exception as exc:  # noqa: BLE001 - diagnostics must never block a launch
        LOG.debug("_warn_stale_kernelspecs: %s", exc)


_DRAIN_CHUNK = 65536
_DRAIN_MAX_LINE = 8192


def _log_jupyter_line(raw: bytes) -> None:
    """One stderr line to the runtime log at DEBUG (truncated for the log only). Never raises."""
    try:
        text = raw.decode("utf-8", "replace").rstrip()
        if text:
            LOG.debug("jupyter: %s", text[:500])
    except Exception:  # noqa: BLE001 - a logging/decoding fault must not stop the drain
        pass


async def _drain_jupyter_stderr(stream) -> None:
    """Copy Jupyter's stderr to the runtime log at DEBUG (file log only; DEBUG never reaches the
    Activity Log ring). Reads fixed chunks (no line-length limit), keeps a bounded line buffer, and
    keeps reading until EOF so Jupyter can never block on a full pipe. Never raises."""
    buf = b""
    while True:
        try:
            chunk = await stream.read(_DRAIN_CHUNK)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - the pipe itself is broken; nothing more can be read
            LOG.debug("_drain_jupyter_stderr: %s", exc)
            return
        if not chunk:
            _log_jupyter_line(buf)
            return
        buf += chunk
        *lines, buf = buf.split(b"\n")
        for line in lines:
            _log_jupyter_line(line)
        while len(buf) > _DRAIN_MAX_LINE:  # no newline yet: flush a bounded piece, keep draining
            _log_jupyter_line(buf[:_DRAIN_MAX_LINE])
            buf = buf[_DRAIN_MAX_LINE:]


async def _ensure_jupyter() -> tuple[int, str]:
    """Return (port, token) of the shared JupyterLab server, starting it once if needed."""
    async with _JL_LOCK:
        # Reuse path: a generous timeout so a momentarily loaded (but healthy) server is not
        # mistaken for dead -- that would leak a duplicate server.
        if _jl_alive() and _JL["port"] and await _jl_reachable(_JL["port"], timeout=4.0):
            return _JL["port"], _JL["token"]  # type: ignore[return-value]  # both non-None when alive
        # Stale/poisoned state from a prior failed start -> clean up before re-spawning.
        _jl_terminate()
        await asyncio.to_thread(_warn_stale_kernelspecs)
        token = secrets.token_urlsafe(24)
        port = _free_port()
        proc = await asyncio.create_subprocess_exec(
            # `-m jupyterlab` (NOT `-m jupyter lab`): the `jupyter` dispatcher PATH-searches for a
            # `jupyter-lab` exe and would pick up a system Anaconda install over the bundled one;
            # the module form runs THIS interpreter's bundled JupyterLab unambiguously.
            # port_retries=0: on a TOCTOU port collision, fail fast (non-zero exit) instead of
            # silently binding a different port we'd never poll -> a clean restart next call.
            # IdentityProvider.token is the canonical (non-deprecated) token config in Server 2.x.
            _PYTHON, "-m", "jupyterlab", "--no-browser",
            f"--port={port}", "--ServerApp.port_retries=0",
            f"--IdentityProvider.token={token}", f"--ServerApp.root_dir={_REPO_ROOT}",
            cwd=str(_REPO_ROOT),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE,
        )
        _JL.update(proc=proc, token=token, port=port)
        stderr = getattr(proc, "stderr", None)
        if stderr is not None:
            t = asyncio.ensure_future(_drain_jupyter_stderr(stderr))
            _DRAIN_TASKS.add(t)  # strong ref until EOF
            t.add_done_callback(_DRAIN_TASKS.discard)
        for _ in range(40):                       # ~20s budget
            if proc.returncode is not None:       # jupyter exited early (e.g. port collision)
                break
            if await _jl_reachable(port):
                return port, token
            await asyncio.sleep(0.5)
        # Timed out or the process died: never leave a half-started server tracked/leaked.
        _jl_terminate()
        raise HTTPException(status_code=503, detail="Jupyter server did not start")


def _nb_relpath(nb: dict) -> str:
    """Notebook path relative to the lab root_dir (_REPO_ROOT), POSIX slashes for the URL."""
    try:
        return Path(nb["abs_path"]).resolve().relative_to(_REPO_ROOT.resolve()).as_posix()
    except ValueError:
        # Symlinked / outside the server root -> JupyterLab can't address it under root_dir.
        raise HTTPException(status_code=400, detail="Notebook is outside the server root")


# Directory *names* pruned from the walk outright -- never descended into, so their
# contents (a full .venv site-packages tree, ~200 git-LFS wheels, git internals, Jupyter
# checkpoint auto-saves, staged/packaged build copies) are never even statted. This is a
# pruning predicate applied to os.walk()'s dirnames BEFORE it recurses, not a post-hoc
# filter on already-yielded results (fix-059: rglob() had no way to prune -- it fully
# walked .venv/wheels on every call, a multi-minute hang on the WSL/Windows filesystem
# bridge). dist/installer/venv_linux are staged-build or alternate-venv trees that carry
# their own copies of every repo notebook (confirmed live: `installer/build/toolkit/`
# ships a *duplicated* `docs/notebook-outputs` tree, `...-output-output.ipynb` -- the
# exact fix-018 compounding symptom baked into a staged copy) -- discovering those as
# separately-runnable entries is the same class of bug fix-018 fixes for the live outputs
# dir, so they're excluded here too.
_SKIP_DIR_NAMES = {
    ".venv", "__pycache__", ".git", ".ipynb_checkpoints", "wheels",
    "dist", "installer", "venv_linux", "node_modules",
}


def _live_notebook_paths() -> set[str]:
    """Repo-root-relative POSIX paths of notebooks with a live kernel session on the
    shared JupyterLab server (gap-002: a notebook opened directly in Jupyter -- not run
    via headless papermill -- never writes a `docs/notebook-outputs/*-output.ipynb`
    file, so the output-existence check alone false-negatives it as "never run" even
    while it's genuinely live). Best-effort and never raises: no server running, an
    unreachable server, or a malformed response all just yield an empty set so discovery
    always succeeds."""
    port, token = _JL.get("port"), _JL.get("token")
    if not port or not token or not _jl_alive():
        return set()
    try:
        with httpx.Client(timeout=1.0) as c:
            r = c.get(f"http://127.0.0.1:{port}/api/sessions", params={"token": token})
            if r.status_code != 200:
                return set()
            sessions = r.json()
        return {
            s["path"] for s in sessions
            if isinstance(s, dict) and isinstance(s.get("path"), str) and s.get("kernel")
        }
    except Exception as exc:  # noqa: BLE001 - best-effort liveness probe, never blocks discovery
        LOG.debug("_live_notebook_paths: %s", exc)
        return set()


def _discover_notebooks() -> list[dict]:
    """Scan for .ipynb files outside excluded dirs and return metadata list (sorted by
    path). Prunes excluded directories (incl. the generated outputs dir, fix-018) DURING
    the walk rather than filtering results after (fix-059)."""
    outputs_abs = _OUTPUTS.resolve()
    live_paths = _live_notebook_paths()
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(_REPO_ROOT):
        dirnames[:] = [
            d for d in dirnames
            if d not in _SKIP_DIR_NAMES and (Path(dirpath) / d).resolve() != outputs_abs
        ]
        for fname in filenames:
            if fname.endswith(".ipynb"):
                found.append(Path(dirpath) / fname)

    nbs = []
    for nb_path in sorted(found):
        stem = nb_path.stem
        relpath = nb_path.relative_to(_REPO_ROOT).as_posix()
        output = _OUTPUTS / f"{stem}-output.ipynb"
        last_run = None
        if relpath in live_paths:
            status = "running"
        elif output.exists():
            mtime = output.stat().st_mtime
            last_run = datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat()
            status = "done"
        else:
            status = "never"
        nbs.append({
            "id": len(nbs) + 1,
            "name": stem,
            "path": str(nb_path.relative_to(_REPO_ROOT)),
            "abs_path": str(nb_path),
            "tag": nb_path.parent.name,
            "status": status,
            "last_run": last_run,
        })
    return nbs


def _nb_by_id(nb_id: int) -> dict | None:
    global _NB_CACHE
    if not _NB_CACHE:
        _NB_CACHE = _discover_notebooks()
    return next((nb for nb in _NB_CACHE if nb["id"] == nb_id), None)


@router.get("/notebooks")
async def list_notebooks() -> dict:
    global _NB_CACHE
    _NB_CACHE = _discover_notebooks()
    return {"notebooks": _NB_CACHE, "count": len(_NB_CACHE)}


@router.post("/launch/server")
async def launch_jupyter_server() -> dict:
    """Start (or reuse) the shared JupyterLab server; return its URL for the client to open."""
    port, token = await _ensure_jupyter()
    return {"status": "launching", "url": f"http://127.0.0.1:{port}/lab?token={token}"}


@router.post("/launch/{nb_id}")
async def launch_notebook(nb_id: int) -> dict:
    nb = _nb_by_id(nb_id)
    if not nb:
        raise HTTPException(status_code=404, detail=f"Notebook {nb_id} not found")
    relpath = quote(_nb_relpath(nb), safe="/")   # encode spaces / #?& so the token isn't truncated
    port, token = await _ensure_jupyter()
    url = f"http://127.0.0.1:{port}/lab/tree/{relpath}?token={token}"
    return {"nb_id": nb_id, "name": nb["name"], "status": "launching", "url": url}


async def _papermill_stream(nb: dict) -> AsyncIterator[str]:
    _OUTPUTS.mkdir(parents=True, exist_ok=True)
    out_path = _OUTPUTS / f"{nb['name']}-output.ipynb"
    yield f"data: {json.dumps({'type': 'start', 'nb': nb['name'], 'id': nb['id']})}\n\n"
    try:
        proc = await asyncio.create_subprocess_exec(
            _PYTHON, "-m", "papermill", nb["abs_path"], str(out_path),
            "-k", _KERNEL_NAME, "--log-output",
            cwd=str(_REPO_ROOT),
            env={**os.environ, "FORGE_HEADLESS": "1"},
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        assert proc.stdout is not None  # guaranteed by stdout=PIPE
        async for raw in proc.stdout:
            text = raw.decode("utf-8", errors="replace").rstrip()
            if text:
                yield f"data: {json.dumps({'type': 'out', 'msg': text})}\n\n"
        await proc.wait()
        final_status = "done" if proc.returncode == 0 else "failed"
        for entry in _NB_CACHE:
            if entry["id"] == nb["id"]:
                entry["status"] = final_status
                entry["last_run"] = datetime.now(timezone.utc).isoformat()
        yield f"data: {json.dumps({'type': final_status, 'code': proc.returncode, 'output': str(out_path)})}\n\n"
    except FileNotFoundError:
        yield f"data: {json.dumps({'type': 'error', 'msg': f'interpreter not found at {_PYTHON} -- reinstall the toolkit'})}\n\n"
    except Exception as exc:
        yield f"data: {json.dumps({'type': 'error', 'msg': str(exc)})}\n\n"


@router.post("/headless/{nb_id}")
async def run_headless(nb_id: int) -> StreamingResponse:
    nb = _nb_by_id(nb_id)
    if not nb:
        raise HTTPException(status_code=404, detail=f"Notebook {nb_id} not found")
    return StreamingResponse(
        _papermill_stream(nb),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/output/{nb_id}")
async def get_output(nb_id: int) -> dict:
    nb = _nb_by_id(nb_id)
    if not nb:
        raise HTTPException(status_code=404, detail=f"Notebook {nb_id} not found")
    out = _OUTPUTS / f"{nb['name']}-output.ipynb"
    if not out.exists():
        return {"nb_id": nb_id, "status": "no_output", "path": None}
    return {"nb_id": nb_id, "status": "available", "path": str(out)}


class KqlBody(BaseModel):
    kql: str
    timespan: str = "PT24H"


@router.post("/kql")
async def run_kql(
    body: KqlBody,
    platform: str = Query(default="sentinel", pattern="^(sentinel|defender)$"),
) -> dict:
    """Execute a KQL query against Sentinel (Log Analytics) or Defender XDR.

    Sentinel: uses SENTINEL_RO_CLIENT_ID/SECRET + SENTINEL_WORKSPACE_ID.
    Defender: uses DEFENDER_RO_CLIENT_ID/SECRET; posts to Graph v1.0
    runHuntingQuery — requires ThreatHunting.Read.All and an E5/Defender XDR SKU.

    Error taxonomy: 503 = credentials missing or token acquisition failed,
    502 = query execution failed (bad KQL, missing permission, upstream error).
    """
    from shared.config import load as load_config, getenv_required, ensure_secrets_loaded
    from shared.auth import AuthError
    from query_runner.providers._toolkit import ToolkitSentinelProvider, ToolkitDefenderProvider  # type: ignore[import]

    if not body.kql.strip():
        raise HTTPException(status_code=422, detail="kql must not be empty")

    await ensure_secrets_loaded()
    cfg = load_config()
    t0 = time.monotonic()

    if platform == "defender":
        # getenv_required calls sys.exit() on missing vars → SystemExit, not Exception
        try:
            d_id = getenv_required("DEFENDER_RO_CLIENT_ID")
            d_secret = getenv_required("DEFENDER_RO_CLIENT_SECRET")
            tenant_id = getenv_required("DEFENDER_TENANT_ID", "AZURE_TENANT_ID")
        except (Exception, SystemExit) as exc:
            raise HTTPException(
                status_code=503,
                detail="Defender RO credentials not loaded — run bootstrap / reload RO vault first",
            ) from exc
        provider: ToolkitSentinelProvider | ToolkitDefenderProvider = ToolkitDefenderProvider(
            tenant_id, d_id, d_secret, cfg
        )
        try:
            rows = await provider(body.kql, timespan=body.timespan or None)  # type: ignore[call-arg]
        except AuthError as exc:
            raise HTTPException(status_code=503, detail=f"Defender token acquisition failed: {exc}") from exc
        except Exception as exc:
            raise HTTPException(
                status_code=502,
                detail=f"Defender query execution failed — verify ThreatHunting.Read.All consent and E5/Defender XDR SKU: {exc}",
            ) from exc
    else:
        # Sentinel (default)
        try:
            workspace_id = getenv_required("SENTINEL_WORKSPACE_ID")
            s_id = getenv_required("SENTINEL_RO_CLIENT_ID")
            s_secret = getenv_required("SENTINEL_RO_CLIENT_SECRET")
            tenant_id = getenv_required("DEFENDER_TENANT_ID", "AZURE_TENANT_ID")
        except (Exception, SystemExit) as exc:
            raise HTTPException(
                status_code=503,
                detail="Sentinel credentials not loaded — run bootstrap / reload RO vault first",
            ) from exc
        provider = ToolkitSentinelProvider(tenant_id, s_id, s_secret, workspace_id, cfg)
        try:
            rows = await provider(body.kql, timespan=body.timespan or None)
        except AuthError as exc:
            raise HTTPException(status_code=503, detail=f"Token acquisition failed: {exc}") from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"KQL execution failed: {exc}") from exc

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    columns: list[str] = list(rows[0].keys()) if rows else []
    return {
        "platform": platform,
        "columns": columns,
        "rows": rows,
        "count": len(rows),
        "elapsed_ms": elapsed_ms,
    }


@router.get("/kql-schema")
async def get_kql_schema(
    platform: str = Query(default="sentinel", pattern="^(sentinel|defender)$"),
    refresh: bool = Query(default=False),
) -> dict:
    """Fetch table/column schema for the Kusto Monaco plugin's IntelliSense (D-05).

    Sentinel: live schema via the REST /metadata endpoint
    -- uses
    SENTINEL_WORKSPACE_ID + SENTINEL_RO_CLIENT_ID/SECRET (falls back to
    DEFENDER_RO_CLIENT_ID/SECRET), identical credential resolution to /kql.
    Defender: bundled static Advanced Hunting schema -- no network call, no credential.

    Error taxonomy (identical to /kql): 503 = credentials missing or token acquisition
    failed, 502 = fetch failure; both details are one standard line (``describe``). A failed
    fetch is remembered by ``GATE`` (15/30/60 min backoff) unless ``refresh=true``. Workspace/tenant are resolved from server-side env
    ONLY -- this route never accepts a workspace_id/tenant override from the request
    (T-05-06). Response body contains ONLY the normalized schema object -- no
    connection string, token, tenant GUID, or env value (T-05-05).
    """
    from shared.config import load as load_config, getenv_required, ensure_secrets_loaded
    from shared.auth import AuthError
    from shared.kusto_schema import fetch_sentinel_schema, _load_bundled_defender_schema

    if platform == "defender":
        # Static bundled schema -- no network call, no credential (D-02).
        return _load_bundled_defender_schema()

    # Sentinel (default)
    await ensure_secrets_loaded()
    cfg = load_config()
    try:
        workspace_id = getenv_required("SENTINEL_WORKSPACE_ID")
        s_id = getenv_required("SENTINEL_RO_CLIENT_ID", "DEFENDER_RO_CLIENT_ID")
        s_secret = getenv_required("SENTINEL_RO_CLIENT_SECRET", "DEFENDER_RO_CLIENT_SECRET")
        tenant_id = getenv_required("DEFENDER_TENANT_ID", "AZURE_TENANT_ID")
    except (Exception, SystemExit) as exc:
        raise HTTPException(
            status_code=503,
            detail="Sentinel credentials not loaded: required env values missing. "
                   "Fix: run bootstrap and reload the RO vault",
        ) from exc

    from shared.platform.tenancy import describe
    from shared.probe_gate import GATE

    async def _fetch() -> dict:
        try:
            return await fetch_sentinel_schema(tenant_id, s_id, s_secret, cfg, workspace_id)
        except Exception as exc:  # noqa: BLE001 - one real attempt: log once, the gate replays the failure silently
            LOG.warning(describe("Sentinel schema fetch", error=exc))
            raise

    try:
        # A Query default object is truthy: only an explicit True forces (direct calls omit it).
        return await GATE.call("hunt:kql-schema:sentinel", _fetch, force=refresh is True)
    except AuthError as exc:
        raise HTTPException(status_code=503, detail=describe("Sentinel schema fetch", error=exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=describe("Sentinel schema fetch", error=exc)) from exc
