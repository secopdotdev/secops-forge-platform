"""Tests for api.hunt routes."""
from __future__ import annotations

import asyncio
import importlib.util
import json
import pytest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
from httpx import AsyncClient, ASGITransport

import api.hunt as hunt
from server import app
from tests.forge_client import forge_headers

_REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_build_notebook_module():
    """threat-hunting/ has a hyphen, so it can't be `import`ed as a package --
    load build_notebook.py directly by file path (project convention for hyphenated
    script dirs)."""
    build_path = _REPO_ROOT / "threat-hunting" / "build_notebook.py"
    spec = importlib.util.spec_from_file_location("build_notebook_under_test", build_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as c:
        yield c


async def test_list_notebooks_returns_list(client):
    fake_nbs = [{"id": 1, "name": "threat_hunting", "path": "threat-hunting/threat_hunting.ipynb",
                 "tag": "threat-hunting", "status": "never", "last_run": None, "abs_path": "/x.ipynb"}]
    with patch("api.hunt._discover_notebooks", return_value=fake_nbs):
        r = await client.get("/api/hunt/notebooks")
    assert r.status_code == 200
    data = r.json()
    assert data["count"] == 1
    assert data["notebooks"][0]["name"] == "threat_hunting"


def test_discover_skips_ipynb_checkpoints(tmp_path, monkeypatch):
    """Jupyter .ipynb_checkpoints auto-saves must not surface as runnable notebooks (F1)."""
    import api.hunt as hunt
    real = tmp_path / "threat-hunting"
    real.mkdir()
    (real / "bar.ipynb").write_text("{}", encoding="utf-8")
    ckpt = tmp_path / "kpi-reporting" / ".ipynb_checkpoints"
    ckpt.mkdir(parents=True)
    (ckpt / "foo-checkpoint.ipynb").write_text("{}", encoding="utf-8")

    monkeypatch.setattr(hunt, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(hunt, "_OUTPUTS", tmp_path / "docs" / "notebook-outputs")
    nbs = hunt._discover_notebooks()

    paths = [nb["path"] for nb in nbs]
    assert not any(".ipynb_checkpoints" in p for p in paths), f"checkpoint leaked: {paths}"
    assert any(p.endswith("bar.ipynb") for p in paths), "real notebook must still be discovered"
    assert len(nbs) == 1


async def test_launch_unknown_notebook_returns_404(client):
    with patch("api.hunt._discover_notebooks", return_value=[]):
        r = await client.post("/api/hunt/launch/999")
    assert r.status_code == 404


async def test_headless_returns_event_stream(client):
    fake_nb = {"id": 1, "name": "threat_hunting", "abs_path": "/tmp/nb.ipynb",
               "path": "threat-hunting/threat_hunting.ipynb", "tag": "hunt",
               "status": "never", "last_run": None}
    with patch("api.hunt._discover_notebooks", return_value=[fake_nb]), \
         patch("api.hunt._NB_CACHE", [fake_nb]):
        r = await client.post("/api/hunt/headless/1")
    assert r.status_code == 200
    assert "text/event-stream" in r.headers["content-type"]


async def test_headless_events_are_valid_json(client):
    fake_nb = {"id": 1, "name": "threat_hunting", "abs_path": "/tmp/nb.ipynb",
               "path": "threat-hunting/threat_hunting.ipynb", "tag": "hunt",
               "status": "never", "last_run": None}
    with patch("api.hunt._discover_notebooks", return_value=[fake_nb]), \
         patch("api.hunt._NB_CACHE", [fake_nb]):
        r = await client.post("/api/hunt/headless/1")
    content = r.content.decode("utf-8")
    data_lines = [l[6:] for l in content.splitlines() if l.startswith("data: ")]
    assert len(data_lines) >= 1
    for line in data_lines:
        json.loads(line)  # must parse without error


# ── Shared JupyterLab server tests ───────────────────────────────────────────

def _reset_jl():
    hunt._JL.update(proc=None, token=None, port=None)


async def test_ensure_jupyter_spawns_once_under_concurrency():
    _reset_jl()
    calls = []

    class _FakeProc:
        returncode = None
        pid = 4321

    async def fake_exec(*args, **kwargs):
        calls.append(args)
        return _FakeProc()

    async def fake_reachable(port, timeout=1.0):
        return True

    with patch.object(hunt.asyncio, "create_subprocess_exec", side_effect=fake_exec), \
         patch.object(hunt, "_jl_reachable", side_effect=fake_reachable), \
         patch.object(hunt, "_free_port", return_value=8890):
        a, b = await asyncio.gather(hunt._ensure_jupyter(), hunt._ensure_jupyter())
    assert a == b == (8890, hunt._JL["token"])
    assert len(calls) == 1                 # singleton + lock -> exactly one spawn
    assert "jupyterlab" in calls[0]        # bundled lab module-direct, not PATH-dispatched `jupyter lab`
    _reset_jl()


async def test_ensure_jupyter_cleans_up_on_timeout():
    """A server that spawns but never becomes reachable must be terminated + state reset,
    not left running and tracked (would leak a process and block all future launches)."""
    _reset_jl()
    terminated = []

    class _FakeProc:
        returncode = None
        def terminate(self):
            terminated.append(True)

    async def fake_exec(*args, **kwargs):
        return _FakeProc()

    async def never_reachable(port, timeout=1.0):
        return False

    with patch.object(hunt.asyncio, "create_subprocess_exec", side_effect=fake_exec), \
         patch.object(hunt, "_jl_reachable", side_effect=never_reachable), \
         patch.object(hunt, "_free_port", return_value=8890), \
         patch.object(hunt.asyncio, "sleep", AsyncMock(return_value=None)):
        with pytest.raises(hunt.HTTPException) as ei:
            await hunt._ensure_jupyter()
    assert ei.value.status_code == 503
    assert terminated == [True]                          # the leaked proc was killed
    assert hunt._JL["proc"] is None and hunt._JL["token"] is None and hunt._JL["port"] is None
    _reset_jl()


async def test_launch_notebook_returns_token_url(client):
    _reset_jl()
    with patch.object(hunt, "_ensure_jupyter", AsyncMock(return_value=(8890, "TKN"))):
        nbs = (await client.get("/api/hunt/notebooks")).json()["notebooks"]
        nid = nbs[0]["id"]
        r = await client.post(f"/api/hunt/launch/{nid}")
    assert r.status_code == 200
    d = r.json()
    assert d["url"].startswith("http://127.0.0.1:8890/lab/tree/")
    assert d["url"].endswith(".ipynb?token=TKN")
    _reset_jl()


async def test_launch_notebook_unknown_id_404(client):
    r = await client.post("/api/hunt/launch/9999")
    assert r.status_code == 404


async def test_launch_server_returns_lab_url(client):
    _reset_jl()
    with patch.object(hunt, "_ensure_jupyter", AsyncMock(return_value=(8890, "TKN"))):
        r = await client.post("/api/hunt/launch/server")
    assert r.status_code == 200
    assert r.json()["url"] == "http://127.0.0.1:8890/lab?token=TKN"
    _reset_jl()


# ── TD-12: headless kernel resolution (LIVE-07 code half) ───────────────────────

def test_generated_notebook_has_kernelspec():
    """Generated notebooks must carry metadata.kernelspec with a non-empty name, or a
    headless papermill run has no kernel to resolve against (TD-12)."""
    mod = _load_build_notebook_module()
    kernelspec = mod._kernelspec()
    assert kernelspec.get("name"), f"kernelspec has no non-empty name: {kernelspec!r}"


async def test_headless_passes_kernel_name_to_papermill(client):
    """run_headless()'s papermill invocation must pass an explicit kernel-name override
    matching the stamped kernelspec name, or papermill cannot resolve a kernel (TD-12)."""
    fake_nb = {"id": 1, "name": "threat_hunting", "abs_path": "/tmp/nb.ipynb",
               "path": "threat-hunting/threat_hunting.ipynb", "tag": "hunt",
               "status": "never", "last_run": None}
    captured: dict = {}

    class _FakeStdout:
        def __aiter__(self):
            return self

        async def __anext__(self):
            raise StopAsyncIteration

    class _FakeProc:
        stdout = _FakeStdout()
        returncode = 0

        async def wait(self):
            return 0

    async def fake_exec(*args, **kwargs):
        captured["args"] = args
        return _FakeProc()

    with patch("api.hunt._discover_notebooks", return_value=[fake_nb]), \
         patch("api.hunt._NB_CACHE", [fake_nb]), \
         patch.object(hunt.asyncio, "create_subprocess_exec", side_effect=fake_exec):
        r = await client.post("/api/hunt/headless/1")

    assert r.status_code == 200
    argv = captured.get("args")
    assert argv is not None, "run_headless() never invoked create_subprocess_exec"
    build_mod = _load_build_notebook_module()
    expected_kernel = build_mod._kernelspec()["name"]
    assert "-k" in argv, f"papermill argv missing explicit kernel-name flag: {argv!r}"
    assert argv[argv.index("-k") + 1] == expected_kernel, (
        f"papermill kernel override does not match stamped kernelspec name: {argv!r}"
    )


async def test_headless_sets_forge_headless_env(client):
    """OD-3: the papermill subprocess must run with FORGE_HEADLESS=1."""
    fake_nb = {"id": 1, "name": "threat_hunting", "abs_path": "/tmp/nb.ipynb",
               "path": "threat-hunting/threat_hunting.ipynb", "tag": "hunt",
               "status": "never", "last_run": None}
    seen: dict = {}

    async def fake_exec(*args, **kw):
        seen.update(kw)
        raise FileNotFoundError  # stop after capturing the call

    with patch("api.hunt._discover_notebooks", return_value=[fake_nb]), \
         patch("api.hunt._NB_CACHE", [fake_nb]), \
         patch.object(hunt.asyncio, "create_subprocess_exec", side_effect=fake_exec):
        await client.post("/api/hunt/headless/1")
    assert seen["env"]["FORGE_HEADLESS"] == "1"
