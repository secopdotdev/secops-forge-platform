"""Tests for api.bootstrap routes.

Hermetic (TD-6): every step spawns a REAL child process via
asyncio.create_subprocess_exec (mode "deps" -> step 5 runs `pip install -r
requirements.txt` for real; mode "ping" -> step 7 runs `run.py --ping-only`, which
itself makes real outbound HTTPS calls to four live Microsoft/CrowdStrike
endpoints in shared.config.validate_network()). Neither call was ever mocked here
despite AsyncMock/MagicMock/patch being imported (the 2026-06-13 scaffolding plan's
stated intent was "mocked subprocess" but the mocking was never actually wired up).
On a machine where those steps don't fail fast (e.g. secrets already bootstrapped,
so _ping_only() reaches validate_network()), a slow/blocked/proxy-intercepted network
path (for example a TLS-intercepting proxy with its own CA) can make the
subprocess hang far longer than any individual request's timeout — this is TD-6's
"test_api_bootstrap.py hangs" report. asyncio.create_subprocess_exec is mocked here
so these are real unit tests of the SSE plumbing, not integration tests of pip/network.
"""
from __future__ import annotations

import json
from typing import AsyncIterator

import pytest
from httpx import AsyncClient, ASGITransport
from unittest.mock import AsyncMock, MagicMock, patch

from server import app
from tests.forge_client import forge_headers


class _FakeProcess:
    """Minimal asyncio.subprocess.Process stand-in for _run_step()'s usage.

    _run_step only touches .stdout (async-iterated line by line), .wait(), and
    .returncode — nothing else of the real Process API is exercised.
    """

    def __init__(self, lines: list[bytes], returncode: int = 0) -> None:
        self._lines = lines
        self.returncode = returncode

    @property
    def stdout(self) -> AsyncIterator[bytes]:
        return self._aiter()

    async def _aiter(self) -> AsyncIterator[bytes]:
        for line in self._lines:
            yield line

    async def wait(self) -> int:
        return self.returncode


@pytest.fixture
def fake_subprocess():
    """Patch asyncio.create_subprocess_exec so no step ever spawns a real child
    process (no real pip install, no real run.py --ping-only, no real network).

    Patched at "asyncio.create_subprocess_exec" (the module attribute), matching
    how api/bootstrap.py resolves it (`import asyncio; asyncio.create_subprocess_exec`)
    — not "api.bootstrap.asyncio.create_subprocess_exec", which would miss the real
    call site.
    """
    mock = AsyncMock(return_value=_FakeProcess([b"fake step output\n"], returncode=0))
    with patch("asyncio.create_subprocess_exec", mock):
        yield mock


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as c:
        yield c


async def test_run_returns_event_stream(client, fake_subprocess):
    r = await client.post("/api/bootstrap/run", json={"mode": "ping"})
    assert r.status_code == 200
    assert "text/event-stream" in r.headers["content-type"]
    # The load-bearing assertion this test file was missing: prove the mock actually
    # intercepted the call, so a mis-targeted patch fails loud instead of silently
    # falling through to a real subprocess (and reintroducing TD-6).
    fake_subprocess.assert_awaited()


async def test_run_stream_events_are_valid_json(client, fake_subprocess):
    r = await client.post("/api/bootstrap/run", json={"mode": "deps"})
    assert r.status_code == 200
    content = r.content.decode("utf-8")
    # Parse each data: line
    events = []
    for line in content.splitlines():
        if line.startswith("data: "):
            events.append(json.loads(line[6:]))
    assert len(events) >= 2  # at least start + done
    types = {e.get("type") for e in events}
    assert "start" in types
    assert "done" in types
    fake_subprocess.assert_awaited()


async def test_run_unknown_mode_defaults_to_full(client, fake_subprocess):
    r = await client.post("/api/bootstrap/run", json={"mode": "bogus"})
    assert r.status_code == 200
    # "bogus" not in step_map, defaults to [5,6,7]
    content = r.content.decode("utf-8")
    data_lines = [l[6:] for l in content.splitlines() if l.startswith("data: ")]
    start_event = json.loads(data_lines[0])
    assert "steps" in start_event
    assert start_event["steps"] == [5, 6, 7]


async def test_run_step_reports_error_on_nonzero_exit(client, fake_subprocess):
    """A failing step (e.g. a real pip install failure) must surface as an 'error'
    event with the process's exit code, not raise or hang."""
    fake_subprocess.return_value = _FakeProcess([b"boom\n"], returncode=1)

    r = await client.post("/api/bootstrap/run", json={"mode": "ping"})
    content = r.content.decode("utf-8")
    events = [json.loads(l[6:]) for l in content.splitlines() if l.startswith("data: ")]
    error_events = [e for e in events if e.get("type") == "error" and "step" in e]
    assert error_events
    assert error_events[0]["code"] == 1
