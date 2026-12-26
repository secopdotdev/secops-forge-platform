"""Hermetic tests for idle_timeout_secs in the rw-status response.

An earlier change retired api.secrets._read_windows_idle_timeout()/_winreg (the
registry-override read path) in favor of a flat, non-overridable _RW_IDLE_S constant
(32400 = 9h since ADR 2026-07-12, parity with RO; was 4h under the 2026-07-03 split).
These tests assert against the symbol, not the literal, so they are value-agnostic.
The registry-path tests this file used to cover no longer apply to any code path;
removed rather than left failing against attributes that no longer exist.
"""
from __future__ import annotations

from unittest import mock

import pytest

import api.secrets as sec


# ---------------------------------------------------------------------------
# idle_timeout_secs in rw-status response
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _reset_state():
    """Isolate _unlocked_at between tests."""
    sec._unlocked_at = None
    yield
    sec._unlocked_at = None


@pytest.mark.asyncio
async def test_rw_status_includes_idle_timeout_secs_when_locked():
    """/rw-status exposes idle_timeout_secs when RW is locked."""
    out = await sec.rw_status()
    assert "idle_timeout_secs" in out
    assert out["idle_timeout_secs"] == sec._RW_IDLE_S
    assert out["unlocked"] is False


@pytest.mark.asyncio
async def test_rw_status_includes_idle_timeout_secs_when_unlocked():
    """/rw-status exposes idle_timeout_secs when RW is unlocked."""
    with mock.patch.object(sec._secrets, "unlock_rw_via_web", mock.AsyncMock()), \
         mock.patch.object(sec._secrets, "rw_injected_keys", return_value=["K"]), \
         mock.patch.object(sec.time, "monotonic", return_value=0.0):
        await sec.unlock_rw(sec.UnlockBody(passphrase="pw"))
        out = await sec.rw_status()
    assert "idle_timeout_secs" in out
    assert out["idle_timeout_secs"] == sec._RW_IDLE_S
    assert out["unlocked"] is True
