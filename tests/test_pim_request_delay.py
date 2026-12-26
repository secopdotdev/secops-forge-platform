"""Tests for PIMActivator per-request delay stagger and 429 auto-bump logic.

Covers:
- request_delay_seconds initialisation from TOML config
- AZURE_PIM_REQUEST_DELAY env var overrides TOML and disables auto-bump
- _run_429_count incremented on every 429 response
- Auto-bump fires at threshold (>= 3), increments delay by 60 s, sets bumped flag
- Auto-bump fires only once per run (one-bump guard)
- Auto-bump suppressed when env var override is active
- _next_send_at gate staggers concurrent requests by request_delay_seconds
- _effective_request_delay decays a stale bump older than recovery_hours (fix-067)
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import logging
import pathlib
import sys as _sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import List
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

# ── Module import ─────────────────────────────────────────────────────────────

_SCRIPT = pathlib.Path(__file__).parent.parent / "utilities" / "azure-pim-requestor.py"
_spec = importlib.util.spec_from_file_location("azure_pim_requestor_delay", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
_sys.modules.setdefault("azure_pim_requestor_delay", _mod)
_spec.loader.exec_module(_mod)

PIMActivator = _mod.PIMActivator


# ── Helpers ───────────────────────────────────────────────────────────────────

def _resp(status_code: int, headers: dict | None = None) -> httpx.Response:
    return httpx.Response(
        status_code,
        content=b"{}",
        headers={"content-type": "application/json", **(headers or {})},
    )


def _make_activator(
    request_delay_seconds: int = 0,
    *,
    env_delay: str | None = None,
    monkeypatch=None,
) -> PIMActivator:
    """Construct a PIMActivator with all external I/O mocked out."""
    if monkeypatch is not None and env_delay is not None:
        monkeypatch.setenv("AZURE_PIM_REQUEST_DELAY", env_delay)
    elif monkeypatch is not None:
        monkeypatch.delenv("AZURE_PIM_REQUEST_DELAY", raising=False)

    credential = MagicMock()
    client = MagicMock(spec=httpx.AsyncClient)

    with patch("shared.troubleshooter.HttpTroubleshooter.from_env", return_value=None):
        pim = PIMActivator.__new__(PIMActivator)
        # Call the unbound __init__ directly with explicit self to avoid mock wrapping issues
        PIMActivator.__init__(
            pim,
            credential=credential,
            justification="test",
            client=client,
            dry_run=False,
            tenant_id="test-tenant",
            request_delay_seconds=request_delay_seconds,
        )
    return pim


# ── Init: delay sourcing ──────────────────────────────────────────────────────

class TestInitDelay:
    def test_default_delay_is_zero(self, monkeypatch):
        monkeypatch.delenv("AZURE_PIM_REQUEST_DELAY", raising=False)
        pim = _make_activator(request_delay_seconds=0, monkeypatch=monkeypatch)
        assert pim._request_delay == 0.0

    def test_toml_value_used_when_no_env(self, monkeypatch):
        monkeypatch.delenv("AZURE_PIM_REQUEST_DELAY", raising=False)
        pim = _make_activator(request_delay_seconds=5, monkeypatch=monkeypatch)
        assert pim._request_delay == 5.0
        assert pim._auto_bump_enabled is True

    def test_env_var_wins_over_toml(self, monkeypatch):
        pim = _make_activator(request_delay_seconds=5, env_delay="10", monkeypatch=monkeypatch)
        assert pim._request_delay == 10.0

    def test_env_var_disables_auto_bump(self, monkeypatch):
        pim = _make_activator(request_delay_seconds=0, env_delay="3", monkeypatch=monkeypatch)
        assert pim._auto_bump_enabled is False

    def test_env_var_no_auto_bump_enabled_when_absent(self, monkeypatch):
        monkeypatch.delenv("AZURE_PIM_REQUEST_DELAY", raising=False)
        pim = _make_activator(request_delay_seconds=0, monkeypatch=monkeypatch)
        assert pim._auto_bump_enabled is True

    def test_invalid_env_var_falls_back_to_toml(self, monkeypatch):
        pim = _make_activator(
            request_delay_seconds=7, env_delay="not-a-number", monkeypatch=monkeypatch
        )
        assert pim._request_delay == 7.0
        assert pim._auto_bump_enabled is True

    def test_zero_env_var_sets_zero(self, monkeypatch):
        pim = _make_activator(request_delay_seconds=5, env_delay="0", monkeypatch=monkeypatch)
        assert pim._request_delay == 0.0
        assert pim._auto_bump_enabled is False

    def test_initial_counters_reset(self, monkeypatch):
        monkeypatch.delenv("AZURE_PIM_REQUEST_DELAY", raising=False)
        pim = _make_activator(monkeypatch=monkeypatch)
        assert pim._run_429_count == 0
        assert pim._delay_bumped_this_run is False
        assert pim._next_send_at == 0.0


# ── 429 counting and auto-bump ────────────────────────────────────────────────

class TestAutoBump:
    """Exercise _send_with_retry 429 counter + one-bump guard via a fake client."""

    @pytest.fixture(autouse=True)
    def _fast_sleep(self, monkeypatch):
        """Replace asyncio.sleep with a no-op so retry waits don't block tests."""
        async def _instant(_s: float) -> None:
            pass
        monkeypatch.setattr(asyncio, "sleep", _instant)

    def _activator_with_responses(
        self,
        responses: List[httpx.Response],
        monkeypatch,
        request_delay_seconds: int = 0,
        env_delay: str | None = None,
    ) -> PIMActivator:
        monkeypatch.delenv("AZURE_PIM_REQUEST_DELAY", raising=False)
        if env_delay is not None:
            monkeypatch.setenv("AZURE_PIM_REQUEST_DELAY", env_delay)

        credential = MagicMock()
        client = MagicMock(spec=httpx.AsyncClient)

        # Each _send_with_retry attempt consumes one response from the queue.
        # Retries use the same queue so we can simulate multiple 429s per call.
        call_iter = iter(responses)

        async def _fake_method(url, **kwargs):
            return next(call_iter)

        for m in ("get", "post", "put", "patch", "delete"):
            setattr(client, m, _fake_method)

        with patch("shared.troubleshooter.HttpTroubleshooter.from_env", return_value=None):
            pim = PIMActivator.__new__(PIMActivator)
            pim.__init__(
                credential=credential,
                justification="test",
                client=client,
                dry_run=False,
                tenant_id="test-tenant",
                request_delay_seconds=request_delay_seconds,
            )
        return pim

    @pytest.mark.asyncio
    async def test_429_increments_counter(self, monkeypatch):
        # One 429 then a 200 — counter should be 1
        responses = [
            _resp(429, {"Retry-After": "1"}),
            _resp(200),
        ]
        pim = self._activator_with_responses(responses, monkeypatch)
        await pim._send_with_retry("get", "https://example.com/test", max_retries=1)
        assert pim._run_429_count == 1

    @pytest.mark.asyncio
    async def test_429_retry_log_carries_suppress_marker(self, monkeypatch, caplog):
        """The per-attempt 'Throttled (HTTP 429)...retrying' log is raw transport
        diagnostics, not a per-role outcome -- it must never reach the curated
        Activity Log ring even though it logs at WARNING (RingBufferHandler's
        WARNING+ safety net would otherwise admit it unconditionally)."""
        responses = [
            _resp(429, {"Retry-After": "1"}),
            _resp(200),
        ]
        pim = self._activator_with_responses(responses, monkeypatch)
        with caplog.at_level(logging.WARNING, logger="azure_pim_requestor_delay"):
            await pim._send_with_retry("get", "https://example.com/test", max_retries=1)
        throttle_records = [r for r in caplog.records if "Throttled" in r.getMessage()]
        assert throttle_records
        assert all(getattr(r, "ui_status", None) == "suppress" for r in throttle_records)

    @pytest.mark.asyncio
    async def test_two_429s_no_bump(self, monkeypatch):
        # Two 429s (threshold is 3) — no bump yet
        responses = [
            _resp(429, {"Retry-After": "1"}),
            _resp(429, {"Retry-After": "1"}),
            _resp(200),
        ]
        pim = self._activator_with_responses(responses, monkeypatch, request_delay_seconds=0)
        await pim._send_with_retry("get", "https://example.com/test", max_retries=2)
        assert pim._run_429_count == 2
        assert pim._delay_bumped_this_run is False
        assert pim._request_delay == 0.0

    @pytest.mark.asyncio
    async def test_three_429s_triggers_bump(self, monkeypatch):
        # Third 429 on a WRITE should fire the bump (reads never bump -- see below)
        responses = [
            _resp(429, {"Retry-After": "1"}),
            _resp(429, {"Retry-After": "1"}),
            _resp(429, {"Retry-After": "1"}),
            _resp(200),
        ]
        pim = self._activator_with_responses(responses, monkeypatch, request_delay_seconds=0)
        with patch("azure_pim_requestor_delay.write_pim_request_delay", return_value=True):
            await pim._send_with_retry("post", "https://example.com/test", max_retries=3)
        assert pim._run_429_count == 3
        assert pim._run_429_paced_count == 3
        assert pim._delay_bumped_this_run is True
        assert pim._request_delay == 60.0

    @pytest.mark.asyncio
    async def test_bump_starts_from_toml_value(self, monkeypatch):
        # Starting delay 5 s → bump adds 60 → 65 s (write-triggered)
        responses = [
            _resp(429, {"Retry-After": "1"}),
            _resp(429, {"Retry-After": "1"}),
            _resp(429, {"Retry-After": "1"}),
            _resp(200),
        ]
        pim = self._activator_with_responses(responses, monkeypatch, request_delay_seconds=5)
        with patch("azure_pim_requestor_delay.write_pim_request_delay", return_value=True):
            await pim._send_with_retry("post", "https://example.com/test", max_retries=3)
        assert pim._request_delay == 65.0

    @pytest.mark.asyncio
    async def test_bump_fires_only_once(self, monkeypatch):
        # Five 429s on writes — bump triggers at 3 and should not fire again
        responses = [
            _resp(429, {"Retry-After": "1"}),
            _resp(429, {"Retry-After": "1"}),
            _resp(429, {"Retry-After": "1"}),
            _resp(429, {"Retry-After": "1"}),
            _resp(429, {"Retry-After": "1"}),
            _resp(200),
        ]
        pim = self._activator_with_responses(responses, monkeypatch, request_delay_seconds=0)
        with patch("azure_pim_requestor_delay.write_pim_request_delay", return_value=True) as mock_write:
            await pim._send_with_retry("post", "https://example.com/test", max_retries=5)
        assert pim._run_429_count == 5
        assert pim._delay_bumped_this_run is True
        assert pim._request_delay == 60.0  # only +60, not +300
        mock_write.assert_called_once()

    @pytest.mark.asyncio
    async def test_no_bump_when_env_var_set(self, monkeypatch):
        responses = [
            _resp(429, {"Retry-After": "1"}),
            _resp(429, {"Retry-After": "1"}),
            _resp(429, {"Retry-After": "1"}),
            _resp(200),
        ]
        pim = self._activator_with_responses(
            responses, monkeypatch, request_delay_seconds=0, env_delay="2"
        )
        with patch("azure_pim_requestor_delay.write_pim_request_delay", return_value=True) as mock_write:
            await pim._send_with_retry("post", "https://example.com/test", max_retries=3)
        assert pim._run_429_count == 3
        assert pim._delay_bumped_this_run is False
        assert pim._request_delay == 2.0  # unchanged
        mock_write.assert_not_called()

    @pytest.mark.asyncio
    async def test_read_429s_never_bump_the_write_delay(self, monkeypatch):
        """429s on unpaced READS must not trigger the auto-bump.

        `_request_delay` now staggers writes only. Bumping it in response to a
        read-side 429 would slow the requests that did NOT cause the throttling
        while leaving the ones that did completely unpaced -- and the bump PERSISTS
        to config.local.toml, so a transient read burst would permanently serialize
        future activation writes 60 s apart (many minutes for a large role set) for nothing.

        The counter still records them (observability); only the bump is gated.
        """
        responses = [
            _resp(429, {"Retry-After": "1"}),
            _resp(429, {"Retry-After": "1"}),
            _resp(429, {"Retry-After": "1"}),
            _resp(429, {"Retry-After": "1"}),
            _resp(200),
        ]
        pim = self._activator_with_responses(responses, monkeypatch, request_delay_seconds=0)
        with patch("azure_pim_requestor_delay.write_pim_request_delay", return_value=True) as mock_write:
            await pim._send_with_retry("get", "https://example.com/policy", max_retries=4)

        assert pim._run_429_count == 4, "read 429s must still be counted (observability)"
        assert pim._run_429_paced_count == 0, "a read must never count toward the write bump"
        assert pim._delay_bumped_this_run is False
        assert pim._request_delay == 0.0, "read 429s bumped the write delay"
        mock_write.assert_not_called()

    @pytest.mark.asyncio
    async def test_read_429s_do_not_mask_a_later_write_bump(self, monkeypatch):
        """Mixed traffic: read 429s inflate `_run_429_count` but must not, by
        themselves, push the WRITE bump over its threshold. Three write 429s do."""
        pim = self._activator_with_responses(
            [_resp(429, {"Retry-After": "1"})] * 2 + [_resp(200)],
            monkeypatch, request_delay_seconds=0,
        )
        with patch("azure_pim_requestor_delay.write_pim_request_delay", return_value=True):
            await pim._send_with_retry("get", "https://example.com/policy", max_retries=2)
        assert pim._run_429_count == 2
        assert pim._delay_bumped_this_run is False, "two read 429s must not bump"

        # Now three 429s on a write -- the bump fires on the paced counter alone.
        call_iter = iter([_resp(429, {"Retry-After": "1"})] * 3 + [_resp(200)])

        async def _fake_post(url, **kwargs):
            return next(call_iter)

        pim._client.post = _fake_post
        with patch("azure_pim_requestor_delay.write_pim_request_delay", return_value=True):
            await pim._send_with_retry("post", "https://example.com/activate", max_retries=3)

        assert pim._run_429_paced_count == 3
        assert pim._delay_bumped_this_run is True
        assert pim._request_delay == 60.0

    @pytest.mark.asyncio
    async def test_503_does_not_increment_429_counter(self, monkeypatch):
        responses = [
            _resp(503, {"Retry-After": "1"}),
            _resp(200),
        ]
        pim = self._activator_with_responses(responses, monkeypatch)
        await pim._send_with_retry("get", "https://example.com/test", max_retries=1)
        assert pim._run_429_count == 0


# ── _next_send_at stagger gate ────────────────────────────────────────────────

class TestStaggerGate:
    @pytest.mark.asyncio
    async def test_no_delay_when_zero(self, monkeypatch):
        monkeypatch.delenv("AZURE_PIM_REQUEST_DELAY", raising=False)
        """With delay=0 there should be no asyncio.sleep call."""
        pim = _make_activator(request_delay_seconds=0, monkeypatch=monkeypatch)
        pim._client.get = AsyncMock(return_value=_resp(200))
        sleep_calls: List[float] = []

        async def _fake_sleep(s: float):
            sleep_calls.append(s)

        with patch("asyncio.sleep", side_effect=_fake_sleep):
            await pim._send_with_retry("get", "https://example.com/a")
        assert sleep_calls == []

    @pytest.mark.asyncio
    async def test_sequential_writes_spaced_by_delay(self, monkeypatch):
        """Two sequential WRITE calls with delay=2 s each advance _next_send_at.

        Writes stay paced: the pacer's whole purpose is 429 protection for the
        non-idempotent activation POSTs: every POST to Graph's
        roleAssignmentScheduleRequests creates a new request resource, so a retried
        write is a real duplication hazard.

        The pacer does not cover a role selected twice: api/pim.py::_select() has a
        seen_pairs guard for that. Do not weaken
        that _select() guard on the belief that the pacer covers it -- it does not.

        Previously this test drove "get" — pacing reads was fix-015, the dominant
        cause of the FORGE bulk-activation timeout, since `_next_send_at` serializes
        every paced request across all coroutines. Reads are now exempt (below).
        """
        monkeypatch.delenv("AZURE_PIM_REQUEST_DELAY", raising=False)
        monkeypatch.delenv("AZURE_PIM_PACE_READS", raising=False)
        pim = _make_activator(request_delay_seconds=2, monkeypatch=monkeypatch)
        pim._client.post = AsyncMock(return_value=_resp(200))

        # Freeze event loop time so _next_send_at arithmetic is deterministic
        fake_time = 100.0

        def _fake_loop_time():
            return fake_time

        loop = asyncio.get_event_loop()
        with patch.object(loop, "time", side_effect=_fake_loop_time):
            # First call: _next_send_at=0, now=100, gap=0→no sleep; advance to 102
            await pim._send_with_retry("post", "https://example.com/a")
            assert pim._next_send_at == 102.0

            # Second call: _next_send_at=102, now=100, gap=2→sleep(2); advance to 104
            sleep_calls: List[float] = []

            async def _fake_sleep(s: float):
                sleep_calls.append(s)

            with patch("asyncio.sleep", side_effect=_fake_sleep):
                await pim._send_with_retry("post", "https://example.com/b")
            assert sleep_calls == [2.0]
            assert pim._next_send_at == 104.0

    @pytest.mark.asyncio
    async def test_read_only_gets_are_never_paced(self, monkeypatch):
        """fix-015: GETs must NOT touch the pacer, even with a large delay set.

        `_next_send_at` is one monotonically-advancing cursor shared by every
        coroutine on the activator, so pacing reads caps total throughput at one
        request per delay-second no matter how much concurrency the caller uses.
        With dozens of ARM roles that pushes the policy-GET sweep past the FORGE
        client's 300 s budget before a single activation POST is sent.
        """
        monkeypatch.delenv("AZURE_PIM_REQUEST_DELAY", raising=False)
        monkeypatch.delenv("AZURE_PIM_PACE_READS", raising=False)
        pim = _make_activator(request_delay_seconds=5, monkeypatch=monkeypatch)
        pim._client.get = AsyncMock(return_value=_resp(200))

        sleep_calls: List[float] = []

        async def _fake_sleep(s: float):
            sleep_calls.append(s)

        with patch("asyncio.sleep", side_effect=_fake_sleep):
            for _ in range(5):
                await pim._send_with_retry("get", "https://example.com/policy")

        assert sleep_calls == [], f"read-only GETs were paced: {sleep_calls}"
        assert pim._next_send_at == 0.0, "GET advanced the write-pacer cursor"

    @pytest.mark.asyncio
    async def test_pace_reads_escape_hatch_restores_legacy_behaviour(self, monkeypatch):
        """AZURE_PIM_PACE_READS=1 re-paces reads — the escape hatch for a genuine
        read-side throttling storm."""
        monkeypatch.delenv("AZURE_PIM_REQUEST_DELAY", raising=False)
        monkeypatch.setenv("AZURE_PIM_PACE_READS", "1")
        pim = _make_activator(request_delay_seconds=2, monkeypatch=monkeypatch)
        pim._client.get = AsyncMock(return_value=_resp(200))

        fake_time = 100.0
        loop = asyncio.get_event_loop()
        with patch.object(loop, "time", side_effect=lambda: fake_time):
            await pim._send_with_retry("get", "https://example.com/a")

        assert pim._next_send_at == 102.0, "escape hatch did not re-pace reads"


# ── _effective_request_delay: stale-bump decay (fix-067) ─────────────────────

@dataclass
class _FakePimConfig:
    request_delay_seconds: int = 0
    request_delay_bumped_at: str = ""
    recovery_hours: int = 6


class TestEffectiveRequestDelay:
    """A one-time 429 auto-bump must not permanently tax every future run.

    write_pim_request_delay persists request_delay_seconds AND
    request_delay_bumped_at together. _effective_request_delay is the single
    read-side gate (called once in main(), before any PIMActivator is
    constructed) that decides whether a persisted delay is still trusted.
    """

    def test_zero_delay_returns_zero(self):
        cfg = _FakePimConfig(request_delay_seconds=0, request_delay_bumped_at="")
        assert _mod._effective_request_delay(cfg) == 0.0

    def test_no_timestamp_trusts_manually_set_value(self):
        """A nonzero delay with no bumped_at (e.g. a human wrote it directly into
        config.local.toml, or a pre-fix-067 file) is never treated as stale —
        only a value this mechanism itself timestamped can decay."""
        cfg = _FakePimConfig(request_delay_seconds=30, request_delay_bumped_at="")
        assert _mod._effective_request_delay(cfg) == 30.0

    def test_recent_bump_is_kept(self):
        recent = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        cfg = _FakePimConfig(
            request_delay_seconds=60, request_delay_bumped_at=recent, recovery_hours=6,
        )
        assert _mod._effective_request_delay(cfg) == 60.0

    def test_bump_just_under_recovery_hours_is_kept(self):
        # Just inside the window, not the exact boundary — an exact-boundary
        # timestamp is inherently flaky here (wall-clock advances by a few
        # microseconds between test setup and the function's own `now()` call,
        # which can push age_hours fractionally past the threshold).
        just_under = (datetime.now(timezone.utc) - timedelta(hours=5, minutes=59)).isoformat()
        cfg = _FakePimConfig(
            request_delay_seconds=60, request_delay_bumped_at=just_under, recovery_hours=6,
        )
        assert _mod._effective_request_delay(cfg) == 60.0

    def test_stale_bump_decays_to_zero(self):
        """This is the failure this behaviour closes: a 429 bump from days/weeks
        ago (e.g. 60s left in config.local.toml with no
        timestamp) must not silently serialize
        every write in a fresh run forever."""
        stale = (datetime.now(timezone.utc) - timedelta(hours=7)).isoformat()
        cfg = _FakePimConfig(
            request_delay_seconds=60, request_delay_bumped_at=stale, recovery_hours=6,
        )
        assert _mod._effective_request_delay(cfg) == 0.0

    def test_naive_timestamp_treated_as_utc(self):
        """write_pim_request_delay always writes tz-aware UTC, but the decay
        check must not crash on a naive timestamp from a hand-edited file."""
        stale_naive = (datetime.now(timezone.utc) - timedelta(hours=7)).replace(tzinfo=None).isoformat()
        cfg = _FakePimConfig(
            request_delay_seconds=60, request_delay_bumped_at=stale_naive, recovery_hours=6,
        )
        assert _mod._effective_request_delay(cfg) == 0.0

    def test_unparsable_timestamp_fails_toward_trusting_value(self):
        cfg = _FakePimConfig(
            request_delay_seconds=60, request_delay_bumped_at="not-a-timestamp", recovery_hours=6,
        )
        assert _mod._effective_request_delay(cfg) == 60.0

    def test_recovery_hours_zero_decays_immediately(self):
        """recovery_hours=0 means "always stale" — even a bump from a fraction
        of a second ago decays, since any positive age exceeds a zero threshold."""
        just_now = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        cfg = _FakePimConfig(
            request_delay_seconds=60, request_delay_bumped_at=just_now, recovery_hours=0,
        )
        assert _mod._effective_request_delay(cfg) == 0.0
