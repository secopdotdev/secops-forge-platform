"""shared/api_throttle.py -- shared Defender-plus-CrowdStrike API pacing helper (D-13, D-14, D-17).

Two independent responsibilities, both shared across both platforms (D-13's own
build-shared-now, retrofit-later boundary, same as ``shared/device_identity.py``'s
D-10 facade):

- :class:`RateGovernor` paces outbound calls per :class:`EndpointClass`, never
  conflating one endpoint class's documented rate limit with another's (Pitfall 3:
  ``runliveresponse`` is 10 calls/min, materially lower than the 100/min, 1500/hr
  that governs the library and results endpoints).
- :class:`ConcurrencyRegulator` discovers, clamps, and persists a per-tenant
  concurrency ceiling (D-14): it starts at the floor, ratchets up after a run of
  consecutive successes, halves on a rate-limit or inferred session-limit
  rejection (never below the floor), and ignores a device-busy rejection entirely
  -- a busy device is a per-device conflict, not a signal about tenant-wide
  concurrency headroom (T-14-02-06).

Built as a SIBLING of ``shared/troubleshooter.py``'s ``IntervalRegulator`` -- same
sidecar discipline (atomic tmp-file + ``os.replace`` write, corrupt-file ``.bak``
rename recovery, anti-thrash window, warning-not-raise failure mode) -- not by
importing and monkeypatching that class. ``shared/troubleshooter.py``'s
``ErrorClass`` enum is never touched here; its members are pinned by
``tests/test_troubleshooter.py`` and keyed off by ``ToastEscalator``/
``IntervalRegulator``.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional

LOG = logging.getLogger(__name__)


class EndpointClass(Enum):
    """The distinct Defender/CrowdStrike endpoint families this phase's callers
    hit -- each with its own documented (or, for the conservative-default
    members, undocumented-but-assumed) rate/concurrency budget."""

    RUN_LIVE_RESPONSE = "run_live_response"
    LIBRARY = "library"
    RESULTS = "results"
    MACHINES = "machines"
    FALCON_GENERIC = "falcon_generic"


class ThrottleOutcome(Enum):
    """The result of one paced call, as classified by
    :func:`classify_live_response_error` (for a non-2xx) or ``OK`` (for a 2xx).
    Fed into :meth:`RateGovernor.record` and :meth:`ConcurrencyRegulator.record_rejection`."""

    OK = "ok"
    RATE_LIMITED = "rate_limited"
    DEVICE_BUSY = "device_busy"
    SESSION_LIMIT = "session_limit"
    OTHER_ERROR = "other_error"


@dataclass(frozen=True)
class EndpointBudget:
    """One :class:`EndpointClass`'s documented (or conservatively assumed) budget."""

    calls_per_minute: int
    calls_per_hour: Optional[int]
    max_concurrency: int
    min_concurrency: int


DEFAULT_BUDGETS: dict[EndpointClass, EndpointBudget] = {
    # [VERIFIED: learn.microsoft.com/en-us/defender-endpoint/api/run-live-response
    # §Limitations] "Rate limitations for this API are 10 calls per minute" --
    # materially LOWER than the library/results endpoints below (Pitfall 3). A
    # single shared rate-limit constant across every Defender endpoint class in
    # this phase would be wrong for whichever class it was not measured against.
    #
    # Concurrency band 1..50: the API reference page's own Limitations section
    # documents only the 50-session TENANT-WIDE ceiling; the separate
    # "5 concurrent sessions per user" figure lives only on the portal-facing
    # conceptual page, worded around a human analyst in the Defender UI
    # (an assumption). It is NOT confirmed either way whether an
    # application-permission caller inherits that 5-per-user figure, so the ramp
    # starts at the floor (1) and DISCOVERS the real ceiling via
    # ConcurrencyRegulator rather than assuming 50 is safely reachable.
    EndpointClass.RUN_LIVE_RESPONSE: EndpointBudget(
        calls_per_minute=10, calls_per_hour=None, max_concurrency=50, min_concurrency=1,
    ),
    # [VERIFIED: learn.microsoft.com/en-us/defender-endpoint/api/upload-library
    # and .../get-live-response-result §Limitations] 100 calls/min, 1500/hr.
    EndpointClass.LIBRARY: EndpointBudget(
        calls_per_minute=100, calls_per_hour=1500, max_concurrency=20, min_concurrency=1,
    ),
    EndpointClass.RESULTS: EndpointBudget(
        calls_per_minute=100, calls_per_hour=1500, max_concurrency=20, min_concurrency=1,
    ),
    # Conservative defaults -- no documented figure for the machine-action poll
    # endpoint or generic Falcon calls; kept well under the known 100/min figure
    # until a real one is measured.
    EndpointClass.MACHINES: EndpointBudget(
        calls_per_minute=60, calls_per_hour=None, max_concurrency=10, min_concurrency=1,
    ),
    EndpointClass.FALCON_GENERIC: EndpointBudget(
        calls_per_minute=60, calls_per_hour=None, max_concurrency=10, min_concurrency=1,
    ),
}


_DEVICE_BUSY_MARKER = "ActiveRequestAlreadyExists"


def classify_live_response_error(
    status_code: int, body_text: str, *, ramping: bool = False,
) -> ThrottleOutcome:
    """Classify a non-2xx Live Response response into a :class:`ThrottleOutcome`.

    [VERIFIED: learn.microsoft.com/en-us/defender-endpoint/api/run-live-response
    §Limitations] "Multiple live response sessions can't be executed on the same
    machine (if live response action is already running, subsequent requests are
    responded to with HTTP 400 - ActiveRequestAlreadyExists)" -- a 400 carrying
    this specific marker is D-17's per-device conflict (``DEVICE_BUSY``), never a
    generic 400 or the 429 rate-limit outcome (Pitfall 5). Any 429 is
    ``RATE_LIMITED`` -- the documented shape for the 50-session tenant-wide
    ceiling.

    Assumption: no documented error code distinguishes a
    session-cap rejection from a generic rate-limit 429, and the
    5-concurrent-per-user case (if it even applies to an app-only caller -- see
    Assumption A1) has no documented shape at all. ``SESSION_LIMIT`` is therefore
    INFERRED from context -- a non-429/non-device-busy 4xx observed while the
    caller is actively ramping concurrency up (``ramping=True``) -- rather than
    pattern-matched against a specific documented shape. This classifier is
    deliberately defensive about an unknown error shape: outside a ramp, the same
    4xx is ``OTHER_ERROR``, not silently treated as a concurrency signal.
    """
    body = body_text or ""
    if status_code == 400 and _DEVICE_BUSY_MARKER in body:
        return ThrottleOutcome.DEVICE_BUSY
    if status_code == 429:
        return ThrottleOutcome.RATE_LIMITED
    if ramping and 400 <= status_code < 500:
        return ThrottleOutcome.SESSION_LIMIT
    return ThrottleOutcome.OTHER_ERROR


# ── RateGovernor (D-13) ──────────────────────────────────────────────────────


class RateGovernor:
    """Paces outbound calls per :class:`EndpointClass`, independently.

    Holds a per-``(class, tenant)`` deque of call timestamps (minute AND hour
    windows, pruned lazily) and a per-``(class, tenant)`` ``asyncio.Lock`` -- a
    class's own pacing never blocks a concurrently-acquiring different class
    (e.g. a LIBRARY call never waits behind a RUN_LIVE_RESPONSE caller's sleep),
    AND (fix-291) one tenant's pacing never shares a budget with another
    tenant's -- every documented Defender rate limit this governor paces
    against (library/run-live-response/results/machines) is a PER-TENANT
    ceiling, not a per-process one. ``tenant_id`` defaults to ``""`` for a
    caller with no tenant dimension (e.g. Falcon), which keys its own
    single shared bucket exactly as before this fix.

    ``clock``/``sleep`` are injectable (default ``time.monotonic``/
    ``asyncio.sleep``) so a test can pace many calls deterministically without
    an actual wall-clock sleep.
    """

    def __init__(
        self,
        budgets: dict[EndpointClass, EndpointBudget] = DEFAULT_BUDGETS,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._budgets = budgets
        self._clock = clock
        self._sleep = sleep
        self._minute_calls: dict[tuple[EndpointClass, str], deque[float]] = defaultdict(deque)
        self._hour_calls: dict[tuple[EndpointClass, str], deque[float]] = defaultdict(deque)
        self._locks: dict[tuple[EndpointClass, str], asyncio.Lock] = defaultdict(asyncio.Lock)
        self._outcomes: dict[tuple[EndpointClass, str], list[ThrottleOutcome]] = defaultdict(list)

    async def acquire(self, endpoint_class: EndpointClass, tenant_id: str = "") -> None:
        """Block (via the injected ``sleep``) until a call in this class/tenant
        would stay inside both its per-minute and (if set) per-hour budget,
        sleeping only the minimum time necessary. Records the call's timestamp
        itself once admitted."""
        budget = self._budgets[endpoint_class]
        key = (endpoint_class, tenant_id)
        lock = self._locks[key]
        async with lock:
            while True:
                now = self._clock()
                minute_q = self._minute_calls[key]
                hour_q = self._hour_calls[key]
                self._prune(minute_q, now, 60.0)
                self._prune(hour_q, now, 3600.0)

                wait_for = 0.0
                if len(minute_q) >= budget.calls_per_minute:
                    wait_for = max(wait_for, 60.0 - (now - minute_q[0]))
                if budget.calls_per_hour is not None and len(hour_q) >= budget.calls_per_hour:
                    wait_for = max(wait_for, 3600.0 - (now - hour_q[0]))

                if wait_for <= 0:
                    minute_q.append(now)
                    hour_q.append(now)
                    return
                await self._sleep(wait_for)

    @staticmethod
    def _prune(q: "deque[float]", now: float, window_s: float) -> None:
        while q and now - q[0] >= window_s:
            q.popleft()

    def record(self, endpoint_class: EndpointClass, outcome: ThrottleOutcome, tenant_id: str = "") -> None:
        """Record the outcome of a paced call for this class/tenant --
        observability only; :meth:`acquire`'s own pacing derives solely from
        call timestamps."""
        self._outcomes[(endpoint_class, tenant_id)].append(outcome)


# ── ConcurrencyRegulator (D-14) ──────────────────────────────────────────────

_STATE_SUBPATH = (".secops-forge", "api-throttle-state.json")
_RAMP_SUCCESS_THRESHOLD = 5
_ANTI_THRASH_WINDOW = timedelta(minutes=5)


def _state_file() -> Path:
    """Resolve the sidecar path live from ``os.environ`` on every call (mirrors
    ``api/actions.py::_jobs_dir``) -- never cached at import or construction, so
    a test monkeypatching ``USERPROFILE`` redirects it immediately."""
    base = Path(os.environ.get("USERPROFILE", str(Path.home())))
    return base.joinpath(*_STATE_SUBPATH)


class ConcurrencyRegulator:
    """Discovers, clamps, and persists a per-tenant Live Response concurrency
    ceiling (D-14).

    Starts every tenant at ``budget.min_concurrency`` (the floor). Ratchets up
    by one after :data:`_RAMP_SUCCESS_THRESHOLD` consecutive successes for
    that tenant (never above ``budget.max_concurrency``). Halves on a
    ``RATE_LIMITED`` or ``SESSION_LIMIT`` rejection (never below the floor),
    honoring an anti-thrash window so a burst of rejections doesn't repeatedly
    ratchet down. Ignores ``DEVICE_BUSY`` entirely -- a busy device is a
    per-device conflict, not a tenant-concurrency signal (T-14-02-06).

    Every value loaded from the sidecar is clamped into
    ``[min_concurrency, max_concurrency]`` before use (T-14-02-04) -- a
    hand-edited or corrupted sidecar value outside that band can never take
    effect. A corrupt sidecar is archived with a ``.bak.{timestamp}`` suffix
    and every tenant starts fresh at the floor, never raised.
    """

    def __init__(self, budget: EndpointBudget = DEFAULT_BUDGETS[EndpointClass.RUN_LIVE_RESPONSE]) -> None:
        self.budget = budget
        self._semaphores: dict[str, asyncio.Semaphore] = {}
        self._semaphore_sizes: dict[str, int] = {}
        self._state: dict[str, dict[str, Any]] = self._load_state()

    # ------- state I/O -------

    def _load_state(self) -> dict[str, dict[str, Any]]:
        path = _state_file()
        if not path.exists():
            return {}
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            tenants = raw.get("tenants", {})
            if not isinstance(tenants, dict):
                raise ValueError("'tenants' must be a dict")
            return dict(tenants)
        except (json.JSONDecodeError, ValueError, TypeError, OSError) as exc:
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
            bak = path.with_suffix(path.suffix + f".bak.{ts}")
            try:
                path.rename(bak)
            except OSError:
                pass
            LOG.warning("Corrupt api-throttle state archived to %s: %s", bak, exc)
            return {}

    def _save_state(self) -> None:
        path = _state_file()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}")
            tmp.write_text(
                json.dumps({"version": 1, "tenants": self._state}, indent=2), encoding="utf-8",
            )
            os.replace(tmp, path)
        except Exception as exc:  # noqa: BLE001 -- must never propagate (spec invariant)
            LOG.warning("Could not save api-throttle state to %s: %s", path, exc)

    def _tenant_entry(self, tenant_id: str) -> dict[str, Any]:
        entry = self._state.get(tenant_id)
        if entry is None:
            entry = {
                "ceiling": self.budget.min_concurrency,
                "consecutive_successes": 0,
                "last_adjustment_at": None,
            }
            self._state[tenant_id] = entry
        return entry

    def _inside_anti_thrash(self, entry: dict[str, Any], now: datetime) -> bool:
        last = entry.get("last_adjustment_at")
        if not last:
            return False
        try:
            last_dt = datetime.fromisoformat(last)
        except (ValueError, TypeError):
            return False
        if last_dt.tzinfo is None:
            last_dt = last_dt.replace(tzinfo=timezone.utc)
        return (now - last_dt) < _ANTI_THRASH_WINDOW

    # ------- public surface -------

    def current(self, tenant_id: str) -> int:
        """The tenant's current concurrency ceiling, clamped into the
        configured ``[min_concurrency, max_concurrency]`` band."""
        entry = self._tenant_entry(tenant_id)
        raw = int(entry.get("ceiling", self.budget.min_concurrency))
        clamped = max(self.budget.min_concurrency, min(raw, self.budget.max_concurrency))
        if clamped != raw:
            entry["ceiling"] = clamped
        return clamped

    def record_success(self, tenant_id: str) -> None:
        """Record one successful call for this tenant; ratchets the ceiling up
        by one after a run of :data:`_RAMP_SUCCESS_THRESHOLD` consecutive
        successes, never above the floor's own configured ceiling."""
        entry = self._tenant_entry(tenant_id)
        entry["consecutive_successes"] = int(entry.get("consecutive_successes", 0)) + 1
        if entry["consecutive_successes"] >= _RAMP_SUCCESS_THRESHOLD:
            entry["consecutive_successes"] = 0
            old = int(entry.get("ceiling", self.budget.min_concurrency))
            new = min(old + 1, self.budget.max_concurrency)
            entry["ceiling"] = new
            self._grow_semaphore(tenant_id, new)
        self._save_state()

    def record_rejection(self, tenant_id: str, outcome: ThrottleOutcome) -> None:
        """Record a rejection for this tenant. ``DEVICE_BUSY`` is a no-op
        (T-14-02-06). ``RATE_LIMITED``/``SESSION_LIMIT`` halve the ceiling
        (never below the floor) unless inside the anti-thrash window, in
        which case the halving is itself a no-op (mirrors
        ``IntervalRegulator._inside_anti_thrash``). Any other outcome is
        ignored -- this method exists to adjust CONCURRENCY, not to record
        every possible outcome."""
        if outcome is ThrottleOutcome.DEVICE_BUSY:
            return
        if outcome not in (ThrottleOutcome.RATE_LIMITED, ThrottleOutcome.SESSION_LIMIT):
            return
        entry = self._tenant_entry(tenant_id)
        entry["consecutive_successes"] = 0
        now = datetime.now(timezone.utc)
        if self._inside_anti_thrash(entry, now):
            self._save_state()
            return
        old = int(entry.get("ceiling", self.budget.min_concurrency))
        new = max(old // 2, self.budget.min_concurrency)
        entry["ceiling"] = new
        entry["last_adjustment_at"] = now.isoformat()
        self._save_state()

    def semaphore(self, tenant_id: str) -> asyncio.Semaphore:
        """A per-tenant ``asyncio.Semaphore`` sized to the tenant's CURRENT
        ceiling at first use, cached thereafter. A later ratchet-UP
        (:meth:`record_success`) grows this same cached instance in place via
        :meth:`_grow_semaphore` (fix-292) -- a ratchet-DOWN does not shrink it,
        since that would require blocking new acquires until enough
        outstanding permits return on their own, which this class does not
        attempt."""
        sem = self._semaphores.get(tenant_id)
        if sem is None:
            size = self.current(tenant_id)
            sem = asyncio.Semaphore(size)
            self._semaphores[tenant_id] = sem
            self._semaphore_sizes[tenant_id] = size
        return sem

    def _grow_semaphore(self, tenant_id: str, new_ceiling: int) -> None:
        """fix-292: an already-cached ``asyncio.Semaphore`` has no public API to
        shrink, but growing it is safe -- unlike ``BoundedSemaphore``, a plain
        ``asyncio.Semaphore`` allows more ``release()`` calls than ``acquire()``
        calls, so releasing the delta immediately raises the number of
        concurrently available permits without waiting for an in-flight
        acquire to return first. A no-op when this tenant has no cached
        semaphore yet (the next :meth:`semaphore` call will size it correctly
        from the updated ceiling on its own)."""
        sem = self._semaphores.get(tenant_id)
        known_size = self._semaphore_sizes.get(tenant_id)
        if sem is None or known_size is None:
            return
        delta = new_ceiling - known_size
        if delta > 0:
            for _ in range(delta):
                sem.release()
            self._semaphore_sizes[tenant_id] = new_ceiling


__all__ = [
    "EndpointClass",
    "ThrottleOutcome",
    "EndpointBudget",
    "DEFAULT_BUDGETS",
    "classify_live_response_error",
    "RateGovernor",
    "ConcurrencyRegulator",
]
