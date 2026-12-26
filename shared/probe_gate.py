"""One gate in front of every probe: a 15 min memo, 15/30/60 min failure backoff, single-flight.

A probe (PIM session, active list, ARM enumeration ...) calls ``GATE.call(key, fn)`` instead of
hitting the network directly. Inside the interval the stored value is returned without calling
``fn``; a failure is remembered and re-raised until its backoff step elapses; concurrent callers
share one run. ``force=True`` (operator actions, UI Retry) bypasses the memo, a remembered failure
and its backoff, but stays single-flight. ``issue=`` ties failing keys to one ring issue.
fn must not call the gate (a cycle across keys can deadlock).
Single event loop: do not share the GATE across loops/threads.
invalidate(prefix) is a raw string prefix: include the separator, e.g. 'pim:a:'.
"""
from __future__ import annotations

import asyncio
import contextvars
import copy
import hashlib
import logging
import time
import weakref
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, Optional, TypeVar

T = TypeVar("T")
logger = logging.getLogger(__name__)

def log_label(key: str) -> str:
    """Key for the log: ``<product>:<probe>`` plus ``#<6 hex of sha256(key)>`` when the key has a suffix.

    Suffixes carry tenant, client or account ids and never reach a log line; the tag keeps two keys of one family apart.
    """
    parts = key.split(":")
    if len(parts) <= 2:
        return key
    return ":".join(parts[:2]) + "#" + hashlib.sha256(key.encode()).hexdigest()[:6]


INTERVAL_S = 900.0
BACKOFF_STEPS_S = (900.0, 1800.0, 3600.0)  # failed key: next real call after 15, 30, then 60 min (cap)
RESET_HOOKS: list = []  # zero-argument callables run by the test-isolation fixture

_RUNNING: contextvars.ContextVar = contextvars.ContextVar("probe_gate_running", default=frozenset())


def _ring():
    """Module-level getter so tests can patch it."""
    from .log_ring import get_ring_handler

    return get_ring_handler()


def _detached(exc: BaseException) -> BaseException:
    """A copy of ``exc`` without traceback/cause/context: a stored failure must not pin the frames
    (request client, activator, MSAL app) of the run that raised it. Falls back to ``exc`` itself."""
    try:
        c = copy.copy(exc)
        c.__traceback__ = c.__cause__ = c.__context__ = None
        return c
    except Exception:  # noqa: BLE001 - an uncopyable exception keeps the old (frame-pinning) behaviour
        return exc


@dataclass
class _Entry:
    at: float
    ok: bool
    failures: int
    value: Any = None
    exc: Optional[BaseException] = None
    tb: Any = None


class ProbeGate:
    def __init__(self, interval_s: float = INTERVAL_S, backoff_steps_s: tuple = BACKOFF_STEPS_S,
                 clock: Callable[[], float] = time.monotonic) -> None:
        if not interval_s or not interval_s > 0:  # "not >" also rejects NaN
            raise ValueError(f"probe gate: interval_s={interval_s!r} is not positive. Fix: pass seconds > 0")
        if not backoff_steps_s or not all(s > 0 for s in backoff_steps_s):
            raise ValueError("probe gate: backoff_steps_s is empty or not positive. Fix: pass e.g. (900.0, 1800.0, 3600.0)")
        self._interval = float(interval_s)
        self._steps = tuple(float(s) for s in backoff_steps_s)
        self._clock = clock
        self._entries: Dict[str, _Entry] = {}
        self._inflight: Dict[str, "asyncio.Future"] = {}
        self._failing: Dict[str, set] = {}  # issue -> keys whose last run failed under it
        self._dead: "weakref.WeakSet" = weakref.WeakSet()  # runs invalidated in flight: they store nothing

    def _window(self, e: _Entry) -> float:
        # failures is 0 for a cold forced failure, hence max(failures, 1)
        return self._interval if e.ok else self._steps[min(max(e.failures, 1) - 1, len(self._steps) - 1)]

    def _fresh(self, e: _Entry) -> bool:
        age = self._clock() - e.at
        return 0 <= age < self._window(e)  # a clock that went backwards counts as stale

    async def call(self, key: str, fn: Callable[[], Awaitable[T]], *, force: bool = False,
                   issue: Optional[str] = None, fail_if: Optional[Callable[[T], bool]] = None) -> T:
        if not isinstance(key, str) or not key:
            raise ValueError(f"probe gate: key {key!r} is not a non-empty string. Fix: pass a key like 'pim:active'")
        if key in _RUNNING.get():
            raise RuntimeError(f"probe gate: reentrant call for {key!r} from inside its own probe. Fix: do not call the gate from fn")
        task = self._inflight.get(key)
        if task is not None and task.done():  # eager task factory: finished before its cleanup callback ran
            self._inflight.pop(key, None)
            task = None
        if task is None:
            e = self._entries.get(key)
            if not force and e is not None and self._fresh(e):
                if e.exc is not None:
                    raise e.exc.with_traceback(e.tb)
                return e.value
            reason = "force" if force else "cold" if e is None else "interval" if e.ok else "backoff"
            task = asyncio.ensure_future(self._run(key, fn, fail_if, force, issue, reason))
            task.add_done_callback(lambda t, k=key: self._finish(k, t))
            if not task.done():
                self._inflight[key] = task
        return await asyncio.shield(task)  # a cancelled caller must not cancel the shared run

    def _finish(self, key: str, t: "asyncio.Future") -> None:
        if self._inflight.get(key) is t:
            del self._inflight[key]
        t.cancelled() or t.exception()  # mark retrieved

    async def _run(self, key, fn, fail_if, force, issue, reason):
        _RUNNING.set(_RUNNING.get() | {key})
        me = asyncio.current_task()
        prev = self._entries.get(key)
        failures = prev.failures if prev else 0
        try:
            result = await fn()
            bad = bool(fail_if(result)) if fail_if is not None else False
        except Exception as exc:  # CancelledError and other BaseExceptions are never stored
            self._record(key, me, issue, _Entry(self._clock(), False, failures if force else failures + 1,
                                                 exc=_detached(exc)))
            logger.info("probe-gate: ran %s reason=%s ok=False", log_label(key), reason)
            raise
        self._record(key, me, issue, _Entry(self._clock(), not bad, (failures if force else failures + 1) if bad else 0,
                                             value=result))
        logger.info("probe-gate: ran %s reason=%s ok=%s", log_label(key), reason, not bad)
        return result

    def _record(self, key: str, me, issue: Optional[str], entry: _Entry) -> None:
        if me in self._dead:
            return  # invalidated while in flight: store nothing, account nothing
        self._entries[key] = entry
        if not entry.ok:
            if issue:
                self._failing.setdefault(issue, set()).add(key)
            return
        for iss in [i for i, keys in self._failing.items() if key in keys]:
            self._drop_failing(iss, key)

    def _drop_failing(self, issue: str, key: str) -> None:
        keys = self._failing.get(issue)
        if keys is None or key not in keys:
            return
        keys.discard(key)
        if not keys:
            del self._failing[issue]
            try:
                ring = _ring()
                if ring is not None:
                    ring.clear_issue(issue)
            except Exception as exc:  # a ring fault must not turn a stored success into a probe failure
                logger.warning("probe-gate: could not clear issue %s: %s. Fix: check the log ring handler", issue, type(exc).__name__)

    def invalidate(self, prefix: str = "", *, clear_issues: bool = True) -> int:
        """Forget the memos under ``prefix``. A sign-in/sign-out/reset/401 also clears the issues the keys
        were failing (``clear_issues=True``); a plain memo drop (``False``, e.g. after a write) keeps them:
        only a later real success of the key clears an issue."""
        keys = [k for k in self._entries if k.startswith(prefix)]
        for k in [k for k in self._inflight if k.startswith(prefix)]:
            self._dead.add(self._inflight.pop(k))  # a later call starts a fresh run; _finish keeps its identity guard
        for k in keys:
            del self._entries[k]
        if clear_issues:
            # also keys whose memo an earlier clear_issues=False drop already deleted: they still fail under an issue
            stranded = {k for ks in self._failing.values() for k in ks if k.startswith(prefix)}
            for k in stranded:
                for iss in [i for i, ks in self._failing.items() if k in ks]:
                    self._drop_failing(iss, k)
        return len(keys)

    def state(self, key: str) -> dict:
        e = self._entries.get(key)
        if e is None:
            return {"known": False, "ok": None, "age_s": None, "next_try_in_s": 0.0, "failures": 0}
        age = self._clock() - e.at
        return {"known": True, "ok": e.ok, "age_s": age,
                "next_try_in_s": max(0.0, self._window(e) - age) if age >= 0 else 0.0, "failures": e.failures}


GATE = ProbeGate()
