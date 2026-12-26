"""Fail-back schedule and TTL memo: stdlib-only building blocks for "tell the operator
about a repeating problem, but back off instead of nagging".

Schedule. `FailBackSchedule.allow(key)` is True for the first event of a key, then again
only after a window that starts at `first_s` and multiplies by `factor` after every fire,
up to `cap_s`. With the defaults (600 s, x2, 21600 s) fires land at t = 0, 10, 30, 70, 150,
310 and 630 min, then every 360 min. `reset(key)` restarts a key. State can be persisted
to a small JSON file that stores only a hash of each key (never the raw key), and several
writers (the server and a CLI subprocess) sharing one file are merged by newest `last`.

Locks. `self._lock` guards in-memory state only and is NEVER held during file I/O, so
`allow`/`reset` never wait on a stalled disk. `self._save_lock` serializes writers of the
file; `allow` and `reset` never take it. `save()` never raises to its caller.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Set, Tuple

LOG = logging.getLogger(__name__)

_MAX_SAVED_ENTRIES = 512
_MAX_FIRES = 10_000
_OVERFLOW_FIRES = 64  # beyond this the window is simply the cap (no huge power)
_PARAM_ERROR = (
    "fail-back: first_s/factor/cap_s out of range. "
    "Fix: pass finite first_s>=0, factor>=1, cap_s>=first_s"
)


class _BadShape(ValueError):
    """The file parsed but is not a version-1 fail-back file."""


@dataclass
class _State:
    last: float
    fires: int
    suppressed: int = 0


def _valid_entries(keys: Any) -> Dict[str, Tuple[float, int]]:
    """Keep only entries with a finite `last` and an int `fires` in 1.._MAX_FIRES."""
    out: Dict[str, Tuple[float, int]] = {}
    if not isinstance(keys, dict):
        return out
    for h, ent in keys.items():
        if not isinstance(h, str) or not isinstance(ent, dict):
            continue
        last, fires = ent.get("last"), ent.get("fires")
        if isinstance(last, bool) or not isinstance(last, (int, float)):
            continue
        try:
            if not math.isfinite(last):
                continue
            last = float(last)
        except OverflowError:  # an int too large for a float is corrupt, not fatal
            continue
        if isinstance(fires, bool) or not isinstance(fires, int) or not 1 <= fires <= _MAX_FIRES:
            continue
        out[h] = (float(last), fires)
    return out


def _read_file(path: Path) -> Dict[str, Tuple[float, int]]:
    """Parse the persisted file. Raises OSError/ValueError (reason in the message)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise _BadShape("unexpected file shape")
    if data.get("version") != 1:
        raise _BadShape("unsupported version")
    if not isinstance(data.get("keys"), dict):
        raise _BadShape("unexpected file shape")
    return _valid_entries(data["keys"])


class FailBackSchedule:
    def __init__(
        self,
        first_s: float = 600.0,
        factor: float = 2.0,
        cap_s: float = 21600.0,
        clock: Callable[[], float] = time.time,
        persist_path: Optional[Path] = None,
    ) -> None:
        try:
            ok = (
                math.isfinite(first_s) and math.isfinite(factor) and math.isfinite(cap_s)
                and first_s >= 0 and factor >= 1 and cap_s >= first_s
            )
        except TypeError:
            ok = False
        if not ok:
            raise ValueError(_PARAM_ERROR)
        self._first_s = float(first_s)
        self._factor = float(factor)
        self._cap_s = float(cap_s)
        self._clock = clock
        self.persist_path = persist_path
        self._lock = threading.Lock()
        self._save_lock = threading.Lock()
        self._state: Dict[str, _State] = {}
        self._persisted: Dict[str, Tuple[float, int]] = {}
        self._tombstones: Set[str] = set()

    @staticmethod
    def key_hash(key: str) -> str:
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def now(self) -> float:
        return self._clock()

    def _window_for(self, fires: int) -> float:
        if fires > _OVERFLOW_FIRES:
            return self._cap_s
        return min(self._first_s * self._factor ** (fires - 1), self._cap_s)

    def _adopt(self, key: str) -> Optional[_State]:
        """Return the state for key, adopting a persisted entry. Caller holds _lock."""
        st = self._state.get(key)
        if st is None:
            h = self.key_hash(key)
            if h in self._persisted:
                last, fires = self._persisted.pop(h)
                st = self._state[key] = _State(last=last, fires=fires, suppressed=0)
        return st

    def allow(self, key: str) -> bool:
        with self._lock:
            now = self._clock()
            st = self._adopt(key)
            if st is None:
                self._state[key] = _State(last=now, fires=1, suppressed=0)
                return True
            if now < st.last:  # wall clock went backwards: suppress once, restart window
                st.last = now
                st.suppressed += 1
                return False
            if now - st.last >= self._window_for(st.fires):
                st.last = now
                st.fires += 1
                st.suppressed = 0
                return True
            st.suppressed += 1
            return False

    def reset(self, key: str) -> bool:
        with self._lock:
            h = self.key_hash(key)
            existed = self._state.pop(key, None) is not None
            existed = (self._persisted.pop(h, None) is not None) or existed
            self._tombstones.add(h)
            return existed

    def window_s(self, key: str) -> float:
        """The window that must elapse after the latest fire before the next one."""
        with self._lock:
            st = self._adopt(key)
            return self._window_for(st.fires if st else 1)

    def next_allowed_in(self, key: str) -> float:
        with self._lock:
            st = self._adopt(key)
            if st is None:
                return 0.0
            window = self._window_for(st.fires)
            now = self._clock()
            if now < st.last:
                return window
            return max(0.0, window - (now - st.last))

    def suppressed(self, key: str) -> int:
        with self._lock:
            st = self._state.get(key)
            return st.suppressed if st else 0

    def fires(self, key: str) -> int:
        with self._lock:
            st = self._state.get(key)
            if st is not None:
                return st.fires
            entry = self._persisted.get(self.key_hash(key))
            return entry[1] if entry else 0

    def clear(self) -> None:
        with self._lock:
            self._state.clear()
            self._persisted.clear()
            self._tombstones.clear()

    def load(self) -> None:
        path = self.persist_path
        if path is None:
            return
        try:
            entries = _read_file(path)
        except FileNotFoundError:
            return
        except Exception as exc:  # corrupt file (incl. RecursionError/OverflowError): never raise
            if isinstance(exc, _BadShape):
                reason = str(exc)
            elif isinstance(exc, (ValueError, RecursionError, OverflowError)):
                reason = "not valid JSON"
            else:
                reason = "file unreadable"
            LOG.warning(
                "fail-back state ignored: %s. Fix: none needed; the file is rewritten on the next save",
                reason, extra={"ui_status": "suppress"},
            )
            return
        with self._lock:
            adopted = {self.key_hash(k) for k in self._state}
            self._persisted = {h: v for h, v in entries.items() if h not in adopted}

    def save(self) -> None:
        path = self.persist_path
        if path is None:
            return
        with self._lock:
            snap: Dict[str, Tuple[float, int]] = dict(self._persisted)
            for k, st in self._state.items():
                snap[self.key_hash(k)] = (st.last, st.fires)
            tomb = set(self._tombstones)
            self._tombstones.clear()
        saved = False
        try:
            with self._save_lock:
                try:
                    merged = _read_file(path)
                except Exception:
                    merged = {}  # missing or corrupt (any way): treat as empty
                for h in tomb:
                    merged.pop(h, None)
                for h, ent in snap.items():
                    cur = merged.get(h)
                    if cur is None or ent[0] >= cur[0]:
                        merged[h] = ent
                newest = sorted(merged.items(), key=lambda kv: kv[1][0], reverse=True)
                newest = newest[:_MAX_SAVED_ENTRIES]
                payload = {
                    "version": 1,
                    "keys": {h: {"last": last, "fires": fires} for h, (last, fires) in newest},
                }
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
                try:
                    tmp.write_text(json.dumps(payload), encoding="utf-8")
                    os.replace(tmp, path)
                except BaseException:
                    try:
                        tmp.unlink()
                    except OSError:
                        pass
                    raise
            saved = True
        except Exception as exc:  # never raise to the caller, whatever failed
            LOG.warning(
                "fail-back state not saved: %s. Fix: check that the .secops-forge folder in your profile is writable",
                type(exc).__name__, extra={"ui_status": "suppress"},
            )
        finally:
            if not saved:  # any failure (even a non-Exception) keeps the reset keys for the next save
                with self._lock:
                    self._tombstones |= tomb


class TtlMemo:
    def __init__(
        self,
        ttl_s: float,
        clock: Callable[[], float] = time.monotonic,
        max_entries: int = 1024,
    ) -> None:
        self._ttl_s = ttl_s
        self._clock = clock
        self._max = max_entries
        self._lock = threading.Lock()
        self._data: "OrderedDict[str, Tuple[Any, float]]" = OrderedDict()

    def get(self, key: str) -> Any:
        with self._lock:
            ent = self._data.get(key)
            if ent is None:
                return None
            value, stored_at = ent
            if self._clock() - stored_at >= self._ttl_s:
                del self._data[key]
                return None
            return value

    def put(self, key: str, value: Any) -> None:
        with self._lock:
            self._data.pop(key, None)
            while self._max > 0 and len(self._data) >= self._max:
                self._data.popitem(last=False)
            self._data[key] = (value, self._clock())

    def discard(self, key: str) -> None:
        with self._lock:
            self._data.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)
