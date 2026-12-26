"""Per-SPN tenant map built from Entra sign-in outcomes.

Every Entra confidential client (SPN) is tried against every tenant in the one tenant list.
AADSTS700016 / AADSTS700011 ("the application is not in this tenant") make the (client, tenant)
pair a permanent negative that is never attempted again in any session. Every other outcome is
recorded with its AADSTS integer (or None) and a ``transient`` flag (timeout, HTTP 429/5xx,
connection error, AADSTS 90006/90033/50196) and is never permanent.

Attempt rules (the in-memory ``_attempted_this_session`` set is the "session"):
* ``unlock=False`` (session start, packaging CLI): every non-permanent pair not yet attempted
  this session is attempted once.
* ``unlock=True`` (after a successful unlock): the same, plus a retry of every pair recorded
  ``transient`` (once per unlock, even when attempted earlier this session).
* A circuit breaker (first HTTP 429 or AADSTS50196 in a run) stops the rest of that run; the
  pairs it left are recorded as transient so the next unlock retries them.

Storage rules: one JSON file per user, written ONLY under a cross-process lock file with a
merge (permanent negatives are only ever added, never deleted or downgraded; no function or
flag removes one), atomically (temp file + fsync + os.replace). Lock failure fails closed: the
write is skipped, one INFO line is logged and the outcomes are kept in an in-memory overlay that
``is_absent`` consults and the next successful write flushes. A corrupt, zero-byte or
foreign-version file is copied aside as ``.bad.<timestamp>`` (the original stays in place until
the new map replaces it) and its parseable permanent negatives are carried into the new file.

Pure framework code: the attempt function is injected, so no secret or token ever enters this
module. The state file holds client ids, tenant ids, a state word, an AADSTS integer, a
transient flag and a timestamp, nothing else. Addons never see this module.
"""
from __future__ import annotations

import asyncio
import contextlib
import glob
import json
import logging
import os
import re
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Awaitable, Callable, Iterable, Iterator, Mapping, Optional

from shared.platform.aadsts import AADSTS_CODE

LOG = logging.getLogger(__name__)

STATE_VERSION = 1
PERMANENT_NEGATIVE_CODES = frozenset({700016, 700011})
TRANSIENT_CODES = frozenset({90006, 90033, 50196})   # service unavailable / loop detected
BREAKER_CODES = frozenset({50196})                   # plus HTTP 429, signalled by TransientAttempt
_CONCURRENCY = 4
_STATES = ("ok", "absent", "error")
_LOCK_TIMEOUT_S = 5.0
_LOCK_POLL_S = 0.05
_REPLACE_TRIES = 5
_REPLACE_BACKOFF_S = 0.05

AttemptFn = Callable[[str, str], Awaitable[tuple[bool, Optional[int]]]]


class TransientAttempt(Exception):
    """Raised by an attempt function for a timeout, HTTP 429/5xx or connection error.

    Carries no message on purpose (nothing a secret could ride on). ``throttled`` is True for
    HTTP 429, which also trips the run's circuit breaker."""

    def __init__(self, throttled: bool = False) -> None:
        super().__init__("transient")
        self.throttled = throttled


@dataclass(frozen=True)
class PairOutcome:
    client_id: str
    tenant_id: str
    state: str                 # "ok" | "absent" | "error"
    aadsts: Optional[int]
    checked_at: str            # ISO-8601 UTC; "" marks a circuit-breaker placeholder (never checked)
    transient: bool = False    # permanence is derived (is_permanent), never stored


@dataclass(frozen=True)
class DiscoveryMap:
    clients: tuple[str, ...] = ()
    tenants: tuple[str, ...] = ()
    pairs: dict = field(default_factory=dict)   # (client_id, tenant_id) -> PairOutcome


# Per-process state ("the session"). reset_session_state() is for tests only.
_attempted_this_session: set[tuple[str, str, str]] = set()      # (state path, client, tenant) attempted this process
_OVERLAY: dict[str, dict] = {}                     # state path -> outcomes whose write was skipped
_LAST_GOOD: dict[str, DiscoveryMap] = {}           # state path -> last map read successfully
_SESSION_LOCK = threading.Lock()                   # guards the claim: due computation + claim, no await inside (I-5)


def reset_session_state() -> None:
    """Tests only: forget what this process attempted, deferred writes and cached reads."""
    with _SESSION_LOCK:
        _attempted_this_session.clear()
    _OVERLAY.clear()
    _LAST_GOOD.clear()


def _norm(values: Iterable[str]) -> tuple[str, ...]:
    return tuple(sorted({v.strip().lower() for v in values if v and v.strip()}))


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def state_path() -> Path:
    """%USERPROFILE%\\.secops-forge\\spn-tenant-map.json (same base as the MSAL token cache)."""
    return Path(os.environ.get("USERPROFILE", str(Path.home()))) / ".secops-forge" / "spn-tenant-map.json"


def is_permanent(o: Optional[PairOutcome]) -> bool:
    """Derived, never stored: absent AND a permanent AADSTS code (700016 / 700011)."""
    return o is not None and o.state == "absent" and o.aadsts in PERMANENT_NEGATIVE_CODES


def _is_marker(o: PairOutcome) -> bool:
    return o.state == "error" and o.checked_at == ""


def classify(issued: bool, aadsts: Optional[int], *, network: bool = False) -> tuple[str, bool]:
    """``(state, transient)``. ``network`` = timeout / HTTP 429 / 5xx / connection error.

    Transient is ONLY: ``network``, or AADSTS 90006 / 90033 / 50196. "No code at all" is a
    non-transient error (fail closed: unknown is neither transient nor permanent)."""
    if issued:
        return "ok", False
    if aadsts in PERMANENT_NEGATIVE_CODES:
        return "absent", False
    return "error", bool(network or aadsts in TRANSIENT_CODES)


# ── parsing ──────────────────────────────────────────────────────────────────


def _outcome_from(key: str, row: object) -> Optional[PairOutcome]:
    client, sep, tenant = key.partition("|")
    if not sep or not client.strip() or not tenant.strip() or "|" in tenant or not isinstance(row, dict):
        return None
    state = row.get("state")
    if state not in _STATES:
        return None
    code = row.get("aadsts")
    code = code if isinstance(code, int) and not isinstance(code, bool) else None
    if state == "absent" and code not in PERMANENT_NEGATIVE_CODES:
        state = "error"                      # an "absent" row without a permanent code is not permanent
    at = row.get("checked_at")
    return PairOutcome(client.strip().lower(), tenant.strip().lower(), state, code,
                       at if isinstance(at, str) else "", row.get("transient") is True)


def _parse(text: str) -> Optional[DiscoveryMap]:
    """The map, or None when the text is corrupt (empty, unparseable, wrong shape or version,
    deeply nested, or holding undecodable bytes). This module writes ASCII only (json's default
    ensure_ascii), so a U+FFFD replacement character can only come from undecodable bytes."""
    if "\ufffd" in text:
        return None
    try:
        data = json.loads(text)
        if not isinstance(data, dict) or data.get("version") != STATE_VERSION \
                or not isinstance(data.get("pairs"), dict):
            return None
        pairs = {}
        for key, row in data["pairs"].items():
            o = _outcome_from(str(key), row)
            if o is not None:
                pairs[(o.client_id, o.tenant_id)] = o
        return DiscoveryMap(_norm(data.get("clients") or []), _norm(data.get("tenants") or []), pairs)
    except (ValueError, TypeError, AttributeError, RecursionError):
        return None


_ENTRY_RE = re.compile(r'"([^"|\\]+)\|([^"|\\]+)"\s*:\s*(\{[^{}]*\})')


def _salvage(text: str) -> dict:
    """Permanent negatives still parseable inside an otherwise unreadable file."""
    out: dict = {}
    for m in _ENTRY_RE.finditer(text):
        try:
            row = json.loads(m.group(3))
        except (ValueError, RecursionError):
            continue
        o = _outcome_from(f"{m.group(1)}|{m.group(2)}", row)
        if is_permanent(o):
            out[(o.client_id, o.tenant_id)] = o
    return out


def _read_text(path: Path) -> Optional[str]:
    """The file text, or None when it does not exist. Undecodable bytes are replaced, not raised,
    so the text fails ``_parse`` and counts as corrupt (I-1). A PermissionError (Windows: another
    process holds the file during os.replace) is retried, then raised."""
    for attempt in range(_REPLACE_TRIES):
        try:
            return Path(path).read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return None
        except PermissionError:
            if attempt == _REPLACE_TRIES - 1:
                raise
            time.sleep(_REPLACE_BACKOFF_S)
    return None


def _read_store(path: Path) -> tuple[str, DiscoveryMap, str]:
    """``(status, map, text)``; status is "missing", "ok" or "corrupt" (map = salvaged negatives)."""
    text = _read_text(path)
    if text is None:
        return "missing", DiscoveryMap(), ""
    m = _parse(text)
    if m is None:
        return "corrupt", DiscoveryMap(pairs=_salvage(text)), text
    return "ok", m, text


def _snapshot(path: Path) -> tuple[str, DiscoveryMap]:
    """Never raises for an unreadable file (OSError): that answers from the last copy read
    successfully. Bad data never reaches this clause: ``_parse`` and ``_salvage`` turn it into
    corrupt (N01, R2-07). Any other exception is a code bug and propagates."""
    try:
        status, m, _ = _read_store(path)
    except OSError:
        return "unreadable", _LAST_GOOD.get(str(path), DiscoveryMap())
    if status == "ok":
        _LAST_GOOD[str(path)] = m
    return status, m


def load_map(path: Path) -> DiscoveryMap:
    """The stored map; missing is empty, corrupt is the salvaged negatives only. Never raises for a
    bad or unreadable file (a code bug in the reader still raises, N01)."""
    return _snapshot(Path(path))[1]


# ── merge (permanent negatives are only ever added) ──────────────────────────


def _merge_outcome(disk: Optional[PairOutcome], mine: Optional[PairOutcome]) -> Optional[PairOutcome]:
    if disk is None:
        return mine
    if mine is None:
        return disk
    if is_permanent(disk):
        return disk                                  # a recorded negative is never replaced
    if is_permanent(mine):
        return mine
    if _is_marker(mine):                             # breaker placeholder: fills a gap or an error only
        return mine if disk.state == "error" else disk
    if _is_marker(disk):
        return mine
    return mine if mine.checked_at >= disk.checked_at else disk


def _merge_pairs(disk: Mapping, mine: Mapping) -> dict:
    out = dict(disk)
    for k, v in mine.items():
        out[k] = _merge_outcome(disk.get(k), v)
    return out


def _defer(path: Path, pairs: Mapping) -> None:
    ov = _OVERLAY.setdefault(str(path), {})
    for k, v in pairs.items():
        ov[k] = _merge_outcome(ov.get(k), v)


def _notice(notes: Optional[list], full: str, short: str) -> None:
    """One notice. With no ``notes`` list the caller gets its own INFO line (``full``); with one, the
    notice becomes a short entry (``short``) of that caller's single per-run summary line."""
    if notes is None:
        LOG.info("%s", full)
    else:
        notes.append(short)


# ── locked, atomic, merging write ────────────────────────────────────────────


def _lock_fd(fd: int) -> None:
    if sys.platform == "win32":                       # UNVERIFIED on a real Windows host
        import msvcrt
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_fd(fd: int) -> None:
    try:
        if sys.platform == "win32":
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass


@contextlib.contextmanager
def _file_lock(lock_path: Path, timeout_s: float) -> Iterator[None]:
    """Advisory lock on a SEPARATE lock file (never on the data file). TimeoutError when not
    acquired within ``timeout_s``: the caller fails closed."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                _lock_fd(fd)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("state file lock not acquired") from None
                time.sleep(_LOCK_POLL_S)
        try:
            yield
        finally:
            _unlock_fd(fd)
    finally:
        os.close(fd)


def _replace(src: str, dst: Path) -> None:
    """os.replace with 5 x 50 ms retries on PermissionError (Windows: target held open)."""
    for attempt in range(_REPLACE_TRIES):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt == _REPLACE_TRIES - 1:
                raise
            time.sleep(_REPLACE_BACKOFF_S)


def _newest_copy(path: Path) -> Optional[Path]:
    """The most recently written ``<name>.bad.*`` copy next to ``path``, or None."""
    copies = [f for f in path.parent.glob(glob.escape(path.name) + ".bad.*") if f.is_file()]
    return max(copies, key=lambda f: (f.stat().st_mtime_ns, f.name), default=None)


def _newest_identical(path: Path, data: bytes) -> Optional[Path]:
    """The newest copy when its bytes equal ``data``, else None. An unreadable or unlistable copy
    counts as NOT identical, so a fresh copy is written instead and the save goes on (R2-05)."""
    try:
        prior = _newest_copy(path)
        if prior is not None and prior.read_bytes() == data:
            return prior
    except OSError:
        pass
    return None


def _quarantine(path: Path) -> tuple[Path, bool]:
    """Keep the unreadable file's exact bytes as ``<name>.bad.<UTC stamp>`` (owner-only), returning
    ``(copy, created)``. When the newest existing copy is already byte-identical, no new copy is written.
    No copy is ever deleted. The original is NOT moved: it stays in place until the atomic replace
    succeeds, so a failed replace keeps it (I-2)."""
    data = Path(path).read_bytes()
    prior = _newest_identical(path, data)
    if prior is not None:
        return prior, False
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    n = 0
    while True:
        target = path.with_name(f"{path.name}.bad.{stamp}" + (f".{n}" if n else ""))
        try:
            fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            n += 1
            continue
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        return target, True


def _write_locked(path: Path, m: DiscoveryMap, notes: Optional[list] = None) -> None:
    status, disk, _text = _read_store(path)          # OSError -> save_map fails closed
    carried: dict = {}
    if status == "corrupt":
        carried = dict(disk.pairs)
        kept, created = _quarantine(path)
        suffix = "" if carried else " (none recoverable; one sign-in per pair re-records them)"
        if created:
            _notice(notes,
                    f"spn discovery: unreadable state file copied to {kept.name}; {len(carried)} recorded absent "
                    f"pair(s) carried forward{suffix}.",
                    f"unreadable state file copied to {kept.name}; {len(carried)} absent pair(s) carried forward{suffix}")
        else:
            _notice(notes,
                    f"spn discovery: unreadable state file is identical to {kept.name} (no new copy written); "
                    f"{len(carried)} recorded absent pair(s) carried forward{suffix}.",
                    f"unreadable state file identical to {kept.name} (no new copy); "
                    f"{len(carried)} absent pair(s) carried forward{suffix}")
    mine = _merge_pairs(_OVERLAY.get(str(path), {}), m.pairs)
    merged = _merge_pairs(disk.pairs, mine)
    clients = tuple(sorted(set(disk.clients) | set(m.clients)))
    tenants = tuple(sorted(set(disk.tenants) | set(m.tenants)))
    payload = {
        "version": STATE_VERSION, "clients": list(clients), "tenants": list(tenants),
        "pairs": {f"{c}|{t}": {"state": o.state, "aadsts": o.aadsts, "transient": o.transient,
                               "checked_at": o.checked_at}
                  for (c, t), o in sorted(merged.items())},
    }
    fd, tmp = tempfile.mkstemp(prefix=f"{path.name}.{os.getpid()}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=1, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        with contextlib.suppress(OSError):
            os.chmod(tmp, 0o600)
        _replace(tmp, path)
    except BaseException as exc:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        if carried:
            _defer(path, carried)                    # the quarantined file's negatives stay protected
        raise
    _OVERLAY.pop(str(path), None)
    _LAST_GOOD[str(path)] = DiscoveryMap(clients, tenants, merged)


def save_map(path: Path, m: DiscoveryMap, notes: Optional[list] = None) -> bool:
    """Merge ``m`` (a writer's OWN new outcomes, never its whole in-memory map) into the stored
    map under the cross-process lock and write it atomically. True = written. False = skipped
    (lock not taken within 5 s, or os.replace failed after its retries): one INFO line, the
    outcomes go to the in-memory overlay, the file is never written unlocked. An OSError is a
    skipped write. Any other exception is a code bug: this call's outcomes go to the overlay first,
    then the exception propagates (R2-06, N-1)."""
    path = Path(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with _file_lock(path.with_name(path.name + ".lock"), _LOCK_TIMEOUT_S):
            _write_locked(path, m, notes)
        return True
    except OSError as exc:                           # TimeoutError is an OSError
        _defer(path, m.pairs)
        _notice(notes,
                f"spn discovery: state file not written ({type(exc).__name__}). Results are kept in memory for this "
                "process and written by the next successful save. Fix: if a lock or another program holds the file, "
                "nothing is needed; otherwise check the state file's folder and its permissions.",
                f"state file not written ({type(exc).__name__}); results kept in memory for this process")
        return False
    except BaseException:                            # N-1: a code bug still raises, but this call's outcomes are kept first
        _defer(path, m.pairs)
        raise


def is_absent(client_id: str, tenant_id: str, path: Optional[Path] = None) -> bool:
    """True iff discovery recorded a PERMANENT negative (AADSTS700016 or AADSTS700011) for this
    (client, tenant) pair. Consults the in-memory overlay first, then the file; an unreadable
    file answers from the last copy read (False only for a pair never seen)."""
    p = Path(path or state_path())
    key = (client_id.strip().lower(), tenant_id.strip().lower())
    if is_permanent(_OVERLAY.get(str(p), {}).get(key)):
        return True
    return is_permanent(load_map(p).pairs.get(key))


# ── discovery run ────────────────────────────────────────────────────────────

_LOCKS: dict[tuple[int, str], asyncio.Lock] = {}


def _lock_for(path: Path) -> asyncio.Lock:
    key = (id(asyncio.get_running_loop()), str(path))
    return _LOCKS.setdefault(key, asyncio.Lock())


def _release(pkey: str, newly: list, started: set) -> None:
    """Un-claim the pairs this run claimed but never attempted (a breaker stop or a cancel), so
    they are still 'not yet attempted this session' for a later run in this process."""
    with _SESSION_LOCK:
        for c, t in newly:
            if (c, t) not in started:
                _attempted_this_session.discard((pkey, c, t))


async def _persist(path: Path, cs: tuple, ts: tuple, fresh: dict, notes: Optional[list] = None) -> None:
    """save_map in the executor, shielded: a cancelled run still finishes its write (I-4)."""
    await asyncio.shield(asyncio.get_running_loop().run_in_executor(
        None, save_map, path, DiscoveryMap(cs, ts, fresh), notes))


async def discover(
    clients: Iterable[str],
    tenants: Iterable[str],
    attempt: AttemptFn,
    *,
    path: Optional[Path] = None,
    now: Callable[[], str] = _utcnow,
    unlock: bool = False,
    notes: Optional[list] = None,
    labels: Optional[Mapping[str, str]] = None,
) -> dict:
    """Run one discovery; return {(client, tenant): PairOutcome} for the configured pairs.

    Notices (circuit breaker stop, all-tenants hint, unreadable or unwritten state file) are appended
    to ``notes`` for the caller's single summary line; with ``notes=None`` they are logged here as INFO
    lines. ``labels`` ({client id: env label}) names a client in the all-tenants hint; without it the
    hint names the client id."""
    path = Path(path or state_path())
    pkey = str(path)
    cs, ts = _norm(clients), _norm(tenants)
    if not cs or not ts:
        return {}
    out_notes: list = [] if notes is None else notes
    async with _lock_for(path):
        status, stored = await asyncio.get_running_loop().run_in_executor(None, _snapshot, path)   # file read off the loop
        known = _merge_pairs(stored.pairs, _OVERLAY.get(pkey, {}))
        if status == "unreadable" and pkey not in _LAST_GOOD:      # I-3: nothing is known, so nothing is attempted
            _notice(notes,
                    f"spn discovery: state file {path.name} is unreadable and no earlier copy is held in this process: "
                    "0 sign-ins attempted. Fix: none needed; the next run retries once the file is readable.",
                    f"state file {path.name} unreadable, no earlier copy: 0 sign-ins attempted")
            return {(c, t): known[(c, t)] for c in cs for t in ts if (c, t) in known}
        due: list = []
        newly: list = []
        with _SESSION_LOCK:                                        # I-5: due computation and claim, no await inside
            for c in cs:
                for t in ts:
                    o = known.get((c, t))
                    if is_permanent(o):
                        continue
                    if (pkey, c, t) not in _attempted_this_session:
                        due.append((c, t))
                        newly.append((c, t))
                    elif unlock and o is not None and o.transient:
                        due.append((c, t))
            _attempted_this_session.update((pkey, c, t) for c, t in newly)
        started: set = set()
        sem = asyncio.Semaphore(_CONCURRENCY)
        stop = asyncio.Event()
        stop_reason: list = []
        fresh: dict = {}

        async def one(c: str, t: str) -> None:
            async with sem:
                if stop.is_set():
                    return
                started.add((c, t))
                network = throttled = False
                try:
                    issued, code = await attempt(c, t)
                except TransientAttempt as exc:
                    issued, code, network, throttled = False, None, True, exc.throttled
                except Exception:  # noqa: BLE001 - recorded as a non-transient error; the message is never kept
                    issued, code = False, None
                if not isinstance(code, int) or isinstance(code, bool):
                    code = None
                state, transient = classify(bool(issued), code, network=network)
                fresh[(c, t)] = PairOutcome(c, t, state, code, now(), transient)
                if throttled or code in BREAKER_CODES:
                    if not stop.is_set():
                        stop_reason.append("HTTP 429" if throttled else f"AADSTS{code}")
                    stop.set()

        try:
            await asyncio.gather(*(one(c, t) for c, t in due))
        except BaseException:
            # I-4: a cancelled or failed run still records the outcomes it completed; nothing is inferred for the rest
            _release(pkey, newly, started)
            if fresh:
                await _persist(path, cs, ts, fresh, notes)
            raise
        _release(pkey, newly, started)               # pairs never attempted (breaker stop) are not attempted this session
        left = [k for k in due if k not in fresh]
        for c, t in left:                            # breaker placeholders: transient, never permanent
            fresh[(c, t)] = PairOutcome(c, t, "error", None, "", True)
        if stop_reason:
            out_notes.append(f"circuit breaker stopped the run after {stop_reason[0]}; "
                             f"{len(left)} pair(s) left for the next unlock")
        if len(ts) >= 2:
            for c in cs:
                if all(is_permanent(fresh.get((c, t))) for t in ts):
                    out_notes.append(f"client {(labels or {}).get(c, c)} absent from all {len(ts)} tenants: check its id")
        if fresh or _OVERLAY.get(pkey) or status == "corrupt":
            await _persist(path, cs, ts, fresh, notes)
        merged = _merge_pairs(known, fresh)
        if notes is None and out_notes:
            LOG.info("spn discovery: %s.", "; ".join(out_notes))
        return {(c, t): merged[(c, t)] for c in cs for t in ts if (c, t) in merged}


# ── MSAL adapter + runtime hook (secrets live only inside make_msal_attempt's closure) ──

DISCOVERY_SCOPE = "https://graph.microsoft.com/.default"
_HTTP_STATUS_RE = re.compile(r"HTTP (?:Error|status):?\s*(\d{3})")   # msal "HTTP Error: 503" (raise_for_status) or "HTTP status: 429" (OIDC discovery ValueError)
_CHAIN_DEPTH = 4                                                 # exceptions walked by _from_exception
_TRANSIENT_OAUTH_ERRORS = frozenset({"temporarily_unavailable", "server_error"})   # RFC 6749 codes

# prefix -> the bundle ("tier") whose unlock loads it. Source of truth: the `bundle` column of the
# Credential rows in docs/api-permissions.md (a test keeps
# them equal). Entra (MSAL) prefixes of the platform registry only; the packager ARM app has no tier.
_PREFIX_TIER = {
    "DEFENDER_RO": "ro", "GRAPH_RO": "ro", "SENTINEL_RO": "ro", "MAIL": "ro",
    "DEFENDER_RW": "rw", "GRAPH_RW": "rw", "SENTINEL_DEST_RW": "rw",
}
_FALCON_TIER = {"FALCON_RO": "ro", "FALCON_RW": "rw"}           # CrowdStrike API clients: not Entra apps
_PUBLIC_CLIENT_KEYS = ("AZURE_CLIENT_ID", "DEFENDER_PUBLIC_CLIENT_ID")   # no secret, interactive sign-in only
PACKAGER_PREFIX = "ARM"                                          # ARM_CLIENT_ID (+ _SECRET when present)
SKIP_PUBLIC, SKIP_NOT_ENTRA, SKIP_LOCKED = "public client", "not an Entra app", "tier locked"
SKIP_PACKAGER = "packaging app: --discover only"                 # ARM pair loaded: only the packaging CLI reads it
SKIP_UNMAPPED = "no tier mapping"                                # a loaded Entra prefix with no bundle: never attempted


def _registry_prefixes(kind: str) -> tuple[str, ...]:
    from shared.platform import registry
    seen: list[str] = []
    for spec in registry.PLATFORMS:
        if spec.kind != kind:
            continue
        for p in (*spec.ctx_ro[0], *spec.ctx_ro[1], *spec.ctx_rw[0], *spec.ctx_rw[1],
                  *spec.client_chain, *spec.write_chain, *(spec.creds_pair or ())):
            if p not in seen:
                seen.append(p)
    return tuple(seen)


def entra_spn_prefixes() -> tuple[str, ...]:
    """Credential prefixes of every Entra (MSAL) client in the platform registry, in order. The
    packager ARM app is NOT here (a test requires this set to be a subset of the Credential rows
    of kind `entra`); `spn_credentials(env, packager=True)` adds it."""
    return _registry_prefixes("msal")


def _loaded_entra_pairs(env: Mapping[str, str], *, packager: bool = False) -> list[tuple[str, str, str]]:
    """(label, client_id lower, secret) for every LOADED pair discovery may attempt, in registry order:
    the bundle-mapped Entra prefixes (RO and RW), plus the packager ARM pair when ``packager`` is True.
    A loaded prefix with no bundle mapping is not here (it is a visible skip reason)."""
    from shared.platform.credentials import pair_from_env
    out: list[tuple[str, str, str]] = []
    prefixes = [p for p in entra_spn_prefixes() if p in _PREFIX_TIER]
    if packager:
        prefixes.append(PACKAGER_PREFIX)
    for prefix in prefixes:
        pair = pair_from_env(env, prefix, strip=True)
        if pair is not None:
            out.append((prefix, pair.client_id.strip().lower(), pair.client_secret))
    return out


def spn_credentials(env: Mapping[str, str], *, packager: bool = False) -> dict[str, str]:
    """{client_id (lower): secret} for every LOADED pair ``_loaded_entra_pairs`` returns. When two pairs
    share a client id with different secrets, the first (registry order) is kept and one WARNING names
    both labels (never a value). In memory only: never logged, never persisted."""
    out: dict[str, str] = {}
    first: dict[str, str] = {}
    for label, cid, secret in _loaded_entra_pairs(env, packager=packager):
        if cid not in out:
            out[cid], first[cid] = secret, label
        elif out[cid] != secret:
            LOG.warning("spn discovery: %s and %s hold the same client id with different secrets; %s's secret is "
                        "used. Fix: make the two secrets match or remove one of the pairs.",
                        first[cid], label, first[cid])
    return out


def spn_labels(env: Mapping[str, str], *, packager: bool = False) -> dict[str, str]:
    """{client_id (lower): label} for the ids ``spn_credentials`` returns (the label names a client in the
    summary; the label of the pair whose secret is kept). Never logged with a value."""
    out: dict[str, str] = {}
    for label, cid, _ in _loaded_entra_pairs(env, packager=packager):
        out.setdefault(cid, label)
    return out


def spn_skip_reasons(env: Mapping[str, str]) -> dict[str, str]:
    """{label: reason} for every credential discovery does NOT attempt, so the skip is visible:
    `public client` (AZURE_CLIENT_ID, DEFENDER_PUBLIC_CLIENT_ID, and ARM_CLIENT_ID without a
    secret), `not an Entra app` (a loaded FALCON pair), `tier locked` (an Entra prefix whose whole
    bundle has no loaded pair). A prefix that is simply unconfigured in an unlocked bundle is not
    listed (nothing was skipped). Never contains a value."""
    from shared.platform.credentials import pair_from_env

    def loaded(prefix: str) -> bool:
        return pair_from_env(env, prefix, strip=True) is not None

    tier_loaded = {t: any(loaded(p) for p, pt in {**_PREFIX_TIER, **_FALCON_TIER}.items() if pt == t)
                   for t in ("ro", "rw")}
    out: dict[str, str] = {}
    for key in _PUBLIC_CLIENT_KEYS:
        if (env.get(key) or "").strip():
            out[key] = SKIP_PUBLIC
    if (env.get(f"{PACKAGER_PREFIX}_CLIENT_ID") or "").strip():
        out[f"{PACKAGER_PREFIX}_CLIENT_ID"] = SKIP_PACKAGER if loaded(PACKAGER_PREFIX) else SKIP_PUBLIC
    for prefix in _registry_prefixes("falcon"):
        if loaded(prefix):
            out[prefix] = SKIP_NOT_ENTRA
    for prefix in entra_spn_prefixes():
        if prefix not in _PREFIX_TIER:                 # no bundle: a loaded pair is reported, never attempted
            if loaded(prefix):
                out[prefix] = SKIP_UNMAPPED
        elif not loaded(prefix) and not tier_loaded[_PREFIX_TIER[prefix]]:
            out[prefix] = SKIP_LOCKED
    return out


def skip_lines(reasons: Mapping[str, str]) -> list[str]:
    """One printable line per skipped credential (CLI output)."""
    detail = {SKIP_PUBLIC: "public client, no secret (interactive sign-in only)"}
    return [f"skipped {label}: {detail.get(why, why)}" for label, why in sorted(reasons.items())]


def aadsts_from_text(text: str) -> Optional[int]:
    m = AADSTS_CODE.search(text or "")
    return int(m.group(1)) if m else None


def aadsts_from_result(result: Mapping) -> Optional[int]:
    """The AADSTS integer from an MSAL error dict: error_codes[0], else parsed from the description."""
    codes = result.get("error_codes") if isinstance(result, Mapping) else None
    if isinstance(codes, list) and codes and isinstance(codes[0], int) and not isinstance(codes[0], bool):
        return codes[0]
    return aadsts_from_text(str(result.get("error_description") or "")) if isinstance(result, Mapping) else None


def _chain(exc: BaseException) -> list[BaseException]:
    """``exc`` and the exceptions it was raised from (``__cause__``, else ``__context__``), at most
    ``_CHAIN_DEPTH`` of them. msal's OIDC discovery re-raises its 4xx as a new ValueError whose text
    (with the status) sits only in ``__context__``."""
    out: list[BaseException] = []
    cur: Optional[BaseException] = exc
    while cur is not None and len(out) < _CHAIN_DEPTH:
        out.append(cur)
        cur = cur.__cause__ or cur.__context__
    return out


def _from_exception(exc: BaseException) -> tuple[bool, Optional[int]]:
    """Classify an exception from building the app or signing in, walking its chain. A timeout or
    connection error (raw builtin, asyncio or requests), HTTP 408 or HTTP 5xx raises TransientAttempt;
    HTTP 429 raises TransientAttempt(throttled=True). Anything else keeps only an AADSTS code parsed
    from the chain's text (the text itself is dropped). The status is read from the message ("HTTP
    Error: 503", "HTTP status: 429"), so a 429 with a non-JSON body is classified the same way."""
    import requests
    chain = _chain(exc)
    if any(isinstance(e, (requests.exceptions.Timeout, requests.exceptions.ConnectionError,
                          TimeoutError, ConnectionError, asyncio.TimeoutError)) for e in chain):
        raise TransientAttempt() from None
    status = 0
    for e in chain:
        m = _HTTP_STATUS_RE.search(str(e))
        if m:
            status = int(m.group(1))
            break
    if status == 429:
        raise TransientAttempt(throttled=True) from None
    if status == 408 or status >= 500:
        raise TransientAttempt() from None
    return False, next((c for c in (aadsts_from_text(str(e)) for e in chain) if c is not None), None)


def _recording_session(statuses: list):
    """The HTTP session msal uses for one attempt: a requests.Session that appends the status code of
    every response to ``statuses``. It never keeps a body. msal skips its own default session setup when
    it is given an http_client, so this repeats that default (verify=True, no proxy override, no
    timeout, HTTPAdapter(max_retries=1) on both schemes). Drift is caught by
    test_recording_session_mirrors_msal_default_transport_and_keeps_only_statuses."""
    import requests

    class _StatusSession(requests.Session):
        def request(self, method, url, *args, **kwargs):
            resp = super().request(method, url, *args, **kwargs)
            statuses.append(resp.status_code)
            return resp

    session = _StatusSession()
    session.verify = True
    adapter = requests.adapters.HTTPAdapter(max_retries=1)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def make_msal_attempt(secrets: Mapping[str, str], cfg) -> AttemptFn:
    """One client-credentials sign-in per call on an EPHEMERAL app (no token is persisted). The HTTP
    status of every response msal receives is recorded (never the body), so an HTTP 429 is throttled
    whatever its body: a non-JSON body (msal raises) or a JSON one (msal returns an error dict)."""
    async def attempt(client_id: str, tenant_id: str) -> tuple[bool, Optional[int]]:
        secret = secrets.get(client_id)
        if not secret:
            return False, None
        from shared.auth import get_confidential_app_ephemeral

        def _sync() -> tuple[bool, Optional[int]]:
            statuses: list = []                      # HTTP status codes only; response bodies are never kept
            try:
                app = get_confidential_app_ephemeral(tenant_id, client_id, secret, cfg,
                                                     http_client=_recording_session(statuses))
                result = app.acquire_token_for_client([DISCOVERY_SCOPE])
            except Exception as exc:  # noqa: BLE001 - e.g. authority discovery for a missing tenant
                if 429 in statuses:                  # throttled, whatever body msal could not parse
                    raise TransientAttempt(throttled=True) from None
                return _from_exception(exc)
            if not isinstance(result, dict):
                return False, None
            if result.get("access_token"):
                return True, None
            if 429 in statuses:                      # a JSON 429 body: msal returns an error dict with no status
                raise TransientAttempt(throttled=True)
            if result.get("error") in _TRANSIENT_OAUTH_ERRORS:
                raise TransientAttempt()
            return False, aadsts_from_result(result)

        return await asyncio.get_running_loop().run_in_executor(None, _sync)
    return attempt


def _summary(tier: str, res: Mapping, notes: list, skips: Mapping[str, str], why_none: str = "") -> str:
    n = {s: sum(1 for o in res.values() if o.state == s) for s in _STATES}
    head = (f"spn discovery after {tier} unlock: {why_none}" if why_none else
            f"spn discovery after {tier} unlock: {len(res)} pair(s): {n['ok']} ok, {n['absent']} absent, "
            f"{n['error']} error ({sum(1 for o in res.values() if o.transient)} transient)")
    parts = [head, *notes]
    if skips:
        parts.append("skipped " + ", ".join(f"{k} ({v})" for k, v in sorted(skips.items())))
    return "; ".join(parts) + "."


async def run_after_unlock(tier: str, env: Optional[Mapping[str, str]] = None) -> None:
    """Background discovery after a successful ``tier`` ("ro" | "rw") unlock. Never raises; logs
    ONE summary INFO line (counts, breaker/hint notices, skip reasons; no value, no id list).

    ``unlock=True``: every loaded pair not yet attempted this session gets its first attempt (the
    just-unlocked tier's pairs, since an earlier unlock already attempted the other tier's) and
    every transient pair of every unlocked tier is retried. Permanent negatives are never
    attempted. This never starts, enqueues or waits for a health check."""
    try:
        if tier not in ("ro", "rw"):
            raise ValueError(f"unknown tier {tier!r}")
        from shared.config import load as load_config
        from shared.platform import tenancy
        env = dict(os.environ) if env is None else env
        tenants, secrets, skips = tenancy.tenant_ids(env), spn_credentials(env), spn_skip_reasons(env)
        valid = [t for t in tenants if tenancy.is_discovery_tenant(t)]
        for _ in range(len(tenants) - len(valid)):     # one line per refused tenant; the value is never logged
            LOG.info("SPN discovery skipped a tenant: value is not a tenant GUID or <name>.onmicrosoft.com. "
                     "Fix: correct AZURE_TENANT_IDS in app-packager.env")
        tenants = valid
        if not tenants or not secrets:
            LOG.info("%s", _summary(tier, {}, [], skips, "nothing attempted (no tenant list)" if not tenants
                                    else "nothing attempted (no Entra app credentials loaded)"))
            return
        notes: list = []
        res = await discover(list(secrets), tenants, make_msal_attempt(secrets, load_config()),
                             unlock=True, notes=notes, labels=spn_labels(env))
        LOG.info("%s", _summary(tier, res, notes, skips))
    except Exception as exc:  # noqa: BLE001
        LOG.warning("spn discovery skipped: %s. Fix: if this is a config error, correct the config file; "
                    "otherwise report this log line (the next unlock retries).", type(exc).__name__)
