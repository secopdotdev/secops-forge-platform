"""Loopback port resolution for the FORGE server -- collision-proof by construction.

Why this module exists
----------------------
FORGE historically hard-coded ``SERVER_PORT`` default 8765 and decided whether it
could start by asking "is anything *listening* there?" (a ``connect()`` probe). That
question is the wrong one on Windows. Hyper-V / WSL2 reserve large contiguous blocks
of the TCP dynamic range for NAT, re-derived at boot, and a bind into a reserved block
fails with **WSAEACCES (10013) -- "an attempt was made to access a socket in a way
forbidden by its access permissions"**. Nothing is listening, so the ``connect()``
probe reports "free", FORGE decides to serve, uvicorn's bind dies, and -- because the
whole thing runs behind a hidden-window launcher -- the operator sees a shortcut that
does nothing at all.

``netsh int ipv4 show excludedportrange proto=tcp`` lists the reserved blocks. They
differ between machines and move between reboots, and the old default 8765 can fall
inside one, so *no* fixed port is safe on its own.

The three-layer guarantee
-------------------------
1. **A default below the usual reserved blocks** -- :data:`DEFAULT_PORT` (7113), also clear
   of the usual dev-server ports (3000/5000/5173/8000/8080/8888/9090).
2. **A real bind probe with an ordered fallback chain** -- :func:`resolve_port` actually
   binds, distinguishes *forbidden* from *in use* from *free*, and walks
   :data:`CANDIDATE_PORTS` before finally letting the OS assign one. This layer needs no
   admin rights and works even if a future reboot reserves 7113 itself.
3. **An optional permanent reservation** -- ``RESERVE-FORGE-PORT.ps1`` (admin) adds an
   *administered* netsh exclusion so Hyper-V cannot auto-reserve the primary port again.
   Optional by necessity: the installer runs ``PrivilegesRequired=lowest``.

Whichever port wins is published to :func:`port_file` so every out-of-process consumer
(``_relaunch.py``, ``api/server.py``'s restart command, operator tooling) targets the
port FORGE *actually* bound rather than one it assumed.

Pure stdlib and side-effect-free on import -- ``shared/`` is imported by headless CLI
scripts and by the notebook engine, neither of which may pay for a socket operation at
import time.
"""
from __future__ import annotations

import errno
import json
import os
import socket
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

__all__ = [
    "DEFAULT_PORT",
    "CANDIDATE_PORTS",
    "PortState",
    "probe_port",
    "resolve_port",
    "port_file",
    "publish_port",
    "read_published_port",
    "configured_port",
    "describe_port_failure",
]

#: Primary port. Chosen to sit below the blocks Hyper-V usually reserves and clear of
#: common dev servers. Not sacred -- layer 2 exists precisely because
#: any fixed number can be reserved out from under us by a reboot.
DEFAULT_PORT = 7113

#: Tried in order after the primary. Deliberately NOT contiguous the whole way: 7114/7115
#: cover a small foreign-process collision, while 7213 sits a block away so a *reservation*
#: sweep (which takes 100 contiguous ports at a time) cannot swallow the entire chain.
FALLBACK_PORTS = (7114, 7115, 7213)

#: Full ordered chain. After these, :func:`resolve_port` falls back to an OS-assigned port.
CANDIDATE_PORTS = (DEFAULT_PORT, *FALLBACK_PORTS)

_HOST = "127.0.0.1"

#: Windows socket errors we must tell apart. Python surfaces both a POSIX-ish ``errno``
#: and a Windows ``winerror`` on the same OSError, and which one is populated has varied
#: across CPython versions -- so both are checked.
_WSAEACCES = 10013      # forbidden (reserved range) -- NOT "in use"
_WSAEADDRINUSE = 10048  # genuinely occupied by another socket


class PortState:
    """Outcome of a bind probe. Plain string constants -- no enum, so these survive
    JSON round-trips into the port file and API payloads unchanged."""

    FREE = "free"
    """Bind succeeded; the port is usable right now."""

    IN_USE = "in-use"
    """Something else holds it (WSAEADDRINUSE). Could be a live FORGE -- the caller
    decides via a health check, this module does not."""

    FORBIDDEN = "forbidden"
    """The OS refused the bind (WSAEACCES). On Windows this is the Hyper-V/WSL reserved
    range case that fix-100 was about. Retrying never helps; only a different port does."""

    ERROR = "error"
    """Any other OSError. Reported verbatim rather than guessed at."""


def probe_port(port: int, host: str = _HOST) -> tuple[str, str]:
    """Attempt a real bind on ``host:port`` and classify the result.

    Returns ``(state, detail)`` where ``state`` is a :class:`PortState` constant and
    ``detail`` is a human-readable explanation (empty when free).

    A genuine ``bind()`` -- not a ``connect()`` -- is the whole point: a reserved port
    accepts no connection *and* hosts no listener, so only bind can tell "free" from
    "forbidden". ``SO_REUSEADDR`` is deliberately NOT set: on Windows it would let the
    bind succeed against a socket already bound here, defeating the in-use detection.

    Never raises -- an unexpected failure is reported as :attr:`PortState.ERROR`.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
    except OSError as exc:
        winerror = getattr(exc, "winerror", None)
        if winerror == _WSAEACCES or exc.errno in (errno.EACCES, errno.EPERM):
            return (
                PortState.FORBIDDEN,
                f"port {port} is reserved by the OS (WSAEACCES/10013) -- most likely a "
                f"Hyper-V/WSL dynamic-port exclusion range; nothing is listening on it",
            )
        if winerror == _WSAEADDRINUSE or exc.errno == errno.EADDRINUSE:
            return (PortState.IN_USE, f"port {port} is already held by another process")
        return (PortState.ERROR, f"port {port} probe failed: {exc}")
    else:
        return (PortState.FREE, "")
    finally:
        sock.close()


def resolve_port(
    preferred: int | None = None,
    candidates: tuple[int, ...] = CANDIDATE_PORTS,
    host: str = _HOST,
    claim_in_use: "Callable[[int], bool] | None" = None,
) -> tuple[int, str, list[str]]:
    """Pick the first bindable port, walking the candidate chain.

    ``preferred`` (an explicit ``SERVER_PORT``) is tried first.

    ``claim_in_use`` decides what an occupied candidate means, and exists because
    "something is on this port" is genuinely ambiguous:

    - it may be **our own already-running FORGE**, in which case relocating to the next
      candidate would start a SECOND server instead of focusing the first -- a real
      regression this parameter was added to prevent;
    - or it may be an **unrelated process**, in which case stepping to the next candidate
      is exactly the collision-avoidance this module exists to provide.

    Only the caller can tell those apart (it takes an HTTP health check), so it supplies
    the predicate: return True to stop and return ``IN_USE`` for that port, False to keep
    walking. The default preserves the explicit-operator-choice rule -- an occupied
    ``SERVER_PORT`` is never silently relocated.

    A *forbidden* port is never claimable by anyone: no amount of waiting fixes a reserved
    range, so the chain always continues past it.

    Returns ``(port, state, trace)``. ``trace`` is the per-candidate log, kept so the
    operator-facing error can show exactly what was tried and why each one lost --
    the diagnostic that was entirely missing when fix-100 was first hit.

    If every candidate loses, falls back to an OS-assigned ephemeral port (bind to 0).
    That is always bindable and keeps the app launchable on a badly-reserved host; the
    chosen port reaches the operator through :func:`publish_port` and the browser is
    opened against it, so a non-default port is not a usability cliff.
    """
    if claim_in_use is None:
        def claim_in_use(port: int) -> bool:
            return port == preferred

    trace: list[str] = []
    chain: list[int] = []
    if preferred is not None:
        chain.append(preferred)
    chain.extend(p for p in candidates if p != preferred)

    for port in chain:
        state, detail = probe_port(port, host)
        if state == PortState.FREE:
            trace.append(f"{port}: free -- selected")
            return (port, PortState.FREE, trace)
        if state == PortState.IN_USE and claim_in_use(port):
            trace.append(f"{port}: in use -- claimed by caller (existing instance or explicit port)")
            return (port, PortState.IN_USE, trace)
        trace.append(f"{port}: {state} -- {detail}")

    # Last resort: let the OS hand us a port it knows is not reserved.
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, 0))
        port = int(sock.getsockname()[1])
    except OSError as exc:  # pragma: no cover -- would mean loopback itself is unusable
        trace.append(f"OS-assigned fallback failed: {exc}")
        return (DEFAULT_PORT, PortState.ERROR, trace)
    finally:
        sock.close()
    trace.append(f"{port}: OS-assigned fallback -- selected")
    return (port, PortState.FREE, trace)


def configured_port() -> int | None:
    """The operator's explicit ``SERVER_PORT``, or None when unset/garbage.

    A non-numeric value is treated as unset rather than fatal: a typo in a tunable must
    not be the thing that stops the app from starting.
    """
    raw = os.environ.get("SERVER_PORT", "").strip()
    if not raw:
        return None
    try:
        value = int(raw)
    except ValueError:
        return None
    return value if 1 <= value <= 65535 else None


def port_file() -> Path:
    """Where the live port is published.

    Shares ``%USERPROFILE%\\.secops-forge\\`` with ``bootstrap.log``, ``state.json`` and
    the MSAL token cache, so all FORGE runtime state stays in one operator-known place.
    """
    base = Path(os.environ.get("USERPROFILE", str(Path.home()))) / ".secops-forge"
    return base / "forge-port.json"


def publish_port(port: int, pid: int | None = None) -> None:
    """Record the port FORGE actually bound, for out-of-process consumers.

    Written *after* a successful bind decision, so a reader never sees a port that was
    only aspirational. Never raises: failing to publish degrades restart/tooling
    ergonomics but must not take the server down.
    """
    try:
        path = port_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "port": int(port),
            "url": f"http://{_HOST}:{int(port)}/",
            "pid": int(pid) if pid is not None else None,
            "updated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp, path)  # atomic -- a reader never sees a half-written file
    except OSError:
        pass


def read_published_port() -> int | None:
    """The last port FORGE published, or None if absent/corrupt.

    Consumers should treat None as "fall back to SERVER_PORT, then DEFAULT_PORT" rather
    than as an error -- the file legitimately does not exist before the first launch.
    """
    try:
        data = json.loads(port_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    port = data.get("port")
    return int(port) if isinstance(port, int) and 1 <= port <= 65535 else None


def describe_port_failure(trace: list[str]) -> str:
    """Operator-facing explanation for a total bind failure.

    Deliberately names the *remedy* (RESERVE-FORGE-PORT.ps1 / TROUBLESHOOT-FORGE.ps1),
    not just the symptom -- the fix-100 post-mortem found the missing piece was never
    the log line, it was that nothing told the operator what to do about it.
    """
    lines = [
        "[forge] could not bind any candidate port.",
        "",
        "Candidates tried:",
        *(f"  - {entry}" for entry in trace),
        "",
        "If these say 'reserved by the OS', Windows (Hyper-V/WSL) has taken the range.",
        "Run TROUBLESHOOT-FORGE.ps1 for a full report, or RESERVE-FORGE-PORT.ps1",
        f"(as Administrator) to permanently reserve port {DEFAULT_PORT} for FORGE.",
    ]
    return "\n".join(lines)
