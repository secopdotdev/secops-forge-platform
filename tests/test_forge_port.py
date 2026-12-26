"""Tests for shared/forge_port.py -- the fix-100 port-resolution layer.

The central behaviour under test is the distinction a ``connect()`` probe cannot make:
a port that is *forbidden* by the OS (Hyper-V/WSL reserved range, WSAEACCES 10013) looks
identical to a free one from the outside -- no listener, nothing to connect to -- yet a
bind into it can never succeed. Conflating those two is precisely what made the Start
Menu shortcut fail silently, so most of these tests are about that boundary.

Hermetic: every OS-level failure is injected, never provoked. Reserving a real port range
would need admin rights and would mutate the host, which no test may do.
"""
from __future__ import annotations

import errno
import json
import socket
from unittest import mock

import pytest

from shared import forge_port


def _oserror(win: int, err: int) -> OSError:
    """Build an OSError shaped like the one Windows' socket layer raises.

    CPython populates BOTH ``errno`` and ``winerror`` here and which one carries the
    signal has shifted across versions -- forge_port checks both, so the fixture sets both.
    """
    exc = OSError(err, "injected")
    exc.winerror = win  # type: ignore[attr-defined]
    return exc


# ── probe_port ──────────────────────────────────────────────────────────────────

def test_probe_free_port_reports_free() -> None:
    """A genuinely free loopback port binds cleanly. Uses an OS-assigned port so the test
    can never collide with a real service or with a parallel test run."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        free_port = probe.getsockname()[1]
    state, detail = forge_port.probe_port(free_port)
    assert state == forge_port.PortState.FREE
    assert detail == ""


def test_probe_reports_in_use_when_something_holds_the_port() -> None:
    """A real listener must read as IN_USE -- not FORBIDDEN. The two demand opposite
    responses: in-use may well be a FORGE worth focusing, forbidden never is."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as held:
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        port = held.getsockname()[1]
        state, detail = forge_port.probe_port(port)
    assert state == forge_port.PortState.IN_USE
    assert "already held" in detail


@pytest.mark.parametrize("winerror,err", [(10013, errno.EACCES), (0, errno.EACCES)])
def test_probe_classifies_wsaeacces_as_forbidden(winerror: int, err: int) -> None:
    """WSAEACCES/10013 is the fix-100 signature. Parametrised over 'winerror populated'
    and 'only errno populated' because CPython does not guarantee which one appears."""
    with mock.patch.object(socket.socket, "bind", side_effect=_oserror(winerror, err)):
        state, detail = forge_port.probe_port(9999)
    assert state == forge_port.PortState.FORBIDDEN
    assert "reserved by the OS" in detail
    assert "10013" in detail


def test_probe_classifies_addrinuse_as_in_use() -> None:
    with mock.patch.object(socket.socket, "bind",
                           side_effect=_oserror(10048, errno.EADDRINUSE)):
        state, _ = forge_port.probe_port(9999)
    assert state == forge_port.PortState.IN_USE


def test_probe_never_raises_on_unexpected_error() -> None:
    """An unclassifiable failure is reported, not thrown: this runs on the startup path,
    where an exception means the app does not launch at all."""
    with mock.patch.object(socket.socket, "bind", side_effect=OSError(errno.EINVAL, "weird")):
        state, detail = forge_port.probe_port(9999)
    assert state == forge_port.PortState.ERROR
    assert "weird" in detail


# ── resolve_port ────────────────────────────────────────────────────────────────

def test_resolve_prefers_the_default_when_free() -> None:
    with mock.patch.object(forge_port, "probe_port",
                           return_value=(forge_port.PortState.FREE, "")):
        port, state, trace = forge_port.resolve_port()
    assert port == forge_port.DEFAULT_PORT
    assert state == forge_port.PortState.FREE
    assert len(trace) == 1


def test_resolve_walks_past_forbidden_candidates() -> None:
    """The fix-100 scenario itself: the primary sits in a reserved block, so resolution
    must step off it rather than marching into an impossible bind."""
    def fake(port: int, host: str = "127.0.0.1") -> tuple[str, str]:
        if port == forge_port.DEFAULT_PORT:
            return (forge_port.PortState.FORBIDDEN, "reserved")
        return (forge_port.PortState.FREE, "")

    with mock.patch.object(forge_port, "probe_port", side_effect=fake):
        port, state, trace = forge_port.resolve_port()
    assert port == forge_port.FALLBACK_PORTS[0]
    assert state == forge_port.PortState.FREE
    assert "forbidden" in trace[0]


def test_resolve_honours_an_explicit_in_use_preference() -> None:
    """An operator-set SERVER_PORT that is merely busy is returned as-is: "busy" is very
    often a FORGE already running, and silently relocating would start a second one
    instead of focusing the first."""
    with mock.patch.object(forge_port, "probe_port",
                           return_value=(forge_port.PortState.IN_USE, "busy")):
        port, state, _ = forge_port.resolve_port(preferred=12345)
    assert port == 12345
    assert state == forge_port.PortState.IN_USE


def test_resolve_does_not_honour_a_forbidden_preference() -> None:
    """Forbidden is different from busy: waiting never resolves it, so an explicit but
    unbindable SERVER_PORT must fall through to the chain rather than deadlock the app."""
    def fake(port: int, host: str = "127.0.0.1") -> tuple[str, str]:
        if port == 12345:
            return (forge_port.PortState.FORBIDDEN, "reserved")
        return (forge_port.PortState.FREE, "")

    with mock.patch.object(forge_port, "probe_port", side_effect=fake):
        port, state, _ = forge_port.resolve_port(preferred=12345)
    assert port == forge_port.DEFAULT_PORT
    assert state == forge_port.PortState.FREE


def test_resolve_falls_back_to_an_os_assigned_port() -> None:
    """Last resort when the whole chain is unusable. FORGE staying launchable on a badly
    reserved host is worth more than keeping a memorable port."""
    with mock.patch.object(forge_port, "probe_port",
                           return_value=(forge_port.PortState.FORBIDDEN, "reserved")):
        port, state, trace = forge_port.resolve_port()
    assert state == forge_port.PortState.FREE
    assert port not in forge_port.CANDIDATE_PORTS
    assert port > 0
    assert "OS-assigned" in trace[-1]


def test_default_port_is_clear_of_known_reserved_blocks() -> None:
    """Regression guard on the choice itself. These are example Hyper-V reserved blocks;
    the first one covers the old default, 8765."""
    example_reserved = [(8000, 10000), (14800, 15100), (29900, 30100)]
    for candidate in forge_port.CANDIDATE_PORTS:
        for low, high in example_reserved:
            assert not (low <= candidate <= high), (
                f"candidate port {candidate} falls inside example reserved range {low}-{high}"
            )


def test_fallback_chain_is_not_wholly_contiguous() -> None:
    """Reservations are taken in 100-port blocks, so a fully contiguous chain could be
    swallowed whole. At least one candidate must sit outside the primary's block."""
    block = forge_port.DEFAULT_PORT // 100
    assert any(p // 100 != block for p in forge_port.FALLBACK_PORTS)


# ── configured_port ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("raw,expected", [
    ("7113", 7113), ("  7113  ", 7113), ("", None),
    ("not-a-port", None), ("0", None), ("70000", None),
])
def test_configured_port_parsing(monkeypatch: pytest.MonkeyPatch, raw: str,
                                 expected: int | None) -> None:
    """A typo'd tunable degrades to "unset" rather than crashing: a bad SERVER_PORT must
    not be the reason the app refuses to start."""
    monkeypatch.setenv("SERVER_PORT", raw)
    assert forge_port.configured_port() == expected


def test_configured_port_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SERVER_PORT", raising=False)
    assert forge_port.configured_port() is None


# ── publish / read round-trip ───────────────────────────────────────────────────

def test_publish_and_read_round_trip(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    forge_port.publish_port(7113, pid=4321)
    assert forge_port.read_published_port() == 7113
    payload = json.loads(forge_port.port_file().read_text(encoding="utf-8"))
    assert payload["pid"] == 4321
    assert payload["url"] == "http://127.0.0.1:7113/"
    assert payload["updated_utc"].endswith("+00:00")


def test_read_published_port_absent(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Absence is the normal pre-first-launch state, not an error."""
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    assert forge_port.read_published_port() is None


def test_read_published_port_corrupt(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    path = forge_port.port_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{not json", encoding="utf-8")
    assert forge_port.read_published_port() is None


def test_publish_never_raises_when_unwritable(monkeypatch: pytest.MonkeyPatch,
                                              tmp_path) -> None:
    """Publishing is a convenience for out-of-process consumers; failing to publish must
    never take the server down with it."""
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    with mock.patch.object(forge_port.Path, "mkdir", side_effect=OSError("denied")):
        forge_port.publish_port(7113)  # must not raise


# ── operator-facing failure text ────────────────────────────────────────────────

def test_describe_port_failure_names_the_remedy() -> None:
    """The fix-100 post-mortem found the missing piece was never the log line but the
    absence of a next step, so the message is asserted to name the actual tools."""
    text = forge_port.describe_port_failure(["7113: forbidden -- reserved"])
    assert "RESERVE-FORGE-PORT.ps1" in text
    assert "TROUBLESHOOT-FORGE.ps1" in text
    assert "7113: forbidden -- reserved" in text


# ── claim_in_use: do not start a rival server (regression) ──────────────────────

def test_occupied_candidate_is_claimed_when_caller_says_so() -> None:
    """Regression guard. The first cut of this module walked straight past ANY occupied
    port, so launching FORGE a second time started a SECOND server on the fallback
    candidate instead of focusing the one already running. The caller now supplies a
    health check and claims the port when the occupant is ours."""
    with mock.patch.object(forge_port, "probe_port",
                           return_value=(forge_port.PortState.IN_USE, "busy")):
        port, state, _ = forge_port.resolve_port(claim_in_use=lambda p: True)
    assert port == forge_port.DEFAULT_PORT
    assert state == forge_port.PortState.IN_USE


def test_occupied_candidate_is_skipped_when_caller_declines() -> None:
    """The other half: an unrelated process on the primary must NOT wedge FORGE -- that
    is the collision avoidance this module exists to provide."""
    def fake(port: int, host: str = "127.0.0.1") -> tuple[str, str]:
        if port == forge_port.DEFAULT_PORT:
            return (forge_port.PortState.IN_USE, "foreign process")
        return (forge_port.PortState.FREE, "")

    with mock.patch.object(forge_port, "probe_port", side_effect=fake):
        port, state, _ = forge_port.resolve_port(claim_in_use=lambda p: False)
    assert port == forge_port.FALLBACK_PORTS[0]
    assert state == forge_port.PortState.FREE


def test_forbidden_port_is_never_claimable() -> None:
    """A reserved port must be skipped even if the predicate would claim it -- claiming
    an unbindable port is the fix-100 failure mode all over again."""
    def fake(port: int, host: str = "127.0.0.1") -> tuple[str, str]:
        if port == forge_port.DEFAULT_PORT:
            return (forge_port.PortState.FORBIDDEN, "reserved")
        return (forge_port.PortState.FREE, "")

    with mock.patch.object(forge_port, "probe_port", side_effect=fake):
        port, state, _ = forge_port.resolve_port(claim_in_use=lambda p: True)
    assert port == forge_port.FALLBACK_PORTS[0]
    assert state == forge_port.PortState.FREE
