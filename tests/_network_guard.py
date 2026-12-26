"""Block every non-loopback outbound network call a test makes (installed by the autouse fixture in tests/conftest.py).

Name resolution (getaddrinfo, gethostbyname*) and connect (socket.connect, connect_ex, create_connection) to anything but
loopback (127.0.0.0/8, ::1, localhost) raise ``RealNetworkCall`` BEFORE a packet leaves. AF_UNIX sockets are untouched. Each
attempt is also recorded in ``BLOCKED``: production code that swallows the error (``except Exception``) still fails the
test at teardown (``fail_if_blocked``). Opt out per test with ``@pytest.mark.real_network(reason="...")`` (no test uses it today; the reason is mandatory).
"""
from __future__ import annotations

import ipaddress
import socket
import traceback
from pathlib import Path

import pytest

BLOCKED: list[str] = []
WHERE: list[str] = []      # the innermost repo frame (path:line) of each recorded attempt, for the teardown report
_REPO = Path(__file__).resolve().parent.parent


class RealNetworkCall(Exception):
    """Deliberately NOT an OSError: network code that catches OSError/ConnectionError must not hide it."""


def is_local(host) -> bool:
    if host is None or host in ("", b""):
        return True
    if isinstance(host, bytes):
        try:
            host = host.decode("ascii")
        except UnicodeDecodeError:
            return False
    host = str(host).strip("[]").lower().split("%", 1)[0]
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _block(host) -> None:
    name = host.decode("ascii", "replace") if isinstance(host, bytes) else str(host)
    BLOCKED.append(name)
    for frame in reversed(traceback.extract_stack()):
        path = Path(frame.filename)
        if path != Path(__file__) and _REPO in path.parents and ".venv" not in path.parts:
            WHERE.append(f"{path.relative_to(_REPO).as_posix()}:{frame.lineno}")
            break
    else:
        WHERE.append("outside the repo")
    raise RealNetworkCall(f"test made a real network call to {name}: patch the client. "
                          "Fix: use the fake transport/monkeypatch")


def _host_of(address):
    """The host of an AF_INET/AF_INET6 address tuple; None for AF_UNIX (a str/bytes path) and anything unrecognised."""
    return address[0] if isinstance(address, tuple) and address else None


def fail_if_blocked() -> None:
    """Fail the test when the guard blocked a call (even one the code under test swallowed)."""
    if BLOCKED:
        hosts, where = ", ".join(sorted(set(BLOCKED))), ", ".join(sorted(set(WHERE)))
        BLOCKED.clear()
        WHERE.clear()
        pytest.fail(f"test made a real network call to {hosts} (from {where}): patch the client. "
                    "Fix: use the fake transport/monkeypatch", pytrace=False)


def require_reason(marker, nodeid: str) -> None:
    """The opt-out must say why: ``@pytest.mark.real_network(reason="...")`` (also as a module/class pytestmark)."""
    reason = marker.kwargs.get("reason")
    if not (isinstance(reason, str) and reason.strip()):
        pytest.fail(f"{nodeid}: real_network opt-out has no reason. "
                    "Fix: write @pytest.mark.real_network(reason=\"why this test must reach the network\")", pytrace=False)


def install(monkeypatch: pytest.MonkeyPatch) -> None:
    real_connect, real_connect_ex = socket.socket.connect, socket.socket.connect_ex
    real_create, real_getaddrinfo = socket.create_connection, socket.getaddrinfo
    real_byname, real_byname_ex = socket.gethostbyname, socket.gethostbyname_ex

    def connect(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6) and not is_local(_host_of(address)):
            _block(_host_of(address))
        return real_connect(self, address)

    def connect_ex(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6) and not is_local(_host_of(address)):
            _block(_host_of(address))
        return real_connect_ex(self, address)

    def create_connection(address, *args, **kwargs):
        if not is_local(_host_of(address)):
            _block(_host_of(address))
        return real_create(address, *args, **kwargs)

    def getaddrinfo(host, *args, **kwargs):
        if not is_local(host):
            _block(host)
        return real_getaddrinfo(host, *args, **kwargs)

    def gethostbyname(host):
        if not is_local(host):
            _block(host)
        return real_byname(host)

    def gethostbyname_ex(host):
        if not is_local(host):
            _block(host)
        return real_byname_ex(host)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket, "create_connection", create_connection)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket, "gethostbyname", gethostbyname)
    monkeypatch.setattr(socket, "gethostbyname_ex", gethostbyname_ex)
