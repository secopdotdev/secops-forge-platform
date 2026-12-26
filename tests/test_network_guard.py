"""The autouse network guard (tests/_network_guard.py, installed by tests/conftest.py) blocks every non-loopback call.

Root cause (H2): nothing stopped a test from reaching the real network; a mutated route test sent 5 real OIDC discovery
GETs to login.microsoftonline.com. The guard raises BEFORE any packet leaves (name resolution and connect), records the
attempt so a swallowed error still fails the test at teardown, and leaves loopback and AF_UNIX alone.
"""
from __future__ import annotations

import socket
import urllib.request

import httpx
import pytest

from tests import _network_guard as guard


@pytest.fixture
def blocked():
    """The attempts recorded by the guard in this test; cleared at the end so an EXPECTED block does not fail teardown."""
    yield guard.BLOCKED
    guard.BLOCKED.clear()
    guard.WHERE.clear()


def _one_line(exc: BaseException) -> str:
    msg = str(exc)
    assert "\n" not in msg and msg.startswith("test made a real network call to ")
    assert msg.endswith("patch the client. Fix: use the fake transport/monkeypatch"), msg
    return msg


def test_create_connection_to_a_public_name_is_blocked_before_connect(blocked):
    with pytest.raises(guard.RealNetworkCall) as err:
        socket.create_connection(("login.microsoftonline.com", 443), timeout=2)
    assert "login.microsoftonline.com" in _one_line(err.value)
    assert blocked and blocked[0] == "login.microsoftonline.com"


def test_connect_and_connect_ex_to_a_public_ip_are_blocked(blocked):
    for method in ("connect", "connect_ex"):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            with pytest.raises(guard.RealNetworkCall) as err:
                getattr(s, method)(("203.0.113.7", 443))     # TEST-NET-3: never routable
            assert "203.0.113.7" in _one_line(err.value)
    assert len(blocked) == 2


def test_name_resolution_of_a_public_name_is_blocked(blocked):
    with pytest.raises(guard.RealNetworkCall):
        socket.getaddrinfo("login.microsoftonline.com", 443)
    with pytest.raises(guard.RealNetworkCall):
        socket.gethostbyname("example.invalid")


def test_urllib_urlopen_is_blocked(blocked):
    with pytest.raises(guard.RealNetworkCall) as err:
        urllib.request.urlopen("https://example.invalid/", timeout=2)
    assert "example.invalid" in _one_line(err.value)


def test_httpx_sync_get_is_blocked(blocked):
    with pytest.raises(guard.RealNetworkCall) as err:
        httpx.get("https://login.microsoftonline.com/common/discovery/instance", timeout=2)
    assert "login.microsoftonline.com" in _one_line(err.value)


async def test_httpx_async_get_is_blocked(blocked):
    async with httpx.AsyncClient(timeout=2) as client:
        with pytest.raises(guard.RealNetworkCall) as err:
            await client.get("https://login.microsoftonline.com/common/discovery/instance")
    assert "login.microsoftonline.com" in _one_line(err.value)


def test_a_swallowed_block_still_fails_the_test_at_teardown():
    """Production code that catches Exception must not hide the call: the recorded attempt fails the teardown check."""
    try:
        socket.create_connection(("login.microsoftonline.com", 443), timeout=2)
    except Exception:
        pass
    assert guard.BLOCKED, "the attempt was not recorded"
    with pytest.raises(pytest.fail.Exception) as err:
        guard.fail_if_blocked()
    assert "login.microsoftonline.com" in str(err.value) and "tests/test_network_guard.py:" in str(err.value)
    guard.BLOCKED.clear()
    guard.WHERE.clear()


def test_the_guard_survives_a_monkeypatch_undo_in_the_test_body(monkeypatch, blocked):
    """Some tests call ``monkeypatch.undo()`` to drop the autouse overrides; the guard is installed on its own MonkeyPatch."""
    monkeypatch.undo()
    with pytest.raises(guard.RealNetworkCall):
        socket.create_connection(("example.com", 80), timeout=2)
    assert blocked == ["example.com"]


def test_loopback_to_a_local_listener_still_works():
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
            peer, _ = server.accept()
            client.sendall(b"ping")
            assert peer.recv(4) == b"ping"
            peer.close()
        assert socket.create_connection(("localhost", port), timeout=2).close() is None


def test_a_unix_socket_is_not_blocked(tmp_path):
    path = str(tmp_path / "s.sock")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(path)
        server.listen(1)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.connect(path)
            server.accept()[0].close()


def test_the_guard_is_undone_by_monkeypatch_and_is_autouse(request):
    assert "_network_guard" in request.fixturenames
    before = (socket.socket.connect, socket.create_connection, socket.getaddrinfo)
    with pytest.MonkeyPatch.context() as mp:
        guard.install(mp)
        assert (socket.socket.connect, socket.create_connection, socket.getaddrinfo) != before
    assert (socket.socket.connect, socket.create_connection, socket.getaddrinfo) == before


@pytest.mark.parametrize("host", ["127.0.0.1", "127.9.9.9", "::1", "localhost", "LOCALHOST", "", None])
def test_loopback_hosts_are_recognised(host):
    assert guard.is_local(host)


@pytest.mark.parametrize("host", ["login.microsoftonline.com", "10.0.0.5", "203.0.113.7", "2001:db8::1", b"example.org"])
def test_other_hosts_are_not_local(host):
    assert not guard.is_local(host)


# --- the FIXTURES themselves (teardown check, opt-out marker, undo order), in inner pytest sessions ----------------------

_INNER_CONFTEST = '''
import pytest
from tests.conftest import _network_guard, _no_pac_discovery, _no_msal_discovery, _restore_global_state  # noqa: F401 - the real autouse fixtures
'''


def _run_inner(tmp_path, conftest: str, tests: str, extra_ini: str = "") -> tuple[int, str]:
    import os
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    (tmp_path / "conftest.py").write_text(conftest, encoding="utf-8")
    (tmp_path / "test_inner.py").write_text(tests, encoding="utf-8")
    (tmp_path / "pytest.ini").write_text("[pytest]\nmarkers =\n    real_network(reason): opt out\n" + extra_ini, encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTEST_", "SHUF_"))}
    env["PYTHONPATH"] = os.pathsep.join([str(root), env.get("PYTHONPATH", "")]).rstrip(os.pathsep)
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--rootdir", str(tmp_path),
                        "--color=no", str(tmp_path)], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120)
    return r.returncode, r.stdout + r.stderr


_INNER_TESTS = '''
import socket
import _socket
import pytest


def test_swallowed_block():
    try:
        socket.create_connection(("login.microsoftonline.com", 443), timeout=2)
    except Exception:
        pass


@pytest.mark.real_network(reason="proves the opt-out lifts the guard for this test only")
def test_opted_out_test_sees_the_unpatched_socket():
    assert socket.socket.connect is _socket.socket.connect and socket.getaddrinfo is not None


def test_guarded_test_sees_the_patched_socket():
    assert socket.socket.connect is not _socket.socket.connect
'''


def test_the_fixture_fails_a_test_that_swallowed_a_block_and_honours_the_opt_out_marker(tmp_path):
    rc, out = _run_inner(tmp_path, _INNER_CONFTEST, _INNER_TESTS)
    assert rc != 0 and "1 error" in out and "3 passed" in out, out[-1500:]
    assert "test made a real network call to login.microsoftonline.com" in out, out[-1500:]


_NO_REASON_TESTS = '''
import pytest


@pytest.mark.real_network
def test_marked_without_a_reason():
    pass


@pytest.mark.real_network(reason="   ")
def test_marked_with_a_blank_reason():
    pass


class TestClassMarked:
    pytestmark = pytest.mark.real_network

    def test_inherits_the_reasonless_class_mark(self):
        pass


def test_unmarked():
    pass
'''


def test_an_opt_out_without_a_reason_is_a_one_line_setup_error_even_as_a_class_or_module_mark(tmp_path):
    rc, out = _run_inner(tmp_path, _INNER_CONFTEST, _NO_REASON_TESTS)
    assert rc != 0 and "3 errors" in out and "1 passed" in out, out[-1500:]
    assert out.count("real_network opt-out has no reason. Fix: write @pytest.mark.real_network(reason=") == 3, out[-1500:]


_UNDO_CONFTEST = _INNER_CONFTEST.replace("_restore_global_state", "_restore_global_state, _no_tls_bootstrap") + '''
from tests.conftest import monkeypatch  # noqa: F401 - the suite's monkeypatch, which depends on the guard/stub fixtures


@pytest.fixture(autouse=True)
def _a_early_autouse_that_requests_monkeypatch(monkeypatch):
    """Autouse fixtures are set up in ALPHABETICAL order: one sorting before the guard must not reverse the undo order."""


import socket
import msal.authority
import pypac
import shared.tls_bootstrap as tls

# the REAL objects, captured before any fixture patches them: what each attribute must be once a test is over
REAL = {"tenant_discovery": msal.authority.tenant_discovery, "getaddrinfo": socket.getaddrinfo,
        "get_pac": pypac.get_pac, "applied": tls._applied}
AFTER = {}


@pytest.hookimpl(wrapper=True)
def pytest_runtest_teardown(item, nextitem):
    result = yield                      # every fixture of the item has been torn down here
    AFTER[item.name] = {"tenant_discovery": msal.authority.tenant_discovery is REAL["tenant_discovery"],
                        "getaddrinfo": socket.getaddrinfo is REAL["getaddrinfo"],
                        "get_pac": pypac.get_pac is REAL["get_pac"],
                        "applied": tls._applied == REAL["applied"]}
    return result
'''

_UNDO_TESTS = '''
import socket
import msal.authority
import pypac
import shared.tls_bootstrap as tls
import conftest as c


def test_1_patches_every_stubbed_attribute_itself(monkeypatch):
    assert msal.authority.tenant_discovery is not c.REAL["tenant_discovery"]      # the stubs are active
    assert socket.getaddrinfo is not c.REAL["getaddrinfo"] and pypac.get_pac is not c.REAL["get_pac"]
    assert tls._applied is True
    monkeypatch.setattr(msal.authority, "tenant_discovery", lambda *a, **k: {})
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [])
    monkeypatch.setattr(pypac, "get_pac", lambda *a, **k: "x")
    monkeypatch.setattr(tls, "_applied", False)


def test_2_every_original_is_back_after_the_previous_teardown():
    assert c.AFTER["test_1_patches_every_stubbed_attribute_itself"] == {
        "tenant_discovery": True, "getaddrinfo": True, "get_pac": True, "applied": True}
'''


def test_a_test_patch_of_a_stubbed_attribute_does_not_leak_the_stub_past_teardown(tmp_path):
    """Own MonkeyPatch instances undo in the wrong order if the stub were set up AFTER the test's monkeypatch fixture."""
    rc, out = _run_inner(tmp_path, _UNDO_CONFTEST, _UNDO_TESTS)
    assert rc == 0 and "2 passed" in out, out[-1500:]
