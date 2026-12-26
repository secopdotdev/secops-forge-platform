"""Launch-reliability helpers in server.py.

Covers the two reproduced cold-launch bugs:
  1. browser opening before the server is listening (health-gated open), and
  2. the serve/focus/wedged decision that replaces the silent daemon-thread bind death.

Hermetic: every socket / HTTP / browser / sleep call is patched.
"""
from __future__ import annotations

from unittest import mock

import server
import shared.log_queue


def _remove_added_handlers(root, before):
    """Undo what _configure_file_logging added during a test: stop the deferred listener it started (only this
    test's, never the process-wide server.log one) and close/remove any direct handler."""
    for h in list(root.handlers):
        if h in before:
            continue
        if isinstance(h, shared.log_queue.PassThroughQueueHandler):
            shared.log_queue.detach_deferred(root, h)
        else:
            root.removeHandler(h)
            h.close()


# ── _decide_launch: the three port+health combinations ──────────────────────────

def test_decide_serve_when_port_free():
    with mock.patch.object(server, "_port_in_use", return_value=False), \
         mock.patch.object(server, "_forge_health_ok", return_value=False) as health:
        assert server._decide_launch() == "serve"
        health.assert_not_called()  # free port short-circuits; no health probe needed


def test_decide_focus_when_port_busy_and_healthy():
    with mock.patch.object(server, "_port_in_use", return_value=True), \
         mock.patch.object(server, "_forge_health_ok", return_value=True):
        assert server._decide_launch() == "focus"


def test_decide_wedged_when_port_busy_but_unhealthy():
    with mock.patch.object(server, "_port_in_use", return_value=True), \
         mock.patch.object(server, "_forge_health_ok", return_value=False):
        assert server._decide_launch() == "wedged"


# ── _port_in_use: a definitely-free high port is reported free ──────────────────

def test_port_in_use_false_for_free_port():
    # 65535 is essentially never bound in the test env; the probe must not hang or raise.
    assert server._port_in_use("127.0.0.1", 65535) is False


# ── browser opens only AFTER health answers 200 (the race fix) ──────────────────

def test_browser_opens_after_health_ready():
    # health is not ready on the first poll, ready on the second -> open exactly once, after.
    with mock.patch.object(server, "_forge_health_ok", side_effect=[False, True]) as health, \
         mock.patch("webbrowser.open") as wb, \
         mock.patch("time.sleep"):
        server._browser_open_target("http://x/", "http://x/api/health", timeout=5.0, interval=0.0)
    assert health.call_count == 2
    wb.assert_called_once_with("http://x/")


def test_browser_opens_anyway_after_timeout():
    # timeout=0 -> the wait loop never runs; we still open so the user sees an error page+hint.
    with mock.patch.object(server, "_forge_health_ok", return_value=False), \
         mock.patch("webbrowser.open") as wb, \
         mock.patch("time.sleep"):
        server._browser_open_target("http://x/", "http://x/api/health", timeout=0.0, interval=0.0)
    wb.assert_called_once_with("http://x/")


def test_open_browser_when_ready_skips_with_no_browser_env(monkeypatch):
    monkeypatch.setenv("SECOPS_NO_BROWSER", "1")
    with mock.patch("threading.Thread") as thread:
        server._open_browser_when_ready()
    thread.assert_not_called()  # env opt-out: no thread, no browser


# ── _configure_file_logging: gap-031 (hidden-launch loses all stdout/stderr) ─────

def test_configure_file_logging_writes_to_secops_forge_dir(tmp_path, monkeypatch):
    import logging as _logging

    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    root = _logging.getLogger()
    before = list(root.handlers)
    try:
        server._configure_file_logging()
        log_path = tmp_path / ".secops-forge" / "server.log"
        assert log_path.parent.is_dir()
        _logging.getLogger("uvicorn.error").info("hidden-launch smoke line")
        assert shared.log_queue.flush_deferred(2.0)
        assert "hidden-launch smoke line" in log_path.read_text(encoding="utf-8")
    finally:
        # Don't leak the handler (and its open file) into other tests.
        _remove_added_handlers(root, before)


def test_configure_file_logging_never_raises_on_unwritable_dir(tmp_path, monkeypatch):
    """A logging-setup failure must never block server startup (best-effort only)."""
    import logging as _logging

    blocker = tmp_path / ".secops-forge"
    blocker.write_text("not a directory")   # mkdir(parents=True) on this path raises
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    root = _logging.getLogger()
    before = list(root.handlers)
    try:
        server._configure_file_logging()    # must not raise
    finally:
        _remove_added_handlers(root, before)
