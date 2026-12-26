"""H4: stale per-user kernelspecs are reported once per server run; Jupyter stderr is kept, not discarded."""
from __future__ import annotations

import asyncio
import json
import logging
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import api.hunt as hunt


def _spec(root, name, argv):
    d = root / name
    d.mkdir()
    (d / "kernel.json").write_text(json.dumps({"argv": argv, "display_name": name}), encoding="utf-8")
    return str(d)


# No local reset fixture on purpose: tests/conftest.py (STATE_MODULES: api.hunt) restores the dedup set between tests.


def _specs(tmp_path):
    if (tmp_path / "good").exists():
        return {n: str(tmp_path / n) for n in ("good", "bare", "secops-toolkit")}
    live = tmp_path / "live-python.exe"
    live.write_text("x")
    return {
        "good": _spec(tmp_path, "good", [str(live), "-m", "ipykernel_launcher"]),
        "bare": _spec(tmp_path, "bare", ["python", "-m", "ipykernel_launcher"]),
        "secops-toolkit": _spec(tmp_path, "secops-toolkit", [str(tmp_path / "gone" / "python.exe"), "-m", "x"]),
    }


def _warn(tmp_path, caplog):
    with patch("jupyter_client.kernelspec.KernelSpecManager.find_kernel_specs", return_value=_specs(tmp_path)):
        with caplog.at_level(logging.WARNING, logger=hunt.LOG.name):
            hunt._warn_stale_kernelspecs()
    return [r for r in caplog.records if r.levelno == logging.WARNING]


def test_one_standard_line_names_only_missing_interpreters(tmp_path, caplog):
    recs = _warn(tmp_path, caplog)
    assert len(recs) == 1
    msg = recs[0].getMessage()
    assert "secops-toolkit" in msg and "good" not in msg and "bare" not in msg
    assert "\n" not in msg and "Fix: " in msg and "jupyter kernelspec remove" in msg
    assert str(tmp_path) not in msg and "python.exe" not in msg


def test_repeat_launch_does_not_repeat_the_line(tmp_path, caplog):
    assert len(_warn(tmp_path, caplog)) == 1
    caplog.clear()
    assert _warn(tmp_path, caplog) == []


def test_nothing_is_deleted(tmp_path, caplog):
    _warn(tmp_path, caplog)
    assert (tmp_path / "secops-toolkit" / "kernel.json").exists()


def test_scan_failure_never_breaks_launch(caplog):
    with patch("jupyter_client.kernelspec.KernelSpecManager.find_kernel_specs", side_effect=OSError("boom")):
        hunt._warn_stale_kernelspecs()  # must not raise


def test_spawn_keeps_stderr_and_scans(monkeypatch):
    hunt._jl_terminate()
    proc = MagicMock(returncode=None, stderr=None)
    spawn = AsyncMock(return_value=proc)
    scan = MagicMock()
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    monkeypatch.setattr(hunt, "_warn_stale_kernelspecs", scan)
    monkeypatch.setattr(hunt, "_jl_reachable", AsyncMock(return_value=True))
    asyncio.run(hunt._ensure_jupyter())
    assert spawn.await_args.kwargs["stderr"] != asyncio.subprocess.DEVNULL
    scan.assert_called_once()
    hunt._JL.update(proc=None, token=None, port=None)


class _Pipe:
    """Async reader over a byte string with the real StreamReader contract for read()."""
    def __init__(self, data: bytes):
        self.data, self.reads = data, 0
    async def read(self, n=-1):
        self.reads += 1
        out, self.data = self.data[:n], self.data[n:]
        return out


def _drain(data: bytes) -> _Pipe:
    p = _Pipe(data)
    asyncio.run(hunt._drain_jupyter_stderr(p))
    return p


def test_stderr_drained_to_runtime_log_at_debug_not_activity_log(caplog):
    with caplog.at_level(logging.DEBUG, logger=hunt.LOG.name):
        _drain(b"Traceback boom\n")
    recs = [r for r in caplog.records if "Traceback boom" in r.getMessage()]
    assert recs and all(r.levelno == logging.DEBUG for r in recs)


def test_drain_survives_200kb_line_then_5mb_to_eof():
    p = _drain(b"x" * 200_000 + b"\n" + (b"y" * 99 + b"\n") * 50_000)
    assert p.data == b""


def test_drain_survives_5mb_without_newline_to_eof():
    assert _drain(b"z" * 5_000_000).data == b""


def test_drain_real_streamreader_over_limit_line():
    async def go():
        r = asyncio.StreamReader()  # default 64 KiB limit: readline() would raise on this
        r.feed_data(b"q" * 300_000 + b"\nok\n")
        r.feed_eof()
        await hunt._drain_jupyter_stderr(r)
        return await r.read(1)
    assert asyncio.run(go()) == b""


def test_drain_survives_invalid_utf8(caplog):
    with caplog.at_level(logging.DEBUG, logger=hunt.LOG.name):
        p = _drain(b"\xff\xfe bad\nafter\n")
    assert p.data == b"" and any("after" in r.getMessage() for r in caplog.records)


def test_drain_survives_logger_exception(monkeypatch):
    calls = []
    def boom(*a, **k):
        calls.append(a)
        if len(calls) == 1:
            raise RuntimeError("logger broke")
    monkeypatch.setattr(hunt.LOG, "debug", boom)
    p = _drain(b"one\ntwo\nthree\n")
    assert p.data == b"" and len(calls) == 3


def test_malformed_kernel_json_does_not_abort_scan(tmp_path, caplog):
    specs = _specs(tmp_path)
    (tmp_path / "bare" / "kernel.json").write_text("{not json")
    (tmp_path / "good" / "kernel.json").write_text('{"argv": [1, 2]}')
    (tmp_path / "bad_list").mkdir()
    (tmp_path / "bad_list" / "kernel.json").write_text('[]')
    specs["bad_list"] = str(tmp_path / "bad_list")
    with patch("jupyter_client.kernelspec.KernelSpecManager.find_kernel_specs", return_value=specs):
        with caplog.at_level(logging.WARNING, logger=hunt.LOG.name):
            hunt._warn_stale_kernelspecs()
    assert any("secops-toolkit" in r.getMessage() for r in caplog.records)


def test_names_are_sanitised_and_overflow_appears_later(tmp_path, caplog):
    specs = {}
    for i in range(7):
        specs[f"s{i}"] = _spec(tmp_path, f"s{i}", [str(tmp_path / "gone" / "p.exe")])
    specs["evil\nname\x1b[31m"] = _spec(tmp_path, "evil", [str(tmp_path / "gone" / "p.exe")])
    items = list(specs.items())
    with patch("jupyter_client.kernelspec.KernelSpecManager.find_kernel_specs", side_effect=lambda: dict(items)):
        with caplog.at_level(logging.WARNING, logger=hunt.LOG.name):
            hunt._warn_stale_kernelspecs()
            first = caplog.records[-1].getMessage()
            hunt._warn_stale_kernelspecs()
            second = caplog.records[-1].getMessage()
    assert "and 3 more" in first and "s5" not in first
    assert "s5" in second and "s0" not in second
    for m in (first, second):
        assert "\n" not in m and "\x1b" not in m


def test_dedup_set_does_not_leak_between_tests_a(tmp_path, caplog):
    """Order-independence pair (a, b): each expects the warning; the first run must not silence the second."""
    assert len(_warn(tmp_path, caplog)) == 1
    assert "secops-toolkit" in hunt._WARNED_KERNELSPECS


def test_dedup_set_does_not_leak_between_tests_b(tmp_path, caplog):
    assert hunt._WARNED_KERNELSPECS == set()
    assert len(_warn(tmp_path, caplog)) == 1


def test_drain_task_set_is_restored_between_tests_a():
    hunt._DRAIN_TASKS.add(object())


def test_drain_task_set_is_restored_between_tests_b():
    assert hunt._DRAIN_TASKS == set()
