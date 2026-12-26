"""Tests of tests/manual/summarize_stall_live_run.py, the gate that judges the live stall-guard run.

Which test proves which case (a gate must pass right input, fail wrong input and not pass on empty input):

* RIGHT input -> exit 0 and verdict "pass": test_good_inputs_pass_rc0 (a toast right after a reset),
  test_rotated_server_log_is_read (rotated server logs and an empty-but-present troubleshooter log).
* WRONG input -> exit 1, verdict "fail", the criterion named in "failed": test_each_criterion_fails_on_its_wrong_input_rc1
  (one case per criterion row). `global_cap_before_ceiling`: a global_cap record is legitimate only when at least 6 toasts
  were delivered in the 60 min before it (the ceiling was reached); one earlier fails. The right shape (6 delivered, then
  global_cap records) is test_global_cap_after_the_sixth_delivered_toast_passes.
* EMPTY or UNCOVERED input -> exit 2, verdict "inconclusive", the named reason in "inconclusive_reasons":
  test_inconclusive_reason_is_reported (all 12 reasons), test_empty_everything_is_inconclusive.
* Exit 2 means ONLY that: a usage error exits 64 (test_usage_error_is_not_inconclusive) and a crash exits 70
  (test_crash_is_not_inconclusive). Every subprocess test also asserts the verdict printed on stdout, so a missing
  script (Python's own exit 2, no stdout) can never pass as "inconclusive".

Inputs are synthetic and live in tmp_path. Nothing here touches the network or sleeps.
"""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent / "manual" / "summarize_stall_live_run.py"
SINCE = datetime(2026, 10, 26, 10, 0, 0)        # local server time
OFFSET_H = -4                                    # local = UTC - 4 h
CRITERIA_ROWS = 12


def _utc(local: datetime) -> datetime:
    return local - timedelta(hours=OFFSET_H)


def _probe_line(label: str, local: datetime, status: str = "ok", ms: int = 20, digits: int = 7) -> str:
    stamp = _utc(local).strftime("%Y-%m-%dT%H:%M:%S") + "." + "1234567890"[:digits] + "Z"
    return f"{stamp} {label} {status} {ms}"


def _server_line(local: datetime, msg: str, level: str = "INFO", name: str = "shared.x") -> str:
    return f"{local.strftime('%Y-%m-%d %H:%M:%S')},123 {level} {name}: {msg}"


def _toast(local: datetime, key: str = "k1", delivered: bool = True, channel: str = "burnt_toast",
           thread: str = "forge-toast-worker") -> dict:
    stamp = _utc(local).replace(tzinfo=timezone.utc).isoformat()
    return {"timestamp": stamp, "toast_delivered": delivered, "delivery_channel": channel,
            "fail_back_key": key, "thread": thread}


def _reset(local: datetime, key: str = "k1") -> dict:
    stamp = _utc(local).replace(tzinfo=timezone.utc).isoformat()
    return {"timestamp": stamp, "event": "reset", "fail_back_key": key, "thread": "forge-toast-worker"}


class Run:
    """A passing run by default; tests mutate the pieces, then call ``execute``."""

    def __init__(self, tmp_path: Path, window_s: int = 3600) -> None:
        self.dir = tmp_path
        self.window_s = window_s
        self.until = SINCE + timedelta(seconds=window_s)
        self.guest_tenants = 1
        self.win = [_probe_line("win", SINCE + timedelta(seconds=i), digits=7) for i in range(window_s)]
        self.wsl = [_probe_line("wsl", SINCE + timedelta(seconds=i), digits=9) for i in range(window_s)]
        t = SINCE
        self.server: "dict[str, list[str]] | None" = {"server.log": [
            _server_line(t - timedelta(seconds=60), "FORGE serving at http://127.0.0.1:7113", name="server"),
            _server_line(t + timedelta(seconds=10), "probe-gate: ran pim:session#3d072e reason=cold ok=True"),
            _server_line(t + timedelta(seconds=20), "probe-gate: ran pim:active reason=cold ok=True"),
            _server_line(t + timedelta(seconds=900), "probe-gate: ran pim:active reason=interval ok=True"),
            _server_line(t + timedelta(seconds=30), "probe-gate: ran pim:auth#aaaaaa reason=cold ok=True"),
            _server_line(t + timedelta(seconds=31), "probe-gate: ran pim:auth#bbbbbb reason=cold ok=True"),
            _server_line(t + timedelta(seconds=40), "proxy: PAC discovery took 12 ms (proxy found; thread forge-pac-refresh)"),
            _server_line(t + timedelta(seconds=700), "proxy: PAC discovery took 9 ms (no proxy; thread forge-pac-refresh)"),
            _server_line(t + timedelta(seconds=50),
                         'HTTP Request: GET https://graph.microsoft.com/v1.0/me "HTTP/1.1 403 Forbidden"', name="httpx"),
        ]}
        self.ts: "list[dict] | None" = [
            _toast(t + timedelta(seconds=60)),
            _reset(t + timedelta(seconds=120)),
            _toast(t + timedelta(seconds=180)),
        ]
        self.extra: list[str] = []

    # -- helpers for mutations --
    def add_server(self, local: datetime, msg: str, level: str = "INFO", name: str = "shared.x") -> None:
        assert self.server is not None
        self.server["server.log"].append(_server_line(local, msg, level, name))

    def write(self) -> list[str]:
        d = self.dir
        (d / "win.log").write_text("\n".join(self.win) + ("\n" if self.win else ""), encoding="utf-8")
        (d / "wsl.log").write_text("\n".join(self.wsl) + ("\n" if self.wsl else ""), encoding="utf-8")
        logs = d / "logs"
        logs.mkdir(exist_ok=True)
        for name, lines in (self.server or {}).items():
            (logs / name).write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        ts = d / "ts.jsonl"
        if self.ts is not None:
            ts.write_text("".join(json.dumps(r) + "\n" for r in self.ts), encoding="utf-8")
        return [
            "--win", str(d / "win.log"), "--wsl", str(d / "wsl.log"),
            "--server-log-dir", str(logs), "--troubleshooter-log", str(ts),
            "--since", SINCE.strftime("%Y-%m-%d %H:%M:%S"), "--until", self.until.strftime("%Y-%m-%d %H:%M"),
            "--server-utc-offset", str(OFFSET_H), "--guest-tenants", str(self.guest_tenants),
            "--out", str(d / "out.json"), *self.extra,
        ]

    def execute(self) -> "tuple[int, dict, subprocess.CompletedProcess]":
        args = self.write()
        proc = subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, timeout=60)
        assert proc.stdout.strip(), f"no verdict on stdout (rc={proc.returncode}): {proc.stderr[-300:]}"
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        return proc.returncode, payload, proc


# ------------------------------------------------------------------------------------------------ right input
def test_good_inputs_pass_rc0(tmp_path):
    run = Run(tmp_path)
    rc, payload, _ = run.execute()
    assert (rc, payload["verdict"]) == (0, "pass"), payload
    assert payload["inconclusive_reasons"] == [] and payload["failed"] == []
    assert payload["counts"]["toasts_seen"] == 2 and payload["counts"]["resets_seen"] == 1
    assert payload["counts"]["distinct_tenants_seen"] == 2
    assert payload["counts"]["pim_active_real_runs"] == 2 and payload["counts"]["pim_session_real_runs"] == 1
    assert json.loads((tmp_path / "out.json").read_text(encoding="utf-8")) == payload


def test_rotated_server_log_is_read(tmp_path):
    run = Run(tmp_path)
    lines = run.server["server.log"]
    # the oldest content lives in server.log.2 and server.log.1; the current file keeps only the newest line
    run.server = {
        "server.log.2": lines[:3],
        "server.log.1": lines[3:8],
        "server.log": lines[8:],
    }
    run.ts = []                                       # present but empty: there may have been no toasts
    rc, payload, _ = run.execute()
    assert (rc, payload["verdict"]) == (0, "pass"), payload
    assert payload["counts"]["pim_active_real_runs"] == 2


# ------------------------------------------------------------------------------------------------ wrong input
def _w_probe_failure(r: Run) -> None:
    r.win[100] = _probe_line("win", SINCE + timedelta(seconds=100), "FAIL:http=503", 20)


def _w_win_max(r: Run) -> None:
    r.win[200] = _probe_line("win", SINCE + timedelta(seconds=200), "ok", 600)


def _w_wsl_max(r: Run) -> None:
    r.wsl[200] = _probe_line("wsl", SINCE + timedelta(seconds=200), "ok", 600, digits=9)


def _w_win_p99(r: Run) -> None:
    for i in range(0, 3600, 50):                      # 72 samples = 2 %
        r.win[i] = _probe_line("win", SINCE + timedelta(seconds=i), "ok", 300)


def _w_wsl_p99(r: Run) -> None:
    for i in range(0, 3600, 50):
        r.wsl[i] = _probe_line("wsl", SINCE + timedelta(seconds=i), "ok", 300, digits=9)


def _w_off_worker(r: Run) -> None:
    r.ts.append(_toast(SINCE + timedelta(seconds=400), key="k2", delivered=False, channel="delivery_failed",
                       thread="uvicorn"))


def _w_schedule(r: Run) -> None:
    r.ts += [_toast(SINCE + timedelta(seconds=300), key="k2"), _toast(SINCE + timedelta(seconds=600), key="k2")]


def _w_global_cap(r: Run) -> None:
    r.ts += [_toast(SINCE + timedelta(seconds=1000 + 10 * i), key=f"kk{i}") for i in range(7)]


def _w_me_403(r: Run) -> None:
    r.add_server(SINCE + timedelta(seconds=60),
                 'HTTP Request: GET https://graph.microsoft.com/v1.0/me "HTTP/1.1 403 Forbidden"', name="httpx")


def _w_pac_rate(r: Run) -> None:
    for i in range(11):
        r.add_server(SINCE + timedelta(seconds=100 + i),
                     "proxy: PAC discovery took 5 ms (no proxy; thread forge-pac-refresh)")


def _w_pac_on_loop(r: Run) -> None:
    r.add_server(SINCE + timedelta(seconds=100), "proxy: PAC discovery took 5 ms (no proxy; thread uvicorn)")


def _w_bad_frame(r: Run) -> None:
    r.add_server(SINCE + timedelta(seconds=100),
                 "Server event loop was blocked for 3.1 s: in get (shared/proxy.py:91). Fix: none needed if rare; "
                 "if it repeats, send server.log to the maintainers (stack logged at 10:01:40).",
                 level="WARNING", name="shared.loop_watchdog")


def _w_asyncio_reset(r: Run) -> None:
    r.add_server(SINCE + timedelta(seconds=100),
                 "Exception in callback _ProactorBasePipeTransport._call_connection_lost()",
                 level="ERROR", name="asyncio")


def _w_early_cap(r: Run) -> None:
    # a global_cap record while only 2 toasts were delivered: the ceiling of 6 was never reached
    r.ts.append(_toast(SINCE + timedelta(seconds=200), key="k5", delivered=False, channel="global_cap"))


WRONG_CASES = [
    ("probe_failures", _w_probe_failure),
    ("win_max_ms", _w_win_max),
    ("wsl_max_ms", _w_wsl_max),
    ("win_p99_ms", _w_win_p99),
    ("wsl_p99_ms", _w_wsl_p99),
    ("toast_attempts_off_worker", _w_off_worker),
    ("toast_schedule_violations", _w_schedule),
    ("toasts_global_max_60min", _w_global_cap),
    ("global_cap_before_ceiling", _w_early_cap),
    ("me_403", _w_me_403),
    ("pac_discoveries_max_60min", _w_pac_rate),
    ("pac_discoveries_on_loop", _w_pac_on_loop),
    ("watchdog_bad_frames", _w_bad_frame),
    ("asyncio_reset_errors", _w_asyncio_reset),
]


def test_wrong_cases_cover_every_criterion_row():
    rows = {"probe_failures", "win_max_ms", "win_p99_ms", "toast_attempts_off_worker", "toast_schedule_violations",
            "toasts_global_max_60min", "global_cap_before_ceiling", "me_403", "pac_discoveries_max_60min", "pac_discoveries_on_loop",
            "watchdog_bad_frames", "asyncio_reset_errors"}
    assert len(rows) == CRITERIA_ROWS
    assert rows <= {name for name, _ in WRONG_CASES}


@pytest.mark.parametrize("criterion,mutate", WRONG_CASES, ids=[c for c, _ in WRONG_CASES])
def test_each_criterion_fails_on_its_wrong_input_rc1(tmp_path, criterion, mutate):
    run = Run(tmp_path)
    mutate(run)
    rc, payload, _ = run.execute()
    assert (rc, payload["verdict"]) == (1, "fail"), payload
    assert criterion in payload["failed"], payload
    assert payload["inconclusive_reasons"] == []


# ------------------------------------------------------------------------------------- empty / uncovered input
def _i_probe_missing(r: Run) -> None:
    r.extra += []                                     # the file is removed after write, see the test body


def _i_probe_empty(r: Run) -> None:
    r.win = []


def _i_server_missing(r: Run) -> None:
    r.server = {}


def _i_server_empty(r: Run) -> None:
    r.server = {"server.log": [_server_line(SINCE - timedelta(seconds=30), "FORGE serving at x", name="server")]}


def _i_ts_missing(r: Run) -> None:
    r.ts = None


def _i_window_short(r: Run) -> None:
    r.until = SINCE + timedelta(minutes=30)


def _i_probe_span(r: Run) -> None:
    r.win = r.win[300:]                               # first in-window sample is 300 s after since


def _i_probe_sparse(r: Run) -> None:
    r.win = r.win[::2]                                # 1800 samples < 90 % of 3600 s, span intact


def _i_server_starts_late(r: Run) -> None:
    r.server["server.log"] = r.server["server.log"][1:]   # drops the line before since


def _i_cov_active(r: Run) -> None:
    r.server["server.log"] = [ln for ln in r.server["server.log"] if "reason=interval" not in ln]


def _i_cov_session(r: Run) -> None:
    r.server["server.log"] = [ln for ln in r.server["server.log"] if "pim:session" not in ln]


def _i_cov_tenants(r: Run) -> None:
    r.server["server.log"] = [ln for ln in r.server["server.log"] if "pim:auth#bbbbbb" not in ln]


INCONCLUSIVE_CASES = [
    ("probe_missing", _i_probe_missing),
    ("probe_empty", _i_probe_empty),
    ("server_logs_missing", _i_server_missing),
    ("server_logs_empty", _i_server_empty),
    ("troubleshooter_log_missing", _i_ts_missing),
    ("window_lt_60min", _i_window_short),
    ("probe_span", _i_probe_span),
    ("probe_samples_lt_90pct", _i_probe_sparse),
    ("server_log_starts_after_since", _i_server_starts_late),
    ("coverage_pim_active", _i_cov_active),
    ("coverage_pim_session", _i_cov_session),
    ("coverage_tenants", _i_cov_tenants),
]


@pytest.mark.parametrize("reason,mutate", INCONCLUSIVE_CASES, ids=[c for c, _ in INCONCLUSIVE_CASES])
def test_inconclusive_reason_is_reported(tmp_path, reason, mutate):
    run = Run(tmp_path)
    mutate(run)
    args = run.write()
    if reason == "probe_missing":
        (tmp_path / "wsl.log").unlink()
    proc = subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, timeout=60)
    assert proc.stdout.strip(), f"no verdict printed (rc={proc.returncode}): {proc.stderr[-300:]}"
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    assert proc.returncode == 2, payload
    assert payload["verdict"] == "inconclusive", payload
    assert reason in payload["inconclusive_reasons"], payload
    assert payload["failed"] == []


def test_empty_everything_is_inconclusive(tmp_path):
    run = Run(tmp_path)
    run.win, run.wsl, run.server, run.ts = [], [], {"server.log": []}, []
    rc, payload, _ = run.execute()
    assert (rc, payload["verdict"]) == (2, "inconclusive"), payload
    assert {"probe_empty", "server_logs_empty"} <= set(payload["inconclusive_reasons"])
    assert payload["failed"] == []


def test_inconclusive_run_still_lists_real_failures(tmp_path):
    run = Run(tmp_path, window_s=1800)               # too short: inconclusive
    run.win[10] = _probe_line("win", SINCE + timedelta(seconds=10), "FAIL:http=503", 20)
    rc, payload, _ = run.execute()
    assert (rc, payload["verdict"]) == (2, "inconclusive"), payload
    assert "window_lt_60min" in payload["inconclusive_reasons"]
    assert payload["failed"] == []
    assert "probe_failures" in payload["failed_unscored"], payload


def test_all_reasons_are_listed(tmp_path):
    run = Run(tmp_path, window_s=1800)
    _i_cov_tenants(run)
    rc, payload, _ = run.execute()
    assert (rc, payload["verdict"]) == (2, "inconclusive"), payload
    assert {"window_lt_60min", "coverage_tenants"} <= set(payload["inconclusive_reasons"])


def test_global_cap_after_the_sixth_delivered_toast_passes(tmp_path):
    # right input: 6 delivered toasts (the ceiling), THEN global_cap records (the rolling hour is full)
    run = Run(tmp_path)
    run.ts = [_toast(SINCE + timedelta(seconds=60 + 10 * i), key=f"kc{i}") for i in range(6)]
    run.ts += [_toast(SINCE + timedelta(seconds=300 + 30 * i), key="kc0", delivered=False, channel="global_cap")
               for i in range(3)]
    rc, payload, _ = run.execute()
    assert (rc, payload["verdict"]) == (0, "pass"), payload
    assert payload["counts"]["toasts_seen"] == 6


def test_garbage_only_troubleshooter_log_is_not_a_pass(tmp_path):
    run = Run(tmp_path)
    run.ts = []
    args = run.write()
    (tmp_path / "ts.jsonl").write_text("not json at all\n{broken\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, timeout=60)
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    assert proc.returncode == 2 and payload["verdict"] == "inconclusive", payload
    assert "troubleshooter_log_unparseable" in payload["inconclusive_reasons"]
    assert payload["metrics"]["troubleshooter_log_error"].startswith("troubleshooter log unreadable:")
    assert "Fix:" in payload["metrics"]["troubleshooter_log_error"] and "\n" not in payload["metrics"]["troubleshooter_log_error"]


def test_mixed_troubleshooter_log_is_inconclusive_not_pass(tmp_path):
    run = Run(tmp_path)
    args = run.write()
    with (tmp_path / "ts.jsonl").open("a", encoding="utf-8") as f:
        f.write("{truncated\n")
    proc = subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, timeout=60)
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    assert proc.returncode == 2 and payload["verdict"] == "inconclusive", payload
    assert "troubleshooter_log_unparseable" in payload["inconclusive_reasons"]


def test_toolkit_without_shared_is_a_harness_error(tmp_path):
    harness = Path(__file__).resolve().parent / "manual" / "stall_guard_repro.py"
    proc = subprocess.run([sys.executable, str(harness), "--toolkit", str(tmp_path)],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 3, (proc.returncode, proc.stderr)
    lines = proc.stderr.strip().splitlines()
    assert len(lines) == 1 and lines[0].startswith("harness error:") and "Fix:" in lines[0], proc.stderr
    assert proc.stdout.strip() == ""


def test_jsonl_outside_the_window_is_ignored(tmp_path):
    run = Run(tmp_path)
    before = SINCE - timedelta(hours=2)               # an L1-L3 style violation, long before since
    run.ts += [_toast(before, key="k9"), _toast(before + timedelta(seconds=300), key="k9")]
    rc, payload, _ = run.execute()
    assert (rc, payload["verdict"]) == (0, "pass"), payload
    assert payload["counts"]["toasts_seen"] == 2


# ------------------------------------------------------------------------- exit 2 means only "inconclusive"
def test_usage_error_is_not_inconclusive(tmp_path):
    proc = subprocess.run([sys.executable, str(SCRIPT), "--bogus"], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 64
    assert "usage error:" in proc.stderr
    assert proc.stdout.strip() == ""
    # a bad value is a usage error too
    run = Run(tmp_path)
    args = run.write()
    args[args.index("--since") + 1] = "yesterday"
    proc = subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 64 and "usage error:" in proc.stderr and proc.stdout.strip() == ""


def test_missing_script_is_not_a_pass(tmp_path):
    proc = subprocess.run([sys.executable, str(tmp_path / "nope.py")], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 2 and proc.stdout.strip() == ""      # Python's own exit 2: no verdict, so never accepted


def test_crash_is_not_inconclusive(tmp_path, monkeypatch, capsys):
    spec = importlib.util.spec_from_file_location("summarize_stall_live_run_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    def boom(*_a, **_k):
        raise RuntimeError("boom")

    monkeypatch.setattr(mod, "read_server_logs", boom)
    args = Run(tmp_path).write()
    assert mod.main(args) == 70
    captured = capsys.readouterr()
    assert "summarizer error: RuntimeError: boom" in captured.err
    assert captured.out.strip() == ""
