"""Windows-side proof harness for the server stall guards (not collected by pytest).

Every scenario runs its OWN throwaway uvicorn on 127.0.0.1:<port> (default 7198), one after another, never the
installed server, and touches no vault state, netsh bridge, secrets or the live toast-backoff.json (all state files
live in a temp dir). `--toolkit <dir>` is put at sys.path[0] so the INSTALLED build's `shared/` is what is tested.

  S1          5 s log write behind shared.log_queue.defer_handler: /api/health must stay fast
  S1-control  the same write attached directly: the loop must stall (proves the harness can see the fault)
  S2          3 s loop block: the watchdog logs one stack and one recovery line
  S3          a toast on the troubleshooter worker never lags the loop
  S4          fail-back simulation: 2 keys x 3 delivered toasts at minutes 0/10/30 (the ceiling of 6), no global_cap
              before the 6th delivered toast (after it global_cap is expected), reset toasts, restart backs off
  S4b         the global ceiling: 7 attempts -> 6 delivered + 1 global_cap

Usage: python stall_guard_repro.py [--toolkit DIR] [--port 7198] [--out result.json]
Exit: 0 every scenario passed, 1 one failed, 3 harness error ("harness error: <what>: <cause>" on stderr).
Exit 2 is never used, so it cannot be confused with Python's own exit 2 for a missing script.
"""
from __future__ import annotations

import argparse
import asyncio
import io
import json
import logging
import re
import sys
import tempfile
import threading
import time
import urllib.request
from contextlib import asynccontextmanager, redirect_stderr
from pathlib import Path
from typing import Callable, Optional

DEFAULT_PORT = 7198
HEALTH_POLL_S = 0.25            # 4 Hz
HEALTH_TIMEOUT_S = 2.0
HEALTH_DURATION_S = 12.0
STALL_S = 5.0
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # never through a corporate proxy


class HarnessError(Exception):
    def __init__(self, what: str, cause: str = "") -> None:
        super().__init__(f"{what}: {cause}" if cause else what)


def _get(port: int, path: str, timeout: float) -> int:
    with _OPENER.open(f"http://127.0.0.1:{port}{path}", timeout=timeout) as resp:
        resp.read()
        return resp.status


class Server:
    """A uvicorn server in a thread; stopped (and its port released) on exit."""

    def __init__(self, app, port: int) -> None:
        import uvicorn
        self.port = port
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
        self.thread = threading.Thread(target=self.server.run, name="repro-uvicorn", daemon=True)

    def __enter__(self) -> "Server":
        self.thread.start()
        deadline = time.monotonic() + 15.0
        while not self.server.started:
            if not self.thread.is_alive() or time.monotonic() > deadline:
                raise HarnessError("server start", "it did not come up on the port. Fix: free the port or pass --port")
            time.sleep(0.05)
        return self

    def __exit__(self, *exc) -> None:
        self.server.should_exit = True
        self.thread.join(15.0)


def _poll_health(port: int, first_delay_s: float = 0.2) -> dict:
    """Poll /api/health at 4 Hz with the UI's 2 s timeout for 12 s."""
    time.sleep(first_delay_s)
    samples, failures, worst = 0, 0, 0
    start = time.monotonic()
    nxt = start
    while time.monotonic() - start < HEALTH_DURATION_S:
        t = time.perf_counter()
        try:
            _get(port, "/api/health", HEALTH_TIMEOUT_S)
        except Exception:  # noqa: BLE001 -- a timeout or a reset IS the measurement
            failures += 1
        worst = max(worst, int((time.perf_counter() - t) * 1000))
        samples += 1
        nxt += HEALTH_POLL_S
        time.sleep(max(0.0, nxt - time.monotonic()))
    return {"samples": samples, "failures": failures, "max_ms": worst}


class _Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: "list[logging.LogRecord]" = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


class _StallHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        time.sleep(STALL_S)


def _stall_app(logger: logging.Logger, watchdog_backoff: Optional[Callable[[], object]] = None):
    from fastapi import FastAPI

    holder: dict = {}

    @asynccontextmanager
    async def lifespan(_app):
        if watchdog_backoff is not None:
            from shared import loop_watchdog
            holder["wd"] = loop_watchdog.start(asyncio.get_running_loop(), backoff=watchdog_backoff())
        yield
        if "wd" in holder:
            holder["wd"].stop()

    app = FastAPI(lifespan=lifespan)

    @app.get("/api/health")
    async def health():
        return {"ok": True}

    @app.get("/stall")
    async def stall():
        logger.info("one line; the handler's write blocks %.0f s", STALL_S)
        return {"stalled": True}

    return app


def _run_stall(port: int, deferred: bool) -> dict:
    from shared.fail_back import FailBackSchedule
    from shared import log_queue
    logger = logging.getLogger("repro.stall")
    for h in list(logger.handlers):
        logger.removeHandler(h)
    logger.propagate = False
    logger.setLevel(logging.INFO)
    wd_cap = _Capture()
    wd_logger = logging.getLogger("shared.loop_watchdog")
    wd_logger.addHandler(wd_cap)
    wd_logger.setLevel(logging.DEBUG)
    handler = _StallHandler()
    qh = None
    if deferred:
        log_queue.defer_handler(logger, handler)
        qh = next((h for h in logger.handlers if h is not handler), None)
        app = _stall_app(logger)
    else:
        logger.addHandler(handler)
        app = _stall_app(logger, lambda: FailBackSchedule(first_s=0))
    try:
        with Server(app, port):
            threading.Thread(target=lambda: _safe(lambda: _get(port, "/stall", 30.0)), daemon=True).start()
            metrics = _poll_health(port)
    finally:
        wd_logger.removeHandler(wd_cap)
        if deferred and qh is not None:
            log_queue.detach_deferred(logger, qh, 0.1)     # the stalled writer is abandoned, never joined for long
        else:
            logger.removeHandler(handler)
    if not deferred:
        metrics["watchdog_stall_seen"] = any("event loop blocked for over" in r.getMessage() for r in wd_cap.records)
    return metrics


def _safe(fn: Callable[[], object]) -> None:
    try:
        fn()
    except Exception:  # noqa: BLE001
        pass


def scenario_s1(port: int, tmp: Path) -> dict:
    m = _run_stall(port, deferred=True)
    ok = m["failures"] == 0 and m["max_ms"] < 500 and m["samples"] >= 40
    return {"name": "S1", "pass": ok, "metrics": m}


def scenario_s1_control(port: int, tmp: Path) -> dict:
    m = _run_stall(port, deferred=False)
    ok = m["failures"] >= 1 or m["max_ms"] >= 2000
    return {"name": "S1-control", "pass": ok, "metrics": m}


_ABS_PATH = re.compile(r"(?:[A-Za-z]:[\\/]|\\\\|(?<![\w.])/(?:home|Users|tmp|mnt|var|opt|usr)/)")


def scenario_s2(port: int, tmp: Path) -> dict:
    import time as _time
    from fastapi import FastAPI
    from shared import loop_watchdog
    from shared.fail_back import FailBackSchedule

    cap = _Capture()
    wd_logger = logging.getLogger("shared.loop_watchdog")
    wd_logger.addHandler(cap)
    wd_logger.setLevel(logging.DEBUG)
    holder: dict = {}

    @asynccontextmanager
    async def lifespan(_app):
        holder["wd"] = loop_watchdog.start(asyncio.get_running_loop(), backoff=FailBackSchedule(first_s=0))
        yield
        holder["wd"].stop()

    app = FastAPI(lifespan=lifespan)

    @app.get("/block")
    async def block():
        _time.sleep(3.0)
        return {"blocked": True}

    try:
        with Server(app, port):
            _get(port, "/block", 30.0)
            time.sleep(1.5)                       # let the next beat log the recovery line
    finally:
        wd_logger.removeHandler(cap)
    warnings = [r.getMessage() for r in cap.records if r.levelno == logging.WARNING]
    stacks = [m for m in warnings if "event loop blocked for over" in m and re.search(r"\bin block\b", m)]
    recoveries = [m for m in warnings if "Server event loop was blocked for" in m]
    dur = None
    if len(recoveries) == 1:
        found = re.search(r"blocked for ([0-9.]+) s", recoveries[0])
        dur = float(found.group(1)) if found else None
    ok = (len(stacks) == 1 and len(recoveries) == 1 and dur is not None and 2.8 <= dur <= 3.5
          and "Fix:" in recoveries[0] and not _ABS_PATH.search(recoveries[0]))
    return {"name": "S2", "pass": ok, "metrics": {
        "stack_warnings": len(stacks), "recovery_warnings": len(recoveries), "recovery_s": dur,
        "recovery_line": recoveries[0] if recoveries else None}}


class _Resp:
    def __init__(self, status: int, text: str) -> None:
        self.status_code, self.text = status, text


def _r403() -> _Resp:
    return _Resp(403, json.dumps({"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}}))


def _r200() -> _Resp:
    return _Resp(200, "{}")


_URL = "https://graph.microsoft.com/v1.0/me"


class _FakeClock:
    def __init__(self, start: float = 1_000_000.0) -> None:
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


class _Patched:
    """Patch ToastEscalator so no real popup is attempted: _fire_toast returns burnt_toast, the session is interactive."""

    def __init__(self, fire: Callable) -> None:
        from shared import troubleshooter as ts
        self.cls, self.fire = ts.ToastEscalator, fire

    def __enter__(self) -> None:
        self._quiet = redirect_stderr(io.StringIO())     # the troubleshooter's banner is not this harness's output
        self._quiet.__enter__()
        self.old_fire, self.old_inter = self.cls.__dict__["_fire_toast"], self.cls.__dict__["_is_interactive_session"]
        self.cls._fire_toast = self.fire
        self.cls._is_interactive_session = staticmethod(lambda: True)

    def __exit__(self, *exc) -> None:
        self._quiet.__exit__(*exc)
        self.cls._fire_toast = self.old_fire
        self.cls._is_interactive_session = self.old_inter


def _troubleshooter(tmp: Path, tag: str):
    from shared.troubleshooter import HttpTroubleshooter, TroubleshooterConfig
    cfg = TroubleshooterConfig(env_file=tmp / f"{tag}.env.bat", state_file=tmp / f"{tag}-state.json",
                               log_file=tmp / f"{tag}.jsonl")
    return HttpTroubleshooter(cfg), cfg.log_file


def _records(path: Path) -> "list[dict]":
    if not path.exists():
        return []
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def scenario_s3(port: int, tmp: Path) -> dict:
    from shared import troubleshooter as ts
    ts.reset_toast_state(tmp / "tb.json")

    def slow_fire(self, esc):
        time.sleep(1.0)
        return True, "burnt_toast"

    async def run() -> float:
        engine, _log = _troubleshooter(tmp, "s3")
        lags: "list[float]" = []
        stop = False

        async def heartbeat():
            while not stop:
                t = time.perf_counter()
                await asyncio.sleep(0.01)
                lags.append((time.perf_counter() - t - 0.01) * 1000)

        hb = asyncio.create_task(heartbeat())
        await asyncio.sleep(0.1)
        engine.observe(_r403(), {"url": _URL, "tenant_id": "tenant-s3"})
        await asyncio.sleep(2.0)
        stop = True
        await hb
        return max(lags)

    with _Patched(slow_fire):
        max_lag = asyncio.run(run())
        ts.reset_toast_state(tmp / "tb-s3-done.json")     # stops the worker
    recs = [r for r in _records(tmp / "s3.jsonl") if r.get("delivery_channel") == "burnt_toast"]
    threads = sorted({r.get("thread") for r in recs})
    ok = max_lag < 100 and bool(recs) and threads == ["forge-toast-worker"]
    return {"name": "S3", "pass": ok, "metrics": {"max_lag_ms": round(max_lag, 1), "toast_records": len(recs),
                                                  "threads": threads}}


def _new_lines(path: Path, seen: int) -> "tuple[list[dict], int]":
    recs = _records(path)
    return recs[seen:], len(recs)


def scenario_s4(port: int, tmp: Path) -> dict:
    from shared import troubleshooter as ts
    clock = _FakeClock()
    t0 = clock.t
    ts.reset_toast_state(tmp / "tb.json", clock=clock)
    engine, log = _troubleshooter(tmp, "s4")
    keys = ["tenant-one", "tenant-two"]
    fired: "dict[str, list[int]]" = {k: [] for k in keys}
    seen = 0
    with _Patched(lambda self, esc: (True, "burnt_toast")):
        for step in range(120):                                  # a 403 every 30 s for 60 simulated minutes
            for k in keys:
                engine.observe(_r403(), {"url": _URL, "tenant_id": k})
                new, seen = _new_lines(log, seen)
                fired[k] += [int(clock.t - t0) // 60 for r in new if r.get("delivery_channel") == "burnt_toast"
                             and r.get("event") is None]
            clock.advance(30)
        records = _records(log)
        global_cap = sum(1 for r in records if r.get("delivery_channel") == "global_cap")
        delivered_idx = [i for i, r in enumerate(records) if r.get("delivery_channel") == "burnt_toast"]
        # global_cap is expected only AFTER the 6th delivered toast (the rolling hour is full: the ceiling, not the
        # per-key backoff, is then the legitimate suppression label)
        cap_before_ceiling = sum(1 for i, r in enumerate(records) if r.get("delivery_channel") == "global_cap"
                                 and (len(delivered_idx) < 6 or i < delivered_idx[5]))
        schedule_ok = all(v == [0, 10, 30] for v in fired.values())
        # past the rolling hour: three 200s reset key one, which then toasts at once
        clock.t = t0 + 61 * 60
        for _ in range(3):
            engine.observe(_r200(), {"url": _URL, "tenant_id": keys[0]})
        before = len(_records(log))
        engine.observe(_r403(), {"url": _URL, "tenant_id": keys[0]})
        key1_after = [r for r in _records(log)[before:] if r.get("delivery_channel")]
        reset_toasts = bool(key1_after) and key1_after[-1].get("delivery_channel") == "burnt_toast"
        # a restart loads the file; key two (last fire at 30 min, window 40 min) is not due before 70 min
        ts.reset_toast_state(tmp / "tb.json", clock=clock)
        clock.t = t0 + 62 * 60
        before = len(_records(log))
        engine.observe(_r403(), {"url": _URL, "tenant_id": keys[1]})
        key2_after = [r for r in _records(log)[before:] if r.get("delivery_channel")]
        restart_backoff = bool(key2_after) and key2_after[-1].get("delivery_channel") == "backoff"
    ts.reset_toast_state(tmp / "tb-s4-done.json")
    ok = schedule_ok and cap_before_ceiling == 0 and reset_toasts and restart_backoff
    return {"name": "S4", "pass": ok, "metrics": {
        "toast_minutes_per_key": fired, "global_cap_records": global_cap,
        "global_cap_before_6th_delivered": cap_before_ceiling, "reset_then_403_toasts": reset_toasts,
        "restart_then_403_backoff": restart_backoff,
        "summary": f"{len(keys)} keys x {len(fired[keys[0]])} toasts, {global_cap} global_cap (all after the 6th delivered)"}}


def scenario_s4b(port: int, tmp: Path) -> dict:
    from shared import troubleshooter as ts
    clock = _FakeClock()
    ts.reset_toast_state(tmp / "tb2.json", clock=clock)
    engine, log = _troubleshooter(tmp, "s4b")
    with _Patched(lambda self, esc: (True, "burnt_toast")):
        for i in range(3):
            engine.observe(_r403(), {"url": _URL, "tenant_id": f"tenant-b{i}"})
        first = sum(1 for r in _records(log) if r.get("delivery_channel") == "burnt_toast")
        for i in range(3, 7):
            engine.observe(_r403(), {"url": _URL, "tenant_id": f"tenant-b{i}"})
    ts.reset_toast_state(tmp / "tb2-done.json")
    recs = _records(log)
    delivered = sum(1 for r in recs if r.get("delivery_channel") == "burnt_toast")
    capped = sum(1 for r in recs if r.get("delivery_channel") == "global_cap")
    ok = first == 3 and delivered == 6 and capped == 1
    return {"name": "S4b", "pass": ok, "metrics": {
        "first_three_delivered": first, "delivered": delivered, "global_cap": capped,
        "summary": f"{delivered} delivered, {capped} global_cap"}}


SCENARIOS = [scenario_s1, scenario_s1_control, scenario_s2, scenario_s3, scenario_s4, scenario_s4b]


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--toolkit", type=Path, default=Path(__file__).resolve().parents[2],
                    help="dir whose shared/ is tested (default: this repo)")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--out", type=Path, default=None, help="write the result JSON here")
    args = ap.parse_args(argv)
    results: list = []
    try:
        if not (args.toolkit / "shared").is_dir():
            raise HarnessError("toolkit check", f"{args.toolkit.name or 'the given dir'} has no shared/ directory. "
                               "Fix: pass --toolkit <the repo or installed build root that holds shared/>")
        sys.path.insert(0, str(args.toolkit))
        # Windows keeps a just-closed log file locked for a moment; scratch cleanup must not void the verdict
        with tempfile.TemporaryDirectory(prefix="stall-guard-repro-", ignore_cleanup_errors=True) as tmpname:
            tmp = Path(tmpname)
            for fn in SCENARIOS:
                try:
                    result = fn(args.port, tmp)
                except Exception as exc:  # noqa: BLE001
                    if isinstance(exc, HarnessError):
                        raise
                    detail = (str(exc).splitlines() or [""])[0]
                    raise HarnessError(fn.__name__, f"{type(exc).__name__} {detail}".strip()) from exc
                results.append(result)
                print(f"{result['name']}: {'PASS' if result['pass'] else 'FAIL'} "
                      f"{result['metrics'].get('summary') or json.dumps(result['metrics'], default=str)}", flush=True)
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(results, indent=2, default=str) + "\n", encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        print(f"harness error: {exc}".replace("\n", " "), file=sys.stderr)
        return 3
    return 0 if all(r["pass"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
