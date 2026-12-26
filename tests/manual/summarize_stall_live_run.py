"""Judge a live stall-guard run from the probe logs, server.log* and the troubleshooter JSONL.

Exit codes: 0 pass, 1 fail, 2 inconclusive (the run did not cover enough to judge), 64 usage error, 70 crash.
Unless it exits 64 or 70 it always writes --out and prints exactly one JSON object on stdout:
{"verdict", "inconclusive_reasons", "failed", "failed_unscored", "metrics", "counts"}.
A `global_cap` toast record is expected only after the ceiling of 6 delivered toasts per hour was reached
(criterion `global_cap_before_ceiling`). Exit 2 therefore means ONLY "inconclusive"; every input is filtered to [--since, --until] first.

Probe line format (tests/manual/health_probe_*): "<UTC ISO> <path> <status> <ms>", status "ok" or "FAIL:<reason>".
Server log lines are "<local date time,ms> <LEVEL> <logger>: <message>"; --server-utc-offset is local minus UTC in hours.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

EXIT_USAGE, EXIT_CRASH = 64, 70
PROBE_SPAN_S = 120.0
MIN_WINDOW_S = 3600.0
MIN_SAMPLE_FRACTION = 0.9
MAX_MS, MAX_P99_MS = 500, 100
GLOBAL_TOAST_MAX = 6
PAC_MAX_PER_HOUR = 10
ATTEMPT_CHANNELS = {"burnt_toast", "msg_fallback", "delivery_failed"}
REAL_RUN_REASONS = ("cold", "interval", "backoff", "force")
BAD_FRAMES = ("troubleshooter.py", "proxy.py", "log_queue.py", "logging/")

_SERVER_RE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d+ (\w+) (.*)$", re.DOTALL)
_PROBE_TS_RE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z?$")
_RAN_RE = re.compile(r"probe-gate: ran (pim:[a-z]+)(#[0-9a-f]{6})? reason=(\w+)")
_AUTH_TAG_RE = re.compile(r"pim:auth#([0-9a-f]{6})")
_PAC_RE = re.compile(r"proxy: PAC discovery took \d+ ms \(.*thread ([^)\s]+)\)")
_ME_403 = 'GET https://graph.microsoft.com/v1.0/me "HTTP/1.1 403'
_ASYNCIO_RESET = "Exception in callback _ProactorBasePipeTransport._call_connection_lost"


class _Parser(argparse.ArgumentParser):
    def error(self, message: str):  # a usage error is never "inconclusive"
        print(f"usage error: {message}", file=sys.stderr)
        sys.exit(EXIT_USAGE)


def _when(text: str) -> datetime:
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            pass
    raise argparse.ArgumentTypeError(f"{text!r} is not YYYY-MM-DD HH:MM[:SS]")


def _parser() -> argparse.ArgumentParser:
    p = _Parser(description=__doc__.splitlines()[0])
    p.add_argument("--win", required=True, type=Path, help="Windows probe log")
    p.add_argument("--wsl", required=True, type=Path, help="WSL probe log")
    p.add_argument("--server-log-dir", required=True, type=Path, help="dir holding server.log and server.log.1..3")
    p.add_argument("--troubleshooter-log", required=True, type=Path, help="troubleshooter JSONL")
    p.add_argument("--since", required=True, type=_when, help="local server time, YYYY-MM-DD HH:MM[:SS]")
    p.add_argument("--until", required=True, type=_when, help="local server time, YYYY-MM-DD HH:MM[:SS]")
    p.add_argument("--server-utc-offset", required=True, type=float, help="server local time minus UTC, in hours")
    p.add_argument("--guest-tenants", type=int, default=0, help="expected GET /me 403 count (default 0)")
    p.add_argument("--first-minutes", type=float, default=10.0)
    p.add_argument("--max-hours", type=float, default=6.0)
    p.add_argument("--out", required=True, type=Path)
    return p


# --------------------------------------------------------------------------------------------- readers
def _probe_local(stamp: str, offset: timedelta) -> Optional[datetime]:
    m = _PROBE_TS_RE.match(stamp)
    if not m:
        return None
    base = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
    micro = int((m.group(2) or "0")[:6].ljust(6, "0"))
    return base.replace(microsecond=micro) + offset


def read_probe(path: Path, offset: timedelta) -> "list[tuple[datetime, str, int]]":
    """(local time, status, ms) per well-formed line; malformed lines are skipped."""
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        when = _probe_local(parts[0], offset)
        try:
            ms = int(parts[3].removesuffix("ms"))
        except ValueError:
            continue
        if when is not None:
            out.append((when, parts[2], ms))
    return out


def read_server_logs(directory: Path) -> "Optional[list[tuple[datetime, str, str]]]":
    """(local time, level, text) per timestamped record, oldest file first; None when no server.log* exists."""
    names = [f"server.log.{n}" for n in (3, 2, 1)] + ["server.log"]
    files = [directory / n for n in names if (directory / n).is_file()]
    if not files:
        return None
    records: "list[tuple[datetime, str, str]]" = []
    for f in files:
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
            m = _SERVER_RE.match(line)
            if m:
                records.append((datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S"), m.group(2), m.group(3)))
    return records


def read_troubleshooter(path: Path, offset: timedelta) -> "tuple[list[tuple[datetime, dict]], int]":
    """(records, number of non-blank lines that could not be parsed)."""
    out = []
    bad = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
            stamp = datetime.fromisoformat(rec["timestamp"])
        except (ValueError, KeyError, TypeError):
            bad += 1
            continue
        if stamp.tzinfo is not None:
            stamp = stamp.astimezone(timezone.utc).replace(tzinfo=None)
        out.append((stamp + offset, rec))
    return out, bad


# ----------------------------------------------------------------------------------------------- criteria
def _p99(values: "list[int]") -> int:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(0.99 * len(ordered)) - 1)]


def _sliding_max(times: "list[datetime]", window_s: float) -> int:
    ordered = sorted(times)
    best, lo = 0, 0
    for hi, t in enumerate(ordered):
        while (t - ordered[lo]).total_seconds() >= window_s:
            lo += 1
        best = max(best, hi - lo + 1)
    return best


def _schedule_violations(records: "list[tuple[datetime, dict]]", first_s: float, cap_s: float) -> int:
    per_key: "dict[str, list[tuple[datetime, str]]]" = defaultdict(list)
    for when, rec in sorted(records, key=lambda r: r[0]):
        key = str(rec.get("fail_back_key"))
        if rec.get("event") == "reset":
            per_key[key].append((when, "reset"))
        elif rec.get("toast_delivered") is True:
            per_key[key].append((when, "toast"))
    bad = 0
    for events in per_key.values():
        last: Optional[datetime] = None
        k = 0
        for when, kind in events:
            if kind == "reset":
                last, k = None, 0
                continue
            if last is not None:
                k += 1
                need = min(first_s * 2 ** (k - 1), cap_s) - 1.0
                if (when - last).total_seconds() < need:
                    bad += 1
            last = when
    return bad


def _probe_metrics(name: str, samples, since: datetime, until: datetime, metrics: dict, failed: "list[str]",
                   reasons: "list[str]") -> None:
    if not samples:
        reasons.append("probe_empty")
        return
    window_s = (until - since).total_seconds()
    times = [s[0] for s in samples]
    if (min(times) - since).total_seconds() > PROBE_SPAN_S or (until - max(times)).total_seconds() > PROBE_SPAN_S:
        reasons.append("probe_span")
    if len(samples) < MIN_SAMPLE_FRACTION * window_s:
        reasons.append("probe_samples_lt_90pct")
    ms = [s[2] for s in samples]
    metrics[f"{name}_samples"] = len(samples)
    metrics[f"{name}_max_ms"] = max(ms)
    metrics[f"{name}_p99_ms"] = _p99(ms)
    metrics[f"{name}_failures"] = sum(1 for s in samples if s[1].startswith("FAIL:"))
    if max(ms) >= MAX_MS:
        failed.append(f"{name}_max_ms")
    if _p99(ms) >= MAX_P99_MS:
        failed.append(f"{name}_p99_ms")


def analyse(args: argparse.Namespace) -> dict:
    offset = timedelta(hours=args.server_utc_offset)   # local = UTC + offset
    since, until = args.since, args.until
    reasons: "list[str]" = []
    failed: "list[str]" = []
    metrics: dict = {"window_s": (until - since).total_seconds()}
    counts = {"toasts_seen": 0, "resets_seen": 0, "pim_active_real_runs": 0, "pim_session_real_runs": 0,
              "distinct_tenants_seen": 0}
    if until - since < timedelta(seconds=MIN_WINDOW_S):
        reasons.append("window_lt_60min")

    # probes (UTC stamps, converted to server-local time by the offset)
    probes: "dict[str, list]" = {}
    for name, path in (("win", args.win), ("wsl", args.wsl)):
        if not path.is_file():
            reasons.append("probe_missing")
            continue
        probes[name] = [s for s in read_probe(path, offset) if since <= s[0] <= until]
    probe_failure_count = 0
    for name, samples in probes.items():
        _probe_metrics(name, samples, since, until, metrics, failed, reasons)
        probe_failure_count += sum(1 for s in samples if s[1].startswith("FAIL:"))
    if probes and any(probes.values()):
        metrics["probe_failures"] = probe_failure_count
        if probe_failure_count:
            failed.append("probe_failures")

    # server log
    records = read_server_logs(args.server_log_dir)
    if records is None:
        reasons.append("server_logs_missing")
    else:
        window = [r for r in records if since <= r[0] <= until]
        if not window:
            reasons.append("server_logs_empty")
        if records and min(r[0] for r in records) > since:
            reasons.append("server_log_starts_after_since")
        _server_criteria(records, window, args, metrics, failed, counts)
        if window:
            if counts["pim_active_real_runs"] < 2:
                reasons.append("coverage_pim_active")
            if counts["pim_session_real_runs"] < 1:
                reasons.append("coverage_pim_session")
            if counts["distinct_tenants_seen"] < 2:
                reasons.append("coverage_tenants")
        else:
            reasons += ["coverage_pim_active", "coverage_pim_session", "coverage_tenants"]

    # troubleshooter JSONL (an existing but empty file is valid: there may have been no toasts)
    if not args.troubleshooter_log.is_file():
        reasons.append("troubleshooter_log_missing")
    else:
        parsed, bad = read_troubleshooter(args.troubleshooter_log, offset)
        if bad:
            reasons.append("troubleshooter_log_unparseable")
            metrics["troubleshooter_log_error"] = (
                f"troubleshooter log unreadable: {bad} line(s) are not JSON records with a timestamp. "
                "Fix: re-copy the complete JSONL from the machine that ran the server")
        recs = [r for r in parsed if since <= r[0] <= until]
        _toast_criteria(recs, args, metrics, failed, counts)

    reasons = list(dict.fromkeys(reasons))
    failed = list(dict.fromkeys(failed))
    if reasons:
        verdict, listed_failed = "inconclusive", []
    elif failed:
        verdict, listed_failed = "fail", failed
    else:
        verdict, listed_failed = "pass", []
    return {"verdict": verdict, "inconclusive_reasons": reasons, "failed": listed_failed,
            "failed_unscored": failed, "metrics": metrics, "counts": counts}


def _server_criteria(all_records, window, args, metrics: dict, failed: "list[str]", counts: dict) -> None:
    tags: "set[str]" = set()
    me = bad_frames = stalls = resets = on_loop = 0
    pac: "list[datetime]" = []
    serving = min((r[0] for r in all_records if "FORGE serving at" in r[2]), default=None)
    for when, level, text in window:
        ran = _RAN_RE.search(text)
        if ran and ran.group(3) in REAL_RUN_REASONS:
            if ran.group(1) == "pim:active":
                counts["pim_active_real_runs"] += 1
            elif ran.group(1) == "pim:session":
                counts["pim_session_real_runs"] += 1
        tags.update(_AUTH_TAG_RE.findall(text))
        if _ME_403 in text:
            me += 1
        pm = _PAC_RE.search(text)
        if pm:
            pac.append(when)
            if serving is not None and when >= serving and pm.group(1) != "forge-pac-refresh":
                on_loop += 1
        if "Server event loop was blocked for" in text:
            stalls += 1
            if any(frame in text for frame in BAD_FRAMES):
                bad_frames += 1
        elif "event loop blocked for over" in text:
            stalls += 1
        if level == "ERROR" and _ASYNCIO_RESET in text:
            resets += 1
    counts["distinct_tenants_seen"] = len(tags)
    pac_peak = _sliding_max(pac, 3600.0)
    metrics.update(me_403=me, pac_discoveries=len(pac), pac_discoveries_peak_60min=pac_peak,
                   pac_discoveries_on_loop=on_loop, watchdog_stalls=stalls, watchdog_bad_frames=bad_frames,
                   asyncio_reset_errors=resets)
    for name, bad in (("me_403", me > args.guest_tenants), ("pac_discoveries_max_60min", pac_peak > PAC_MAX_PER_HOUR),
                      ("pac_discoveries_on_loop", on_loop > 0), ("watchdog_bad_frames", bad_frames > 0),
                      ("asyncio_reset_errors", resets > 0)):
        if bad:
            failed.append(name)


def _toast_criteria(recs, args, metrics: dict, failed: "list[str]", counts: dict) -> None:
    attempts = [r for _, r in recs if r.get("delivery_channel") in ATTEMPT_CHANNELS]
    off = sum(1 for r in attempts if r.get("thread") != "forge-toast-worker")
    delivered = [w for w, r in recs if r.get("toast_delivered") is True and r.get("delivery_channel") in ATTEMPT_CHANNELS]
    counts["toasts_seen"] = len(delivered)
    counts["resets_seen"] = sum(1 for _, r in recs if r.get("event") == "reset")
    first_s, cap_s = args.first_minutes * 60.0, args.max_hours * 3600.0
    violations = _schedule_violations(recs, first_s, cap_s)
    peak = _sliding_max(delivered, 3600.0)
    # a global_cap record is legitimate only once the ceiling was reached: >= 6 delivered in the hour before it
    early_caps = sum(
        1 for w, r in recs if r.get("delivery_channel") == "global_cap"
        and sum(1 for d in delivered if timedelta(0) <= w - d < timedelta(seconds=3600)) < GLOBAL_TOAST_MAX)
    metrics.update(global_cap_before_ceiling=early_caps, toast_attempts=len(attempts), toast_attempts_off_worker=off, toast_schedule_violations=violations,
                   toasts_peak_60min=peak)
    for name, bad in (("toast_attempts_off_worker", off > 0), ("toast_schedule_violations", violations > 0),
                      ("toasts_global_max_60min", peak > GLOBAL_TOAST_MAX),
                      ("global_cap_before_ceiling", early_caps > 0)):
        if bad:
            failed.append(name)


def main(argv: "list[str] | None" = None) -> int:
    try:
        args = _parser().parse_args(argv)
        result = analyse(args)
        text = json.dumps(result)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8")
        print(text)
        return {"pass": 0, "fail": 1, "inconclusive": 2}[result["verdict"]]
    except Exception as exc:  # noqa: BLE001 -- exit 70 keeps a crash from reading as "inconclusive"
        print(f"summarizer error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_CRASH


if __name__ == "__main__":
    sys.exit(main())
