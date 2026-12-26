#!/usr/bin/env python3
"""G1 shrink-only check (spec 2026-10-08-shared-platform-unification section 8.1).

Compares the working-tree baseline (default ``scripts/platform_boundary_baseline.txt``)
with ``git show <ref>:<that path>`` and exits 1 if any (path, rule) count increased, any
(path, rule) pair is new, or the line total increased. CI runs it on ``pull_request``
against ``origin/${{ github.base_ref }}``.

Usage:
    check_baseline_not_grown.py --base REF [--baseline PATH]

Baseline lines are ``path:rule:count`` (the format ``check_platform_boundary.py
--write-baseline`` writes); blank lines are ignored.

If REF resolves but has no baseline file the script exits 0 and prints ``no base baseline``
(the first PR that introduces the baseline). Exit 2 = usage error: unknown REF, missing or
malformed baseline in the working tree or at REF.

Stdlib only (pre-commit hooks / CI run with the system python3). Run from the repo root.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

DEFAULT_BASELINE = "scripts/platform_boundary_baseline.txt"
COUNT = re.compile(r"[0-9]+")


def parse_baseline(text: str, label: str) -> dict[tuple[str, str], int]:
    pairs: dict[tuple[str, str], int] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        head, sep, count = line.rpartition(":")
        path, sep2, rule = head.partition(":")
        if not (sep and sep2 and path and rule and COUNT.fullmatch(count) and int(count) > 0):
            raise ValueError(f"{label}:{n}: expected 'path:rule:count' with a positive count, got {raw!r}")
        if (path, rule) in pairs:
            raise ValueError(f"{label}:{n}: duplicate pair {path}:{rule}")
        pairs[(path, rule)] = int(count)
    return pairs


def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], capture_output=True, text=True, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="check_baseline_not_grown.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="git ref holding the baseline to compare against")
    ap.add_argument("--baseline", default=DEFAULT_BASELINE, help=f"baseline path (default {DEFAULT_BASELINE})")
    args = ap.parse_args(argv)

    rel = Path(os.path.relpath(args.baseline)).as_posix()
    try:
        current = parse_baseline(Path(args.baseline).read_text(encoding="utf-8"), rel)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"error: cannot read baseline {args.baseline}: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if git("rev-parse", "--verify", "--quiet", f"{args.base}^{{commit}}").returncode != 0:
        print(f"error: unknown base ref {args.base}", file=sys.stderr)
        return 2
    if git("cat-file", "-e", f"{args.base}:./{rel}").returncode != 0:
        print("no base baseline")
        return 0
    shown = git("show", f"{args.base}:./{rel}")
    if shown.returncode != 0:
        print(f"error: git show {args.base}:{rel} failed: {shown.stderr.strip()}", file=sys.stderr)
        return 2
    try:
        base = parse_baseline(shown.stdout, f"{args.base}:{rel}")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    problems = []
    for (path, rule), count in sorted(current.items()):
        if (path, rule) not in base:
            problems.append(f"{path}:{rule}: new pair (count {count})")
        elif count > base[(path, rule)]:
            problems.append(f"{path}:{rule}: count increased {base[(path, rule)]} -> {count}")
    total_base, total_now = sum(base.values()), sum(current.values())
    if total_now > total_base:
        problems.append(f"total increased {total_base} -> {total_now}")

    for p in problems:
        print(p)
    if problems:
        return 1
    print(f"baseline not grown vs {args.base} (total {total_base} -> {total_now})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
