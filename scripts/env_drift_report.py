#!/usr/bin/env python3
"""Value-safe dotenv comparison: prints KEY NAMES and states only.

Never prints a value, a length or a hash. Safe to paste its output into a ticket or chat.

usage: python3 scripts/env_drift_report.py LEFT RIGHT [--keys K1,K2,...] [--all]

State per key, LEFT compared with RIGHT:
  differs      populated in both, values differ
  same         populated in both, values equal; or blank in both (hidden unless --all)
  blank-left   key present in LEFT with no value; populated in RIGHT
  blank-right  populated in LEFT; key present in RIGHT with no value
  only-left    key present only in LEFT
  only-right   key present only in RIGHT

A "key" that is not a plain identifier ([A-Za-z_][A-Za-z0-9_]*) may be a pasted secret, so its text is
never printed: such keys are only counted, as one fixed line on stderr (`<N malformed key(s) not shown>`),
in every mode. They are not compared and do not count as drift.

Exit code: 0 no drift, 1 drift, 2 the report could not be produced (unreadable input or internal failure).
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from shared.secrets import parse_env_keys, parse_env_text  # noqa: E402


_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _load(path: Path) -> tuple[set[str], dict[str, str]]:
    text = path.read_text(encoding="utf-8")
    return parse_env_keys(text), parse_env_text(text)


def _scan(left: Path, right: Path, only_keys: set[str] | None) -> tuple[list[tuple[str, str]], int]:
    """([(key, state)] sorted by key, count of distinct malformed key texts). Only identifiers are returned."""
    lkeys, lvals = _load(left)
    rkeys, rvals = _load(right)
    malformed = {k for k in lkeys | rkeys if not _KEY_RE.fullmatch(k)}
    lkeys, rkeys = lkeys - malformed, rkeys - malformed
    out: list[tuple[str, str]] = []
    for key in sorted(lkeys | rkeys):
        if only_keys is not None and key not in only_keys:
            continue
        if key not in rkeys:
            state = "only-left"
        elif key not in lkeys:
            state = "only-right"
        elif key in lvals and key in rvals:
            state = "same" if lvals[key] == rvals[key] else "differs"
        elif key in lvals:
            state = "blank-right"
        elif key in rvals:
            state = "blank-left"
        else:
            state = "same"  # blank on both sides: nothing to drift
        out.append((key, state))
    return out, len(malformed)


def compare(left: Path, right: Path, only_keys: set[str] | None = None) -> list[tuple[str, str]]:
    """[(key, state)] sorted by key, identifier keys only. Values are compared in memory and never returned."""
    return _scan(left, right, only_keys)[0]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Value-safe dotenv drift report (key names and states only).")
    ap.add_argument("left")
    ap.add_argument("right")
    ap.add_argument("--keys", default="", help="comma-separated key names to restrict the report to")
    ap.add_argument("--all", action="store_true", help="also list keys whose state is 'same'")
    args = ap.parse_args(argv)
    only = {k.strip() for k in args.keys.split(",") if k.strip()} or None
    try:
        rows, malformed = _scan(Path(args.left), Path(args.right), only)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"env_drift_report: cannot read an input file: {type(exc).__name__}. "
              "Fix: pass two existing UTF-8 dotenv files.", file=sys.stderr)
        return 2
    except Exception as exc:  # exit 1 means "drift"; an internal failure must not look like it
        print(f"what failed: {type(exc).__name__}. Fix: re-run with valid readable files",
              file=sys.stderr)
        return 2
    drift = [(k, s) for k, s in rows if s != "same"]
    for key, state in (rows if args.all else drift):
        print(f"{key}\t{state}")
    if malformed:
        print(f"<{malformed} malformed key(s) not shown>", file=sys.stderr)
    return 1 if drift else 0


if __name__ == "__main__":
    raise SystemExit(main())
