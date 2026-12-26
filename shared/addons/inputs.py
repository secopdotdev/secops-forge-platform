"""parse_targets — the ONE parser for an addon's operator-supplied target list.

api/actions.py uses it to pre-seed job rows; the addon's run() uses it on the same
input_text, so every progress/result row's target_id matches a pre-seeded job row.
Refuses (AddonInputError -> HTTP 422) rather than degrading: an empty, header-only,
or id-less target list must never become a write against "something".
"""
from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field

from .spec import InputSpec


class AddonInputError(ValueError):
    pass


@dataclass(frozen=True)
class Target:
    target_id: str
    row: dict[str, str] = field(default_factory=dict)


def _csv_rows(text: str) -> tuple[list[str], list[dict[str, str]]]:
    reader = csv.DictReader(io.StringIO(text))
    header = [h.strip() for h in (reader.fieldnames or [])]
    rows = [{(k or "").strip(): (v or "").strip() for k, v in r.items()} for r in reader]
    return header, rows


def parse_targets(spec: InputSpec, text: str | None) -> list[Target]:
    if not text or not text.strip():
        raise AddonInputError(f"{spec.label}: at least one target is required")
    out: dict[str, Target] = {}
    if spec.kind == "tokens":
        from shared.device_identity import parse_target_tokens
        for tok in parse_target_tokens(text):
            out.setdefault(tok, Target(tok, {"token": tok}))
    else:
        header, rows = _csv_rows(text)
        cols = spec.id_columns
        if spec.kind == "csv":
            if not set(cols) & set(header):
                raise AddonInputError(f"{spec.label}: CSV header needs one of {list(cols)}")
            for n, row in enumerate(rows, start=1):
                tid = next((row[c] for c in cols if row.get(c)), "")
                if not tid:
                    raise AddonInputError(f"{spec.label}: row {n} has none of {list(cols)} set")
                out.setdefault(tid, Target(tid, row))
        else:  # frozen_csv
            missing = [c for c in cols if c not in header]
            if missing:
                raise AddonInputError(f"{spec.label}: CSV header missing {missing}")
            for n, row in enumerate(rows, start=1):
                parts = [row.get(c, "") for c in cols]
                if not all(parts):
                    raise AddonInputError(f"{spec.label}: row {n} is missing one of {list(cols)}")
                tid = ":".join(parts)
                out.setdefault(tid, Target(tid, row))
    if not out:
        raise AddonInputError(f"{spec.label}: at least one target is required")
    return list(out.values())
