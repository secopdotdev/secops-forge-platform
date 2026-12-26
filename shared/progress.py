"""Per-target progress: one call site for CLI scripts and in-process addons.

CLI (no sink set): prints the Phase-9 progress JSON line exactly as the legacy
_emit_progress helpers did — api/actions.py's subprocess reader is unchanged.
In-process (FORGE addon SUBMIT): shared/addons/dispatch.py sets a ContextVar sink
per job task; asyncio copies context into tasks created by gather/create_task, so
concurrent jobs never interleave. Executor THREADS do not inherit it — report
from the event-loop side.
"""
from __future__ import annotations

import json
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Callable, Iterator, Optional

ProgressFn = Callable[..., None]

_DETAIL_MAX = 200
_SINK: ContextVar[Optional[ProgressFn]] = ContextVar("forge_progress_sink", default=None)


def report(target_id: str, status: str, detail: str = "", **extra: Any) -> None:
    detail = (detail or "")[:_DETAIL_MAX]
    sink = _SINK.get()
    if sink is not None:
        sink(str(target_id), status, detail, **extra)
        return
    print(json.dumps({"target_id": str(target_id), "status": status, "detail": detail, **extra}),
          flush=True)


@contextmanager
def progress_sink(fn: Optional[ProgressFn]) -> Iterator[None]:
    token = _SINK.set(fn)
    try:
        yield
    finally:
        _SINK.reset(token)
