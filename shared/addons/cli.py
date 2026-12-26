"""CLI shim: ``execute`` runs a script's ``run(ctx, **params)`` as a command-line program.

Spec 2026-10-08 sections 5.1-5.2. A reshaped script keeps its argument parsing, validation
and early-return exit codes in ``main()`` and then awaits ``execute(run, ...)``, which

1. resolves ``cfg`` (secrets are loaded only when both ``cfg`` and ``env`` are ``None``),
2. unlocks RW credentials up front (``unlock_at="start"``) when the script asks for it,
3. builds the :class:`AddonContext` for exactly the declared ``platforms``,
4. points ``ctx.progress`` at :func:`shared.progress.report`,
5. awaits ``run`` and always closes the context; a missing credential becomes either an
   exit code (``ExitMap.missing_creds``) or the old resolver's ``SystemExit`` text,
6. hands the result to ``finish`` when the script has a bespoke writer / exit expression,
7. otherwise writes it (``OutputSpec``) and announces the path, and
8. maps the rows' ``status`` to the exit code (``ExitMap``).

The shim never imports an unlock coroutine: the script passes its own.
"""
from __future__ import annotations

import inspect
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Literal, NoReturn, Optional

import pandas as pd

from shared.addons.context import AddonContext
from shared.addons.spec import AddonTier
from shared.config import AppConfig, ensure_secrets_loaded
from shared.config import load as load_config
from shared.errors import MissingCredentialsError
from shared.io import write_results_csv
from shared.platform import registry
from shared.platform.credentials import resolve_client
from shared.progress import report as progress_report


@dataclass(frozen=True)
class OutputSpec:
    stem: str                                   # file stem: {stem}-results-{YYYY-MM-DD-HH-MM}.csv
    output_csv: Optional[str] = None            # the operator's --output-csv value; becomes write_results_csv(output_path=Path(...))
    # the script's existing writer, called as writer(result, output.output_csv) INSTEAD of write_results_csv
    writer: Optional[Callable[[Any, Optional[str]], Path]] = None
    # str.format fields {path}, {n} (row count), {ok}, {errors}; printed once after writing; None = print nothing
    announce: Optional[str] = "Results written to {path}"


@dataclass(frozen=True)
class ExitMap:
    ok: int = 0                                 # returned when no result row has status == "error"
    error: int = 1                              # returned when ANY result row has status == "error"
    # None -> raise SystemExit(str(exc)) (getenv_required / resolve_app_credentials style);
    # int  -> print str(exc) to stderr and return the int
    missing_creds: Optional[int] = None


def _status(row: Any) -> Any:
    if isinstance(row, Mapping):
        return row.get("status")
    return getattr(row, "status", None)


def _rows(result: Any) -> list:
    if result is None:
        return []
    if isinstance(result, list):
        return result
    if isinstance(result, pd.DataFrame):
        return result.to_dict("records")
    raise TypeError(
        f"run() returned {type(result).__name__}; execute() without finish= accepts "
        "list, DataFrame or None"
    )


def _replay_missing(
    exc: MissingCredentialsError,
    on_missing: Optional[Callable[[MissingCredentialsError], None]],
    cfg: AppConfig,
) -> NoReturn:
    """Re-run the call that produced today's ``SystemExit`` text; always ends in ``SystemExit``."""
    if on_missing is not None:
        on_missing(exc)
    elif exc.platform and not exc.write:
        resolve_client(registry.get(exc.platform), scope="ro", cfg=cfg)
    raise SystemExit(str(exc))


async def execute(
    run: Callable[..., Awaitable[Any]],
    *,
    tier: AddonTier,
    params: Mapping[str, Any],
    platforms: Iterable[str],
    cfg: Optional[AppConfig] = None,
    env: Optional[Mapping[str, str]] = None,
    unlock: Optional[Callable[[], Awaitable[None]]] = None,
    unlock_at: Literal["start", "lazy"] = "start",
    output: Optional[OutputSpec] = None,
    exit_map: ExitMap = ExitMap(),
    on_missing: Optional[Callable[[MissingCredentialsError], None]] = None,
    finish: Optional[Callable[[Any], "int | Awaitable[int]"]] = None,
) -> int:
    # 1. cfg: secrets are loaded only when neither cfg nor env was supplied
    if cfg is None:
        if env is None:
            await ensure_secrets_loaded()
        cfg = load_config()

    # 2. RW credentials must be in os.environ before the context is built
    if unlock is not None and tier != "ro" and env is None and unlock_at == "start":
        await unlock()

    # 3. the context (lazy unlock: built as "ro" so no spurious RW-first fallback warning)
    ctx = await AddonContext.from_env(
        cfg,
        env=env,
        tier="ro" if unlock_at == "lazy" else tier,
        platforms=platforms,
    )
    if unlock_at == "lazy":
        ctx.tier = tier
        ctx.unlock = unlock

    # 4. CLI progress: the flushed JSON line report() prints
    ctx.progress = progress_report

    # 5. run
    try:
        result = await run(ctx, **params)
    except MissingCredentialsError as exc:
        if exit_map.missing_creds is not None:
            print(str(exc), file=sys.stderr)
            return exit_map.missing_creds
        _replay_missing(exc, on_missing, cfg)
    finally:
        await ctx.aclose()

    # 6. a script with a bespoke writer / exit expression
    if finish is not None:
        code = finish(result)
        if inspect.isawaitable(code):
            code = await code
        return code

    # 7. output
    rows = _rows(result)
    if output is not None:
        if output.writer is not None:
            path = output.writer(result, output.output_csv)
        else:
            path = write_results_csv(
                rows,
                output.stem,
                output_path=Path(output.output_csv) if output.output_csv else None,
            )
        if output.announce is not None:
            print(
                output.announce.format(
                    path=path,
                    n=len(rows),
                    ok=sum(1 for r in rows if _status(r) == "ok"),
                    errors=sum(1 for r in rows if _status(r) == "error"),
                )
            )

    # 8. exit code
    return exit_map.error if any(_status(r) == "error" for r in rows) else exit_map.ok
