"""kql-run — threat hunting query runner for Microsoft Sentinel and Defender XDR.

Execute .kql files against Microsoft Sentinel (Log Analytics) with automatic
fallback to Microsoft Defender XDR (Graph v1.0 Security/RunHuntingQuery).
Outputs timestamped CSV with source attribution (__source__) and partial-result
indicators (__partial__). Read-only credential chain (RO tier).

Examples:
  kql-run hunt.kql
    Execute hunt.kql, default to Sentinel with Defender fallback if 0 rows.
    CSV saved to query_runner/output/hunt.MM-DD_HHMMSSAMPM_TZ.csv

  kql-run hunt.kql --backend both
    Run against both Sentinel and Defender, combine results (union).

  kql-run hunt.kql --backend defender
    Defender XDR only; no Sentinel fallback.

  kql-run hunt.kql --timespan PT7D
    7-day lookback (ISO 8601 duration).

  kql-run hunt.kql --stdout | jq .
    Stream CSV to stdout for piping.

  kql-run hunt.kql --out results.csv
    Explicit output path; skip auto-naming.

  kql-run hunt.kql -v
    Verbose debug logging to stderr.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Optional

import typer
from typing_extensions import Annotated

from query_runner.loader import KqlLoader
from query_runner.output import auto_name, write_csv, write_csv_to_stream
from query_runner.runner import FallbackError, QueryRunner

app = typer.Typer(add_completion=False)


# ---------------------------------------------------------------------------
# Timespan normalisation
# ---------------------------------------------------------------------------

def _normalise_timespan(s: str) -> str:
    """Normalise shorthand timespan strings to ISO 8601 PT durations.

    Accepted forms:
    - Nh  ->  PTnH        (e.g. 1h -> PT1H, 24h -> PT24H)
    - Nd  ->  PT(n*24)H   (e.g. 1d -> PT24H, 7d -> PT168H)
    - ISO 8601 starting with 'P' passes through unchanged (PT24H, P7D, etc.)

    Raises typer.BadParameter on unrecognised input.
    """
    stripped = s.strip()
    m = re.match(r'^(\d+)([hHdD])$', stripped)
    if m:
        n, unit = int(m.group(1)), m.group(2).lower()
        return f'PT{n}H' if unit == 'h' else f'PT{n * 24}H'
    if stripped.upper().startswith('P'):
        return stripped
    raise typer.BadParameter(
        f"Unrecognised timespan {s!r}. "
        "Use ISO 8601 (PT24H, P7D) or shorthand (1h, 4h, 1d, 7d).",
        param_hint="--timespan",
    )


# ---------------------------------------------------------------------------
# Provider detection
# ---------------------------------------------------------------------------

def _detect_providers(
    no_defender: bool = False,
    backend: str = "fallback",
    verbose: bool = False,
) -> tuple[object | None, object | None]:
    """Resolve query callables: toolkit providers first; standalone fallback.

    Sentinel callable: required unless --backend defender.
    Defender callable: optional; None when creds absent or no_defender=True.
    Returns (sentinel_fn, defender_fn) — either may be None.
    """
    try:
        from shared.config import bootstrap, resolve_app_credentials, getenv_required
        from shared.config import load as load_cfg
        from query_runner.providers._toolkit import (
            ToolkitSentinelProvider,
            ToolkitDefenderProvider,
        )

        bootstrap()  # non-interactive: .env + app-packager.env only, never getpass
        cfg = load_cfg()

        # Sentinel creds: SENTINEL_RO preferred, DEFENDER_RO as fallback
        sentinel_fn: object | None = None
        if backend != "defender":
            client_id, client_secret = resolve_app_credentials(["SENTINEL_RO", "DEFENDER_RO"])
            tenant_id = getenv_required("DEFENDER_TENANT_ID", "AZURE_TENANT_ID")
            workspace_id = getenv_required("SENTINEL_WORKSPACE_ID")
            sentinel_fn = ToolkitSentinelProvider(
                tenant_id, client_id, client_secret, workspace_id, cfg
            )

        # Defender creds: DEFENDER_RO only — never include _RW_
        defender_fn: object | None = None
        if not no_defender and backend != "sentinel":
            from shared.platform import credentials

            pair = credentials.pair_from_env(os.environ, "DEFENDER_RO")
            if pair is not None:
                tenant_id = getenv_required("DEFENDER_TENANT_ID", "AZURE_TENANT_ID")
                defender_fn = ToolkitDefenderProvider(
                    tenant_id, pair.client_id, pair.client_secret, cfg
                )
            else:
                if backend in ("defender", "both"):
                    print(
                        "[cli] ERROR: DEFENDER_RO_CLIENT_ID / DEFENDER_RO_CLIENT_SECRET "
                        "not set but --backend requires Defender.",
                        file=sys.stderr,
                    )
                    sys.exit(1)
                if verbose:
                    print(
                        "[cli] WARNING: DEFENDER_RO creds not set; "
                        "Defender fallback disabled.",
                        file=sys.stderr,
                    )

        return sentinel_fn, defender_fn

    except ImportError:
        # Not in toolkit — use standalone azure-identity providers
        if verbose:
            print("[cli] shared/ not importable; using standalone providers.", file=sys.stderr)

        from query_runner.providers._standalone import (
            StandaloneSentinelProvider,
            StandaloneDefenderProvider,
            StandaloneSettings,
        )

        if StandaloneSettings is None:
            print(
                "[cli] ERROR: pydantic-settings is required for standalone mode. "
                "Install it with: pip install pydantic-settings",
                file=sys.stderr,
            )
            sys.exit(1)
        settings = StandaloneSettings()

        s_tenant = (
            settings.sentinel_ro_tenant_id  # type: ignore[attr-defined]
            or settings.defender_tenant_id  # type: ignore[attr-defined]
            or settings.azure_tenant_id  # type: ignore[attr-defined]
        )
        s_client_id = settings.sentinel_ro_client_id  # type: ignore[attr-defined]
        s_secret = settings.sentinel_ro_client_secret.get_secret_value()  # type: ignore[attr-defined]
        workspace_id = settings.sentinel_workspace_id  # type: ignore[attr-defined]

        sa_sentinel_fn: object | None = None
        if backend != "defender" and s_client_id and s_secret and workspace_id:
            sa_sentinel_fn = StandaloneSentinelProvider(
                s_tenant, s_client_id, s_secret, workspace_id,
                timeout=settings.http_timeout,  # type: ignore[attr-defined]
            )

        d_tenant = (
            settings.defender_ro_tenant_id  # type: ignore[attr-defined]
            or settings.defender_tenant_id  # type: ignore[attr-defined]
            or settings.azure_tenant_id  # type: ignore[attr-defined]
        )
        d_client_id = settings.defender_ro_client_id  # type: ignore[attr-defined]
        d_secret = settings.defender_ro_client_secret.get_secret_value()  # type: ignore[attr-defined]

        sa_defender_fn: object | None = None
        if not no_defender and backend != "sentinel" and d_client_id and d_secret:
            sa_defender_fn = StandaloneDefenderProvider(
                d_tenant, d_client_id, d_secret,
                timeout=settings.http_timeout,  # type: ignore[attr-defined]
            )

        return sa_sentinel_fn, sa_defender_fn


# ---------------------------------------------------------------------------
# CLI command
# ---------------------------------------------------------------------------

@app.command()
def run(
    query_file: Annotated[Path, typer.Argument(help="Path to .kql file")],
    backend: Annotated[str, typer.Option(
        "--backend", "-b",
        help="sentinel | defender | both | fallback",
    )] = "fallback",
    timespan: Annotated[str, typer.Option(
        "--timespan", "-t",
        help="ISO 8601 (PT24H, P7D) or shorthand (1h, 4h, 1d, 7d)",
    )] = "PT24H",
    out: Annotated[Optional[Path], typer.Option(
        "--out", "-o",
        help="Explicit output path (skips auto-naming)",
    )] = None,
    stdout: Annotated[bool, typer.Option(
        "--stdout",
        help="Write output to stdout; no file written",
    )] = False,
    no_defender: Annotated[bool, typer.Option(
        "--no-defender",
        help="Disable Defender fallback/backend entirely",
    )] = False,
    verbose: Annotated[bool, typer.Option("-v", "--verbose")] = False,
    dry_run: Annotated[bool, typer.Option(
        "--dry-run", "-n",
        help="Print resolved KQL and providers, then exit 0 without querying",
    )] = False,
    show_query: Annotated[bool, typer.Option(
        "--show-query", "-q",
        help="Print full resolved KQL to stderr before executing",
    )] = False,
    rows: Annotated[Optional[int], typer.Option(
        "--rows", "-r",
        help="Limit output to first N rows (applied after querying, before writing)",
    )] = None,
    fmt: Annotated[str, typer.Option(
        "--format", "-f",
        help="Output format: csv (default) or json (newline-delimited JSON)",
    )] = "csv",
) -> None:
    """Execute a .kql file against Sentinel and/or Defender XDR.

    Backends: sentinel (Log Analytics), defender (Graph runHuntingQuery),
    both (merge results), fallback (Sentinel first; Defender if Sentinel empty).

    Output: timestamped CSV in query_runner/output/ by default. Use --stdout
    for pipe-friendly output or --out for an explicit path.

    Timespans: ISO 8601 (PT24H, P7D) or shorthand (1h, 4h, 1d, 7d).
    """
    if verbose:
        logging.basicConfig(level=logging.DEBUG, stream=sys.stderr)
    else:
        logging.basicConfig(level=logging.WARNING, stream=sys.stderr)

    # Validate format
    if fmt not in ("csv", "json"):
        print(f"[cli] ERROR: --format must be 'csv' or 'json', got {fmt!r}", file=sys.stderr)
        raise typer.Exit(1)

    # Normalise timespan (shorthand -> ISO 8601; raises BadParameter on invalid input)
    timespan = _normalise_timespan(timespan)

    # Load and parse the KQL file
    try:
        kql, _ = KqlLoader.load(query_file)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[cli] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    # --show-query: print full resolved KQL before anything else
    if show_query:
        print(f"[show-query]\n{kql}", file=sys.stderr)

    # Resolve providers
    sentinel_fn, defender_fn = _detect_providers(
        no_defender=no_defender, backend=backend, verbose=verbose
    )

    # Verbose: provider mode and per-provider state
    if verbose:
        try:
            # Mirror _detect_providers' import to get accurate toolkit vs standalone label.
            # Best-effort: only shared.config is tested; _toolkit import failure (rare) is
            # not checked here but is handled inside _detect_providers itself.
            __import__("shared.config")
            print("[verbose] Provider mode: toolkit", file=sys.stderr)
        except ImportError:
            print("[verbose] Provider mode: standalone", file=sys.stderr)
        _s_state = "configured" if sentinel_fn is not None else "not configured (no creds)"
        _d_state = "configured" if defender_fn is not None else "not configured (no creds)"
        print(f"[verbose] Sentinel: {_s_state} | Defender: {_d_state}", file=sys.stderr)

    # --dry-run: report what would execute, then exit cleanly
    if dry_run:
        _s_cred = (
            "SENTINEL_RO_CLIENT_ID set"
            if os.environ.get("SENTINEL_RO_CLIENT_ID")
            else "SENTINEL_RO_CLIENT_ID not set"
        )
        _d_cred = (
            "DEFENDER_RO_CLIENT_ID set"
            if os.environ.get("DEFENDER_RO_CLIENT_ID")
            else "DEFENDER_RO_CLIENT_ID not set"
        )
        _s_label = (
            f"{type(sentinel_fn).__name__} ({_s_cred})"
            if sentinel_fn is not None
            else "none"
        )
        _d_label = (
            f"{type(defender_fn).__name__} ({_d_cred})"
            if defender_fn is not None
            else f"none ({_d_cred})"
        )
        if not stdout:
            _dry_path: Path = out if out is not None else auto_name(query_file.stem)
            if fmt == "json" and out is None:
                _dry_path = _dry_path.with_suffix(".json")
            _out_str = str(_dry_path)
        else:
            _out_str = "<stdout>"
        print(f"[dry-run] KQL file: {query_file} ({len(kql)} chars)", file=sys.stderr)
        print(f"[dry-run] Backend: {backend}", file=sys.stderr)
        print(f"[dry-run] Timespan: {timespan}", file=sys.stderr)
        print(f"[dry-run] Sentinel provider: {_s_label}", file=sys.stderr)
        print(f"[dry-run] Defender provider: {_d_label}", file=sys.stderr)
        print(f"[dry-run] Would write to: {_out_str}", file=sys.stderr)
        raise typer.Exit(0)

    runner = QueryRunner(
        sentinel_fn=sentinel_fn,  # type: ignore[arg-type]
        defender_fn=defender_fn,  # type: ignore[arg-type]
    )

    # Execute query
    try:
        result = asyncio.run(
            runner.run(
                kql,
                timespan=timespan if timespan else None,
                mode=backend,
                no_defender=no_defender,
            )
        )
    except FallbackError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print(f"[cli] ERROR: Query failed: {exc}", file=sys.stderr)
        sys.exit(1)

    # Verbose: post-query summary
    if verbose:
        print(
            f"[verbose] Backend used: {result.backend} | rows: {len(result.rows)} | fallback: {result.fallback_used}",
            file=sys.stderr,
        )

    # Emit fallback state notices to stderr
    if result.fallback_used:
        print(
            "NOTICE: Sentinel returned 0 rows; used Defender XDR fallback",
            file=sys.stderr,
        )
    elif result.backend == "none":
        print(
            "NOTICE: Query returned 0 rows from sentinel and 0 rows from defender",
            file=sys.stderr,
        )

    # --rows: truncate after querying, before writing
    total_rows = len(result.rows)
    display_rows = result.rows
    if rows is not None and rows < total_rows:
        display_rows = result.rows[:rows]
        print(
            f"NOTICE: Output limited to {rows} of {total_rows} rows (--rows)",
            file=sys.stderr,
        )

    # Write output
    if stdout:
        if fmt == "json":
            for r in display_rows:
                out_row = dict(r)
                if "__source__" not in out_row:
                    out_row["__source__"] = result.source
                out_row["__partial__"] = result.partial
                print(json.dumps(out_row))
        else:
            write_csv_to_stream(
                display_rows, sys.stdout,  # type: ignore[arg-type]
                source=result.source,
                partial=result.partial,
            )
        # No path line when writing to stdout
        return

    out_path: Path = out if out is not None else auto_name(query_file.stem)
    # For JSON with auto-naming, swap extension (.csv -> .json).
    # Note: auto_name() is not modified (output.py is out of scope); we derive the
    # correct path via Path.with_suffix() which produces an identical naming scheme.
    if fmt == "json" and out is None:
        out_path = out_path.with_suffix(".json")

    if verbose:
        print(f"[verbose] Writing to: {out_path}", file=sys.stderr)

    if fmt == "json":
        # Build output rows with __source__ and __partial__ (mirrors write_csv logic)
        rows_out: list[dict] = []
        for r in display_rows:
            out_row = dict(r)
            if "__source__" not in out_row:
                out_row["__source__"] = result.source
            out_row["__partial__"] = result.partial
            rows_out.append(out_row)
        # Atomic write via tempfile + os.replace (crash-safe)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_path_str = tempfile.mkstemp(dir=out_path.parent, suffix=".json.tmp")
        try:
            os.close(fd)
            with open(tmp_path_str, "w", encoding="utf-8") as jf:
                for row_dict in rows_out:
                    jf.write(json.dumps(row_dict) + "\n")
            os.replace(tmp_path_str, out_path)
        except OSError:
            try:
                os.unlink(tmp_path_str)
            except OSError:
                pass
            raise
    else:
        write_csv(display_rows, out_path, source=result.source, partial=result.partial)

    # Last stdout line = resolved path (machine-parseable)
    print(out_path)


if __name__ == "__main__":
    app()
