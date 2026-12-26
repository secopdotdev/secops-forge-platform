"""kql-translate — bidirectional Sentinel ↔ Defender XDR KQL translator.

Usage examples
--------------
  # Inline query
  python utilities/kql-translate.py --from sentinel --to xdr \\
      --query "SigninLogs | where ResultType == 0"

  # From a .kql file
  python utilities/kql-translate.py --from sentinel --to xdr \\
      --query-file path/to/query.kql

  # Batch ARM rule envelopes from a directory
  python utilities/kql-translate.py --from sentinel --to xdr \\
      --input-dir path/to/rules/

  # Read-only live compare (Sentinel + Defender XDR Advanced Hunting)
  # Skips gracefully when DEFENDER_RO_CLIENT_ID/_SECRET or Sentinel creds are absent.
  python utilities/kql-translate.py --validate-live

Output format (stdout)::

    // VERDICT: EXACT | APPROXIMATE | UNSUPPORTED
    // WARNING: <message>   (zero or more)
    <rewritten KQL>

For --input-dir, translated results are written to
``<dir>/<name>-<to>.json`` alongside the originals.
"""
from __future__ import annotations

# ── argparse BEFORE any mapping/network I/O (argparse before work) ──
import argparse
import sys


# Reconfigure stdout for UTF-8 (PowerShell stdout is cp1252 by default)
sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
sys.stderr.reconfigure(encoding="utf-8")  # type: ignore[union-attr]


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kql-translate",
        description=(
            "Bidirectional Sentinel ↔ Defender XDR KQL translator. "
            "Emits // VERDICT: EXACT|APPROXIMATE|UNSUPPORTED header + "
            "// WARNING: lines per semantic delta. "
            "Use --validate-live for a read-only both-sides live compare."
        ),
    )
    # Normal translation mode flags — required=False so --validate-live can stand alone.
    # _main() enforces the old contract manually when --validate-live is absent.
    p.add_argument(
        "--from",
        dest="frm",
        required=False,
        choices=["sentinel", "xdr"],
        help="Source KQL dialect.",
    )
    p.add_argument(
        "--to",
        dest="to",
        required=False,
        choices=["sentinel", "xdr"],
        help="Target KQL dialect.",
    )
    # Mutually exclusive input group (all optional at parser level)
    inp = p.add_mutually_exclusive_group(required=False)
    inp.add_argument(
        "--query",
        dest="query",
        metavar="KQL",
        help="KQL query string to translate.",
    )
    inp.add_argument(
        "--query-file",
        dest="query_file",
        metavar="FILE",
        help="Path to a .kql file containing the query.",
    )
    inp.add_argument(
        "--input-dir",
        dest="input_dir",
        metavar="DIR",
        help=(
            "Directory of ARM rule JSON envelopes (*.json). "
            "Translates properties.query in each, writes <name>-<to>.json siblings."
        ),
    )
    # Live validation mode
    p.add_argument(
        "--validate-live",
        dest="validate_live",
        action="store_true",
        default=False,
        help=(
            "Read-only both-sides live compare: run each runnable golden-pair fixture "
            "on Sentinel (Log Analytics) and translated on Defender XDR Advanced Hunting, "
            "then diff result counts. Skips gracefully when credentials are absent. "
            "Never performs any write operations."
        ),
    )
    return p


def _main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    # ── --validate-live: standalone mode — route FIRST ───────────────────────
    if args.validate_live:
        return _run_validate_live()

    # ── Normal translation mode: enforce old required-arg contract manually ──
    # (argparse required=False so --validate-live could stand alone;
    #  but normal mode still needs --from, --to, and one of the input flags.)
    if args.frm is None:
        parser.error("the following arguments are required: --from")
    if args.to is None:
        parser.error("the following arguments are required: --to")
    if args.query is None and args.query_file is None and args.input_dir is None:
        parser.error(
            "one of the arguments --query/--query-file/--input-dir is required"
        )

    # ── Import heavy machinery AFTER argparse (so --help is instant) ─────────
    import json
    from pathlib import Path
    from shared.kql_translate.translate import translate

    frm: str = args.frm
    to: str = args.to

    # ── Single-query modes ────────────────────────────────────────────────────
    if args.query is not None:
        result = translate(args.query, frm=frm, to=to)
        print(result.text)
        return 0

    if args.query_file is not None:
        qpath = Path(args.query_file)
        kql = qpath.read_text(encoding="utf-8")
        result = translate(kql, frm=frm, to=to)
        print(result.text)
        return 0

    # ── Directory batch mode ──────────────────────────────────────────────────
    if args.input_dir is not None:
        from shared.kql_translate.mapping import MappingDB
        from shared.kql_translate.translate import _default_mapping_dir

        in_dir = Path(args.input_dir)
        json_files = sorted(in_dir.glob("*.json"))
        if not json_files:
            print(f"// INFO: no *.json files found in {in_dir}", file=sys.stderr)
            return 0

        # Construct a single MappingDB shared across all queries in this batch
        # so the JSON is parsed once instead of once per query (M4 fix).
        shared_db = MappingDB(_default_mapping_dir())

        for rule_path in json_files:
            # Skip already-translated siblings to avoid re-translating
            if rule_path.stem.endswith(f"-{to}"):
                continue

            try:
                envelope = json.loads(rule_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError) as exc:
                print(f"// WARNING: could not read {rule_path.name}: {exc}", file=sys.stderr)
                continue

            props = envelope.get("properties", {})
            raw_kql = props.get("query", "")
            if not raw_kql:
                print(f"// INFO: {rule_path.name} has no properties.query; skipped", file=sys.stderr)
                continue

            result = translate(raw_kql, frm=frm, to=to, db=shared_db)

            # Embed verdict/warnings as a comment above the query
            translated_envelope = dict(envelope)
            translated_envelope.setdefault("properties", {})
            translated_envelope["properties"] = dict(props)
            translated_envelope["properties"]["query"] = result.text

            out_stem = rule_path.stem + f"-{to}"
            out_path = in_dir / (out_stem + ".json")
            out_path.write_text(
                json.dumps(translated_envelope, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            print(f"// {rule_path.name} -> {out_path.name}  [{result.verdict}]")

        return 0

    # Should not be reached (manual enforcement above)
    parser.print_help()
    return 1


# ── Live validation ───────────────────────────────────────────────────────────

def _run_validate_live() -> int:
    """Read-only both-sides live compare using golden-pair fixtures.

    For each fixture with ``runnable=true``:
      1. Run the source KQL on Sentinel (Log Analytics data-plane).
      2. Run the translated KQL on Defender XDR Advanced Hunting.
      3. Compare result counts; report EXACT-confirmed or the delta.

    Skips gracefully when any required credential is absent.
    NEVER performs any write operations — only read-only queries.
    """
    # All imports inside this function to keep argparse-before-work contract.
    import asyncio
    import json
    from pathlib import Path

    print("=== kql-translate --validate-live ===")
    print("Mode: READ-ONLY. No data is written or modified.")
    print()

    # ── Load golden fixtures ─────────────────────────────────────────────────
    fixture_dir = Path(__file__).parent.parent / "tests" / "fixtures" / "kql_pairs"
    if not fixture_dir.is_dir():
        print(f"SKIP: fixture directory not found: {fixture_dir}")
        return 0

    fixtures = []
    for path in sorted(fixture_dir.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("runnable", False):
            fixtures.append(data)

    if not fixtures:
        print("SKIP: no runnable fixtures found in", fixture_dir)
        return 0

    print(f"Loaded {len(fixtures)} runnable fixture(s).")
    print()

    # ── Resolve credentials ──────────────────────────────────────────────────
    # Load secrets from keyring (idempotent) and build an AddonContext -- the same
    # one-stop credential resolution every other ro-tier addon uses, instead of
    # hand-rolled os.environ.get(..._CLIENT_SECRET) reads.
    try:
        ctx = asyncio.run(_build_live_context())
    except Exception as exc:
        print(f"SKIP: could not load secrets/build platform clients: {exc}")
        return 0

    # Check for missing required creds (ctx.missing is keyed by platform name with
    # a human-readable reason -- covers tenant/client/secret AND SENTINEL_WORKSPACE_ID
    # in one go, since that's a registry-declared required_key for "sentinel").
    missing: list[str] = []
    if ctx.graph is None:
        missing.append(f"Defender XDR (graph): {ctx.missing.get('graph', 'not configured')}")
    if ctx.sentinel is None:
        missing.append(f"Sentinel: {ctx.missing.get('sentinel', 'not configured')}")

    if missing:
        print("SKIP: live compare requires credentials that are not set.")
        print("  Missing:")
        for m in missing:
            print(f"    - {m}")
        print()
        print("To enable live compare:")
        print("  1. Register a confidential app with ThreatHunting.Read.All (admin consent).")
        print("  2. Set DEFENDER_RO_CLIENT_ID / DEFENDER_RO_CLIENT_SECRET in your .env.")
        print("  3. Set SENTINEL_WORKSPACE_ID to your Log Analytics workspace GUID.")
        print("  4. Re-run: python utilities/kql-translate.py --validate-live")
        print()
        print("Live-compare outcome: SKIPPED (credentials absent — expected this cycle).")
        return 0

    # ── Run live comparisons ──────────────────────────────────────────────────
    print(f"Credentials resolved. Running {len(fixtures)} live comparison(s)...")
    print()
    results = asyncio.run(_live_compare_all(fixtures=fixtures, ctx=ctx))

    # ── Print summary ─────────────────────────────────────────────────────────
    all_ok = True
    for res in results:
        status = res.get("status", "ERROR")
        fid = res.get("id", "?")
        if status == "EXACT-CONFIRMED":
            print(f"  [{fid}] EXACT-CONFIRMED — counts match ({res.get('count', '?')} rows)")
        elif status == "DELTA":
            print(
                f"  [{fid}] DELTA — sentinel={res.get('sentinel_count', '?')}, "
                f"xdr={res.get('xdr_count', '?')} "
                f"(verdict: {res.get('verdict', '?')})"
            )
            all_ok = False
        elif status == "SCOPE-WARNING":
            print(
                f"  [{fid}] SCOPE-WARNING — {res.get('message', '')}"
            )
        else:
            print(f"  [{fid}] ERROR — {res.get('message', 'unknown error')}")
            all_ok = False

    print()
    if all_ok:
        print("Live-compare outcome: all runnable fixtures EXACT-CONFIRMED or noted.")
    else:
        print("Live-compare outcome: one or more fixtures showed a delta or error.")
    return 0


async def _build_live_context():
    """Load secrets from keyring (idempotent), then build the ro-tier AddonContext
    used for both the missing-credential diagnostic and the live comparisons --
    one AddonContext.from_env call, not a hand-rolled os.environ.get(...) preamble
    plus a second, separate AddonContext build inside _live_compare_all."""
    from shared.config import ensure_secrets_loaded, load as load_config
    from shared.addons.context import AddonContext

    await ensure_secrets_loaded()
    cfg = load_config()
    return await AddonContext.from_env(cfg, tier="ro", platforms=("graph", "sentinel"))


async def _live_compare_all(*, fixtures: list[dict], ctx) -> list[dict]:
    """Run all live comparisons and return result dicts.

    All operations are READ-ONLY. Per-fixture errors are caught and recorded
    rather than propagated — one bad fixture cannot abort the whole run.

    ``ctx`` is an already-built ro-tier AddonContext (``ctx.graph``/``ctx.sentinel``
    both non-None -- the caller checks ``ctx.missing`` before calling this).
    """
    from shared.kql_translate.translate import translate

    print()

    results: list[dict] = []
    try:
        graph_ctx = ctx.graph
        sentinel_ctx = ctx.sentinel
        for fixture in fixtures:
            fid = fixture.get("id", "?")
            frm = fixture["from"]
            to_dialect = fixture["to"]
            kql_input = fixture["input"]

            try:
                # Translate the query
                translated = translate(kql_input, frm=frm, to=to_dialect)
                # Strip the verdict/warning header to get the bare KQL for execution
                translated_kql_lines = [
                    ln for ln in translated.text.split("\n")
                    if not ln.startswith("//")
                ]
                translated_kql = "\n".join(translated_kql_lines).strip()

                # Run source query on Sentinel
                sentinel_rows = await sentinel_ctx.run_kql(
                    kql_input,
                    timespan="PT24H",  # scope to last 24 hours — read-only, no side effects
                )
                sentinel_count = len(sentinel_rows)

                # Run translated query on Defender XDR Advanced Hunting
                xdr_rows = await graph_ctx.run_hunting_query(translated_kql)
                xdr_count = len(xdr_rows)

                # Compare
                if sentinel_count == xdr_count:
                    results.append({
                        "id": fid,
                        "status": "EXACT-CONFIRMED",
                        "count": sentinel_count,
                        "verdict": translated.verdict,
                    })
                else:
                    status = "DELTA"
                    # For APPROXIMATE verdicts, a delta is expected — note it
                    if translated.verdict in ("APPROXIMATE", "UNSUPPORTED"):
                        status = "SCOPE-WARNING"
                        results.append({
                            "id": fid,
                            "status": status,
                            "sentinel_count": sentinel_count,
                            "xdr_count": xdr_count,
                            "verdict": translated.verdict,
                            "message": (
                                f"Count delta expected for {translated.verdict} verdict "
                                f"(sentinel={sentinel_count}, xdr={xdr_count}). "
                                "Semantic differences are documented in the WARNING lines."
                            ),
                        })
                    else:
                        results.append({
                            "id": fid,
                            "status": "DELTA",
                            "sentinel_count": sentinel_count,
                            "xdr_count": xdr_count,
                            "verdict": translated.verdict,
                        })

            except Exception as exc:
                results.append({
                    "id": fid,
                    "status": "ERROR",
                    "message": str(exc),
                })
    finally:
        await ctx.aclose()

    return results


if __name__ == "__main__":
    sys.exit(_main())
