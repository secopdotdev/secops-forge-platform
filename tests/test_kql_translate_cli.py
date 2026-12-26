"""Tests for utilities/kql-translate.py CLI.

The hyphenated filename cannot be imported directly -- we use
importlib.util.spec_from_file_location.

I2 fix: the module no longer calls _main() on import (removed the
``else: _main()`` import-time side-effect).  Tests now load the module
once with _load_cli_mod() and invoke mod._main([...]) directly.
"""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest


# ── Load the CLI module via importlib ────────────────────────────────────────

_CLI_PATH = Path(__file__).parent.parent / "utilities" / "kql-translate.py"


def _load_cli_mod() -> types.ModuleType:
    """Load the CLI module without executing _main (I2 fix).

    After the I2 fix, exec_module() no longer triggers _main() as a side
    effect, so the module is safe to load multiple times.  Tests call
    mod._main([...]) explicitly.
    """
    spec = importlib.util.spec_from_file_location("kql_translate_cli", _CLI_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


# ── --help exits 0 ───────────────────────────────────────────────────────────

class TestHelpExits0:
    def test_help_exits_0(self, capsys: pytest.CaptureFixture[str]) -> None:
        """--help must exit 0 with no file/network side effects."""
        mod = _load_cli_mod()
        with pytest.raises(SystemExit) as exc_info:
            mod._main(["--help"])
        assert exc_info.value.code == 0

    def test_help_output_mentions_from_and_to(self, capsys: pytest.CaptureFixture[str]) -> None:
        """--help output lists --from and --to arguments."""
        mod = _load_cli_mod()
        with pytest.raises(SystemExit):
            mod._main(["--help"])
        out = capsys.readouterr().out
        assert "--from" in out
        assert "--to" in out


# ── --query inline ───────────────────────────────────────────────────────────

class TestInlineQuery:
    def test_query_inline_produces_verdict_header(self, capsys: pytest.CaptureFixture[str]) -> None:
        mod = _load_cli_mod()
        mod._main([
            "--from", "sentinel",
            "--to", "xdr",
            "--query", "Heartbeat | where TimeGenerated > ago(1d)",
        ])
        out = capsys.readouterr().out
        assert "// VERDICT:" in out

    def test_query_inline_signinlogs(self, capsys: pytest.CaptureFixture[str]) -> None:
        mod = _load_cli_mod()
        mod._main([
            "--from", "sentinel",
            "--to", "xdr",
            "--query", "SigninLogs | where ResultType == 0",
        ])
        out = capsys.readouterr().out
        assert "EntraIdSignInEvents" in out

    def test_from_xdr_to_sentinel(self, capsys: pytest.CaptureFixture[str]) -> None:
        mod = _load_cli_mod()
        mod._main([
            "--from", "xdr",
            "--to", "sentinel",
            "--query", "EntraIdSignInEvents | where AccountUpn == 'user@test.com'",
        ])
        out = capsys.readouterr().out
        assert "UserPrincipalName" in out


# ── --query-file ─────────────────────────────────────────────────────────────

class TestQueryFile:
    def test_query_file(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        kql_file = tmp_path / "test.kql"
        kql_file.write_text("Heartbeat | where TimeGenerated > ago(1d)", encoding="utf-8")
        mod = _load_cli_mod()
        mod._main([
            "--from", "sentinel",
            "--to", "xdr",
            "--query-file", str(kql_file),
        ])
        out = capsys.readouterr().out
        assert "// VERDICT:" in out
        assert "Heartbeat" in out


# ── --input-dir ───────────────────────────────────────────────────────────────

class TestInputDir:
    def test_input_dir_reads_json_arm_rules(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """--input-dir reads *.json ARM rule files and writes translated siblings."""
        import json
        rule = {
            "name": "test-rule",
            "properties": {
                "query": "SigninLogs | where ResultType == 0",
                "severity": "Medium",
            },
        }
        rule_file = tmp_path / "test-rule.json"
        rule_file.write_text(json.dumps(rule), encoding="utf-8")

        mod = _load_cli_mod()
        mod._main([
            "--from", "sentinel",
            "--to", "xdr",
            "--input-dir", str(tmp_path),
        ])

        # A sibling file should have been written
        out_files = list(tmp_path.glob("*-xdr.json"))
        assert len(out_files) == 1
        translated = json.loads(out_files[0].read_text(encoding="utf-8"))
        assert "properties" in translated
        assert "EntraIdSignInEvents" in translated["properties"]["query"]

    def test_input_dir_no_json_files(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """--input-dir with no JSON files completes without error."""
        mod = _load_cli_mod()
        mod._main([
            "--from", "sentinel",
            "--to", "xdr",
            "--input-dir", str(tmp_path),
        ])
        # Should not crash


# ── CRIT-04: real subprocess, no PYTHONPATH, run from a non-repo-root cwd ─────

class TestSubprocessImportBootstrap:
    def test_subprocess_query_no_modulenotfounderror(self, tmp_path: Path) -> None:
        """Real subprocess spawn (matching how run.py/api spawn utilities/*.py
        scripts), cwd outside the repo, PYTHONPATH stripped -- the exact
        conditions that raised ModuleNotFoundError for `shared` before the
        sys.path bootstrap was added. --query exercises the deferred
        `from shared.kql_translate.translate import translate` import."""
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        result = subprocess.run(
            [
                sys.executable, str(_CLI_PATH),
                "--from", "sentinel", "--to", "xdr",
                "--query", "Heartbeat | where TimeGenerated > ago(1d)",
            ],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        assert "ModuleNotFoundError" not in result.stderr, result.stderr
        assert result.returncode == 0, result.stderr
        assert "// VERDICT:" in result.stdout


# ── Error cases ───────────────────────────────────────────────────────────────

class TestErrorCases:
    def test_missing_from_exits_nonzero(self) -> None:
        mod = _load_cli_mod()
        with pytest.raises(SystemExit) as exc_info:
            mod._main([
                "--to", "xdr",
                "--query", "T | where A == 1",
            ])
        assert exc_info.value.code != 0

    def test_missing_query_input_exits_nonzero(self) -> None:
        mod = _load_cli_mod()
        with pytest.raises(SystemExit) as exc_info:
            mod._main([
                "--from", "sentinel",
                "--to", "xdr",
            ])
        assert exc_info.value.code != 0
