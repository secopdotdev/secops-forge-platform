"""scripts/env_drift_report.py: prints key names and states, never a value."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location("env_drift_report", ROOT / "scripts" / "env_drift_report.py")
assert _SPEC is not None and _SPEC.loader is not None
edr = importlib.util.module_from_spec(_SPEC)
sys.modules["env_drift_report"] = edr
_SPEC.loader.exec_module(edr)

CANARY_L = "canary-left-VALUE-8f3a"
CANARY_R = "canary-right-VALUE-2c9d"


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def _pair(tmp_path):
    left = _write(tmp_path / "left.env", (
        f"SAME_KEY=shared\nDIFF_KEY={CANARY_L}\nBLANK_RIGHT_KEY={CANARY_L}\nBLANK_LEFT_KEY=\n"
        "ONLY_LEFT_KEY=1\nBOTH_BLANK=\n"))
    right = _write(tmp_path / "right.env", (
        f"SAME_KEY=shared\nDIFF_KEY={CANARY_R}\nBLANK_RIGHT_KEY=\nBLANK_LEFT_KEY={CANARY_R}\n"
        "ONLY_RIGHT_KEY=1\nBOTH_BLANK=\n"))
    return left, right


def test_states_for_every_drift_class(tmp_path):
    left, right = _pair(tmp_path)
    assert dict(edr.compare(left, right)) == {
        "BLANK_LEFT_KEY": "blank-left", "BLANK_RIGHT_KEY": "blank-right", "BOTH_BLANK": "same",
        "DIFF_KEY": "differs", "ONLY_LEFT_KEY": "only-left", "ONLY_RIGHT_KEY": "only-right", "SAME_KEY": "same",
    }


def test_output_never_contains_a_value(tmp_path, capsys):
    left, right = _pair(tmp_path)
    rc = edr.main([str(left), str(right), "--all"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "DIFF_KEY\tdiffers" in captured.out
    assert "canary" not in captured.out + captured.err
    assert "shared" not in captured.out + captured.err


def test_same_keys_are_hidden_unless_all(tmp_path, capsys):
    left, right = _pair(tmp_path)
    edr.main([str(left), str(right)])
    assert "SAME_KEY" not in capsys.readouterr().out


def test_keys_filter_restricts_the_report(tmp_path, capsys):
    left, right = _pair(tmp_path)
    rc = edr.main([str(left), str(right), "--keys", "DIFF_KEY"])
    assert capsys.readouterr().out == "DIFF_KEY\tdiffers\n"
    assert rc == 1


def test_identical_files_exit_zero_and_print_nothing(tmp_path, capsys):
    left = _write(tmp_path / "a.env", "A=1\nB=\n")
    right = _write(tmp_path / "b.env", "A=1\nB=\n")
    assert edr.main([str(left), str(right)]) == 0
    assert capsys.readouterr().out == ""


def test_bom_and_export_forms_compare_by_key_name(tmp_path):
    left = _write(tmp_path / "a.env", "﻿export A=1\n")
    right = _write(tmp_path / "b.env", "A=1\n")
    assert dict(edr.compare(left, right)) == {"A": "same"}


def test_unreadable_input_exits_two_with_one_line_error(tmp_path, capsys):
    left = _write(tmp_path / "a.env", "A=1\n")
    rc = edr.main([str(left), str(tmp_path / "missing.env")])
    err = capsys.readouterr().err
    assert rc == 2
    assert err.count("\n") == 1 and "Fix:" in err and "FileNotFoundError" in err


def test_undecodable_input_exits_two_without_echoing_bytes(tmp_path, capsys):
    bad = tmp_path / "bad.env"
    bad.write_bytes(b"A=\xff\xfe\x80\n")
    rc = edr.main([str(bad), str(bad)])
    err = capsys.readouterr().err
    assert rc == 2 and "0xff" not in err and "UnicodeDecodeError" in err


CANARY_M = "CANARYsk-9f8e7d6c5b4a"


def _malformed_pair(tmp_path):
    left = _write(tmp_path / "ml.env", (
        f"BEARER {CANARY_M}==\ntoken: {CANARY_M}=\nT\tAB=1\nE\x1b[31mSC=1\nGOOD_KEY=1\n"))
    right = _write(tmp_path / "mr.env", "GOOD_KEY=2\n")
    return left, right


def test_malformed_keys_are_counted_never_printed_in_any_mode(tmp_path, capsys):
    left, right = _malformed_pair(tmp_path)
    for extra in ([], ["--all"], ["--keys", "GOOD_KEY"]):
        rc = edr.main([str(left), str(right), *extra])
        captured = capsys.readouterr()
        everything = captured.out + captured.err
        assert rc == 1
        assert "CANARY" not in everything and "BEARER" not in everything and "token" not in everything
        assert "\x1b" not in everything
        assert captured.out.count("\t") == captured.out.count("\n")  # one TSV tab per row, none from keys
        assert "GOOD_KEY\tdiffers\n" in captured.out
        assert captured.err == "<4 malformed key(s) not shown>\n"


def test_malformed_keys_are_not_returned_by_compare(tmp_path):
    left, right = _malformed_pair(tmp_path)
    assert dict(edr.compare(left, right)) == {"GOOD_KEY": "differs"}


def test_internal_failure_exits_two_not_one_without_traceback(tmp_path, capsys, monkeypatch):
    left, right = _pair(tmp_path)

    def boom(path):
        raise RuntimeError(f"internal {CANARY_L}")

    monkeypatch.setattr(edr, "_load", boom)
    rc = edr.main([str(left), str(right)])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert captured.err == "what failed: RuntimeError. Fix: re-run with valid readable files\n"
    assert "Traceback" not in captured.err and "canary" not in captured.err.lower()
