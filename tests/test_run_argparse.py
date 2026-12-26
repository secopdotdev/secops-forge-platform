"""Tests for run.py _split_argv helper (Issue #11 fix).

We extract just the _split_argv function from run.py by source parsing
to avoid running run.py's top-level setup code.
"""
import sys
from pathlib import Path
from unittest.mock import patch
import pytest

_RUN_PY = Path(__file__).parent.parent / "run.py"


def _extract_split_argv():
    """Extract _split_argv by compiling just that function's source."""
    src = _RUN_PY.read_text(encoding="utf-8")
    func_start = src.find("def _split_argv(")
    if func_start == -1:
        return None
    rest = src[func_start:]
    lines = rest.splitlines()
    body_lines = [lines[0]]
    for line in lines[1:]:
        if line and not line[0].isspace() and line.startswith("def "):
            break
        body_lines.append(line)
    func_src = "\n".join(body_lines)
    ns: dict = {"Path": Path, "sys": sys}
    exec(compile(func_src, str(_RUN_PY), "exec"), ns)  # noqa: S102
    return ns.get("_split_argv")


_split_argv = _extract_split_argv()
if _split_argv is None:
    pytest.skip("_split_argv not yet defined in run.py", allow_module_level=True)


def _call(argv_tail: list[str]):
    with patch.object(sys, "argv", ["run.py"] + argv_tail):
        return _split_argv()


def test_no_args():
    env_file, rest = _call([])
    assert env_file is None
    assert rest == []


def test_positional_first():
    env_file, rest = _call(["myenv.env", "--pim"])
    assert env_file == Path("myenv.env")
    assert rest == ["--pim"]


def test_flag_first_no_positional():
    """Justification value after a flag must NOT be captured as env_file."""
    env_file, rest = _call(["--pim", "--justification", "SOC shift"])
    assert env_file is None
    assert rest == ["--pim", "--justification", "SOC shift"]


def test_justification_value_not_env_file():
    env_file, rest = _call(["--justification", "SOC shift"])
    assert env_file is None
    assert "SOC shift" in rest


def test_single_flag():
    env_file, rest = _call(["--pim"])
    assert env_file is None
    assert rest == ["--pim"]
