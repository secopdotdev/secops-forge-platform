"""Run a tiny inner pytest session in a subprocess: the way to prove ordering behaviour (state left by one test is gone in the
next) inside ONE outer test, so the proof itself needs no test order and cannot disturb the outer process."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_inner(tmp_path: Path, conftest: str, tests: str, ini: str = "", drop_env: tuple = ()) -> tuple[int, str]:
    """(returncode, stdout+stderr) of ``pytest`` over ``tmp_path`` holding the given conftest.py and test_inner.py.

    ``drop_env`` names variables removed from the inner environment, so an ambient value the OUTER process holds cannot decide
    the inner result. The repo root is on PYTHONPATH, so the inner conftest can import the REAL fixtures (``from tests.conftest import ...``).
    """
    (tmp_path / "conftest.py").write_text(conftest, encoding="utf-8")
    (tmp_path / "test_inner.py").write_text(tests, encoding="utf-8")
    (tmp_path / "pytest.ini").write_text("[pytest]\nmarkers =\n    real_network(reason): opt out\n" + ini, encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTEST_", "SHUF_")) and k not in drop_env}
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT), env.get("PYTHONPATH", "")]).rstrip(os.pathsep)
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--rootdir", str(tmp_path),
                        "--color=no", str(tmp_path)], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=180)
    return r.returncode, r.stdout + r.stderr
