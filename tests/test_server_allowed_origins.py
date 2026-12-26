"""S1-2: one named _ALLOWED_ORIGINS constant (own addresses plus SERVER_EXTRA_ORIGINS) feeds CORS in server.py."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import server

ROOT = Path(__file__).resolve().parent.parent
LINE = re.compile(r"^[^\n]+: [^\n]+(\.|…) Fix: [^\n]+$")
DUMP = "import server, json; print(json.dumps([list(server._ALLOWED_ORIGINS), server._ORIGIN_PROBLEMS]))"
A = "http://127.0.0.1:7113"
B = "http://localhost:7113"


def _run(tmp_path, code, **env):
    """Run `code` in a fresh interpreter that does not inherit the operator's SERVER_PORT, SERVER_EXTRA_ORIGINS
    or USERPROFILE (the import attaches a log file under USERPROFILE)."""
    child_env = dict(os.environ)
    child_env.pop("SERVER_PORT", None)
    child_env.pop("SERVER_EXTRA_ORIGINS", None)
    child_env["USERPROFILE"] = str(tmp_path)
    child_env.update(env)
    proc = subprocess.run(
        [sys.executable, "-c", code], cwd=ROOT, env=child_env, capture_output=True, text=True, timeout=120
    )
    return proc, (json.loads(proc.stdout.strip().splitlines()[-1]) if proc.stdout.strip() else None)


def test_constant_defaults_to_the_two_own_addresses():
    assert server._ALLOWED_ORIGINS[:2] == (
        f"http://{server._HOST}:{server._PORT}",
        f"http://localhost:{server._PORT}",
    )


def test_cors_is_fed_from_the_constant():
    cors = [m for m in server.app.user_middleware if m.cls.__name__ == "CORSMiddleware"]
    assert len(cors) == 1
    opts = getattr(cors[0], "kwargs", None) or getattr(cors[0], "options")
    assert opts["allow_origins"] == list(server._ALLOWED_ORIGINS)


def test_single_literal_definition():
    text = (ROOT / "server.py").read_text(encoding="utf-8")
    assert text.count("localhost:{_PORT}") == 0
    assert text.count("build_allowed_origins(") == 2


def test_extra_origins_setting_reaches_the_constant(tmp_path):
    proc, data = _run(
        tmp_path, DUMP, SERVER_PORT="7113", SERVER_EXTRA_ORIGINS="http://172.20.0.1:9000, *, null"
    )
    assert proc.returncode == 0, proc.stderr[-500:]
    origins, problems = data
    assert origins == [A, B, "http://172.20.0.1:9000"]
    assert "*" not in origins and "null" not in origins
    assert len(problems) == 2
    assert "entry 2" in problems[0] and "entry 3" in problems[1]


def test_unset_setting_gives_only_the_defaults(tmp_path):
    proc, data = _run(tmp_path, DUMP, SERVER_PORT="7113")
    assert proc.returncode == 0, proc.stderr[-500:]
    origins, problems = data
    assert len(origins) == 2
    assert problems == []


def test_port_override_is_used(tmp_path):
    proc, data = _run(tmp_path, DUMP, SERVER_PORT="7213")
    assert proc.returncode == 0, proc.stderr[-500:]
    origins, _problems = data
    assert origins and all(o.endswith(":7213") for o in origins)


def test_parser_exception_falls_back_to_the_two_own_addresses(tmp_path):
    code = (
        "import json, shared.request_guard as rg\n"
        "def boom(raw): raise RuntimeError('x')\n"
        "rg.parse_extra_origins = boom\n"
        "import server\n"
        "print(json.dumps([list(server._ALLOWED_ORIGINS), server._ORIGIN_PROBLEMS]))"
    )
    proc, data = _run(tmp_path, code, SERVER_PORT="7113", SERVER_EXTRA_ORIGINS="http://172.20.0.1:9000")
    assert proc.returncode == 0, proc.stderr[-500:]
    origins, problems = data
    assert origins == [A, B]
    assert len(problems) == 1
    assert "parser failed (RuntimeError)" in problems[0]
    assert LINE.match(problems[0]), problems[0]
    assert "172.20.0.1" not in problems[0]
