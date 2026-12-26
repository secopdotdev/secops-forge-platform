import importlib.util
from pathlib import Path

_REPO = Path(__file__).resolve().parent


def _load_module(rel_path):
    spec = importlib.util.spec_from_file_location("m", _REPO / rel_path)
    return importlib.util.module_from_spec(spec)


good = _load_module("target.py")
name = "target.py"
bad = _load_module(name)
