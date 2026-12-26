import importlib.util
from pathlib import Path

_REPO = Path(__file__).resolve().parent


def _load_module(rel_path, mod_name):
    script = _REPO / rel_path
    spec = importlib.util.spec_from_file_location(mod_name, script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run():
    a_mod = _load_module("pkg/a-one.py", "a_one")
    b_mod = _load_module("pkg/b-two.py", mod_name="b_two")
    a_mod.missing_in_a()
    b_mod.missing_in_b()
