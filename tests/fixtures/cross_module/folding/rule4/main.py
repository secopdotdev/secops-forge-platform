import importlib.util
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_MOD_PATH = _HERE / "t_module.py"

_spec = importlib.util.spec_from_file_location("a", _MOD_PATH)
mod_a = importlib.util.module_from_spec(_spec)
mod_a.missing_module_scope()


def load_in_function(flag):
    if flag:
        for _ in range(1):
            chosen = _HERE / "t_function.py"
    spec = importlib.util.spec_from_file_location("b", chosen)
    mod_b = importlib.util.module_from_spec(spec)
    mod_b.missing_function_scope()
