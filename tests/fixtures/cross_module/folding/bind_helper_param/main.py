import importlib.util
from pathlib import Path

_REPO = Path(__file__).resolve().parent


def _load_exporter(rel_path, mod_name):
    script = _REPO / rel_path
    spec = importlib.util.spec_from_file_location(mod_name, script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


alpha = _load_exporter("alpha.py", "alpha")
beta = _load_exporter("beta.py", "beta")
alpha.present_alpha()
beta.present_beta()
beta.only_in_alpha()
