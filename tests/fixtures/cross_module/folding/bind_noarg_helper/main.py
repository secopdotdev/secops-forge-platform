import importlib.util
from pathlib import Path


def _load_intel_module():
    script = Path(__file__).resolve().parent / "intel.py"
    spec = importlib.util.spec_from_file_location("intel", script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_M11 = _load_intel_module()
_M11.present()
_M11.missing_noarg()
