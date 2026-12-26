import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("t", Path(__file__).resolve().parent / "target.py")
M = importlib.util.module_from_spec(_spec)
args = (1, 2, 3, 4)
kwargs = {"z": 1}
M.f(*args)
M.f(1, **kwargs)
