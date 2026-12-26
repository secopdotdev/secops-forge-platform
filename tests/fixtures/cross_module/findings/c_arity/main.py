import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("t", Path(__file__).resolve().parent / "target.py")
M = importlib.util.module_from_spec(_spec)

M.f(1, 2)
M.f(1, b=2)
M.g(1, c=3)
M.g(1, 2, c=3, d=5)
M.h(1, 2)
M.f(1, 2, 3)
M.f(1)
M.f(1, 2, z=9)
M.f(1, a=2)
M.g(1)
M.h(a=1, b=2)
