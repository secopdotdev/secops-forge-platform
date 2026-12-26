import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("t", Path(__file__).resolve().parent / "target.py")
mod = importlib.util.module_from_spec(_spec)
mod.os, mod.js, mod.OD, mod.tomllib, mod.cond_name, mod.fh_name
mod.CONST, mod.ANN, mod.Klass, mod.func, mod.async_func, mod.__name__
mod.absent_one
