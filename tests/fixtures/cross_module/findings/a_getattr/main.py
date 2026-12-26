import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("t", Path(__file__).resolve().parent / "target.py")
mod = importlib.util.module_from_spec(_spec)
mod.anything_at_all
