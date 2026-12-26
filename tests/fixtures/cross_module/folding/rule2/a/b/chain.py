import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("t", Path(__file__).resolve().parents[1] / "target.py")
mod = importlib.util.module_from_spec(spec)
mod.missing_parents()
