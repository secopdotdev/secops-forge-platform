import importlib.util
from pathlib import Path

_P = Path(__file__).resolve().parent / "one.py"
_P = Path(__file__).resolve().parent / "two.py"
spec = importlib.util.spec_from_file_location("t", _P)
