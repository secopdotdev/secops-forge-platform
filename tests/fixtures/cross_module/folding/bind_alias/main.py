import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("t", Path(__file__).resolve().parent / "target.py")
X = importlib.util.module_from_spec(_spec)
A = X
A.present()
A.missing_alias()
