import importlib.util
from pathlib import Path

_HERE = Path(__file__).resolve().parent
a = importlib.util.spec_from_file_location("a", "/abs/target.py")
b = importlib.util.spec_from_file_location("b", _HERE / "/abs/target.py")
c = importlib.util.spec_from_file_location("c", "C:/abs/target.py")
