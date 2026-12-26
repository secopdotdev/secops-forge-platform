import importlib.util


def _locate():
    return "somewhere.py"


spec = importlib.util.spec_from_file_location("x", _locate())
