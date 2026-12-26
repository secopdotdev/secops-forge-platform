import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("me", Path(__file__).resolve())
me = importlib.util.module_from_spec(spec)
me.missing_self()


def present():
    return 1
