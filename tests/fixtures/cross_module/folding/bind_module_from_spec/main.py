import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("t", Path(__file__).resolve().parent / "target.py")
mod = importlib.util.module_from_spec(_spec)


def uses_module_level_binding():
    return mod.missing_via_function


def inline_spec_call():
    inline = importlib.util.module_from_spec(importlib.util.spec_from_file_location("t2", "other.py"))
    return inline.missing_inline
