import importlib.util

spec = importlib.util.spec_from_file_location("t", "pkg/target.py")
mod = importlib.util.module_from_spec(spec)
mod.present()
mod.missing_rule1()
