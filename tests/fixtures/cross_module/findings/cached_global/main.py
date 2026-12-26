import asyncio
import importlib.util
from pathlib import Path

_CACHED = None


def _load():
    """No-arg loader that caches the module in a global and returns the global."""
    global _CACHED
    if _CACHED is None:
        spec = importlib.util.spec_from_file_location("t", Path(__file__).resolve().parent / "target.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _CACHED = mod
    return _CACHED


async def go():
    loop = asyncio.get_running_loop()
    m = _load()
    m.two(1, 2)
    m.missing_cached_attr
    await loop.run_in_executor(None, m.async_fn, 1)
    m.two(1, 2, 3)
