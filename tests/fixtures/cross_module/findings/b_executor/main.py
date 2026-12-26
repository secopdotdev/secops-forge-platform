import asyncio
import functools
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("t", Path(__file__).resolve().parent / "target.py")
X = importlib.util.module_from_spec(_spec)


async def local_async(x):
    return x


async def go():
    loop = asyncio.get_running_loop()
    await loop.run_in_executor(None, X.async_fn, 1)
    await loop.run_in_executor(None, functools.partial(X.async_fn, 2))
    await loop.run_in_executor(None, lambda: X.async_fn(3))
    await loop.run_in_executor(None, local_async, 4)
    await loop.run_in_executor(None, X.sync_fn, 5)
    await loop.run_in_executor(None, functools.partial(X.sync_fn, 6))
