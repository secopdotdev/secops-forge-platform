import asyncio
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("t", Path(__file__).resolve().parent / "target.py")
X = importlib.util.module_from_spec(_spec)


async def go():
    await asyncio.to_thread(X.async_fn, 1)
    await asyncio.to_thread(X.sync_fn, 2)
