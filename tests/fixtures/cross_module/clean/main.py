import asyncio
import functools
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("t", Path(__file__).resolve().parent / "target.py")
mod = importlib.util.module_from_spec(_spec)


async def go():
    loop = asyncio.get_running_loop()
    rows = await mod.acollect(1)
    await loop.run_in_executor(None, mod.scollect, 1, 2)
    await loop.run_in_executor(None, functools.partial(mod.scollect, 1))
    await asyncio.to_thread(mod.scollect, 1, y=2)
    mod.Thing()
    mod.os.sep
    return rows
