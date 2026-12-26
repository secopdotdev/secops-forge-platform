"""Standard CLI entry-point wrapper for SOC scripts.

Handles: logging setup, secrets loading, config loading, asyncio.run, KeyboardInterrupt.

Usage in every script:
    async def main(cfg: AppConfig) -> int:
        ...

    if __name__ == "__main__":
        raise SystemExit(run_script(main))
"""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Awaitable

from .config import load as load_config, ensure_secrets_loaded, AppConfig


def run_script(
    main: Callable[[AppConfig], Awaitable[int]],
    *,
    log_level: int = logging.INFO,
    log_format: str = "%(asctime)s  %(levelname)-7s  %(message)s",
) -> int:
    """Run an async SOC script with standard setup and teardown.

    Sets up logging, loads secrets from keyring into os.environ,
    loads AppConfig from TOML, runs main(cfg), returns exit code.

    KeyboardInterrupt exits cleanly with code 130 (SIGINT convention).
    """
    logging.basicConfig(level=log_level, format=log_format)

    async def _run() -> int:
        await ensure_secrets_loaded()
        cfg = load_config()
        return await main(cfg)

    try:
        return asyncio.run(_run())
    except KeyboardInterrupt:
        print("\nStopped.")
        return 130
