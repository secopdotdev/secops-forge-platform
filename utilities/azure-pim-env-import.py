#!/usr/bin/env python3
"""azure-pim-env-import.py — Import .env.7z into Windows user environment.

Standalone helper. For each KEY=VALUE pair in the encrypted archive,
runs setx to store the variable permanently in HKCU\\Environment — but only when
the variable is not already present in the current process environment.

Usage:
    .venv\\Scripts\\python.exe azure-pim-env-import.py <path/to/.env.7z>
"""
from __future__ import annotations

import argparse
import getpass
import os
import subprocess
import sys
from pathlib import Path
from typing import Dict


from shared.secrets import parse_env_text as _parse_env_text, decrypt_7z_bytes


def _decrypt_env_7z(path: str) -> str:
    password = getpass.getpass(f"Password for {os.path.basename(path)}: ")
    if not password:
        print("[ERROR] Password cannot be empty.")
        sys.exit(1)
    try:
        return decrypt_7z_bytes(Path(path).read_bytes(), password, label=os.path.basename(path))
    except ImportError as exc:
        print(f"[ERROR] {exc}")
        sys.exit(1)
    except (ValueError, Exception) as exc:
        print(f"[ERROR] Decryption failed: {exc}")
        sys.exit(1)


def _setx(key: str, value: str) -> bool:
    try:
        result = subprocess.run(
            ["setx", key, value],
            capture_output=True,
            text=True,
        )
        return result.returncode == 0
    except Exception as exc:
        print(f"       setx error: {exc}")
        return False


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Import KEY=VALUE pairs from an encrypted .env.7z archive into the Windows "
            "user environment (HKCU\\Environment) via setx — only when the variable is "
            "not already set in the current process."
        ),
    )
    p.add_argument("archive", metavar="PATH", help="Path to the .env.7z archive to import")
    return p.parse_args()


def main() -> int:
    args = _parse_args()
    path = args.archive
    if not path.endswith(".7z"):
        print(f"[ERROR] Expected a .env.7z archive, got: {os.path.basename(path)}")
        return 1
    if not os.path.isfile(path):
        print(f"[ERROR] File not found: {path}")
        return 1

    text = _decrypt_env_7z(path)
    vars_ = _parse_env_text(text)

    if not vars_:
        print("[INFO] No non-empty KEY=VALUE pairs found — nothing to import.")
        return 0

    print(f"[INFO] Parsed {len(vars_)} non-empty variable(s) from {os.path.basename(path)}.")
    print()

    imported = skipped = failed = 0
    for key, value in vars_.items():
        if key in os.environ:
            print(f"[SKIP] Already set:  {key}")
            skipped += 1
        elif _setx(key, value):
            print(f"[ OK ] Set:          {key}")
            imported += 1
        else:
            print(f"[FAIL] setx failed:  {key}")
            failed += 1

    print()
    print(f"[INFO] {imported} set, {skipped} already defined, {failed} failed.")
    if imported > 0:
        print("[INFO] Open a new shell session for the new variables to take effect.")
    return 1 if failed > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
