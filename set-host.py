#!/usr/bin/env python3
"""
set-host.py — Decrypt .env.7z and store all environment variables to the OS keyring.

Usage (initial setup):
    python set-host.py [path/to/.env.7z]

Usage (activate in current shell session):
    PowerShell:   . .\\_activate.ps1
    bash/zsh:     source ./_activate.sh

The activation scripts are generated automatically on first run and are gitignored.
Re-run set-host.py any time you update .env.7z to refresh the stored credentials.

Direct output (used internally by the activation scripts):
    python set-host.py --activate [--shell {ps|bash}]

Dependencies: py7zr, keyring  (both in requirements.txt)
"""

import argparse
import getpass
import os
import sys
from pathlib import Path
from typing import Dict, Tuple


from shared.config import assert_keyring_safe
from shared.secrets import parse_env_text as _parse_env, decrypt_7z_bytes

SERVICE = "secops-forge"
_KEYS_SENTINEL = "__keys__"


def _decrypt_env_file(path: Path, password: str) -> str:
    """Decrypt a .7z archive entirely in memory; return the text of the first entry."""
    return decrypt_7z_bytes(path.read_bytes(), password, label=path.name)


def _store_vars(vars_: Dict[str, str]) -> Tuple[int, int]:
    """Write vars to OS keyring; record key list; return (stored, skipped) counts.

    VAULT_PASSWORD is always excluded: it is the ephemeral archive decryption
    password and must never be persisted to the keyring or the sentinel list.
    """
    try:
        import keyring
    except ImportError:
        sys.exit("keyring is required:  pip install keyring")

    stored = skipped = 0
    for key, value in vars_.items():
        if not value:
            skipped += 1
            continue
        # SEC-03 structural backstop: assert_keyring_safe() is the single source of
        # truth (shared.config.KEYRING_DENY_LIST) — refuses VAULT_PASSWORD (and any
        # future denied key) even if this function's own filter is ever removed.
        try:
            assert_keyring_safe(key)
        except ValueError:
            skipped += 1
            continue
        keyring.set_password(SERVICE, key, value)
        stored += 1

    keyring.set_password(
        SERVICE, _KEYS_SENTINEL,
        ",".join(k for k in vars_.keys() if k != "VAULT_PASSWORD"),
    )
    return stored, skipped


def _get_stored_keys():
    try:
        import keyring
    except ImportError:
        sys.exit("keyring is required:  pip install keyring")
    raw = keyring.get_password(SERVICE, _KEYS_SENTINEL) or ""
    return [k for k in raw.split(",") if k]


def _activate_output(shell: str) -> str:
    """Return shell export statements for every var stored in the keyring."""
    try:
        import keyring
    except ImportError:
        sys.exit("keyring is required:  pip install keyring")

    keys = _get_stored_keys()
    # AUTO_RW write creds are read on-demand by the scheduled writer (shared.secrets
    # .load_auto_rw), NEVER exported ambiently into an operator shell. This mirrors the
    # warm-load exclusion in shared/config.py so `. _activate.ps1` is not a second leak
    # path (ADR 2026-06-10-auto-rw-automated-write-tier). Fail safe to a local substring
    # check if shared isn't importable in this bootstrap context.
    try:
        from shared.secrets import is_auto_rw
    except Exception:
        def is_auto_rw(name: str) -> bool:
            return "_AUTO_RW_" in name.upper()
    keys = [k for k in keys if not is_auto_rw(k)]
    if not keys:
        msg = "# No variables found in keyring. Run: python set-host.py .env.7z\n"
        return msg

    lines = []
    for key in keys:
        value = keyring.get_password(SERVICE, key) or ""
        if shell == "ps":
            escaped = value.replace('"', '`"')
            lines.append(f'$env:{key} = "{escaped}"')
        else:
            escaped = value.replace("'", "'\\''")
            lines.append(f"export {key}='{escaped}'")
    return "\n".join(lines) + "\n"


def _write_activation_scripts(dest: Path) -> None:
    """Write _activate.ps1 and _activate.sh alongside this script."""
    (dest / "_activate.ps1").write_text(
        "# . .\\_activate.ps1  — export stored env vars into this PowerShell session\n"
        "# Re-run set-host.py to refresh after updating .env.7z\n"
        'Invoke-Expression (& python "$PSScriptRoot\\set-host.py" --activate --shell ps)\n',
        encoding="utf-8",
    )
    (dest / "_activate.sh").write_text(
        "#!/usr/bin/env bash\n"
        "# source ./_activate.sh  — export stored env vars into this bash/zsh session\n"
        "# Re-run set-host.py to refresh after updating .env.7z\n"
        'eval "$(python3 "$(dirname "$0")/set-host.py" --activate --shell bash)"\n',
        encoding="utf-8",
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Decrypt .env.7z and store all credentials in the OS keyring.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "env_file",
        nargs="?",
        default=".env.7z",
        metavar="ENV_FILE",
        help="Encrypted env file to import (default: .env.7z)",
    )
    parser.add_argument(
        "--activate",
        action="store_true",
        help="Print shell export statements for all stored vars (used by activation scripts).",
    )
    parser.add_argument(
        "--shell",
        choices=["ps", "bash"],
        default="bash",
        help="Output format for --activate (default: bash)",
    )
    args = parser.parse_args()

    if args.activate:
        sys.stdout.write(_activate_output(args.shell))
        return

    env_path = Path(args.env_file)
    if not env_path.exists():
        sys.exit(f"File not found: {env_path}")

    password = getpass.getpass(f"Password for {env_path.name}: ")
    if not password:
        sys.exit("Password cannot be empty.")

    try:
        text = _decrypt_env_file(env_path, password)
    except Exception as exc:
        sys.exit(f"Decryption failed: {exc}")

    vars_ = _parse_env(text)
    if not vars_:
        sys.exit("No KEY=VALUE pairs found after decryption.")

    stored, skipped = _store_vars(vars_)

    script_dir = Path(__file__).resolve().parent
    _write_activation_scripts(script_dir)

    sep = os.sep
    print(f"\nStored {stored} variable(s) to OS keyring  (service: {SERVICE})")
    if skipped:
        print(f"Skipped {skipped} empty variable(s)")
    print(f"\nActivation scripts written:")
    print(f"  PowerShell : . .{sep}_activate.ps1")
    print(f"  bash/zsh   : source .{sep}_activate.sh")
    print(f"\nVariables stored ({stored}):")
    for key in vars_:
        status = "***" if vars_[key] else "(empty — skipped)"
        print(f"  {key} = {status}")


if __name__ == "__main__":
    main()
