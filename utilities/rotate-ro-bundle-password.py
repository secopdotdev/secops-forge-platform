"""rotate-ro-bundle-password.py — STAGE / PAUSE / SUBMIT rotation CLI for the
password-mechanism RO bundle (SEC-04 / R1(b), sibling to arm-ro-bundle.py and
arm-ro-bundle-group.py; scoped to the "password" mechanism ONLY).

Rotates the shared operator passphrase protecting ``secrets-ro.7z`` WITHOUT
requiring a fresh plaintext ``ro.env`` on disk: it decrypts the currently
armed bundle with the OLD passphrase, overlays any ``_AUTO_RW_`` keys currently
at rest in the DPAPI keyring (their authoritative store — see
``shared.secrets._inject_ro_env``; a key rotated directly in the keyring since
the bundle was last armed must win, mirroring R1(b)'s "export from the keyring"
requirement), then re-encrypts the reconstructed var set under a freshly
prompted NEW passphrase. Follows the same STAGE -> PAUSE -> SUBMIT doctrine as
the sibling arm-ro-bundle*.py tools.

Usage
-----
  python utilities/rotate-ro-bundle-password.py [--dry-run] [--root PATH]

Env vars
--------
  None required. Both passphrases are prompted interactively via getpass —
  never read from an env var, CLI argument, or file (avoids process-list/
  shell-history/log exposure).

API permissions
----------------
  None — this is a purely local, offline crypto operation (7z decrypt/
  encrypt + a DPAPI keyring read for AUTO_RW overlay). No network calls.

Scope (read before using)
--------------------------
  Only the "password" mechanism is supported. The keyvault and group
  mechanisms derive their 7z archive password from a content_key fetched at
  unlock time (Key Vault secret / SharePoint drive item) — there is no
  operator-typed password to rotate for those; re-run arm-ro-bundle.py or
  arm-ro-bundle-group.py instead (new content_key -> new derived password,
  which is their own built-in rotation path). This tool fails closed with a
  clear error if the current artifact is not mechanism:"password".

Security
--------
  Old and new passphrases are held in local variables only, zeroized
  (reassigned + ``del``) as soon as they are no longer needed, and NEVER
  written to disk, logged, or echoed — including in ``--dry-run`` mode.
  Re-encryption is atomic (tmp + ``os.replace``) and verify-before-replace
  (the freshly written archive is decrypted with the NEW passphrase and
  diffed against the reconstructed content before it replaces the live
  bundle — mirrors ``run.py:_encrypt_env_7z``). The prior bundle is backed
  up (renamed, not deleted) before the atomic replace.
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import io
import os
import signal
import sys
import time
from pathlib import Path
from typing import Callable, Dict

# ---------------------------------------------------------------------------
# Locate repo root (this script lives in utilities/)
# ---------------------------------------------------------------------------
_REPO_ROOT = Path(__file__).resolve().parent.parent

from shared.secrets import (  # noqa: E402
    RO_BUNDLE,
    RO_KEY_ARTIFACT,
    decrypt_7z_bytes,
    is_auto_rw,
    parse_env_text,
    _artifact_mechanism,
    _artifact_version,
    _load_ro_artifact,
)


# ---------------------------------------------------------------------------
# Core logic (importable + hermetically testable — no I/O prompts inside these)
# ---------------------------------------------------------------------------

def assert_password_mechanism(root: Path) -> None:
    """Fail closed unless the current RO artifact is a v2 "password"-mechanism one.

    Raises RuntimeError with a pointer to the correct rotation tool for every
    other case (missing artifact, keyvault/group mechanism, v3 multi-recipient).
    """
    try:
        data = _load_ro_artifact(root)
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"{RO_KEY_ARTIFACT} not found in {root} — nothing to rotate."
        ) from exc

    if _artifact_version(data) == 3:
        raise RuntimeError(
            f"{RO_KEY_ARTIFACT} is a version:3 multi-recipient artifact — this tool "
            "only rotates a v2 password-mechanism artifact. Use "
            "arm-ro-bundle-group.py --add-password-recipient to rotate a v3 password "
            "recipient instead."
        )

    mechanism = _artifact_mechanism(data)
    if mechanism != "password":
        raise RuntimeError(
            f"{RO_KEY_ARTIFACT} is armed with mechanism {mechanism!r}, not 'password'. "
            "This tool only rotates the password mechanism -- the keyvault/group "
            "mechanisms derive their 7z password from a content_key, not an operator "
            "passphrase; re-run arm-ro-bundle.py (Key Vault) or "
            "arm-ro-bundle-group.py (Entra group) to rotate those (new content_key "
            "is their own built-in rotation)."
        )


def load_current_ro_vars(root: Path, old_password: str) -> Dict[str, str]:
    """Decrypt the current secrets-ro.7z with *old_password* and return its vars.

    Raises FileNotFoundError if no bundle is present, ValueError/RuntimeError
    (via decrypt_7z_bytes) on a wrong passphrase.
    """
    bundle = root / RO_BUNDLE
    if not bundle.exists():
        raise FileNotFoundError(f"{RO_BUNDLE} not found in {root} — nothing to rotate.")
    try:
        text = decrypt_7z_bytes(bundle.read_bytes(), old_password, label=RO_BUNDLE)
    except Exception as exc:
        raise RuntimeError(
            "Old RO passphrase incorrect (bundle decryption failed)."
        ) from exc
    return parse_env_text(text)


def overlay_auto_rw_from_keyring(all_vars: Dict[str, str]) -> Dict[str, str]:
    """Overlay _AUTO_RW_ keys currently in the DPAPI keyring onto *all_vars*.

    The keyring is the authoritative store for AUTO_RW keys (see
    shared.secrets._inject_ro_env) — a key rotated directly in the keyring
    since the bundle was last armed must win over the bundle's stale copy.
    Best-effort: returns *all_vars* unchanged if keyring is unavailable or
    empty (this overlay is an enhancement, not a hard requirement — the
    bundle's own AUTO_RW values are still a valid starting point).
    """
    merged = dict(all_vars)
    try:
        import keyring as _kr
    except ImportError:
        return merged

    from shared.config import KEYRING_SERVICE, KEYRING_KEYS_SENTINEL
    try:
        keys_str = _kr.get_password(KEYRING_SERVICE, KEYRING_KEYS_SENTINEL) or ""
    except Exception:
        return merged
    for key in (k for k in keys_str.split(",") if k and k != KEYRING_KEYS_SENTINEL):
        if not is_auto_rw(key):
            continue
        try:
            val = _kr.get_password(KEYRING_SERVICE, key)
        except Exception:
            continue
        if val:
            merged[key] = val
    return merged


def encrypt_bundle_bytes(content: str, password: str) -> bytes:
    """Encrypt *content* as a single-file, header-encrypted 7z archive; return bytes."""
    import py7zr

    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)
        arc.writestr(content, ".env")
    return buf.getvalue()


def rotate_bundle_atomic(root: Path, content: str, new_password: str) -> str:
    """Encrypt *content* under *new_password*, verify round-trip, back up the
    existing bundle, and atomically replace it. Returns the SHA-256 hex of the
    freshly written archive.

    Never leaves a partially written bundle: the temp file is only renamed
    over the live path after both the encrypt AND the verify-decrypt succeed.
    """
    import hashlib

    archive_bytes = encrypt_bundle_bytes(content, new_password)

    # Verify-before-replace: the new archive MUST round-trip to the same content
    # under the NEW password (mirrors run.py:_encrypt_env_7z's invariant).
    if decrypt_7z_bytes(archive_bytes, new_password, label=RO_BUNDLE) != content:
        raise RuntimeError(
            f"{RO_BUNDLE}: re-encryption verification failed (round-trip mismatch); "
            "original bundle left untouched."
        )

    bundle_path = root / RO_BUNDLE
    if bundle_path.exists():
        backup = bundle_path.with_suffix(f".7z.bak.{int(time.time())}")
        bundle_path.rename(backup)
        print(f"[rotate] Prior bundle backed up to: {backup.name}")

    tmp = bundle_path.with_name(bundle_path.name + ".tmp")
    try:
        tmp.write_bytes(archive_bytes)
        os.replace(tmp, bundle_path)  # atomic
    except Exception:
        tmp.unlink(missing_ok=True)
        raise

    return hashlib.sha256(archive_bytes).hexdigest()


# ---------------------------------------------------------------------------
# STAGE / PAUSE / SUBMIT
# ---------------------------------------------------------------------------

def _confirm_with_timeout(prompt: str, timeout_seconds: int = 30) -> bool:
    """Prompt for y/N with a timeout. Defaults to N on timeout/EOF/non-'y'."""
    answer: list[str] = []
    if sys.platform != "win32":
        def _handler(signum, frame):  # noqa: ANN001, ANN202
            raise TimeoutError()
        old = signal.signal(signal.SIGALRM, _handler)
        signal.alarm(timeout_seconds)
        try:
            answer.append(input(prompt))
        except (TimeoutError, EOFError):
            print("\n[rotate] Timeout or EOF — defaulting to N.", file=sys.stderr)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)
    else:
        import threading
        def _read() -> None:
            try:
                answer.append(input(prompt))
            except EOFError:
                pass
        t = threading.Thread(target=_read, daemon=True)
        t.start()
        t.join(timeout=timeout_seconds)
        if t.is_alive():
            print(f"\n[rotate] Timeout ({timeout_seconds}s) — defaulting to N.", file=sys.stderr)
    return bool(answer and answer[0].strip().lower() == "y")


def _prompt_passwords(
    getpass_fn: Callable[[str], str] = getpass.getpass,
) -> tuple[str, str]:
    """Prompt for the old passphrase once and the new one twice (confirm match).

    Raises ValueError on an empty old passphrase, empty new passphrase, or a
    new-passphrase confirmation mismatch.
    """
    old_password = getpass_fn("Current RO passphrase: ")
    if not old_password:
        raise ValueError("Old RO passphrase cannot be empty.")
    new_password = getpass_fn("New RO passphrase: ")
    if not new_password:
        raise ValueError("New RO passphrase cannot be empty.")
    confirm = getpass_fn("Confirm new RO passphrase: ")
    if new_password != confirm:
        raise ValueError("New RO passphrase confirmation did not match.")
    return old_password, new_password


async def run(
    root: Path,
    *,
    dry_run: bool = False,
    getpass_fn: Callable[[str], str] = getpass.getpass,
    confirm_fn: Callable[[str], bool] = _confirm_with_timeout,
) -> int:
    """Orchestrate the STAGE -> PAUSE -> SUBMIT rotation. Returns a process exit code."""
    print("\n[rotate] ── STAGE ─────────────────────────────────────────────────────")
    try:
        assert_password_mechanism(root)
    except RuntimeError as exc:
        print(f"[rotate] ERROR: {exc}", file=sys.stderr)
        return 1

    try:
        old_password, new_password = _prompt_passwords(getpass_fn)
    except ValueError as exc:
        print(f"[rotate] ERROR: {exc}", file=sys.stderr)
        return 1

    try:
        all_vars = load_current_ro_vars(root, old_password)
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"[rotate] ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        old_password = ""  # noqa: F841  (zeroize before del so the name stays bound)
        del old_password

    all_vars = overlay_auto_rw_from_keyring(all_vars)
    if not all_vars:
        print(f"[rotate] ERROR: {RO_BUNDLE} decrypted to zero KEY=VALUE pairs.", file=sys.stderr)
        return 1

    keys = sorted(all_vars.keys())
    print(f"  Bundle:  {root / RO_BUNDLE}")
    print(f"  Keys ({len(keys)}): {', '.join(keys)}")

    content = "\n".join(f"{k}={v}" for k, v in sorted(all_vars.items()))

    if dry_run:
        print("\n[rotate] DRY-RUN: no bundle write. Passphrases are never printed.")
        new_password = ""  # noqa: F841
        del new_password
        return 0

    print("\n[rotate] ── PAUSE ─────────────────────────────────────────────────────")
    confirmed = confirm_fn(
        f"\n  Re-encrypt {RO_BUNDLE} ({len(keys)} keys) under a new passphrase? "
        "[y/N] (30s timeout, default N): "
    )
    if not confirmed:
        print("[rotate] Aborted.", file=sys.stderr)
        new_password = ""  # noqa: F841
        del new_password
        return 1

    print("\n[rotate] ── SUBMIT ────────────────────────────────────────────────────")
    try:
        bundle_hash = rotate_bundle_atomic(root, content, new_password)
    except Exception as exc:
        print(f"[rotate] ERROR: Rotation failed: {exc}", file=sys.stderr)
        return 1
    finally:
        new_password = ""  # noqa: F841
        del new_password

    print(f"[rotate] Bundle rotated: {RO_BUNDLE}  (SHA-256 {bundle_hash})")
    print(
        "\n[rotate] ── DISTRIBUTION ─────────────────────────────────────────────────"
    )
    print(
        f"  Redistribute {RO_BUNDLE} to operators with the NEW passphrase "
        f"(out-of-band — never over the same channel as the bundle itself). "
        f"{RO_KEY_ARTIFACT} is unchanged (still mechanism: password)."
    )
    print("\n[rotate] Rotation complete.")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Rotate the password-mechanism RO bundle to a fresh passphrase.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--root", default=str(_REPO_ROOT),
        help="Repo root containing secrets-ro.7z / config.secrets-ro.local.json (default: this repo).",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Decrypt and report the key set that would be re-encrypted; write nothing.",
    )
    args = parser.parse_args()
    sys.exit(asyncio.run(run(Path(args.root), dry_run=args.dry_run)))


if __name__ == "__main__":
    main()
