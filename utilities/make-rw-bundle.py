"""make-rw-bundle.py -- portable RW-bundle producer (D-08, closes gap-041).

On a portable host there is no source tree, so ``run.ps1 --encrypt`` (a
source-tree-only bootstrap script) does not exist and there was previously no
way to produce ``secrets-rw.7z``. This is a minimal, bundled-Python
``run.py --encrypt`` equivalent trimmed to the RW case -- no ``run.ps1``
dependency, no Key Vault, no key-artifact pairing (that is RO-only).

Usage
-----
  python utilities/make-rw-bundle.py [--source rw.env] [--force]

Flow
----
  1. cp rw-template.env rw.env   (do NOT name it .env)
  2. Fill in the RW values documented in rw-template.env.
  3. python utilities/make-rw-bundle.py --source rw.env
  4. Delete the plaintext rw.env (the helper reminds you; it does not
     auto-delete the source).

Reads a FILLED ``--source`` file (default ``rw.env``, NEVER the blank
``rw-template.env`` itself), rejects a missing source or any required RW key
left blank, prompts for a single operator passphrase via ``getpass``, and
writes an encrypted, password-protected ``secrets-rw.7z`` into the resolved
per-user secrets directory (``%USERPROFILE%\\.secops-forge\\`` by default, or
``SECOPS_FORGE_SECRETS_DIR``/``SECOPS_FORGE_HOME`` if set -- see
``shared.secrets._resolve_secrets_write_dir()``).

Follows STAGE -> PAUSE -> SUBMIT (mirrors ``utilities/arm-ro-bundle.py``):
  STAGE   encrypts the filled source to a temp file and computes its SHA-256.
  PAUSE   shows a confirmation summary (bundle path, key count, SHA-256 --
          NEVER the passphrase or key VALUES) with a timeout, default No.
  SUBMIT  atomically replaces any existing ``secrets-rw.7z`` at the resolved
          write target (temp file + ``os.replace``).

Security
--------
  The operator passphrase is obtained via ``getpass`` and held in memory only
  -- it is NEVER written to disk, keyring, or any log/transcript. This helper
  REFUSES to run in a non-interactive context (no TTY / Jupyter frontend),
  mirroring ``shared.secrets.unlock_rw()``'s refusal, so it can never mint a
  destructive RW bundle unattended (e.g. inside a background/concurrent
  phase). No Azure/Key Vault call is made and no new third-party package is
  installed (py7zr is already a dependency, reused from
  ``utilities/_arm_ro_common.py``).
"""
from __future__ import annotations

import argparse
import io
import os
import sys
import tempfile
from pathlib import Path

# ---------------------------------------------------------------------------
# Locate repo root (make-rw-bundle.py lives in utilities/)
# ---------------------------------------------------------------------------
_REPO_ROOT = Path(__file__).resolve().parent.parent

from shared.secrets import (  # noqa: E402
    RW_BUNDLE,
    _resolve_secrets_write_dir,
    parse_env_keys,
    parse_env_text,
)
from utilities._arm_ro_common import confirm_with_timeout, sha256_hex  # noqa: E402

_TEMPLATE_NAME = "rw-template.env"
_DEFAULT_SOURCE_NAME = "rw.env"


def _interactive() -> bool:
    """True iff a raw ``getpass``/``input`` prompt can plausibly be answered by a human.

    Mirrors ``shared.secrets._interactive()``'s TTY/Jupyter refusal exactly (the
    same trust boundary: a destructive RW bundle must never be produced
    unattended, e.g. from inside a background/concurrent phase).
    """
    try:
        if sys.stdin is not None and sys.stdin.isatty():
            return True
    except Exception:
        pass
    return "IPython" in sys.modules and "ipykernel" not in sys.modules


_OPTIONAL_MARKER = "# OPTIONAL-FEATURE-KEYS:"


def _template_optional_keys(text: str) -> set[str]:
    """Key names declared in ``# OPTIONAL-FEATURE-KEYS: A, B`` lines (feature-gated; may stay blank).

    Raises ValueError when a marker names a key the template does not define, so a typo can never
    silently make a different key optional.
    """
    declared = parse_env_keys(text)
    out: set[str] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(_OPTIONAL_MARKER):
            out |= {k.strip() for k in stripped[len(_OPTIONAL_MARKER):].split(",") if k.strip()}
    unknown = sorted(out - declared)
    if unknown:
        raise ValueError(f"OPTIONAL-FEATURE-KEYS names {', '.join(unknown)}, which the template does not define")
    return out


def _template_required_keys(template_path: Path) -> set[str]:
    """Every ``KEY=`` line in ``rw-template.env`` except the declared optional feature keys.

    Collects key NAMES including blank-valued lines, never values (shared.secrets.parse_env_keys).
    Each required key must carry a real (non-blank) value in the FILLED ``--source`` file before
    this helper encrypts it. Deliberately conservative: it never silently ships an empty RW secret.
    """
    text = template_path.read_text(encoding="utf-8")
    return parse_env_keys(text) - _template_optional_keys(text)


def _encrypt_bundle_bytes(content: str, password: str) -> bytes:
    """Single-file, header-encrypted 7z bytes for *content*.

    Mirrors ``run.py::_encrypt_env_7z``'s archive shape (encrypted header,
    single ``.env`` entry) -- the caller round-trip-verifies the result via
    ``shared.secrets.decrypt_7z_bytes`` before it is ever written to disk.
    """
    try:
        import py7zr
    except ImportError:
        print("[make-rw-bundle] ERROR: py7zr is not installed. Run: python -m pip install py7zr",
              file=sys.stderr)
        sys.exit(1)
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)          # encrypt header (hides filenames, sizes, all metadata)
        arc.writestr(content, ".env")            # canonical single entry
    return buf.getvalue()


def _run(args: argparse.Namespace) -> int:
    source = Path(args.source)
    template = _REPO_ROOT / _TEMPLATE_NAME

    # ---- validate inputs (fail fast, before any prompt) --------------------
    if not template.exists():
        print(
            f"[make-rw-bundle] ERROR: {template} not found -- cannot determine the "
            f"required RW key set.",
            file=sys.stderr,
        )
        return 1

    if not source.exists():
        print(
            f"[make-rw-bundle] ERROR: --source file not found: {source}\n"
            f"  Copy {template.name} to {_DEFAULT_SOURCE_NAME}, fill the RW values "
            f"documented there, then re-run (--source defaults to {_DEFAULT_SOURCE_NAME}).",
            file=sys.stderr,
        )
        return 1

    if source.resolve() == template.resolve():
        print(
            f"[make-rw-bundle] ERROR: --source resolves to the blank {template.name} "
            f"itself -- it ships intentionally empty and must never be encrypted "
            f"as-is. Copy it to {_DEFAULT_SOURCE_NAME}, fill the RW values, and pass "
            f"that file instead.",
            file=sys.stderr,
        )
        return 1

    required_keys = _template_required_keys(template)
    source_text = source.read_text(encoding="utf-8")
    source_vars = parse_env_text(source_text)   # blank values are dropped by parse_env_text
    missing = sorted(required_keys - set(source_vars))
    if missing:
        print(
            f"[make-rw-bundle] ERROR: {source} is missing a value for {len(missing)} "
            f"required RW key(s): {', '.join(missing)}.\n"
            f"  Copy {template.name} to {_DEFAULT_SOURCE_NAME}, fill the RW values "
            f"first, then re-run. Never encrypting blank RW secrets into the bundle.",
            file=sys.stderr,
        )
        return 1

    if not _interactive():
        print(
            "[make-rw-bundle] ERROR: this helper requires an interactive session "
            "(no TTY / Jupyter frontend) -- it must never produce a destructive RW "
            "bundle unattended (e.g. from a background/concurrent phase). Run it "
            "interactively at an operator terminal.",
            file=sys.stderr,
        )
        return 1

    dest_dir = _resolve_secrets_write_dir()
    dest = dest_dir / RW_BUNDLE

    if dest.exists() and not args.force:
        print(
            f"[make-rw-bundle] ERROR: {dest} already exists. Re-run with -f/--force "
            f"to overwrite.",
            file=sys.stderr,
        )
        return 1

    # ---- STAGE --------------------------------------------------------------
    print("\n[make-rw-bundle] -- STAGE ---------------------------------------------")
    import getpass
    passphrase = getpass.getpass("Set the RW passphrase (shared operator passphrase): ")
    if not passphrase:
        print("[make-rw-bundle] ERROR: passphrase cannot be empty.", file=sys.stderr)
        return 1

    archive_bytes = _encrypt_bundle_bytes(source_text, passphrase)

    # Verify-before-submit: the freshly encrypted archive MUST round-trip to
    # the same content (mirrors run.py::_encrypt_env_7z's round-trip check).
    from shared.secrets import decrypt_7z_bytes
    if decrypt_7z_bytes(archive_bytes, passphrase, label=RW_BUNDLE) != source_text:
        print(
            "[make-rw-bundle] ERROR: re-encryption verification failed (round-trip "
            "mismatch); nothing was written.",
            file=sys.stderr,
        )
        return 1

    fd, tmp_name = tempfile.mkstemp(suffix=".7z", dir=str(dest_dir))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        tmp_path.write_bytes(archive_bytes)
        bundle_hash = sha256_hex(tmp_path)
    except Exception as exc:
        tmp_path.unlink(missing_ok=True)
        print(f"[make-rw-bundle] ERROR: staging the encrypted bundle failed: {exc}", file=sys.stderr)
        return 1

    print(f"  Source:       {source}")
    print(f"  Destination:  {dest}")
    print(f"  Key count:    {len(source_vars)}")
    print(f"  Bundle hash:  SHA-256 {bundle_hash}")

    # ---- PAUSE ----------------------------------------------------------------
    print("\n[make-rw-bundle] -- PAUSE ---------------------------------------------")
    confirmed = confirm_with_timeout(
        f"\n  Write {dest}\n  ({len(source_vars)} key(s), SHA-256 {bundle_hash})? "
        f"[y/N] (30s timeout, default N): ",
        timeout_seconds=30,
    )
    if not confirmed:
        tmp_path.unlink(missing_ok=True)
        print("[make-rw-bundle] Aborted.", file=sys.stderr)
        return 1

    # ---- SUBMIT -----------------------------------------------------------------
    print("\n[make-rw-bundle] -- SUBMIT --------------------------------------------")
    try:
        os.replace(tmp_path, dest)   # atomic
    except Exception as exc:
        tmp_path.unlink(missing_ok=True)
        print(f"[make-rw-bundle] ERROR: writing {dest} failed: {exc}", file=sys.stderr)
        return 1

    print(f"[make-rw-bundle] Wrote {dest} ({len(source_vars)} key(s), password-protected).")
    print(
        f"[make-rw-bundle] SECURITY: delete the plaintext {source} now -- its "
        f"secrets are NOT protected on disk. The encrypted bundle is the only copy "
        f"that should persist."
    )
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Produce an encrypted secrets-rw.7z from a filled rw.env source (D-08).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--source", default=_DEFAULT_SOURCE_NAME,
        help=f"Path to the FILLED RW source file (default: {_DEFAULT_SOURCE_NAME}). "
             f"NEVER {_TEMPLATE_NAME} itself -- that ships intentionally blank.",
    )
    parser.add_argument(
        "-f", "--force", action="store_true",
        help="Overwrite an existing secrets-rw.7z at the resolved write target.",
    )
    args = parser.parse_args()
    sys.exit(_run(args))


if __name__ == "__main__":
    main()
