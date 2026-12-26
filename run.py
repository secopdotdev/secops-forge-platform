#!/usr/bin/env python3
"""run.py — One-command bootstrap for this repository on a Windows workstation.

Invoked by run.ps1 after the venv is created. All logic lives here so that
run.ps1 stays minimal and this script is testable on its own.

Steps
-----
1. pip install / upgrade all packages from requirements.txt
2. Find .env.7z in the repo root (or use an explicit path argument)
3. Decrypt vault and reconcile ALL values into the OS keyring (DPAPI-protected);
   purge any stale vault keys still in HKCU\\Environment (migration); generate
   .env from env-template.env when absent (operator tunables, never overwritten).
4. Validate required environment variables per service
5. Validate host tools (az CLI, winget)
6. Print a summary with next-step hints

Usage
-----
    .\\run.ps1 [optional path/to/.env.7z]
    .venv\\Scripts\\python.exe run.py [optional path/to/.env.7z]
"""
from __future__ import annotations

import argparse
import asyncio
import io
import json
import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# Force UTF-8 console output: the default Windows codepage (cp1252) mojibakes/crashes on the
# non-ASCII characters in this script's status output. Guarded so importing run.py under a
# test-capture stdout (which may lack reconfigure) is a harmless no-op.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except (AttributeError, ValueError, OSError):
        pass

REPO_ROOT = Path(__file__).resolve().parent
REQUIREMENTS = REPO_ROOT / "requirements.txt"

# Allow `from shared.config import ...` once requirements are installed.


def _configure_file_logging() -> None:
    """Attach a RotatingFileHandler to the root logger.

    A bootstrap run's console transcript is otherwise lost the moment the
    terminal closes -- this gives every ``run.ps1``/``run.py`` invocation a
    durable on-disk trace (pip install, secrets import, validation) alongside
    the existing ``[ OK ]``/``[WARN]``/``[FAIL]`` console output, which is left
    byte-for-byte unchanged (this is purely additive). Mirrors the identical
    pattern in ``server.py:_configure_file_logging`` and
    ``utilities/azure-pim-requestor.py:_configure_logging``.

    Never raises -- a logging-setup failure must not block bootstrap; the
    console output path still works even if the file handler fails.
    """
    try:
        from logging.handlers import RotatingFileHandler

        from shared.log_redact import RedactingFilter

        base = Path(os.environ.get("USERPROFILE", str(Path.home()))) / ".secops-forge"
        base.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            base / "bootstrap.log", maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s %(name)s: %(message)s"
        ))
        handler.setLevel(logging.DEBUG)
        handler.addFilter(RedactingFilter())
        root = logging.getLogger()
        root.addHandler(handler)
        if root.level == logging.NOTSET or root.level > logging.DEBUG:
            root.setLevel(logging.DEBUG)
        from shared.log_setup import cap_third_party_loggers
        cap_third_party_loggers()
    except Exception:
        # Best-effort diagnostic aid, never a bootstrap requirement -- swallow
        # and continue with console-only output.
        pass


_configure_file_logging()
LOG = logging.getLogger(__name__)

KEYRING_SERVICE = "secops-forge"
KEYRING_KEYS_SENTINEL = "__keys__"

# Known placeholder values (textbook examples from .env.template / MS docs).
# These must never be persisted to either setx or keyring.
PLACEHOLDER_VALUES = frozenset({
    "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
    "12345678-1234-1234-1234-123456789abc",
    "00000000-0000-0000-0000-000000000000",
    "guid-here",
    "tenant-a-guid",
    "tenant-b-guid",
    "tenant-guid",
    "your-tenant-id",
    "public-client-app-guid",
})

# Legacy variable names that should be removed when the canonical equivalent
# is being set from .env. Map: legacy → canonical.
LEGACY_KEY_ALIASES = {
    "MS_TENANT_ID": "AZURE_TENANT_ID",
    "MS_TENANT_IDS": "AZURE_TENANT_IDS",
    "FALCON_CLIENT_ID": "FALCON_RO_CLIENT_ID",
    "FALCON_CLIENT_SECRET": "FALCON_RO_CLIENT_SECRET",
    "DEFENDER_CLIENT_ID": "DEFENDER_RO_CLIENT_ID",
    "DEFENDER_CLIENT_SECRET": "DEFENDER_RO_CLIENT_SECRET",
    "DEFENDER_TENANT": "DEFENDER_TENANT_ID",
    "SENTINEL_INGEST_RW_CLIENT_ID": "SENTINEL_INGEST_AUTO_RW_CLIENT_ID",
    "SENTINEL_INGEST_RW_CLIENT_SECRET": "SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET",
}

_warnings = 0
_errors = 0


def _is_placeholder(value: str) -> bool:
    return bool(value) and value.strip().lower() in PLACEHOLDER_VALUES


# ── Output helpers ────────────────────────────────────────────────────────────
#
# Each helper prints to the console EXACTLY as before (byte-identical output)
# and additionally mirrors the message to the durable file log via LOG.* --
# purely additive, never changes what the operator sees on screen. Messages
# are passed through shared.log_redact.redact_text() before logging so a
# secret VALUE (token, decrypted vault content) accidentally interpolated
# into a status string can never reach bootstrap.log; the RedactingFilter on
# the handler (see _configure_file_logging) is defense in depth on top of
# this, not a substitute for it.

def _log_safe(msg: str) -> str:
    try:
        from shared.log_redact import redact_text
        return redact_text(msg)
    except Exception:
        return msg


def _ok(msg: str) -> None:
    print(f"[ OK ] {msg}")
    LOG.info(_log_safe(msg))


def _info(msg: str) -> None:
    print(f"[INFO] {msg}")
    LOG.info(_log_safe(msg))


def _hint(msg: str) -> None:
    print(f"       {msg}")


def _warn(msg: str) -> None:
    global _warnings
    _warnings += 1
    print(f"[WARN] {msg}")
    LOG.warning(_log_safe(msg))


def _fail(msg: str) -> None:
    global _errors
    _errors += 1
    print(f"[FAIL] {msg}")
    safe_msg = _log_safe(msg)
    if sys.exc_info()[0] is not None:
        # Called from inside an `except` block with an active exception --
        # capture the traceback in the file log, not just the summary line.
        LOG.exception(safe_msg)
    else:
        LOG.error(safe_msg)


def _miss(msg: str) -> None:
    global _warnings
    _warnings += 1
    print(f"[MISS] {msg}")
    LOG.warning(_log_safe(msg))


def _section(title: str) -> None:
    print()
    print("=" * 60)
    print(f"  {title}")
    print("=" * 60)
    print()


# ── Step 1 — Install requirements ────────────────────────────────────────────

def _is_installed_mode() -> bool:
    """True when running from the standalone WinPython installer, not a dev venv.

    The installer's launchers export ``SECOPS_INSTALLED=1``. In that mode the
    Python packages were already installed offline from the bundled wheel cache
    by the installer's ``[Run]`` step, so the bootstrap must NOT attempt a
    network ``pip install --upgrade`` (the install target is offline by design).
    Absent the env var (every dev invocation) behaviour is unchanged.
    """
    return os.environ.get("SECOPS_INSTALLED", "").strip().lower() in {"1", "true", "yes"}


#: Imported to prove the runtime is actually provisioned. Chosen because it is a direct,
#: unconditional import of ``shared/config.py`` -- the very module whose failure produced
#: the fix-101 traceback -- so the probe fails in exactly the cases that used to crash.
_DEPENDENCY_SENTINEL = "tomli_w"


def _dependencies_importable(module: str = _DEPENDENCY_SENTINEL) -> bool:
    """True if the current interpreter can actually import a shipped dependency.

    ``importlib.util.find_spec`` rather than a real import: it answers the question
    without executing module code or leaving anything in ``sys.modules``.
    """
    import importlib.util

    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False


def install_requirements() -> bool:
    _section("Installing Requirements")
    if _is_installed_mode():
        # fix-101: SECOPS_INSTALLED is inherited, not proven. A shell launched from
        # START-SHELL.ps1 exports it, and it then follows the operator into any Python
        # this script happens to be running under -- including an empty .venv, where
        # "dependencies are pre-installed" is simply false and the skip converts a
        # fixable state into a ModuleNotFoundError several hundred lines later.
        # So verify the claim before acting on it.
        if _dependencies_importable():
            _ok("Installed mode — dependencies pre-installed offline; skipping pip bootstrap.")
            return True
        _warn(
            f"SECOPS_INSTALLED is set, but {_DEPENDENCY_SENTINEL!r} is NOT importable from "
            f"{sys.executable} — this interpreter is not the provisioned runtime."
        )
        _warn(
            "        Most likely an empty .venv shadowing the bundled runtime. Either delete "
            "it and relaunch via RUN-BOOTSTRAP.bat, or unset SECOPS_INSTALLED to pip install here."
        )
        return False
    if not REQUIREMENTS.exists():
        _warn(f"requirements.txt not found at {REQUIREMENTS}")
        return True

    _info(f"Installing packages from {REQUIREMENTS.name}...")
    result = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--upgrade", "--quiet", "-r", str(REQUIREMENTS)],
        capture_output=False,
    )
    if result.returncode != 0:
        _fail("pip install failed. Check the output above.")
        return False
    _ok("All packages installed / up to date.")

    editable_result = subprocess.run(
        [sys.executable, "-m", "pip", "install", "-e", str(REPO_ROOT), "--quiet", "--no-build-isolation"],
        capture_output=False,
    )
    if editable_result.returncode == 0:
        _ok("Repository package installed in editable mode.")
    else:
        _warn("Editable install failed — sys.path shim will be used as fallback.")

    return True


# ── Step 2 — Env var import ───────────────────────────────────────────────────

def _is_secret(key: str) -> bool:
    upper = key.upper()
    return "SECRET" in upper or "API_KEY" in upper or "PASSWORD" in upper


def _is_protected(key: str) -> bool:
    """True for secrets plus critical config keys that must never be auto-deleted."""
    if _is_secret(key):
        return True
    upper = key.upper()
    return "CLIENT_ID" in upper or "TENANT_ID" in upper or "WORKSPACE_ID" in upper


def _parse_env_text(text: str) -> Dict[str, str]:
    # Lazy import — shared/ is not importable before pip installs dependencies.
    from shared.secrets import parse_env_text
    return parse_env_text(text)


def _parse_env_keys(text: str) -> set:
    """Return the set of every KEY mentioned in .env, including empty-valued ones.

    Used to know which canonical keys the user is "migrating to" even when
    they haven't filled in a value yet. Delegates to the single canonical scanner.
    """
    # Lazy import — shared/ is not importable before pip installs dependencies.
    from shared.secrets import parse_env_keys
    return parse_env_keys(text)


def _decrypt_7z_bytes(raw_bytes: bytes, password: str, *, label: str = "archive") -> str:
    """Decrypt a single-file 7z archive from memory; return the UTF-8 file content.

    Single source of truth: delegates to ``shared.secrets.decrypt_7z_bytes`` (one
    implementation, robust to py7zr closing the WriterFactory buffers post-extract
    in >=1.1). Asserts exactly one file — a multi-file archive raises ValueError;
    py7zr raises on a wrong password.
    """
    from shared.secrets import decrypt_7z_bytes
    return decrypt_7z_bytes(raw_bytes, password, label=label)


RO_BUNDLE_NAME = "secrets-ro.7z"


async def _decrypt_ro_bundle(path: Path) -> Optional[str]:
    """Decrypt the RO bundle via the v2 web-unlock dispatch. Always returns None.

    v1 (embedded obfuscation) has been retired entirely — there is no local
    zero-touch decryption path left. A valid v2 artifact (Key Vault OR Entra-group
    mechanism, dispatched by ``unlock_ro_via_web()``) authenticates via MSAL
    device-code flow, fetches the content_key, decrypts secrets-ro.7z, and loads
    the result directly into process env — memory-only, never keyring/disk.
    Returns None always: the caller skips text-parse reconciliation and instead
    reads ``shared.secrets.ro_injected_keys()`` for the key names that landed.

    Async (awaits unlock_ro_via_web directly) rather than wrapping it in its own
    asyncio.run() — every caller already runs inside the process-wide event loop
    started by asyncio.run(main()); a nested asyncio.run() raises
    "cannot be called from a running event loop" instead of decrypting anything.
    """
    # lazy to avoid premature shared-pkg import
    from shared.secrets import RO_KEY_ARTIFACT, _resolve_secrets_dir, is_primed

    # Layered resolver (D-04..D-07), not the bare REPO_ROOT anchor -- a per-user
    # ~/.secops-forge dir holding its own RO pair must be checked/unlocked before
    # falling back to the baked default, or an operator whose bundle lives there
    # gets a misleading "no valid v2 RO artifact" against the WRONG directory.
    ro_dir = _resolve_secrets_dir(require_ro_pair=True)
    if not is_primed(ro_dir):
        _fail(
            f"{path.name} is present but no valid v2 RO artifact ({RO_KEY_ARTIFACT}) "
            f"was found in {ro_dir}. v1 (embedded obfuscation) has been retired — "
            "there is no fallback decryption path. Re-arm with "
            "python utilities/arm-ro-bundle.py (Key Vault) or "
            "python utilities/arm-ro-bundle-group.py (Entra group)."
        )
        sys.exit(1)

    from shared.config import AppConfig
    from shared.secrets import unlock_ro_via_web
    _info("RO model: v2 web-unlock (Key Vault or Entra group) — device-code auth required on first run.")
    try:
        await unlock_ro_via_web(ro_dir, AppConfig())
    except Exception as exc:
        _fail(f"RO unlock failed: {exc}")
        sys.exit(1)
    return None  # process env already populated (memory-only) inside unlock_ro_via_web


def _drop_rw_keys(
    all_vars: Dict[str, str], env_keys: set
) -> Tuple[Dict[str, str], set]:
    """Filter out interactive *_RW_* keys from all_vars and env_keys, warning once per key.

    Interactive RW keys (``_RW_`` but NOT ``_AUTO_RW_``) must never ride the RO
    bundle — their presence indicates a packaging error and they are rejected
    before any keyring routing. AUTO_RW keys (``_AUTO_RW_``) ride the RO bundle
    by design (zero-touch, keyring-at-rest, excluded from the ambient warm-load).
    Returns: (filtered_all_vars, filtered_env_keys)
    """
    from shared.secrets import is_interactive_rw as _is_irw
    irw_keys = {k for k in set(all_vars) | env_keys if _is_irw(k)}
    for k in sorted(irw_keys):
        _warn(f"RW key {k} found in RO bundle — skipped (interactive RW must not ride the RO bundle).")
    filtered_vars = {k: v for k, v in all_vars.items() if k not in irw_keys}
    filtered_keys = {k for k in env_keys if k not in irw_keys}
    return filtered_vars, filtered_keys


def _decrypt_env_7z(path: Path) -> Tuple[str, str]:
    """Decrypt the vault archive at `path`. Returns (content, password).

    The password (from $VAULT_PASSWORD or an interactive prompt) is returned so
    the caller can re-encrypt the bundle in place without re-prompting.
    """
    import getpass
    password = os.environ.pop("VAULT_PASSWORD", None) or getpass.getpass(f"Password for {path.name}: ")
    if not password:
        _fail("Password cannot be empty.")
        sys.exit(1)
    try:
        content = _decrypt_7z_bytes(path.read_bytes(), password, label=path.name)
    except Exception as exc:
        _fail(f"Decryption failed: {exc}")
        sys.exit(1)
    return content, password


def _encrypt_env_7z(content: str, dest: Path, password: str) -> None:
    """Re-encrypt `content` into a single-file, header-encrypted 7z at `dest`.

    Atomic (tmp + os.replace) and verified: the freshly written archive is
    decrypted and compared to `content` BEFORE it replaces `dest`, so a buggy
    encrypt can never corrupt the only copy of the distribution bundle.
    """
    try:
        import py7zr
    except ImportError:
        _fail("py7zr is not installed. Run: python -m pip install py7zr")
        sys.exit(1)

    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)          # encrypt header (hides filenames, sizes, all metadata)
        arc.writestr(content, ".env")           # canonical single entry
    archive_bytes = buf.getvalue()

    # Verify-before-replace: the new archive MUST round-trip to the same content.
    if _decrypt_7z_bytes(archive_bytes, password, label=dest.name) != content:
        raise RuntimeError(
            f"{dest.name}: re-encryption verification failed (round-trip mismatch); "
            f"original left untouched"
        )

    tmp = dest.with_name(dest.name + ".tmp")
    try:
        tmp.write_bytes(archive_bytes)
        os.replace(tmp, dest)                    # atomic
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _encrypt_secrets(
    plaintext: Path,
    out: Optional[Path],
    *,
    password_mode: bool,
    force: bool,
    ro_password: bool = False,
    allow_password_downgrade: bool = False,
) -> int:
    """Encrypt an admin-edited plaintext env file into a distributable 7z bundle.

    Only the password-protected tier (``password_mode=True``) is supported here —
    ``.env.7z`` by default, or ``secrets-rw.7z`` via ``--out``. RW keys are allowed
    in this tier.

    The RO tier (``secrets-ro.7z``) has three mechanisms:
      - Key Vault (default): armed exclusively by utilities/arm-ro-bundle.py
      - Entra group: armed exclusively by utilities/arm-ro-bundle-group.py
      - Password: encrypted here with --ro-password flag ONLY.
    Without --ro-password, ``-o secrets-ro.7z`` is always refused to prevent
    accidental password-protection of what should be Key Vault/group-armed.
    ARM-02/D-03: an existing non-password mechanism (``group`` or ``keyvault``)
    recorded in ``config.secrets-ro.local.json`` is preserved by default — a
    ``--ro-password`` re-encrypt refuses to overwrite it. Passing
    ``allow_password_downgrade=True`` (CLI: ``--allow-password-downgrade``) is
    the sole, explicit override; it prints a WARNING naming the mechanism being
    replaced rather than refusing.

    The is_interactive_rw() filter applies unconditionally: RW-classified keys
    must never ride the RO bundle in any mechanism.

    Never prints secret VALUES — only key names + count. Atomic + verify-before-
    replace via ``_encrypt_env_7z``. Returns a process exit code.
    """
    _section("Encrypt Secrets")

    if not password_mode:
        _fail(
            "RO tier: not supported here. secrets-ro.7z is v2-only and is always "
            "encrypted with a content_key fetched at unlock time via Key Vault or "
            "an Entra group's SharePoint drive — there is no local zero-touch "
            "encryption path (v1 embedded-derived-key obfuscation has been retired). "
            "To (re-)arm: python utilities/arm-ro-bundle.py (Key Vault) or "
            "python utilities/arm-ro-bundle-group.py (Entra group)."
        )
        return 1

    if not plaintext.exists():
        _fail(f"Plaintext env file not found: {plaintext}")
        return 1

    content = plaintext.read_text(encoding="utf-8")
    keys = sorted(_parse_env_keys(content))
    if not keys:
        _fail(f"{plaintext.name}: no KEY=VALUE entries found — nothing to encrypt.")
        return 1

    # Resolve output ------------------------------------------------------------
    if out is None:
        out = REPO_ROOT / ".env.7z"
    if out.name == RO_BUNDLE_NAME:
        if not ro_password:
            _fail(
                f"{RO_BUNDLE_NAME} requires --ro-password flag (password-based mechanism). "
                f"Without it: drop -p/--password to use Key Vault/group mechanisms instead, "
                f"or choose a different --out (e.g. secrets-rw.7z / .env.7z)."
            )
            return 1
        # With --ro-password, RO bundle is allowed; continue below.

    # Filter interactive RW keys (they must never ride the RO bundle, regardless of mechanism)
    all_vars = _parse_env_text(content)
    env_keys = _parse_env_keys(content)
    if out.name == RO_BUNDLE_NAME:
        filtered_all_vars, filtered_env_keys = _drop_rw_keys(all_vars, env_keys)
        if len(filtered_all_vars) < len(all_vars):
            # _drop_rw_keys already warned, just re-read the content without RW keys
            content = "\n".join(f"{k}={v}" for k, v in sorted(filtered_all_vars.items()))
            if not filtered_all_vars:
                _fail(f"{plaintext.name}: all keys were RW keys — nothing left to encrypt.")
                return 1
            keys = sorted(filtered_env_keys)

    # Resolve key ----------------------------------------------------------------
    import getpass
    password = os.environ.pop("VAULT_PASSWORD", None) or getpass.getpass(
        f"Set password for {out.name}: "
    )
    if not password:
        _fail("Password cannot be empty.")
        return 1
    tier = "password-protected"

    # STAGE: show what is about to be written (names + count, NEVER values) -----
    if out.exists() and not force:
        _fail(f"{out} already exists. Re-run with -f/--force to overwrite.")
        return 1

    # ARM-02/D-03: fail-closed mechanism-preservation guard. Must run BEFORE
    # _encrypt_env_7z below -- a refusal placed only at the artifact write site
    # (further down) would leave an already re-encrypted secrets-ro.7z beside an
    # untouched (or destroyed) artifact, the split-pair failure class this repo's
    # own shared/secrets.py _resolve_secrets_dir sharp edge documents. Both this
    # guard and the write site below share the same artifact_name/artifact_path
    # so they can never diverge on which path they mean.
    artifact_name = "config.secrets-ro.local.json"
    artifact_path = REPO_ROOT / artifact_name
    if out.name == RO_BUNDLE_NAME and ro_password and artifact_path.exists():
        existing_mechanism: Optional[str] = None
        artifact_unreadable = False
        try:
            existing_artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
            existing_mechanism = existing_artifact.get("mechanism") or None
            if not existing_mechanism:
                artifact_unreadable = True
        except Exception:
            artifact_unreadable = True

        if artifact_unreadable:
            if not allow_password_downgrade:
                _fail(
                    f"{artifact_name} exists but could not be read as a valid v2 mechanism "
                    f"artifact (unparseable, or missing/empty 'mechanism') at {artifact_path} "
                    f"— refusing to overwrite it with the password mechanism, since it cannot "
                    f"be proven not to have been group/Key-Vault-armed. Pass "
                    f"--allow-password-downgrade to overwrite it anyway."
                )
                return 1
            _warn(
                f"WARNING: {artifact_name} at {artifact_path} is unreadable as a v2 mechanism "
                f"artifact and is being overwritten with the password mechanism because "
                f"--allow-password-downgrade was passed."
            )
        elif existing_mechanism != "password":
            if not allow_password_downgrade:
                _fail(
                    f"{artifact_name} at {artifact_path} currently records mechanism "
                    f"{existing_mechanism!r} — re-encrypting with --ro-password would replace "
                    f"it with the password mechanism, silently weakening the RO tier. "
                    f"Refusing. Pass --allow-password-downgrade to do this explicitly."
                )
                return 1
            _warn(
                f"WARNING: replacing existing mechanism {existing_mechanism!r} in "
                f"{artifact_name} at {artifact_path} with the password mechanism because "
                f"--allow-password-downgrade was passed."
            )
        # existing_mechanism == "password": a re-encrypt, not a downgrade -- fall through
        # silently, no warning, identical to today's behavior.

    _info(f"Tier:   {tier}")
    _info(f"Output: {out}")
    _info(f"Keys ({len(keys)}): {', '.join(keys)}")

    try:
        _encrypt_env_7z(content, out, password)
    except Exception as exc:
        _fail(f"Encryption failed: {exc}")
        return 1

    # Write the artifact metadata ONLY AFTER the archive write succeeds (atomic).
    # For password-based RO mechanism, write config.secrets-ro.local.json with mechanism:"password".
    if out.name == RO_BUNDLE_NAME and ro_password:
        artifact_data = {"version": 2, "mechanism": "password"}
        try:
            tmp = artifact_path.with_name(artifact_path.name + ".tmp")
            tmp.write_text(json.dumps(artifact_data, indent=2), encoding="utf-8")
            os.replace(tmp, artifact_path)  # atomic
        except Exception as exc:
            _warn(f"Could not write {artifact_name}: {exc} — bundle is encrypted but artifact not stamped.")
            return 1

    _ok(f"Wrote {out.name} ({tier}).")
    if out.name == RO_BUNDLE_NAME and ro_password:
        _ok(f"Artifact stamped: {artifact_name} → mechanism: password")
    _warn(
        f"SECURITY: delete the plaintext {plaintext.name} now — its secrets are NOT "
        f"protected on disk. The encrypted bundle is the only copy that should persist."
    )
    return 0


def _find_env_file() -> Optional[Path]:
    # Prefer the RO bundle (v2 web-unlock, no VAULT_PASSWORD prompt) when present.
    ro = REPO_ROOT / RO_BUNDLE_NAME
    if ro.exists():
        return ro
    p = REPO_ROOT / ".env.7z"
    return p if p.exists() else None


def _get_setx_value(key: str) -> Optional[str]:
    """Return the persisted value of `key` from HKCU\\Environment, or None."""
    try:
        import winreg  # type: ignore[import]
    except ImportError:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as h:
            val, _type = winreg.QueryValueEx(h, key)
        return val if isinstance(val, str) else None
    except FileNotFoundError:
        return None
    except OSError:
        return None


def _delete_setx_value(key: str) -> bool:
    """Remove `key` from HKCU\\Environment. Returns True if removed, False if absent or on error."""
    result = subprocess.run(
        ["reg", "delete", "HKCU\\Environment", "/v", key, "/f"],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        # Every caller already confirmed the value is PRESENT via _get_setx_value() before
        # calling this, so a non-zero exit here is always a genuine reg.exe failure (permissions,
        # registry corruption) — never "value doesn't exist." Surface it instead of a silent False.
        print(f"       reg delete error for {key}: {result.stderr.strip() or 'exit ' + str(result.returncode)}")
    return result.returncode == 0


def _keyring_get(key: str) -> Optional[str]:
    try:
        import keyring  # type: ignore[import]
    except ImportError:
        return None
    try:
        return keyring.get_password(KEYRING_SERVICE, key)
    except Exception as exc:
        # keyring.get_password() returns None (no raise) for a genuinely-absent key — this
        # except only fires on a real backend failure (DPAPI error, corrupted keyring, backend
        # misconfiguration). Silently returning None here made a broken keyring indistinguishable
        # from "no credentials configured." Mirrors _keyring_set's existing error surfacing.
        print(f"       keyring get error for {key}: {exc}")
        return None


def _keyring_set(key: str, value: str) -> bool:
    # SEC-03 structural backstop: refuse a denied key (VAULT_PASSWORD) even if
    # handed to this write chokepoint directly, bypassing every caller-side
    # filter (_reconcile_keyring's dict comprehension, etc.) — see
    # shared.config.assert_keyring_safe for the single source of truth.
    from shared.config import assert_keyring_safe
    try:
        assert_keyring_safe(key)
    except ValueError as exc:
        print(f"       keyring set REFUSED for {key}: {exc}")
        return False
    try:
        import keyring  # type: ignore[import]
    except ImportError:
        return False
    try:
        keyring.set_password(KEYRING_SERVICE, key, value)
        return True
    except Exception as exc:
        print(f"       keyring set error for {key}: {exc}")
        return False


def _keyring_delete(key: str) -> bool:
    try:
        import keyring  # type: ignore[import]
    except ImportError:
        return False
    try:
        keyring.delete_password(KEYRING_SERVICE, key)
        return True
    except Exception as exc:
        # Same class as _keyring_get: a real backend failure was indistinguishable from a
        # normal "already absent" no-op. Mirrors _keyring_set's existing error surfacing.
        print(f"       keyring delete error for {key}: {exc}")
        return False


def _keyring_keys() -> List[str]:
    raw = _keyring_get(KEYRING_KEYS_SENTINEL) or ""
    return [k for k in raw.split(",") if k and k != KEYRING_KEYS_SENTINEL]


def _purge_registry_keys(keys: List[str]) -> int:
    """Delete vault keys from HKCU\\Environment (they now live in the keyring).

    Idempotent: a key already absent from the registry is skipped. Returns the
    count actually removed.
    """
    removed = 0
    for key in keys:
        if _get_setx_value(key) is None:
            continue
        if _delete_setx_value(key):
            print(f"[MIGRATE ] registry purge {key} (now keyring-only)")
            removed += 1
    return removed


def _tunable_keys(root: Path) -> set:
    """Canonical operator-tunable key names, parsed from env-template.env.

    env-template.env is the single source of truth for tunables (also asserted by
    tests/test_config_templates.py). Keys are returned even when declared blank
    (``KEY=``) — presence in the template, not a value, marks a name as a tunable.
    Returns an empty set if the template is missing (best-effort).
    """
    example = root / "env-template.env"
    if not example.exists():
        return set()
    try:
        return _parse_env_keys(example.read_text(encoding="utf-8"))
    except OSError:
        return set()


def _purge_registry_tunables(root: Path) -> int:
    """Evict operator-tunable keys that are stale in HKCU\\Environment.

    The mirror of `_purge_keyring_tunables` for the OTHER tier-1 store. Tunables
    are non-secret plaintext-.env knobs (tier 2, only-if-blank), but a value left
    in the registry by an older bootstrap lands in `os.environ` for every process
    the user launches — tier 1 — and therefore BEATS the `.env` value it is
    supposed to own. Same least-authority inversion, different store.

    `_purge_registry_keys` never covered this: it purges only VAULT keys ("now
    keyring-only"). Nothing purged a stale TUNABLE from the registry.

    The failure this prevents: `.env` leaves `AZURE_PIM_REQUEST_DELAY=` blank (use the
    config.toml default of 0), but `HKCU\\Environment` holds a stale non-zero value
    from an older bootstrap that routed tunables to the registry. Every FORGE server
    process inherits it, silently pacing PIM requests and pushing a large activation
    past the client's 300 s timeout, with no sign that the value is in effect.

    Idempotent: a clean host is a no-op. Returns the count removed.
    """
    tunables = _tunable_keys(root)
    if not tunables:
        return 0
    removed = 0
    for key in sorted(tunables):
        if _get_setx_value(key) is None:
            continue
        if _delete_setx_value(key):
            print(f"[MIGRATE ] registry purge {key} (tunable -> plaintext .env)")
            removed += 1
    return removed


def _purge_keyring_tunables(root: Path) -> int:
    """Evict operator-tunable keys that are stale in the keyring.

    Tunables are non-secret plaintext-.env knobs (tier 2, only-if-blank). The
    keyring is tier 1 (authoritative — ensure_secrets_loaded overrides os.environ
    with every sentinel key). A tunable left in the keyring by an older import
    therefore BEATS the .env value it is supposed to own — the least-authority
    inversion the config split exists to prevent. This enforces the invariant
    "tunables never live in the keyring" on every bootstrap (idempotent: a clean
    host is a no-op). Returns the count removed.
    """
    tunables = _tunable_keys(root)
    if not tunables:
        return 0
    removed = 0
    for key in sorted(tunables):
        if _keyring_get(key) is not None:
            if _keyring_delete(key):
                print(f"[MIGRATE ] keyring purge {key} (tunable -> plaintext .env)")
                removed += 1
    # Rewrite the sentinel to exclude ALL tunable names — including any value-absent
    # ghosts — so the sentinel can never re-surface a tunable to ensure_secrets_loaded.
    current = _keyring_keys()
    cleaned = [k for k in current if k not in tunables]
    if cleaned != current:
        _keyring_set(KEYRING_KEYS_SENTINEL, ",".join(sorted(cleaned)))
    return removed


def _purge_keyring_vault_password() -> bool:
    """Evict the ephemeral VAULT_PASSWORD from the keyring if present.

    VAULT_PASSWORD is the archive-decryption password — ephemeral by mandate,
    never persisted (prompted only). An older import could have stored it. Same
    invariant class as a stale tunable but secret-valued, and with the same
    steady-state gap if only enforced on archive import — so this runs on EVERY
    bootstrap. Returns True if it was removed (idempotent: absent → no-op).
    """
    if _keyring_get("VAULT_PASSWORD") is None:
        return False
    _keyring_delete("VAULT_PASSWORD")
    surviving = [k for k in _keyring_keys() if k != "VAULT_PASSWORD"]
    _keyring_set(KEYRING_KEYS_SENTINEL, ",".join(sorted(surviving)))
    print("[MIGRATE ] keyring purge VAULT_PASSWORD (must stay ephemeral)")
    return True


def _purge_keyring_rw(root: Path) -> int:
    """Evict interactive ``_RW_`` credentials from the DPAPI keyring.

    GATED on ``secrets-rw.7z`` existence (migration-complete signal). Rationale:
    - Bundle PRESENT  → host migrated; keyring RW creds are redundant AND bypass
      the getpass gate — purge them. RW now comes only from ``unlock_rw()``.
    - Bundle ABSENT   → legacy/unmigrated host; PR #40 fallback (keyring RW as
      the only RW source) must stay intact — do NOT purge.
    AUTO_RW keys are NEVER purged in either state (they must live in the keyring).
    Idempotent: a clean host is a no-op. Returns the count removed.
    """
    from shared.secrets import RW_BUNDLE as _RW_BUNDLE, is_interactive_rw as _is_irw
    if not (root / _RW_BUNDLE).exists():
        return 0  # legacy host — leave keyring RW in place

    current = _keyring_keys()
    to_purge = [k for k in current if _is_irw(k)]
    removed = 0
    for key in sorted(to_purge):
        if _keyring_delete(key):
            print(f"[MIGRATE ] keyring purge {key} (interactive RW -> secrets-rw.7z unlock_rw)")
            removed += 1
    if removed:
        # Re-derive survivors from what is ACTUALLY still in the keyring, not from the
        # intended-delete set: a failed _keyring_delete() must keep its key in the
        # sentinel (no orphaned, un-loadable entry). Mirrors the sibling purge helpers.
        survivors = [k for k in current if _keyring_get(k) is not None]
        _keyring_set(KEYRING_KEYS_SENTINEL, ",".join(sorted(survivors)))
    return removed


def _ensure_tunables_env(root: Path) -> bool:
    """Create .env from env-template.env when .env is absent. Never overwrites.

    Returns True if a new .env was written, False if one already existed or the
    template is missing.
    """
    env_file = root / ".env"
    example = root / "env-template.env"
    if env_file.exists() or not example.exists():
        return False
    try:
        tmp = root / ".env.tmp"
        tmp.write_text(example.read_text(encoding="utf-8"), encoding="utf-8")
        os.replace(tmp, env_file)
        return True
    except OSError as exc:
        _warn(f"Could not write .env from env-template.env: {exc}")
        return False


def _reconcile_keyring(
    all_vars: Dict[str, str], env_keys: set,
) -> Tuple[int, int, int, int, int, int]:
    """Sync .env values into the OS keyring.

    Returns: (added, updated, unchanged, cleaned_placeholder, cleaned_legacy, deleted)
    Deletion policy: a non-secret key present in .env with an empty value is
    treated as an explicit "remove this variable" instruction.
    Secrets are intentionally excluded — blank secret lines in .env are not a
    reliable deletion signal; explicit OS keyring removal is required for those.
    """
    try:
        import keyring  # noqa: F401  # type: ignore[import]
    except ImportError:
        _warn("keyring not installed — skipping keyring reconciliation.")
        return 0, 0, 0, 0, 0, 0

    # VAULT_PASSWORD is ephemeral (archive decryption only) and must never be
    # persisted to the keyring.
    all_vars = {k: v for k, v in all_vars.items() if k != "VAULT_PASSWORD"}
    env_keys = {k for k in env_keys if k != "VAULT_PASSWORD"}

    added = updated = unchanged = cleaned_ph = cleaned_legacy = deleted = 0
    existing_keys = set(_keyring_keys())
    canonical_keys_in_env = {k for k, v in all_vars.items() if v}

    for key, env_value in all_vars.items():
        if not env_value:
            continue

        if _is_placeholder(env_value):
            print(f"[SKIP-PH ] keyring {key}: .env value looks like a placeholder, not storing.")
            continue

        current = _keyring_get(key)
        if current is None:
            if _keyring_set(key, env_value):
                print(f"[ADD     ] keyring {key}")
                added += 1
        elif current == env_value:
            unchanged += 1
        else:
            if _is_placeholder(current):
                print(f"[REPLACE-PH] keyring {key}: placeholder → real value from .env")
            else:
                print(f"[UPDATE  ] keyring {key}: value changed")
            if _keyring_set(key, env_value):
                updated += 1

    # Clean placeholder values stored under canonical keys not in .env.
    for key in existing_keys:
        if key in canonical_keys_in_env:
            continue
        current = _keyring_get(key)
        if current and _is_placeholder(current):
            if _keyring_delete(key):
                print(f"[CLEAN-PH] keyring removed placeholder for {key}")
                cleaned_ph += 1

    # Remove legacy keys from keyring when their canonical equivalent is *mentioned*
    # in .env (value may be empty — the canonical key's presence signals migration).
    for legacy, canonical in LEGACY_KEY_ALIASES.items():
        if canonical not in env_keys:
            continue
        if _keyring_get(legacy) is not None:
            if _keyring_delete(legacy):
                print(f"[CLEAN-LEG] keyring removed legacy {legacy} (canonical: {canonical})")
                cleaned_legacy += 1

    # Delete non-protected keyring entries for keys declared blank in .env.
    # Protected keys (secrets + critical config IDs) are excluded — blank lines are not a
    # reliable deletion signal; explicit OS keyring removal is required for those.
    for key in env_keys:
        if _is_protected(key) or key in all_vars:
            continue
        current = _keyring_get(key)
        if current is not None:
            if _keyring_delete(key):
                print(f"[DELETE  ] keyring removed {key} (unset in .env)")
                deleted += 1

    # Refresh the __keys__ sentinel to reflect current keyring contents.
    surviving = {k for k in (set(existing_keys) | set(all_vars.keys())) if _keyring_get(k)}
    if surviving:
        _keyring_set(KEYRING_KEYS_SENTINEL, ",".join(sorted(surviving)))

    return added, updated, unchanged, cleaned_ph, cleaned_legacy, deleted


async def import_env_vars(path: Optional[Path]) -> bool:
    """Reconcile .env.7z vault values into the OS keyring; purge stale registry entries.

    Under the new routing model ALL .env.7z values (secrets and auth config) are
    vault keys — they live exclusively in the keyring (DPAPI-encrypted). Non-secret
    operator tunables live in a plaintext .env loaded by shared.config.bootstrap(); they no
    longer go through setx. This function therefore:
      1. Decrypts and reconciles all vault keys into the keyring.
      2. Purges any vault key still sitting in HKCU\\Environment (migration).
      3. Purges a stale VAULT_PASSWORD from the keyring (it is ephemeral).
      4. Re-encrypts and preserves the auto-detected root .env.7z in place
         (best-effort; the keyring remains authoritative even if this fails).
    Idempotent: re-running is safe and skips already-done work.
    """
    _section("Environment Variable Reconciliation")

    auto_detected = path is None
    if path is None:
        path = _find_env_file()

    if path is None:
        _info("No .env.7z found in repo root — skipping reconciliation.")
        _hint("To import credentials: .\\run.ps1 path\\to\\.env.7z")
        return True

    _info(f"Reconciling against {path.name}")

    if path.suffix != ".7z":
        _fail(f"Expected a .env.7z archive, got: {path.name}")
        return False

    vault_password: Optional[str]
    if path.name == RO_BUNDLE_NAME:
        text = await _decrypt_ro_bundle(path)
        vault_password = None
        if text is None:
            # v2 web-unlock (Key Vault or Entra group): unlock_ro_via_web() already
            # loaded the vars into process env — memory-only, never keyring/disk.
            # Purge any legacy vault keys still sitting in HKCU\Environment (migration
            # only); report the injected key count from process state, not the keyring.
            from shared.secrets import ro_injected_keys
            injected = ro_injected_keys()
            print("--- HKCU\\Environment migration purge (legacy vault keys) ---")
            purge_targets = sorted(set(_keyring_keys()) | set(injected))
            purged = _purge_registry_keys([k for k in purge_targets if k != "VAULT_PASSWORD"])
            _purge_keyring_vault_password()
            print(f"       {purged} registry key(s) purged.")
            print()
            _ok(f"RO credentials loaded (v2 web-unlock): {len(injected)} key(s) in process env (memory-only).")
            _hint(
                "  RO credentials are session-memory-only for THIS process — "
                "they are not persisted for a separate shell/process to pick up."
            )
            return True
    else:
        text, vault_password = _decrypt_env_7z(path)

    all_vars = _parse_env_text(text)
    env_keys = _parse_env_keys(text)

    # RW keys must never ride the RO bundle — filter and warn before any routing.
    if path.name == RO_BUNDLE_NAME:
        all_vars, env_keys = _drop_rw_keys(all_vars, env_keys)

    if not all_vars and not env_keys:
        _info("No KEY=VALUE lines found in archive — nothing to reconcile.")
        return True

    _info(
        f"Parsed {len(env_keys)} key(s) declared in archive "
        f"({len(all_vars)} with values: "
        f"{sum(1 for k in all_vars if not _is_secret(k))} config, "
        f"{sum(1 for k in all_vars if _is_secret(k))} secret)."
    )
    print()

    print("--- HKCU\\Environment migration purge (vault keys -> keyring) ---")
    purge_targets = sorted(set(all_vars) | set(_keyring_keys()))
    purged = _purge_registry_keys([k for k in purge_targets if k != "VAULT_PASSWORD"])
    # Also purge stale legacy-alias names from the registry when their canonical
    # key is present in the archive (mirrors the keyring legacy cleanup).
    legacy_purged = _purge_registry_keys(
        [legacy for legacy, canonical in LEGACY_KEY_ALIASES.items() if canonical in env_keys]
    )
    purged += legacy_purged
    _purge_keyring_vault_password()
    print(f"       {purged} registry key(s) purged.")

    print()
    print("--- OS keyring (vault-authoritative; DPAPI-protected) ---")
    k_added, k_updated, k_unchanged, k_clean_ph, k_clean_leg, k_deleted = _reconcile_keyring(all_vars, env_keys)
    print(f"       {k_added} added, {k_updated} updated, {k_unchanged} unchanged, "
          f"{k_clean_ph} placeholder removed, {k_clean_leg} legacy removed, {k_deleted} deleted")

    print()
    if all_vars:
        _info(f"{len(all_vars)} vault key(s) reconciled into keyring (DPAPI-protected).")
        _hint(f"  Activate in current shell: . .\\_activate.ps1   (PowerShell)")

    # Re-encrypt only the legacy .env.7z bundle (auto-detected, operator-passphrase path).
    # The RO bundle (vault_password is None) is a read-only distribution artifact — do NOT
    # re-encrypt it; the embedded key makes it self-contained and immutable.
    if auto_detected and vault_password is not None:
        try:
            _encrypt_env_7z(text, path, vault_password)
            _ok(f"{path.name} re-encrypted and preserved — distribution bundle kept "
                f"(DPAPI keyring remains authoritative).")
        except Exception as exc:
            _warn(f"Could not re-encrypt {path.name}: {exc} — original bundle left intact.")
    # vault_password and `text` (all decrypted secrets) live in this frame until it
    # unwinds; a Python str cannot be securely zeroed and `text` would persist regardless,
    # so an explicit del buys no real protection. Real controls: no plaintext on disk,
    # AES-at-rest bundle, DPAPI keyring, ephemeral vault password (never persisted).

    return True


# ── Step 3 — Validate environment variables ───────────────────────────────────

def _check(label: str, key: str, required: bool = True) -> bool:
    val = os.environ.get(key, "")
    if val:
        _ok(f"{key} is set.")
        return True
    if required:
        _miss(f"{key} — not set.  [{label}]")
    else:
        _info(f"{key} — not set (optional for {label}).")
    return bool(val)


def validate_env() -> None:
    _section("Environment Variable Validation")

    # CrowdStrike Falcon
    _info("CrowdStrike Falcon...")
    _check("Falcon", "FALCON_RO_CLIENT_ID")
    _check("Falcon", "FALCON_RO_CLIENT_SECRET")
    cloud = os.environ.get("FALCON_CLOUD", "")
    if cloud:
        valid = {"us-1", "us-2", "eu-1", "us-gov-1"}
        if cloud in valid:
            _ok(f"FALCON_CLOUD = {cloud}")
        else:
            _warn(f"FALCON_CLOUD = '{cloud}' — expected one of: {', '.join(sorted(valid))}")
    else:
        _miss("FALCON_CLOUD — not set (required).  [Falcon]")
    print()

    # Microsoft Defender XDR — read-only / hunting
    _info("Microsoft Defender XDR (read-only / hunting)...")
    _check("Defender", "DEFENDER_RO_CLIENT_ID")
    _check("Defender", "DEFENDER_RO_CLIENT_SECRET")
    if not os.environ.get("DEFENDER_TENANT_ID") and not os.environ.get("AZURE_TENANT_ID"):
        _miss("DEFENDER_TENANT_ID or AZURE_TENANT_ID — neither is set.  [Defender]")
    else:
        _ok("Defender tenant ID is set.")
    print()

    # Microsoft Defender for Endpoint — write / unisolation
    _info("Microsoft Defender for Endpoint (write / unisolation)...")
    _check("Defender write", "DEFENDER_RW_CLIENT_ID")
    _check("Defender write", "DEFENDER_RW_CLIENT_SECRET")
    print()

    # Microsoft Sentinel / Log Analytics
    _info("Microsoft Sentinel / Log Analytics...")
    _check("Sentinel", "SENTINEL_WORKSPACE_ID")
    _check("Sentinel", "SENTINEL_RO_CLIENT_ID", required=False)
    _check("Sentinel", "SENTINEL_RO_CLIENT_SECRET", required=False)
    print()

    # Azure PIM
    _info("Azure PIM...")
    if os.environ.get("AZURE_TENANT_IDS"):
        _ok("AZURE_TENANT_IDS is set (multi-tenant).")
    elif os.environ.get("AZURE_TENANT_ID"):
        _ok("AZURE_TENANT_ID is set (single-tenant).")
        _hint("For multi-tenant PIM: set AZURE_TENANT_IDS=guid-a,guid-b")
    else:
        _miss("AZURE_TENANT_IDS or AZURE_TENANT_ID — neither is set.  [PIM]")
    _check("PIM", "AZURE_CLIENT_ID", required=False)
    print()

    # NetBox IPAM
    _info("NetBox IPAM...")
    _check("NetBox", "NETBOX_URL")
    _check("NetBox", "NETBOX_RO_API_KEY")
    print()

    # SSL / Proxy
    _info("SSL / Proxy...")
    ca = os.environ.get("REQUESTS_CA_BUNDLE", "")
    if ca:
        if Path(ca).exists():
            _ok(f"REQUESTS_CA_BUNDLE → {ca}")
        else:
            _warn(f"REQUESTS_CA_BUNDLE is set but file does not exist: {ca}")
            _hint("Fix: correct the path to your proxy root CA file (PEM).")
    else:
        _info("REQUESTS_CA_BUNDLE not set — truststore will use Windows certificate store.")

    if os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY"):
        proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
        _ok(f"Proxy configured: {proxy}")
    else:
        _info("No HTTP_PROXY/HTTPS_PROXY set (OK if not behind a proxy).")


# ── Step 4 — Validate host tools ─────────────────────────────────────────────

def _install_azure_cli_winget() -> bool:
    """Install Azure CLI via winget. Returns True on success."""
    _info("Installing Azure CLI via winget...")
    result = subprocess.run(
        [
            "winget", "install",
            "--id", "Microsoft.AzureCLI",
            "--exact", "--silent",
            "--accept-package-agreements",
            "--accept-source-agreements",
        ],
        capture_output=False,
    )
    if result.returncode == 0:
        _ok("Azure CLI installed via winget.")
        _hint("Open a new terminal for the updated PATH to take effect.")
        return True
    _warn(f"winget install failed (exit {result.returncode}).")
    return False


def _install_azure_cli_msi() -> bool:
    """Download the Azure CLI MSI from aka.ms and run it silently.

    msiexec /quiet may require elevation — Windows will prompt via UAC if
    the current process is not already elevated.
    """
    import tempfile
    import urllib.request

    msi_url = "https://aka.ms/installazurecliwindows"
    _info("Downloading Azure CLI MSI installer (~50 MB)...")
    try:
        with tempfile.NamedTemporaryFile(suffix=".msi", delete=False) as tmp:
            msi_path = tmp.name
        urllib.request.urlretrieve(msi_url, msi_path)
    except Exception as exc:
        _fail(f"Download failed: {exc}")
        _hint("Manual install: https://aka.ms/installazurecliwindows")
        return False

    _info(f"Running installer (UAC prompt may appear)...")
    result = subprocess.run(
        ["msiexec", "/i", msi_path, "/quiet", "/norestart"],
        capture_output=False,
    )
    try:
        Path(msi_path).unlink()
    except OSError:
        pass

    if result.returncode == 0:
        _ok("Azure CLI installed via MSI.")
        _hint("Open a new terminal for the updated PATH to take effect.")
        return True
    _fail(f"MSI install failed (exit {result.returncode}).")
    _hint("Manual install: https://aka.ms/installazurecliwindows")
    return False


def _prompt_install_azure_cli(has_winget: bool) -> bool:
    """Prompt the user then attempt installation. Returns True if installed."""
    method = "winget" if has_winget else "MSI download (~50 MB)"
    _info(f"Azure CLI can be installed via {method}.")
    # Non-interactive escape hatch (A2): input() blocks under a real TTY-less session
    # (background process, redirected stdio, CI) or EOFs invisibly. Skip with a warning
    # when stdin is not a TTY, or when AZ_INSTALL_NONINTERACTIVE is set explicitly.
    if os.environ.get("AZ_INSTALL_NONINTERACTIVE") or not sys.stdin.isatty():
        _warn("Skipping Azure CLI install prompt (non-interactive session).")
        _hint("To install later:  winget install Microsoft.AzureCLI")
        _hint("or use --device-code / --browser flags on azure-pim-requestor.py")
        return False
    try:
        answer = input("       Install Azure CLI now? [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    if answer not in ("y", "yes"):
        _info("Skipping Azure CLI installation.")
        _hint("To install later:  winget install Microsoft.AzureCLI")
        _hint("or use --device-code / --browser flags on azure-pim-requestor.py")
        return False

    if has_winget:
        if _install_azure_cli_winget():
            return True
        _info("winget failed — falling back to MSI installer.")
    return _install_azure_cli_msi()


def validate_tools() -> None:
    _section("Host Tool Validation")

    has_winget = subprocess.run(
        "where winget", capture_output=True, text=True, shell=True
    ).returncode == 0
    if has_winget:
        _ok("winget found.")
    else:
        _info("winget not found (only needed for Azure CLI install).")

    az_result = subprocess.run("where az", capture_output=True, text=True, shell=True)
    if az_result.returncode != 0:
        _warn("Azure CLI (az) not found on PATH.")
        _prompt_install_azure_cli(has_winget)
    else:
        _ok("Azure CLI found.")
        login_check = subprocess.run(
            "az account show --query tenantId -o tsv",
            capture_output=True, text=True, shell=True,
        )
        if login_check.returncode != 0:
            _warn("Azure CLI has no active login.")
            _hint("Fix: az login --tenant $AZURE_TENANT_ID")
        else:
            _ok("Azure CLI has an active account.")


# ── Step 5 — Validate network ────────────────────────────────────────────────

async def validate_network() -> None:
    _section("Network Connectivity Check")
    try:
        import httpx  # noqa: F401
        from shared.config import load as _load_cfg
        from shared.http import make_client
    except ImportError:
        _info("httpx or shared not yet installed — skipping network check.")
        return

    cfg = _load_cfg()
    falcon_cloud = os.environ.get("FALCON_CLOUD", "us-1")
    falcon_host_map = {
        "us-1":     "api.crowdstrike.com",
        "us-2":     "api.us-2.crowdstrike.com",
        "eu-1":     "api.eu-1.crowdstrike.com",
        "us-gov-1": "api.laggar.gcw.crowdstrike.com",
    }
    falcon_host = falcon_host_map.get(falcon_cloud, "api.crowdstrike.com")

    checks: List[Tuple[str, str]] = [
        ("Microsoft login",    "https://login.microsoftonline.com/organizations/v2.0/.well-known/openid-configuration"),
        ("Microsoft Graph",    "https://graph.microsoft.com/v1.0/$metadata"),
        ("Azure Management",   "https://management.azure.com/metadata/endpoints?api-version=2020-01-01"),
        ("CrowdStrike Falcon", f"https://{falcon_host}/oauth2/token"),
    ]

    async def _probe(label: str, url: str, client: httpx.AsyncClient) -> bool:
        try:
            resp = await client.get(url, timeout=10)
            if resp.status_code < 500:
                _ok(f"{label} ({resp.status_code})")
                return True
            _warn(f"{label} returned HTTP {resp.status_code}")
        except Exception as exc:
            _warn(f"{label} unreachable: {exc}")
        return False

    async with make_client(cfg) as client:
        results = await asyncio.gather(*[_probe(lbl, url, client) for lbl, url in checks])

    if not all(results):
        _hint("Fix: check HTTPS_PROXY/HTTP_PROXY, REQUESTS_CA_BUNDLE, and corporate CA trust.")
        _hint("     Behind a TLS-inspecting proxy, add its root CA to the OS trust store.")


# ── Step 6 — Activation scripts ───────────────────────────────────────────────

def ensure_activation_scripts() -> None:
    """Generate _activate.ps1/.sh so the .\\run.ps1 flow is self-contained.

    The wrappers shell out to set-host.py at runtime to export keyring values
    into the current shell. run.py reuses set-host.py's writer (loaded via
    importlib — the script name is hyphenated and cannot be imported) so the
    wrapper content has a single source of truth. Idempotent: the files are
    gitignored and the content is fixed, so overwriting every bootstrap is safe.
    """
    import importlib.util

    set_host = REPO_ROOT / "set-host.py"
    if not set_host.exists():
        _warn("set-host.py not found — skipping activation-script generation.")
        return
    try:
        spec = importlib.util.spec_from_file_location("set_host", set_host)
        if not spec or not spec.loader:
            _warn("Could not load set-host.py — activation scripts not generated.")
            return
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod._write_activation_scripts(REPO_ROOT)
        _ok("Activation scripts ready (_activate.ps1 / _activate.sh).")
    except Exception as exc:  # best-effort: never abort bootstrap over this
        _warn(f"Could not generate activation scripts: {exc}")


# ── Main ──────────────────────────────────────────────────────────────────────

async def _run_pim(extra_args: List[str]) -> int:
    """Invoke azure-pim-requestor.py in a child process, forwarding extra_args."""
    _section("PIM Role Activation")
    pim_script = REPO_ROOT / "utilities" / "azure-pim-requestor.py"
    if not pim_script.exists():
        _fail(f"PIM requestor not found: {pim_script}")
        return 1
    # asyncio.create_subprocess_exec takes a list — no shell injection surface.
    proc = await asyncio.create_subprocess_exec(
        sys.executable, str(pim_script), *extra_args,
    )
    return await proc.wait()


def _split_argv() -> tuple[Path | None, list[str]]:
    """Pre-extract an optional positional env-file arg before argparse sees argv.

    argparse nargs="?" swallows the first flag value when no positional is
    provided (e.g. `run.py --pim` parses '--pim' as the env_file).  We avoid
    that by pulling the positional out manually: if the first argument doesn't
    start with '-' it is the env file; everything else is passed to argparse.
    """
    argv = sys.argv[1:]
    if argv and not argv[0].startswith("-"):
        return Path(argv[0]), argv[1:]
    return None, argv


async def _ping_only() -> int:
    """Lightweight integration health check used by the FORGE Bootstrap panel ("ping").

    Loads tunables + secrets READ-ONLY from the keyring (no mutation, no pip install,
    no archive import) and runs the env/tools/network validators. Exit non-zero only
    if a validator records an error.
    """
    try:
        from shared.config import bootstrap
        bootstrap()
    except ImportError:
        pass
    try:
        from shared.config import ensure_secrets_loaded
        await ensure_secrets_loaded()
    except ImportError:
        pass
    validate_env()
    validate_tools()
    await validate_network()
    return 1 if _errors > 0 else 0


async def _reload_ro() -> int:
    """Reload read-only secrets from secrets-ro.7z via the v2 web-unlock (FORGE vault /reload).

    Re-imports the RO bundle (auto-detected in the repo root) and refreshes the current
    process's os.environ — memory-only, never keyring/disk. No pip install, no
    host-tool/network validation, no PIM.
    """
    await import_env_vars(None)  # auto-detects secrets-ro.7z in the repo root
    try:
        from shared.config import ensure_secrets_loaded
        await ensure_secrets_loaded()
    except ImportError:
        pass
    return 1 if _errors > 0 else 0


async def main() -> int:
    _env_file_pre, _argv_remainder = _split_argv()
    parser = argparse.ArgumentParser(
        description="Repository bootstrap and optional PIM role activation.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    # Modes are mutually exclusive: default full bootstrap, or exactly one of these.
    _mode = parser.add_mutually_exclusive_group()
    _mode.add_argument(
        "--pim", action="store_true",
        help="Run PIM role activation after bootstrap (e.g. .\\run.ps1 --pim)",
    )
    _mode.add_argument(
        "--ping-only", action="store_true",
        help="Lightweight integration health check only — load secrets read-only and "
             "validate env/tools/network. No pip install, no keyring writes.",
    )
    _mode.add_argument(
        "--reload-ro", action="store_true",
        help="Reload read-only secrets from secrets-ro.7z via the v2 web-unlock "
             "(Key Vault or Entra group) into process env, then exit. "
             "No pip install, no validation.",
    )
    _mode.add_argument(
        "-e", "--encrypt", metavar="PLAINTEXT_ENV", default=None,
        help="Encrypt an admin-edited plaintext env file into a password-protected "
             "distributable 7z bundle, then exit. Requires -p/--password (the RO "
             "tier is v2-only and always refused here — arm it with "
             "utilities/arm-ro-bundle.py or utilities/arm-ro-bundle-group.py).",
    )
    # Modifiers for --encrypt (ignored in other modes). Short + long forms.
    parser.add_argument(
        "-o", "--out", metavar="PATH", default=None,
        help="With -e/--encrypt: output archive path (default: .env.7z).",
    )
    parser.add_argument(
        "-p", "--password", action="store_true",
        help="With -e/--encrypt: produce a password-protected archive (password set "
             "securely by run.ps1). Required — the RO tier is not supported here unless "
             "--ro-password is also supplied.",
    )
    parser.add_argument(
        "--ro-password", action="store_true",
        help="With -e/--encrypt -p -o secrets-ro.7z: permit password-protecting the RO "
             "bundle (password-based mechanism). Without this flag, "
             "-o secrets-ro.7z is always refused.",
    )
    parser.add_argument(
        "-f", "--force", action="store_true",
        help="With -e/--encrypt: overwrite an existing output archive.",
    )
    parser.add_argument(
        "--allow-password-downgrade", action="store_true",
        help="With -e/--encrypt -o secrets-ro.7z --ro-password: permits replacing an "
             "existing non-password RO mechanism (group/keyvault) with password. "
             "WARNING is printed when used and a downgrade actually occurs. Refused "
             "without this flag.",
    )
    args, pim_extra_args = parser.parse_known_args(_argv_remainder)
    args.env_file = _env_file_pre

    if args.env_file and not args.env_file.exists():
        print(f"[ERROR] File not found: {args.env_file}")
        return 1

    # Lightweight modes dispatch BEFORE the full bootstrap sequence (these are the
    # exact flags the FORGE API invokes — api/bootstrap.py step 7, api/vault.py /reload).
    if args.reload_ro:
        return await _reload_ro()
    if args.ping_only:
        return await _ping_only()
    if args.encrypt:
        return _encrypt_secrets(
            Path(args.encrypt),
            Path(args.out) if args.out else None,
            password_mode=args.password,
            force=args.force,
            ro_password=args.ro_password,
            allow_password_downgrade=args.allow_password_downgrade,
        )

    print()
    print("=" * 60)
    print("  Repository Bootstrap")
    print("=" * 60)

    # fix-101: the return value used to be discarded, so a failed (or wrongly skipped)
    # dependency step fell straight through into `import shared.config` and surfaced as a
    # bare ModuleNotFoundError traceback hundreds of lines from the actual cause. Abort
    # here instead, where the diagnosis has just been printed.
    if not install_requirements():
        _fail("Dependencies are not available — cannot continue with bootstrap.")
        return 1

    # Explicit, redundant (idempotent, harmless) call -- shared/ first becomes safely
    # importable at this point, immediately after the pip-install step succeeds. This
    # is intentionally redundant with the ensure_secrets_loaded() seam below (belt-and-
    # suspenders; run.py is a required call site).
    try:
        from shared.tls_bootstrap import apply as _tls_apply
        _tls_apply()
    except ImportError:
        pass

    await import_env_vars(args.env_file)

    # Enforce "tunables never live in the keyring" on EVERY bootstrap — not only on
    # archive import. Runs after import_env_vars (cleans whatever _reconcile_keyring
    # preserved) and before ensure_secrets_loaded (so a stale tunable never reaches
    # os.environ as an authoritative override of the plaintext .env it should own).
    purged_tunables = _purge_keyring_tunables(REPO_ROOT)
    if purged_tunables:
        _info(f"{purged_tunables} stale tunable(s) evicted from keyring (now plaintext .env).")
    # Same invariant, other tier-1 store: a tunable left in HKCU\Environment lands
    # in os.environ for every process and beats the .env value it should own. See
    # _purge_registry_tunables' docstring for the AZURE_PIM_REQUEST_DELAY incident.
    purged_reg_tunables = _purge_registry_tunables(REPO_ROOT)
    if purged_reg_tunables:
        _info(
            f"{purged_reg_tunables} stale tunable(s) evicted from registry "
            "(now plaintext .env)."
        )
    if _purge_keyring_vault_password():
        _info("Stale ephemeral VAULT_PASSWORD evicted from keyring.")
    # Evict interactive RW keys from the keyring on migrated hosts only (gated on
    # secrets-rw.7z existence — PR #40 legacy fallback preserved on unmigrated hosts).
    purged_rw = _purge_keyring_rw(REPO_ROOT)
    if purged_rw:
        _info(f"{purged_rw} interactive RW credential(s) evicted from keyring (now secrets-rw.7z unlock_rw).")

    if _ensure_tunables_env(REPO_ROOT):
        _ok(".env created from env-template.env — edit tunables there (gitignored).")
    try:
        from shared.config import bootstrap
        bootstrap()
    except ImportError:
        pass

    # Load keyring secrets into os.environ for the current session.
    try:
        from shared.config import ensure_secrets_loaded
        await ensure_secrets_loaded()
    except ImportError:
        pass

    ensure_activation_scripts()

    validate_env()
    validate_tools()
    await validate_network()

    _section("Bootstrap Summary")
    print(f"  Warnings: {_warnings}")
    print(f"  Errors:   {_errors}")
    print()

    if _errors == 0 and _warnings == 0:
        _ok("Bootstrap complete — host is fully configured.")
    elif _errors == 0:
        _ok("Bootstrap complete with warnings (see above).")
    else:
        _fail("Bootstrap completed with errors. Fix the items above and rerun .\\run.ps1.")

    print()
    print("Next steps:")
    print("  1. Activate:  . .\\_activate.ps1   (PowerShell)")
    print("  2. PIM roles: python run.py --pim   (or pass --pim now)")
    print("  3. Hunt:      cd threat-hunting && jupyter notebook")
    print()

    if args.pim:
        pim_rc = await _run_pim(pim_extra_args)
        return pim_rc if pim_rc != 0 else (1 if _errors > 0 else 0)

    return 1 if _errors > 0 else 0


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped by user.")
        raise SystemExit(0)
