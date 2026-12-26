"""Two-tier self-contained secret access for the SOC toolkit.

RO tier — v2 only, two independent trust anchors ("mechanisms"), exactly one per
artifact, BOTH memory-only (values land in os.environ for the current process only —
NEVER keyring, NEVER disk, same invariant as the RW tier below):
  KEY VAULT (mechanism: "keyvault", the default): ``secrets-ro.7z`` decrypts only
    after the operator authenticates against a single-tenant Entra app and the
    content_key is fetched from an Azure Key Vault secret (RBAC-gated, Key Vault
    Secrets User). Real security gates — both server-side, Microsoft-enforced:
      G1 AADSTS50020: single-tenant app rejects foreign-tenant token issuance.
      G2 Key Vault Secrets User RBAC: Key Vault rejects unauthorised reads.
    Artifact shape: {version:2, mechanism:"keyvault", tenant_id, keyvault_uri,
    secret_name}. No key material ships in the artifact.
  ENTRA GROUP (mechanism: "group"): ``secrets-ro.7z`` decrypts only after the
    operator authenticates against a single-tenant Entra app and the content_key
    is fetched from a file in the target Microsoft 365 Group's default SharePoint
    document library. The trust gate is SharePoint's own membership-based ACL
    (server-side, Microsoft-enforced) — a 403 means "not a member".
    Artifact shape: {version:2, mechanism:"group", tenant_id, group_id,
    drive_item_path}. No key material ships in the artifact.
  A hybrid artifact carrying both ``keyvault_uri`` and ``group_id`` is ambiguous
  and is rejected (fail closed) — see ``is_primed()``.

RW tier: ``secrets-rw.7z`` unlocks ON-DEMAND via one shared operator passphrase
into process env (session memory) only — never keyring/disk. UNCHANGED.
AUTO_RW tier: ``_AUTO_RW_`` keys ride ``secrets-ro.7z`` but are EXCLUDED from the
ambient warm-load. They are injected into os.environ only on-demand via
``load_auto_rw()`` for the calling process only.

HONEST CEILING: authorized operators always decrypt to plaintext locally. No
client-side mechanism stops authorized-insider exfiltration. The v2 boundary
protects against package leakage, wrong-tenant use, code tampering, and offline
attack — NOT against a legitimately-authorized human copying the cleartext.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import logging
import os
import re
import secrets as _stdlib_secrets
import sys
import time
from pathlib import Path
from typing import Callable, Dict, Optional

from shared import token_claims  # stdlib-only module: no import cycle

LOG = logging.getLogger(__name__)

# RO distribution bundle name (single source — run.py and shared/config.py import this).
RO_BUNDLE = "secrets-ro.7z"

# ---------------------------------------------------------------------------
# Tier classification predicates — SINGLE source of truth.
# Import these in run.py and shared/config.py; do NOT re-implement the logic.
# ---------------------------------------------------------------------------

def is_auto_rw(name: str) -> bool:
    """True iff *name* is an automated-write credential (``_AUTO_RW_`` substring).

    AUTO_RW keys ride the RO bundle and are stored in the DPAPI keyring but
    must NOT be ambient-warm-loaded into every process env. Load on-demand via
    ``load_auto_rw()`` instead.
    """
    return "_AUTO_RW_" in name.upper()


def is_interactive_rw(name: str) -> bool:
    """True iff *name* is an interactive-write credential (``_RW_`` but NOT ``_AUTO_RW_``).

    Interactive RW keys are unlocked per-session via ``unlock_rw()`` (getpass)
    and live only in session env — never in the keyring. They must not ride the
    RO bundle.
    """
    upper = name.upper()
    return "_RW_" in upper and "_AUTO_RW_" not in upper


# L0: gitignored distribution artifact (NEVER committed).
# v2 schema, discriminated by "mechanism" (defaults to "keyvault" when absent):
#   {version:2, mechanism:"keyvault", tenant_id, keyvault_uri, secret_name}
#   {version:2, mechanism:"group",    tenant_id, group_id, drive_item_path}
# NO key material ships in the artifact either way.
RO_KEY_ARTIFACT = "config.secrets-ro.local.json"

# KDF constants — domain-separated from the retired v1 obfuscation derivation.
# Input: content_key fetched from Key Vault or a group drive item (never a shipped
# artifact). Never logged.
_RO_V2_KDF_SALT = b"edr-siem/ro-bound/pbkdf2"
_RO_V2_KDF_ITERATIONS = 200_000


def _repo_root() -> Path:
    # Under a PyInstaller onefile build (SecOps-Forge-Portable.exe) sys.frozen is set and the
    # baked secrets-ro.7z / config.secrets-ro.local.json / secrets-rw.7z land at the sys._MEIPASS
    # extraction root -- anchor there so the layered resolver's baked-default tier finds them.
    # Without freezing this is the repo root (shared/secrets.py -> parent -> parent).
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    return Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Layered secrets-directory resolver (D-04..D-07) — the SINGLE source of
# secrets-dir resolution for both this module and shared/config.py. Replaces
# the single hard-coded _repo_root() anchor that RO (_find_env_file) and RW
# (unlock_rw*) used to locate secret bundles, with a portable, first-hit-wins
# search chain. Does NOT touch _repo_root() itself, which stays in use for
# non-secrets concerns (e.g. config.toml load) — see shared/config.py:load().
# ---------------------------------------------------------------------------

def _resolve_secrets_dir(require_ro_pair: bool = False) -> Path:
    """Resolve the secrets-bundle directory via an ordered, first-hit-wins chain.

    Tiers (highest precedence first):
      1. ``SECOPS_FORGE_SECRETS_DIR`` env var — explicit override, secrets-dir
         only (highest precedence).
      2. Per-user dir — ``SECOPS_FORGE_HOME`` env var if set, else
         ``Path.home() / ".secops-forge"`` (renamed from the legacy
         per-user dir name in this plan, D-01/D-02 — fail-closed, no
         migration of old-dir contents).
      3. Baked default — ``_repo_root()`` (today's behavior, backward
         compatible).

    *require_ro_pair* selects the per-candidate predicate:
      ``True``  — RO tier: a candidate is a hit only when it holds BOTH
        ``RO_BUNDLE`` and ``RO_KEY_ARTIFACT`` (the D-05 co-location
        invariant). A candidate holding only one of the two is never treated
        as a hit — this resolver never pairs a bundle from one directory with
        a key artifact from another.
      ``False`` (default) — RW tier: a candidate is a hit when it holds
        ``RW_BUNDLE`` alone (no pairing — RW is a single password-protected
        file).

    Returns the first candidate satisfying the predicate. If no candidate
    satisfies it, falls back to the tier-3 baked default so existing
    "bundle not found in <dir>" error text still names the historically
    correct directory, and today's zero-touch RO keeps working unchanged
    when no override env var is set.

    Never raises. Logs only the resolved directory PATH — never a secret
    value or bundle contents.
    """
    secrets_dir_override = os.environ.get("SECOPS_FORGE_SECRETS_DIR")
    home_override = os.environ.get("SECOPS_FORGE_HOME")
    per_user_dir = Path(home_override) if home_override else (Path.home() / ".secops-forge")
    baked_default = _repo_root()

    candidates: list[Path] = []
    if secrets_dir_override:
        candidates.append(Path(secrets_dir_override))
    candidates.append(per_user_dir)
    candidates.append(baked_default)

    def _is_hit(cand: Path) -> bool:
        if require_ro_pair:
            return (cand / RO_BUNDLE).exists() and (cand / RO_KEY_ARTIFACT).exists()
        return (cand / RW_BUNDLE).exists()

    for cand in candidates:
        if _is_hit(cand):
            LOG.info(
                "_resolve_secrets_dir: resolved %s (require_ro_pair=%s)",
                cand, require_ro_pair,
            )
            return cand

    LOG.info(
        "_resolve_secrets_dir: no candidate satisfied the predicate "
        "(require_ro_pair=%s); falling back to baked default %s",
        require_ro_pair, baked_default,
    )
    return baked_default


def _resolve_secrets_write_dir() -> Path:
    """Resolve the WRITE target for a newly-produced secrets bundle (RW producer).

    Unlike ``_resolve_secrets_dir()`` (a read-time "does a bundle already exist
    here" scan across all three tiers, falling back to the baked repo-root
    default), this is the write-time counterpart used by
    ``utilities/make-rw-bundle.py``: it never inspects bundle presence, it just
    picks the directory a NEW ``secrets-rw.7z`` should land in, using the same
    tier-1/tier-2 precedence as ``_resolve_secrets_dir()``
    (``SECOPS_FORGE_SECRETS_DIR`` override, else the per-user dir via
    ``SECOPS_FORGE_HOME`` or ``Path.home() / ".secops-forge"``), and creates the
    directory if absent.

    Tier 3 (the baked ``_repo_root()`` default) is intentionally NOT a write
    target: a portable host has no repo tree to write into, and silently
    writing a produced bundle into a dev checkout's repo root would be
    surprising -- the per-user dir is the correct home for a bundle this
    process produces (mirrors the RO-arming CLIs, which always write next to
    the repo they were run from, but a portable RW producer has no such repo).

    Never raises on directory creation (``mkdir(parents=True, exist_ok=True)``)
    -- callers surface a write error from the actual bundle write, not from
    this resolution step. Logs only the resolved directory PATH -- never a
    secret value or bundle contents.
    """
    secrets_dir_override = os.environ.get("SECOPS_FORGE_SECRETS_DIR")
    home_override = os.environ.get("SECOPS_FORGE_HOME")
    target = (
        Path(secrets_dir_override) if secrets_dir_override
        else (Path(home_override) if home_override else (Path.home() / ".secops-forge"))
    )
    target.mkdir(parents=True, exist_ok=True)
    LOG.info("_resolve_secrets_write_dir: resolved %s", target)
    return target


# ---------------------------------------------------------------------------
# v2 artifact helpers (Key Vault or Entra-group mechanism)
# ---------------------------------------------------------------------------

def _load_ro_artifact(root: Path) -> Dict[str, object]:
    """Load and return the raw artifact dict from RO_KEY_ARTIFACT.

    Does NOT validate the schema — callers use is_primed() or check version themselves.
    Raises FileNotFoundError when absent. Return type is intentionally ``Dict[str,
    object]`` (not ``Dict[str, str]``) since a version:3 artifact's ``recipients``
    value is a list of nested dicts, not a flat string -- callers must isinstance()
    narrow before iterating/subscripting (see ``_artifact_version``, ``_resolve_group_fields``,
    ``_validate_v3_artifact`` for the pattern).
    """
    artifact = root / RO_KEY_ARTIFACT
    if not artifact.exists():
        raise FileNotFoundError(
            f"{RO_KEY_ARTIFACT} not found in {root}. "
            "The RO key artifact is gitignored and ships with the distribution package."
        )
    return json.loads(artifact.read_text(encoding="utf-8"))


def _artifact_mechanism(data: Dict[str, object]) -> str:
    """Return the RO unlock mechanism declared by an artifact dict.

    v2: the single "mechanism" field (defaults to "keyvault" when absent —
    back-compat with artifacts armed before the field existed; no re-arming
    forced). v3 (multi-recipient): returns the sole recipient's "type" when
    exactly one is armed (matches v2 single-mechanism callers unchanged), else
    "multi" to signal N>1 simultaneous mechanisms — a caller that only
    understands a single mechanism string (e.g. an out-of-plan-scope UI/API
    reporting path) should treat "multi" as "ask is_primed()/the recipient
    list for the real detail," not as an unknown/invalid value.
    """
    if _artifact_version(data) == 3:
        types: list[str] = []
        recipients = data.get("recipients")
        if isinstance(recipients, list):
            for recipient in recipients:
                if isinstance(recipient, dict):
                    rtype = recipient.get("type")
                    if isinstance(rtype, str):
                        types.append(rtype)
        if len(types) == 1:
            return types[0]
        return "multi"
    return str(data.get("mechanism") or "keyvault")


def _artifact_version(data: Dict[str, object]) -> int:
    """Return the artifact schema version (defaults to 2 — pre-version-field artifacts)."""
    version = data.get("version")
    if isinstance(version, bool):  # bool is an int subclass; reject explicitly
        return 2
    if isinstance(version, int):
        return version
    return 2


def is_primed(root: Optional[Path] = None) -> bool:
    """Return True iff a valid v2 or v3 RO artifact (any mechanism/recipient set) is present.

    v2 artifact: {version:2, mechanism, ...} — no key material. Recognizes all
    three mechanisms: keyvault (has keyvault_uri), group (has group_id), and
    password (mechanism:"password", no external fields required — the operator
    supplies the passphrase directly, nothing to fetch).
    v3 artifact: {version:3, recipients:[...]} — a multi-recipient envelope
    (ARCH-04) where one shared content key is recoverable via each of N
    simultaneously-armed recipients (password + group today; Key Vault
    deferred). Validated by ``_validate_v3_artifact()`` — fail closed on an
    empty/malformed recipients list, an unknown recipient type, a recipient
    missing required fields, or a duplicate recipient type.
    Returns False when the artifact is absent (FileNotFoundError) or has an
    unrecognized version. Raises RuntimeError on a v2 HYBRID artifact (both
    'keyvault_uri' and 'group_id' present) or a malformed v3 artifact — both
    indicate a hand-edited or corrupted artifact with ambiguous intent — fail
    closed rather than guessing which trust anchor to use.
    """
    r = root or _repo_root()
    try:
        data = _load_ro_artifact(r)
    except FileNotFoundError:
        return False

    if _artifact_version(data) == 3:
        return _validate_v3_artifact(data)

    has_kv = bool(data.get("keyvault_uri"))
    has_group = bool(data.get("group_id"))
    has_password = _artifact_mechanism(data) == "password"

    if has_kv and has_group:
        raise RuntimeError(
            f"HYBRID {RO_KEY_ARTIFACT} detected: both 'keyvault_uri' (keyvault "
            "mechanism) and 'group_id' (group mechanism) are present. This "
            "artifact is ambiguous and may indicate tampering or a hand-edit "
            "error. Remove one field and re-run the matching arm-ro-bundle* "
            "script, or restore a clean artifact."
        )

    return bool(data.get("version") == 2 and (has_kv or has_group or has_password))


# ---------------------------------------------------------------------------
# v3 multi-recipient artifact (ARCH-04) — one content key, N simultaneous
# recipients (password + group today; Key Vault deferred per the 2026-07-02
# ADR). Additive/backward-compatible: a v2 single-mechanism artifact is
# untouched and keeps working unchanged (no forced re-arm).
#
# Schema:
#   {"version": 3, "recipients": [
#       {"type": "group", "tenant_id": ..., "group_id": ..., "drive_item_path": ...},
#       {"type": "password", "kdf": {"algo": "pbkdf2-sha256", "salt": "<b64>",
#        "iterations": N}, "nonce": "<b64>", "wrapped_content_key": "<b64>"}
#   ]}
# NO plaintext content_key ever ships in the artifact — the password recipient
# ships only an AES-256-GCM-wrapped copy, recoverable solely with the passphrase.
# ---------------------------------------------------------------------------

_RO_V3_PASSWORD_KDF_ITERATIONS = 200_000
_RO_V3_PASSWORD_KDF_SALT_LEN = 16
_RO_V3_NONCE_LEN = 12
# Domain-separated from _RO_V2_KDF_SALT (the 7z-archive-password derivation) —
# same PBKDF2-HMAC-SHA256 primitive, different salt namespace, different
# purpose (this derives an AES-256-GCM key-encryption-key for wrapping the
# content_key, NOT the 7z archive password itself). Never reuse one KDF
# output as the other.
_RO_V3_KEK_DOMAIN = b"edr-siem/ro-bound/v3-password-kek"

_V3_RECIPIENT_REQUIRED_FIELDS: Dict[str, tuple] = {
    "group": ("tenant_id", "group_id", "drive_item_path"),
    "password": ("kdf", "nonce", "wrapped_content_key"),
}


def _resolve_group_fields(data: Dict[str, object]) -> tuple[str, str, str, str]:
    """Return (tenant_id, group_id, drive_item_path, client_id) for a v2 OR v3 artifact.

    v2: the fields live at the artifact's top level (unchanged).
    v3: they live inside the artifact's "group" recipient entry. Raises
    RuntimeError (fail closed) when a v3 artifact has no usable group recipient.

    client_id is optional (artifacts written before this field existed carry
    none) — callers fall back to the AZURE_CLIENT_ID env var when it's "".
    This keeps arm and unlock symmetric: whichever app arm used to write the
    key is the same app unlock reads it back with, recorded in the artifact
    rather than trusted to match env state at unlock time.
    """
    if _artifact_version(data) == 3:
        recipients = data.get("recipients")
        if isinstance(recipients, list):
            for recipient in recipients:
                if isinstance(recipient, dict) and recipient.get("type") == "group":
                    return (
                        str(recipient.get("tenant_id")),
                        str(recipient.get("group_id")),
                        str(recipient.get("drive_item_path")),
                        str(recipient.get("client_id") or ""),
                    )
        raise RuntimeError(
            f"{RO_KEY_ARTIFACT}: version 3 artifact has no usable 'group' recipient."
        )
    return (
        str(data["tenant_id"]),
        str(data["group_id"]),
        str(data["drive_item_path"]),
        str(data.get("client_id") or ""),
    )


def _validate_v3_artifact(data: Dict[str, object]) -> bool:
    """Validate a version:3 artifact's 'recipients' list; fail closed on malformed input.

    Mirrors is_primed()'s existing HYBRID-guard error class (RuntimeError,
    "MALFORMED" prefix) — a v3 artifact with an empty/missing recipients list,
    an unknown recipient 'type', a recipient missing required fields, or a
    duplicate recipient type is rejected rather than silently degraded
    (no legacy silent-degrade fallback).
    """
    recipients = data.get("recipients")
    if not isinstance(recipients, list) or not recipients:
        raise RuntimeError(
            f"MALFORMED {RO_KEY_ARTIFACT}: version 3 artifact must carry a non-empty "
            "'recipients' list. This may indicate tampering or a hand-edit error."
        )
    seen_types: set[str] = set()
    for recipient in recipients:
        if not isinstance(recipient, dict):
            raise RuntimeError(
                f"MALFORMED {RO_KEY_ARTIFACT}: every 'recipients' entry must be an object."
            )
        rtype_raw = recipient.get("type")
        rtype: str = rtype_raw if isinstance(rtype_raw, str) else ""
        required = _V3_RECIPIENT_REQUIRED_FIELDS.get(rtype) if rtype else None
        if required is None:
            raise RuntimeError(
                f"MALFORMED {RO_KEY_ARTIFACT}: unknown or missing recipient 'type' "
                f"({rtype_raw!r}). Supported v3 recipient types: "
                f"{sorted(_V3_RECIPIENT_REQUIRED_FIELDS)}."
            )
        missing = [f for f in required if not recipient.get(f)]
        if missing:
            raise RuntimeError(
                f"MALFORMED {RO_KEY_ARTIFACT}: {rtype!r} recipient missing required "
                f"field(s) {missing}. This may indicate tampering or a hand-edit error."
            )
        if rtype in seen_types:
            raise RuntimeError(
                f"MALFORMED {RO_KEY_ARTIFACT}: duplicate {rtype!r} recipient — a v3 "
                "artifact may carry at most one recipient of each type."
            )
        seen_types.add(rtype)
    return True


def _derive_v3_password_kek(passphrase: str, salt: bytes, iterations: int) -> bytes:
    """Derive a 32-byte AES-256-GCM key-encryption-key from an operator passphrase.

    Domain-separated from _derive_v2_password (see _RO_V3_KEK_DOMAIN docstring
    above) even though both use PBKDF2-HMAC-SHA256 — never logged, cached, or
    returned raw by any caller.
    """
    return hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), _RO_V3_KEK_DOMAIN + salt, iterations
    )


def _wrap_content_key_for_password(content_key: bytes, passphrase: str) -> Dict[str, object]:
    """Wrap content_key under a passphrase-derived KEK (AES-256-GCM).

    Returns a "password" recipient dict ready to embed in a version:3
    artifact's "recipients" list — kdf descriptor + nonce + wrapped_content_key,
    all base64, NO plaintext content_key or passphrase in the returned shape.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    salt = _stdlib_secrets.token_bytes(_RO_V3_PASSWORD_KDF_SALT_LEN)
    iterations = _RO_V3_PASSWORD_KDF_ITERATIONS
    kek = _derive_v3_password_kek(passphrase, salt, iterations)
    nonce = _stdlib_secrets.token_bytes(_RO_V3_NONCE_LEN)
    ciphertext = AESGCM(kek).encrypt(nonce, content_key, None)
    return {
        "type": "password",
        "kdf": {
            "algo": "pbkdf2-sha256",
            "salt": base64.b64encode(salt).decode("ascii"),
            "iterations": iterations,
        },
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "wrapped_content_key": base64.b64encode(ciphertext).decode("ascii"),
    }


def _unwrap_content_key_from_password(recipient: Dict[str, object], passphrase: str) -> bytes:
    """Unwrap a "password" recipient's wrapped_content_key using the operator passphrase.

    Raises ValueError on a wrong passphrase (AES-GCM tag mismatch) — NEVER a
    raw cryptography exception — mirroring every other RO-unlock
    wrong-credential path in this module (unlock_ro_password's wrong-passphrase
    RuntimeError, etc.). Raises RuntimeError (fail closed) on a structurally
    malformed recipient.
    """
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    kdf = recipient.get("kdf")
    if not isinstance(kdf, dict):
        raise RuntimeError(
            f"MALFORMED {RO_KEY_ARTIFACT}: 'password' recipient has no 'kdf' object."
        )
    try:
        salt = base64.b64decode(str(kdf["salt"]))
        iterations = int(str(kdf["iterations"]))
        nonce = base64.b64decode(str(recipient["nonce"]))
        ciphertext = base64.b64decode(str(recipient["wrapped_content_key"]))
    except (KeyError, ValueError, TypeError) as exc:
        raise RuntimeError(
            f"MALFORMED {RO_KEY_ARTIFACT}: 'password' recipient has an invalid "
            f"kdf/nonce/wrapped_content_key shape: {exc}"
        ) from exc

    kek = _derive_v3_password_kek(passphrase, salt, iterations)
    try:
        return AESGCM(kek).decrypt(nonce, ciphertext, None)
    except InvalidTag as exc:
        raise ValueError("RO passphrase incorrect (content key unwrap failed).") from exc


def _derive_v2_password(content_key: bytes) -> str:
    """Derive the 7z archive password from a Key Vault content_key.

    Uses a domain-separated KDF salt distinct from v1 to prevent cross-version key reuse.
    The content_key MUST NOT be logged, cached, or returned to callers.
    """
    dk = hashlib.pbkdf2_hmac("sha256", content_key, _RO_V2_KDF_SALT, _RO_V2_KDF_ITERATIONS)
    return base64.urlsafe_b64encode(dk).decode("ascii")


# ---------------------------------------------------------------------------
# RO web-unlock state — memory-only (never keyring/disk), mirrors the RW pattern.
# ---------------------------------------------------------------------------

_RO_LOADED = False
_RO_INJECTED_KEYS: list[str] = []   # names injected by an RO unlock, so lock_ro clears exactly them


def _inject_ro_env(all_vars: Dict[str, str]) -> list[str]:
    """Land decrypted RO vars into process env; return the memory-only-injected key names.

    Shared by unlock_ro_tenant_bound() and unlock_ro_group_bound() — both mechanisms
    decrypt to the same {key: value} shape and must apply the identical routing rule.

    AUTO_RW is the sole keyring exception: those keys ride the RO bundle but are read
    back by unattended/automated callers via load_auto_rw() (which reads the keyring,
    never process env — see the AUTO_RW loader below), so they are written to keyring here and
    excluded from os.environ. Every other key is memory-only: session env, never
    keyring/disk.
    """
    from shared.config import VAULT_PASSWORD_KEY, KEYRING_SERVICE, KEYRING_KEYS_SENTINEL, assert_keyring_safe
    try:
        import keyring as _kr
    except ImportError:
        _kr = None  # type: ignore[assignment]

    injected: list[str] = []
    auto_rw_keys: list[str] = []
    for key, value in all_vars.items():
        if key == VAULT_PASSWORD_KEY:
            continue
        if is_auto_rw(key):
            auto_rw_keys.append(key)
            if _kr is not None:
                try:
                    # SEC-03 structural backstop (belt-and-suspenders with the `continue` above).
                    assert_keyring_safe(key)
                    _kr.set_password(KEYRING_SERVICE, key, value)
                except Exception as exc:
                    LOG.warning(
                        "AUTO_RW keyring persist failed for %r (value still available in "
                        "this process's env, will not survive restart): %s: %s",
                        key, type(exc).__name__, exc,
                    )
            continue
        os.environ[key] = value
        injected.append(key)

    if _kr is not None and auto_rw_keys:
        try:
            existing = _kr.get_password(KEYRING_SERVICE, KEYRING_KEYS_SENTINEL) or ""
            existing_keys = {k for k in existing.split(",") if k and k != KEYRING_KEYS_SENTINEL}
            sentinel_value = ",".join(sorted(existing_keys | set(auto_rw_keys)))
            _kr.set_password(KEYRING_SERVICE, KEYRING_KEYS_SENTINEL, sentinel_value)
        except Exception as exc:
            LOG.warning(
                "AUTO_RW keyring sentinel update failed (key inventory may be stale "
                "on next load): %s: %s",
                type(exc).__name__, exc,
            )

    return injected


async def unlock_ro_tenant_bound(
    root: Path, cfg, on_message: Optional[Callable[[str], None]] = None
) -> None:  # cfg: AppConfig (avoid circular import)
    """Authenticate against Entra, fetch the content_key from Key Vault, decrypt secrets-ro.7z.

    Trust model (both gates are server-side, Microsoft-enforced):
      G1 AADSTS50020: single-tenant Entra app rejects foreign-tenant token issuance.
      G2 Key Vault Secrets User RBAC: the vault rejects reads from unauthorised identities.
    verify_token_tid() is a THIRD, client-side, DEFENSE-IN-DEPTH layer only (non-load-bearing).

    Imports azure-keyvault-secrets inside this function (optional dep) so the rest of the
    package runs without it when not in the primed model.

    Auth sequence: acquire_token_silent() first (DPAPI MSAL cache → silent on warm runs);
    on cache miss, device-code flow so headless servers print a code to complete from any
    browser. When *on_message* is given, the device-code instructions are pushed to it
    (e.g. an asyncio.Queue consumed by a web SSE endpoint) instead of stderr; the CLI path
    passes None and keeps the existing stderr print unchanged.

    MEMORY-ONLY: decrypted values land in ``os.environ`` for this process only — never
    keyring, never disk (mirrors the RW web-unlock model). ``lock_ro()`` removes exactly
    the keys this call injected.

    The content_key and derived password are NEVER logged, cached, or persisted.
    Raises AuthError on auth failure, RuntimeError on vault / import errors.
    """
    import asyncio
    import os
    import sys

    from shared.auth import AuthError, get_public_app, verify_token_tid
    from shared.troubleshooter import (
        ErrorClass, classify_msal_result, extract_aadsts_code, msal_log_extra, translate_error,
    )

    # Load artifact first so we can include the tenant/vault in error messages.
    data = _load_ro_artifact(root)
    tenant_id: str = str(data["tenant_id"])
    keyvault_uri: str = str(data["keyvault_uri"])
    secret_name: str = str(data["secret_name"])

    # Check AZURE_CLIENT_ID before attempting any import or network call.
    client_id = os.environ.get("AZURE_CLIENT_ID", "")
    if not client_id:
        raise RuntimeError(
            "AZURE_CLIENT_ID is not set. "
            "Set it to the custom single-tenant public-client app registered in "
            f"tenant {tenant_id} with Key Vault Secrets User access on {keyvault_uri}."
        )

    # Lazy import — optional dep; only required in the primed model.
    try:
        from azure.keyvault.secrets import SecretClient  # type: ignore[import]
    except ImportError as exc:
        raise RuntimeError(
            "azure-keyvault-secrets is not installed. "
            "Run: pip install azure-keyvault-secrets azure-identity\n"
            "(Required only for the tenant-bound RO unlock model.)"
        ) from exc

    LOG.info(
        "RO model: TENANT-BOUND (Key Vault) — authenticating against tenant %s", tenant_id
    )
    print(
        f"[secrets] RO model: TENANT-BOUND (Key Vault) — authenticating for tenant {tenant_id}",
        file=sys.stderr,
    )

    app = get_public_app(tenant_id, client_id, cfg)
    kv_scope = "https://vault.azure.net/.default"

    loop = asyncio.get_running_loop()

    def _acquire_sync(on_message: Optional[Callable[[str], None]] = None) -> dict:
        """Silent first, then device-code for headless first-run.

        The device-code instructions stream to *on_message* when given (e.g. a web
        SSE consumer); otherwise they print to stderr exactly as before (CLI path).
        """
        accounts = app.get_accounts()
        if accounts:
            result = app.acquire_token_silent([kv_scope], account=accounts[0])
            if result and "access_token" in result:
                return result

        # No warm silent token and nobody to show a device code to (no web SSE
        # consumer, no TTY/Jupyter) — fail fast instead of blocking an unattended
        # caller (cron/scheduled script) for the full device-code timeout.
        if on_message is None and not _interactive():
            raise AuthError(
                "RO unlock requires an interactive session (no TTY/Jupyter and no "
                "web consumer) — device-code auth cannot be completed unattended. "
                "Run interactively once to warm the MSAL token cache, or complete "
                "the unlock via the FORGE UI, before running in a background/"
                "scheduled context."
            )

        flow = app.initiate_device_flow(scopes=[kv_scope])
        if "error" in flow:
            raise AuthError(
                f"Device-code flow initiation failed: {flow.get('error')} — "
                f"{flow.get('error_description', '')}"
            )
        if on_message is not None:
            # Structured payload lets a web consumer render separate copy-buttons
            # for the URL and code instead of one unsplittable text blob; the
            # 'message' field is kept for any plain-text consumer (CLI/logs).
            on_message(json.dumps({
                "message": flow["message"],
                "verification_uri": flow.get("verification_uri", ""),
                "user_code": flow.get("user_code", ""),
            }))
        else:
            # Print to stderr so the operator sees it even when stdout is piped.
            print(flow["message"], file=sys.stderr, flush=True)
        result = app.acquire_token_by_device_flow(flow)
        return result

    try:
        result = await loop.run_in_executor(None, _acquire_sync, on_message)
    except AuthError:
        raise
    except Exception as exc:
        raise AuthError(f"Key Vault token acquisition error: {exc}") from exc

    if "error" in result:
        err = result.get("error", "unknown")
        desc = result.get("error_description", "")
        # fix-083: the raw MSAL/AADSTS fields (Trace ID / Correlation ID / Timestamp live
        # inside error_description) are preserved HERE, server-side only, as lazy %s args --
        # they must never reach the Activity Log unfiltered. ui_status="suppress" overrides
        # RingBufferHandler's WARNING+ safety net (shared/log_ring.py) so this raw-text
        # record stays disk-only; the exception raised below carries only the short,
        # classified, human-facing translation.
        LOG.error(
            "unlock_ro_tenant_bound token acquisition failed: %s: %s",
            err, desc,
            extra={"ui_status": "suppress"},
        )
        cls = classify_msal_result(result) or ErrorClass.UNCLASSIFIED
        if cls == ErrorClass.UNCLASSIFIED:
            cls = ErrorClass.RO_MECHANISM_FAILED
        aadsts_code = extract_aadsts_code(desc) or extract_aadsts_code(err)
        translated = translate_error(cls, aadsts_code=aadsts_code, detail="Key Vault access denied")
        # Local remediation guidance for THIS repo's actual deployment shape -- kept
        # verbatim; only the raw upstream-field interpolation above it changed.
        remediation = (
            f" Ensure AZURE_CLIENT_ID is a custom single-tenant app in tenant {tenant_id} "
            f"with Key Vault Secrets User on {keyvault_uri}."
        )
        message = translated + remediation
        LOG.error(message, extra=msal_log_extra(cls, aadsts_code=aadsts_code))
        raise AuthError(message)

    # Defense-in-depth: verify the token's tenant claim.  G1 + G2 are the real gates.
    verify_token_tid(result, tenant_id)

    access_token = result["access_token"]

    # Wrap the MSAL bearer string as a TokenCredential for the azure-keyvault-secrets SDK.
    class _StaticTokenCredential:
        """Minimal TokenCredential adapter wrapping a pre-acquired MSAL access token."""
        def __init__(self, token: str) -> None:
            self._token = token

        def get_token(self, *scopes, **kwargs):  # noqa: ANN001, ANN202
            from azure.core.credentials import AccessToken  # type: ignore[import]
            import time
            # expires_on: Key Vault SDK checks this but we use a short-lived token;
            # set to now+3600 so the SDK does not immediately discard it.
            return AccessToken(self._token, int(time.time()) + 3600)

    credential = _StaticTokenCredential(access_token)

    def _fetch_content_key_sync() -> bytes:
        client = SecretClient(vault_url=keyvault_uri, credential=credential)
        secret = client.get_secret(secret_name)
        if not secret.value:
            raise RuntimeError(
                f"Key Vault secret {secret_name!r} in {keyvault_uri} returned an empty value."
            )
        return base64.b64decode(secret.value)

    try:
        content_key: bytes = await loop.run_in_executor(None, _fetch_content_key_sync)
    except AuthError:
        raise
    except Exception as exc:
        raise RuntimeError(
            f"Failed to retrieve content_key from Key Vault {keyvault_uri} "
            f"(secret {secret_name!r}): {exc}. "
            f"Ensure AZURE_CLIENT_ID ({client_id}) has Key Vault Secrets User "
            f"(role ID 4633458b-17de-408a-b874-0445c86b69e6) on this vault."
        ) from exc

    # Derive password (never log or persist content_key or password).
    # Initialize first so `password` is always bound for pyright's flow analysis.
    password = ""
    try:
        password = _derive_v2_password(content_key)
    finally:
        # Zeroize the content_key reference as soon as the password is derived.
        del content_key

    bundle_path = root / RO_BUNDLE
    if not bundle_path.exists():
        raise RuntimeError(
            f"{RO_BUNDLE} not found in {root}. "
            "Redistribute the bundle generated by arm-ro-bundle.py."
        )

    try:
        text = decrypt_7z_bytes(bundle_path.read_bytes(), password, label=RO_BUNDLE)
    except Exception as exc:
        raise RuntimeError(
            f"RO bundle decryption failed after Key Vault fetch: {exc}. "
            "The bundle may have been re-armed with a different content_key — "
            "re-run arm-ro-bundle.py and redistribute secrets-ro.7z."
        ) from exc
    finally:
        # Zeroize the derived password in all paths — success, error, and cancellation.
        password = ""  # noqa: F841  (reassign before del so name is always bound in finally)

    # Land vars into process env (memory-only) / keyring (AUTO_RW only) — see _inject_ro_env.
    # Nothing above this point has touched os.environ or _RO_INJECTED_KEYS -- every step
    # that can raise (bundle fetch, decryption, token acquisition) already has, so a failed
    # unlock never disturbs a working prior session. fix-084: lock_ro() runs FIRST,
    # unconditionally, right here -- so a bundle rotation exposing FEWER keys than the prior
    # unlock can never strand an orphaned credential in os.environ; the tracking list always
    # starts from a known-empty state before this unlock's keys are recorded.
    all_vars = parse_env_text(text)
    lock_ro()
    injected = _inject_ro_env(all_vars)

    global _RO_INJECTED_KEYS, _RO_LOADED
    _RO_INJECTED_KEYS = injected
    _RO_LOADED = True

    LOG.info("RO unlock complete: %d variables loaded (tenant-bound, Key Vault).", len(all_vars))


def lock_ro() -> None:
    """Remove web-injected RO credentials from process env. Idempotent.

    Only pops keys currently in ``_RO_INJECTED_KEYS`` -- never a key that was never
    tracked (a same-named var from the registry or a plaintext tunables file must
    survive a lock_ro() call, per the config precedence chain). Called both
    by the /lock-ro route AND, unconditionally, by every RO unlock path immediately
    before it injects (fix-084) -- so the tracking list can never drift from what is
    actually resident in os.environ across a bundle rotation.
    """
    global _RO_LOADED, _RO_INJECTED_KEYS
    for key in _RO_INJECTED_KEYS:
        os.environ.pop(key, None)
    _RO_INJECTED_KEYS = []
    _RO_LOADED = False
    token_claims.clear()  # I-2: permission names observed under the credentials just dropped (every lock path)


def ro_injected_keys() -> list[str]:
    """Names of the currently unlocked RO credentials (never values)."""
    return list(_RO_INJECTED_KEYS)


async def unlock_ro_group_bound(
    root: Path, cfg, on_message: Optional[Callable[[str], None]] = None
) -> None:  # cfg: AppConfig (avoid circular import)
    """Authenticate against Entra, fetch the content_key from a group's SharePoint
    drive via Microsoft Graph, decrypt secrets-ro.7z.

    Trust model (server-side, Microsoft-enforced): the wrapped content_key is stored
    as a file in the default SharePoint document library of a Microsoft 365 Group.
    SharePoint's own membership-based ACL — not client-side inspection of the token's
    ``groups`` claim (a strictly weaker check, deliberately rejected) — gates the read.
    A 403 response means "not a member" and surfaces as a clean AuthError.

    Auth sequence: acquire_token_silent() first (DPAPI MSAL cache -> silent on warm
    runs); on cache miss, device-code flow. When *on_message* is given, the device-code
    instructions stream to it instead of stderr (same contract as
    ``unlock_ro_tenant_bound``); the CLI path passes None and keeps the stderr print.

    ALL-OR-NOTHING: os.environ / the RO-injected-keys tracking are populated only
    after the full fetch + decrypt succeeds — mirrors
    ``_unlock_rw_via_web_sync``'s all-or-nothing shape. MEMORY-ONLY: never keyring,
    never disk. ``lock_ro()`` removes exactly the keys this call injected.

    The content_key and derived password are NEVER logged, cached, or persisted.
    Raises AuthError on auth/membership failure, RuntimeError on missing bundle,
    a non-403 HTTP error, or decrypt failure.
    """
    import asyncio
    import os
    import sys

    from shared.auth import AuthError, get_public_app
    from shared.http import bearer_headers, make_client
    from shared.troubleshooter import (
        ErrorClass, classify_msal_result, extract_aadsts_code, msal_log_extra, translate_error,
    )

    # Load artifact first so we can include the tenant/group in error messages.
    # _resolve_group_fields() is v2/v3-aware: a v2 artifact carries these fields
    # at the top level (unchanged); a v3 multi-recipient artifact carries them
    # inside its "group" recipient entry — this is the single surgical change
    # that lets a v3-armed bundle unlock via the group mechanism using this
    # SAME function, with v2 behavior byte-for-byte unchanged.
    data = _load_ro_artifact(root)
    tenant_id, group_id, drive_item_path, artifact_client_id = _resolve_group_fields(data)

    # The artifact's own client_id wins when present — it's whichever app was
    # actually used to arm this bundle, recorded at arm time rather than
    # trusted to match whatever AZURE_CLIENT_ID happens to be set to at
    # unlock time (arm and unlock can otherwise silently drift onto different
    # apps). Fall back to AZURE_CLIENT_ID only for artifacts armed before this
    # field existed.
    client_id = artifact_client_id or os.environ.get("AZURE_CLIENT_ID", "")
    if not client_id:
        raise RuntimeError(
            "No client_id recorded in the artifact and AZURE_CLIENT_ID is not set. "
            "Set AZURE_CLIENT_ID to the custom single-tenant public-client app "
            f"registered in tenant {tenant_id}, held as a member of group {group_id}."
        )

    LOG.info(
        "RO model: GROUP-BOUND (Entra group / SharePoint) — authenticating against tenant %s",
        tenant_id,
    )
    print(
        f"[secrets] RO model: GROUP-BOUND (Entra group) — authenticating for tenant {tenant_id}",
        file=sys.stderr,
    )

    app = get_public_app(tenant_id, client_id, cfg)
    graph_scope = "https://graph.microsoft.com/.default"

    loop = asyncio.get_running_loop()

    def _acquire_sync(on_message: Optional[Callable[[str], None]] = None) -> dict:
        """Silent first, then device-code for headless first-run."""
        accounts = app.get_accounts()
        if accounts:
            result = app.acquire_token_silent([graph_scope], account=accounts[0])
            if result and "access_token" in result:
                return result

        # No warm silent token and nobody to show a device code to (no web SSE
        # consumer, no TTY/Jupyter) — fail fast instead of blocking an unattended
        # caller (cron/scheduled script) for the full device-code timeout.
        if on_message is None and not _interactive():
            raise AuthError(
                "RO unlock requires an interactive session (no TTY/Jupyter and no "
                "web consumer) — device-code auth cannot be completed unattended. "
                "Run interactively once to warm the MSAL token cache, or complete "
                "the unlock via the FORGE UI, before running in a background/"
                "scheduled context."
            )

        flow = app.initiate_device_flow(scopes=[graph_scope])
        if "error" in flow:
            raise AuthError(
                f"Device-code flow initiation failed: {flow.get('error')} — "
                f"{flow.get('error_description', '')}"
            )
        if on_message is not None:
            on_message(json.dumps({
                "message": flow["message"],
                "verification_uri": flow.get("verification_uri", ""),
                "user_code": flow.get("user_code", ""),
            }))
        else:
            print(flow["message"], file=sys.stderr, flush=True)
        result = app.acquire_token_by_device_flow(flow)
        return result

    try:
        result = await loop.run_in_executor(None, _acquire_sync, on_message)
    except AuthError:
        raise
    except Exception as exc:
        raise AuthError(f"Group RO token acquisition error: {exc}") from exc

    if "error" in result:
        err = result.get("error", "unknown")
        desc = result.get("error_description", "")
        # fix-083: the raw MSAL/AADSTS fields (Trace ID / Correlation ID / Timestamp live
        # inside error_description) are preserved HERE, server-side only, as lazy %s args --
        # they must never reach the Activity Log unfiltered. ui_status="suppress" overrides
        # RingBufferHandler's WARNING+ safety net (shared/log_ring.py) so this raw-text
        # record stays disk-only; the exception raised below carries only the short,
        # classified, human-facing translation.
        LOG.error(
            "unlock_ro_group_bound token acquisition failed: %s: %s",
            err, desc,
            extra={"ui_status": "suppress"},
        )
        cls = classify_msal_result(result) or ErrorClass.UNCLASSIFIED
        if cls == ErrorClass.UNCLASSIFIED:
            cls = ErrorClass.RO_MECHANISM_FAILED
        aadsts_code = extract_aadsts_code(desc) or extract_aadsts_code(err)
        translated = translate_error(
            cls, aadsts_code=aadsts_code, detail="not a member of the required Entra group",
        )
        # Local remediation guidance for THIS repo's actual deployment shape -- kept
        # verbatim; only the raw upstream-field interpolation above it changed.
        remediation = f" Ensure AZURE_CLIENT_ID is a custom single-tenant app in tenant {tenant_id}."
        message = translated + remediation
        LOG.error(message, extra=msal_log_extra(cls, aadsts_code=aadsts_code))
        raise AuthError(message)

    access_token = result["access_token"]

    graph_url = (
        f"https://graph.microsoft.com/v1.0/groups/{group_id}"
        f"/drive/root:/{drive_item_path}:/content"
    )
    async with make_client(cfg) as client:
        # Graph's /drive/root:/{path}:/content always 302s to a pre-authenticated
        # @microsoft.graph.downloadUrl — make_client()'s shared client does not set
        # follow_redirects (httpx defaults False), so this call needs it explicitly.
        resp = await client.get(
            graph_url, headers=bearer_headers(access_token), follow_redirects=True
        )

    if resp.status_code == 403:
        raise AuthError(
            f"Access denied fetching {drive_item_path!r} from group {group_id}'s drive — "
            "the authenticated identity is not a member of this group. Group "
            "membership (enforced by SharePoint/Graph) is the trust boundary for "
            "this RO unlock mechanism."
        )
    if resp.status_code != 200:
        raise RuntimeError(
            f"Failed to fetch RO content key from group {group_id}'s drive "
            f"({drive_item_path!r}): HTTP {resp.status_code} {resp.text[:200]!r}."
        )

    try:
        content_key: bytes = base64.b64decode(resp.content.decode("utf-8").strip())
    except Exception as exc:
        raise RuntimeError(
            f"Group drive item {drive_item_path!r} is not valid base64: {exc}"
        ) from exc

    # Derive password (never log or persist content_key or password).
    password = ""
    try:
        password = _derive_v2_password(content_key)
    finally:
        del content_key

    bundle_path = root / RO_BUNDLE
    if not bundle_path.exists():
        raise RuntimeError(
            f"{RO_BUNDLE} not found in {root}. "
            "Redistribute the bundle generated by arm-ro-bundle-group.py."
        )

    try:
        text = decrypt_7z_bytes(bundle_path.read_bytes(), password, label=RO_BUNDLE)
    except Exception as exc:
        raise RuntimeError(
            f"RO bundle decryption failed after group drive fetch: {exc}. "
            "The bundle may have been re-armed with a different content_key — "
            "re-run arm-ro-bundle-group.py and redistribute secrets-ro.7z."
        ) from exc
    finally:
        password = ""  # noqa: F841  (reassign before del so name is always bound in finally)

    # Land vars into process env (memory-only) / keyring (AUTO_RW only) — see _inject_ro_env.
    # All-or-nothing: nothing above this point has touched os.environ or _RO_INJECTED_KEYS.
    # fix-084: lock_ro() runs FIRST, unconditionally, right here -- so a bundle rotation
    # exposing FEWER keys than the prior unlock can never strand an orphaned credential in
    # os.environ; the tracking list always starts from a known-empty state before this
    # unlock's keys are recorded.
    all_vars = parse_env_text(text)
    lock_ro()
    injected = _inject_ro_env(all_vars)

    global _RO_INJECTED_KEYS, _RO_LOADED
    _RO_INJECTED_KEYS = injected
    _RO_LOADED = True

    LOG.info("RO unlock complete: %d variables loaded (group-bound, SharePoint).", len(all_vars))


def _unlock_ro_password_sync(passphrase: str, root: Path) -> list[str]:
    """Decrypt secrets-ro.7z with an operator-supplied passphrase.

    Mirrors _unlock_rw_via_web_sync exactly — same all-or-nothing contract,
    same error wrapping for a wrong passphrase (clean RuntimeError, not raw py7zr).
    Returns the list of injected key NAMES (never values). Lands vars in os.environ
    (memory-only, never keyring/disk for non-AUTO_RW; AUTO_RW routes to keyring via
    _inject_ro_env).
    """
    if not passphrase:
        raise ValueError("RO passphrase cannot be empty.")
    bundle = root / RO_BUNDLE
    if not bundle.exists():
        raise RuntimeError(
            f"{RO_BUNDLE} not found in {root} — no RO bundle to unlock on this host. "
            f"Create it with --ro-password to enable the password-based RO mechanism."
        )
    # A PyInstaller onefile extracts the baked bundle to a fresh %TEMP%\_MEIxxxxxx
    # dir on every launch; an AV/EDR scan racing that extraction can hand back a
    # truncated read on the FIRST attempt (file exists, bytes not fully flushed
    # yet). One short retry rules that out before blaming the passphrase — a
    # genuinely wrong passphrase fails identically on both attempts.
    raw_bytes = bundle.read_bytes()
    if not raw_bytes:
        time.sleep(0.3)
        raw_bytes = bundle.read_bytes()
    if not raw_bytes:
        raise RuntimeError(
            f"{RO_BUNDLE} read as 0 bytes from {bundle} — the file is empty or "
            f"still being written (possible AV scan lock). Not a passphrase issue; "
            f"retry, or re-run the portable build if this persists."
        )
    try:
        content = decrypt_7z_bytes(raw_bytes, passphrase, label=RO_BUNDLE)
    except (FileNotFoundError, RuntimeError, ValueError):
        raise
    except Exception as exc:                 # py7zr surfaces a wrong password as a low-level parse error
        # Retry once against a fresh read: a partial/locked read mid-extraction
        # can produce a header py7zr can't parse, indistinguishable from a wrong
        # password at this layer. A real wrong password fails identically again.
        time.sleep(0.3)
        retry_bytes = bundle.read_bytes()
        if retry_bytes != raw_bytes:
            try:
                content = decrypt_7z_bytes(retry_bytes, passphrase, label=RO_BUNDLE)
            except Exception as retry_exc:
                raise RuntimeError(
                    "RO passphrase incorrect (bundle decryption failed)."
                ) from retry_exc
        else:
            raise RuntimeError("RO passphrase incorrect (bundle decryption failed).") from exc

    # Land vars into process env (memory-only) / keyring (AUTO_RW only) — see _inject_ro_env.
    # fix-084: lock_ro() runs FIRST, unconditionally, immediately before injection (every
    # step above that can raise -- bundle read, decrypt -- has already succeeded), so a
    # bundle rotation exposing FEWER keys than the prior unlock can never strand an
    # orphaned credential in os.environ.
    all_vars = parse_env_text(content)
    lock_ro()
    injected = _inject_ro_env(all_vars)
    return injected


async def unlock_ro_password(passphrase: str, root: Optional[Path] = None) -> list[str]:
    """Decrypt the RO bundle into process env using an operator-supplied passphrase.

    Password-based mechanism. Returns the list of injected key NAMES
    (never values). Sets the process RO state so lock_ro() can clear them.
    Raises ValueError (empty) / RuntimeError (wrong pw or missing bundle).
    NEVER writes to keyring/disk; never logs the passphrase.
    """
    global _RO_LOADED, _RO_INJECTED_KEYS
    import asyncio
    loop = asyncio.get_running_loop()
    # Layered resolver (D-04..D-07), not a bare _repo_root() -- a per-user
    # ~/.secops-forge dir holding its own RO pair must be found before falling
    # back to the baked default, or an operator whose bundle lives there gets
    # "RO passphrase incorrect" against the WRONG bundle (gap: unlock_rw*
    # already used the resolver; the RO password path didn't).
    names = await loop.run_in_executor(
        None, _unlock_ro_password_sync, passphrase,
        root or _resolve_secrets_dir(require_ro_pair=True),
    )
    _RO_INJECTED_KEYS = names
    _RO_LOADED = True
    return list(names)


async def unlock_ro_via_web(
    root: Optional[Path] = None,
    cfg=None,
    on_message: Optional[Callable[[str], None]] = None,
    passphrase: Optional[str] = None,
) -> None:
    """Dispatch to the correct RO unlock mechanism/recipient for the artifact present.

    Single entry point — ``api/secrets.py`` and ``run.py`` call this and this alone;
    neither should branch on ``mechanism``/``recipients`` itself. For a v2 artifact,
    reads ``mechanism`` (defaults to "keyvault" when absent) and calls the
    appropriate unlock function: ``unlock_ro_tenant_bound()`` (keyvault),
    ``unlock_ro_group_bound()`` (group), or ``unlock_ro_password()`` (password).
    For a v3 multi-recipient artifact (ARCH-04), delegates to
    ``_unlock_ro_v3_via_web()`` — a supplied *passphrase* selects the password
    recipient, no passphrase selects the group recipient (or a password recipient
    if that is the only one armed).

    When mechanism/recipient is password-based, *passphrase* must be supplied or
    an interactive prompt is used (raises ValueError if neither is possible).
    For keyvault/group, *passphrase* is ignored.

    Calls ``is_primed()`` first so this single entry point fails closed regardless
    of whether the caller already checked: raises RuntimeError when no valid v2/v3
    artifact is present, and propagates ``is_primed()``'s own RuntimeError on a v2
    HYBRID artifact or a malformed v3 artifact unchanged.
    """
    # Layered resolver, not a bare _repo_root() -- same gap as unlock_ro_password
    # above: a per-user ~/.secops-forge RO pair must win over the baked default.
    r = root or _resolve_secrets_dir(require_ro_pair=True)
    if cfg is None:
        from shared.config import AppConfig
        cfg = AppConfig()

    # is_primed() recognizes v2 (all three mechanisms) and v3 (multi-recipient) —
    # a single validity check regardless of which schema/mechanism this artifact declares.
    if not is_primed(r):
        raise RuntimeError(
            f"No valid RO artifact found in {r / RO_KEY_ARTIFACT} — nothing to "
            "unlock. Create one with --ro-password (password), or arm one with "
            "utilities/arm-ro-bundle.py (Key Vault) or utilities/arm-ro-bundle-group.py "
            "(Entra group)."
        )

    data = _load_ro_artifact(r)

    if _artifact_version(data) == 3:
        await _unlock_ro_v3_via_web(data, r, cfg, on_message=on_message, passphrase=passphrase)
        return

    mechanism = _artifact_mechanism(data)

    if mechanism == "password":
        if passphrase is None:
            # fix-058 Layer 2: an HTTP request handler process has NO business
            # ever prompting stdin, independent of what _interactive()'s TTY
            # heuristic reports (a hidden/no-window console still reports
            # isatty() True -- see _interactive()'s docstring). Check this
            # FIRST, before _interactive(), so the FORGE server process never
            # even evaluates the heuristic for this branch.
            if _headless_server_mode():
                raise ValueError(
                    "RO mechanism is 'password' but no passphrase was supplied. "
                    "This process is the FORGE server -- it cannot prompt stdin "
                    "interactively. Supply the passphrase explicitly via the FORGE UI."
                )
            # No explicit passphrase (the CLI/ensure_secrets_loaded() call sites never
            # supply one) — prompt interactively, mirroring unlock_rw()'s TTY path,
            # rather than requiring every caller to special-case this mechanism.
            if not _interactive():
                raise ValueError(
                    "RO mechanism is 'password' but no passphrase was supplied and no "
                    "interactive session is available to prompt for one (no TTY/"
                    "Jupyter). Supply it explicitly (e.g. via the FORGE UI), or run "
                    "interactively."
                )
            passphrase = await asyncio.get_running_loop().run_in_executor(
                None, _getpass_sync_with_timeout, "RO passphrase (password mechanism): "
            )
            if not passphrase:
                raise ValueError("RO passphrase cannot be empty.")
        await unlock_ro_password(passphrase, r)
    elif mechanism == "group":
        await unlock_ro_group_bound(r, cfg, on_message=on_message)
    else:
        await unlock_ro_tenant_bound(r, cfg, on_message=on_message)


async def _unlock_ro_v3_via_web(
    data: Dict[str, object],
    root: Path,
    cfg,
    *,
    on_message: Optional[Callable[[str], None]] = None,
    passphrase: Optional[str] = None,
) -> None:
    """Recipient-aware dispatch for a version:3 multi-recipient RO artifact.

    An operator-supplied *passphrase* selects the password recipient (unwrap the
    shared content key under the passphrase-derived KEK); no passphrase selects
    the group recipient (device-code/silent MSAL + SharePoint fetch, via the
    SAME ``unlock_ro_group_bound()`` the v2 group mechanism uses — it is already
    v2/v3-aware via ``_resolve_group_fields()``). This is the sole extension point
    for ARCH-04's "operator can unlock via whichever mechanism is available"
    requirement — do NOT add a second dispatch site; extend this function.

    Preserves the all-or-nothing memory-only invariant: the group path already
    does so via ``unlock_ro_group_bound()``; the password path only calls
    ``_inject_ro_env()`` after a full successful unwrap + decrypt (see
    ``_unlock_ro_v3_password_recipient()``).
    """
    recipients: Dict[str, Dict[str, object]] = {}
    recipients_raw = data.get("recipients")
    if isinstance(recipients_raw, list):
        for recipient in recipients_raw:
            if isinstance(recipient, dict):
                rtype = recipient.get("type")
                if isinstance(rtype, str):
                    recipients[rtype] = recipient

    if passphrase is not None:
        recipient = recipients.get("password")
        if recipient is None:
            raise ValueError(
                f"A passphrase was supplied but {RO_KEY_ARTIFACT} has no 'password' "
                "recipient armed. Add one with "
                "utilities/arm-ro-bundle-group.py --add-password-recipient."
            )
        await _unlock_ro_v3_password_recipient(recipient, passphrase, root)
        return

    if "group" in recipients:
        await unlock_ro_group_bound(root, cfg, on_message=on_message)
        return

    if "password" in recipients:
        # fix-058 Layer 2: same fail-fast guard as the v2 password mechanism
        # above -- check the FORGE-server marker BEFORE _interactive().
        if _headless_server_mode():
            raise ValueError(
                f"{RO_KEY_ARTIFACT} only has a 'password' recipient armed and no "
                "passphrase was supplied. This process is the FORGE server -- it "
                "cannot prompt stdin interactively. Supply the passphrase "
                "explicitly via the FORGE UI."
            )
        # No group recipient armed and no passphrase supplied — prompt
        # interactively, mirroring the v2 password mechanism's own TTY path.
        if not _interactive():
            raise ValueError(
                f"{RO_KEY_ARTIFACT} only has a 'password' recipient armed and no "
                "passphrase was supplied; no interactive session is available to "
                "prompt for one. Supply it explicitly (e.g. via the FORGE UI), or "
                "run interactively."
            )
        prompted = await asyncio.get_running_loop().run_in_executor(
            None, _getpass_sync_with_timeout, "RO passphrase (password recipient): "
        )
        if not prompted:
            raise ValueError("RO passphrase cannot be empty.")
        await _unlock_ro_v3_password_recipient(recipients["password"], prompted, root)
        return

    raise RuntimeError(
        f"MALFORMED {RO_KEY_ARTIFACT}: version 3 artifact has no usable recipients "
        "(this should have been caught by is_primed()/_validate_v3_artifact())."
    )


def _unlock_ro_v3_password_recipient_sync(
    recipient: Dict[str, object], passphrase: str, root: Path
) -> list[str]:
    """Sync helper: unwrap the content key, derive the 7z password, decrypt, and
    return the injected key NAMES (never values) — does NOT touch os.environ
    itself, mirroring ``_unlock_ro_password_sync``'s contract.
    """
    if not passphrase:
        raise ValueError("RO passphrase cannot be empty.")
    content_key = _unwrap_content_key_from_password(recipient, passphrase)
    try:
        password = _derive_v2_password(content_key)
    finally:
        del content_key

    bundle_path = root / RO_BUNDLE
    if not bundle_path.exists():
        raise RuntimeError(
            f"{RO_BUNDLE} not found in {root}. "
            "Redistribute the bundle generated by arm-ro-bundle-group.py."
        )
    try:
        text = decrypt_7z_bytes(bundle_path.read_bytes(), password, label=RO_BUNDLE)
    except Exception as exc:
        raise RuntimeError(
            f"RO bundle decryption failed after password-recipient unwrap: {exc}. "
            "The bundle may have been re-armed with a different content_key."
        ) from exc
    finally:
        password = ""  # noqa: F841  (reassign before del so name is always bound in finally)

    # fix-084: lock_ro() runs FIRST, unconditionally, immediately before injection (the
    # unwrap and bundle decrypt above have already succeeded), so a bundle rotation
    # exposing FEWER keys than the prior unlock can never strand an orphaned credential
    # in os.environ.
    all_vars = parse_env_text(text)
    lock_ro()
    injected = _inject_ro_env(all_vars)
    return injected


async def _unlock_ro_v3_password_recipient(
    recipient: Dict[str, object], passphrase: str, root: Path
) -> None:
    """Async wrapper: unwrap + decrypt off the event loop, then set RO session state.

    All-or-nothing: ``_inject_ro_env()`` (inside the sync helper) only runs after
    the unwrap AND the bundle decrypt both succeed — a wrong passphrase raises
    ``ValueError`` before anything touches ``os.environ``/``_RO_INJECTED_KEYS``.
    """
    global _RO_INJECTED_KEYS, _RO_LOADED
    loop = asyncio.get_running_loop()
    injected = await loop.run_in_executor(
        None, _unlock_ro_v3_password_recipient_sync, recipient, passphrase, root
    )
    _RO_INJECTED_KEYS = injected
    _RO_LOADED = True
    LOG.info(
        "RO unlock complete: %d variable(s) loaded (v3, password recipient).",
        len(injected),
    )


def decrypt_7z_bytes(raw_bytes: bytes, password: str, *, label: str = "archive") -> str:
    """Decrypt a password-protected single-file 7z archive from bytes, return content as str.

    Parameters
    ----------
    raw_bytes:
        Raw bytes of the .7z archive.
    password:
        Decryption password.
    label:
        Human-readable archive name used in error messages.

    Raises
    ------
    ValueError
        If the archive contains more or fewer than exactly one file.
    TypeError
        If *password* is wrong on an encrypted-header archive (garbled header parse).
    """
    try:
        import py7zr
        from py7zr import WriterFactory
    except ImportError:
        raise ImportError("py7zr is not installed. Run: python -m pip install py7zr")

    class _CapturingBytesIO(io.BytesIO):
        """BytesIO that preserves its contents across ``close()``.

        py7zr owns the WriterFactory file lifecycle and CLOSES each writer once
        extraction finishes (py7zr >= 1.1). A plain ``BytesIO`` then raises
        ``ValueError: I/O operation on closed file`` on a post-extract
        ``getvalue()``. Capturing the bytes on close keeps the contract working
        against py7zr versions that close the buffer AND those that don't.
        """

        def __init__(self) -> None:
            super().__init__()
            self.captured: bytes = b""

        def close(self) -> None:  # type: ignore[override]
            if not self.closed:
                self.captured = self.getvalue()
            super().close()

    class _MemWriter(WriterFactory):
        def __init__(self) -> None:
            self.buffers: Dict[str, _CapturingBytesIO] = {}

        def create(self, filename: str) -> _CapturingBytesIO:  # type: ignore[override]
            buf = _CapturingBytesIO()
            self.buffers[filename] = buf
            return buf

    writer = _MemWriter()
    with py7zr.SevenZipFile(io.BytesIO(raw_bytes), mode="r", password=password) as arc:
        names = arc.namelist()
        if len(names) != 1:
            raise ValueError(
                f"{label}: expected exactly one file, found {len(names)} ({names!r})"
            )
        arc.extractall(factory=writer)
    buf = writer.buffers[names[0]]
    # py7zr closes the writer after extraction (>=1.1) → read the captured bytes;
    # if a version leaves it open, getvalue() still works.
    data = buf.captured if buf.closed else buf.getvalue()
    return data.decode("utf-8")


# ---------------------------------------------------------------------------
# RW unlock tier (session-only, never keyring/disk)
# ---------------------------------------------------------------------------

RW_BUNDLE = "secrets-rw.7z"
_RW_LOADED = False
_RW_INJECTED_KEYS: list[str] = []   # names injected by the web-unlock path, so lock_rw clears exactly them

# ---------------------------------------------------------------------------
# RW mechanism artifact -- v2-only, no v3 multi-recipient schema for
# RW in scope. Discriminated by "mechanism":
#   {version:2, mechanism:"group", tenant_id, drive_id, drive_item_path, client_id}
# NO key material ships in the artifact. RW's back-compat default is the
# ARTIFACT FILE ITSELF being absent (today's flat secrets-rw.7z, no artifact)
# -- NOT a field being absent inside a present artifact, which is how RO's
# "keyvault" default works (see _rw_artifact_mechanism()'s docstring).
# ---------------------------------------------------------------------------
RW_KEY_ARTIFACT = "config.secrets-rw.local.json"


def _load_rw_artifact(root: Path) -> Dict[str, object]:
    """Load and return the raw artifact dict from RW_KEY_ARTIFACT.

    Raises FileNotFoundError when absent -- callers (unlock_rw_via_web(),
    unlock_rw(), api/secrets.py's _rw_artifact_mechanism()) treat that as the
    RW back-compat default: mechanism "password", today's flat secrets-rw.7z
    with no artifact at all. This is a DIFFERENT back-compat shape from RO's
    _load_ro_artifact() -- RW back-compat is artifact FILE absence, not a
    FIELD inside a present artifact being absent.
    """
    artifact = root / RW_KEY_ARTIFACT
    if not artifact.exists():
        raise FileNotFoundError(
            f"{RW_KEY_ARTIFACT} not found in {root}. Provision one with "
            "utilities/arm-rw-bundle-group.py to arm the group mechanism, or "
            "omit it entirely to keep using the password mechanism."
        )
    return json.loads(artifact.read_text(encoding="utf-8"))


def _rw_artifact_mechanism(data: Dict[str, object]) -> str:
    """Return the RW unlock mechanism declared by an artifact dict.

    Defaults to "password" when the "mechanism" field itself is absent from a
    PRESENT artifact -- distinct from the artifact FILE being absent, which
    callers handle themselves via FileNotFoundError (see _load_rw_artifact).
    Per D-06 the RW default is "password", NOT RO's "keyvault" default.
    """
    return str(data.get("mechanism") or "password")


def _resolve_rw_group_fields(data: Dict[str, object]) -> tuple[str, str, str, str]:
    """Return (tenant_id, drive_id, drive_item_path, client_id) for a v2 RW-group artifact.

    client_id is optional (artifacts written before this field existed carry
    none) -- callers fall back to the AZURE_CLIENT_ID env var when it's "".
    Mirrors _resolve_group_fields()'s RO analog; the one field-name divergence
    is group_id -> drive_id (a pre-resolved driveId
    keeps the frequent unlock path on the already-consented Files.Read.All
    scope, never resolving /teams/.../channels/.../filesFolder at unlock time).
    """
    return (
        str(data["tenant_id"]),
        str(data["drive_id"]),
        str(data["drive_item_path"]),
        str(data.get("client_id") or ""),
    )


async def unlock_rw_group_bound(
    root: Path, cfg, on_message: Optional[Callable[[str], None]] = None
) -> list[str]:  # cfg: AppConfig (avoid circular import); None resolves to AppConfig()
    """Authenticate against Entra, fetch the content_key from a pre-resolved
    SharePoint drive (a Teams private channel's document library) via
    Microsoft Graph, decrypt secrets-rw.7z.

    Trust model (server-side, Microsoft-enforced): the wrapped content_key is
    stored as a file in the drive backing a Teams private channel's SharePoint
    site. SharePoint's own membership-based ACL -- not client-side inspection
    of the token's ``groups`` claim (a strictly weaker check, deliberately
    rejected) -- gates the read. BOTH a 403 and a 404 mean "likely not a
    member" (private-channel sites may 404 to avoid confirming existence to
    non-members) and surface as a single
    clean AuthError with fixed user-facing copy.

    The fetch is driveId-addressed (``drive_id`` resolved once, at arm time,
    by utilities/arm-rw-bundle-group.py) rather than resolved via
    /teams/.../channels/.../filesFolder at unlock time -- keeps this frequent
    path on the already-consented Files.Read.All scope.
    Never calls a /teams or /channels endpoint.

    Auth sequence: acquire_token_silent() first (D-07 -- the click must
    trigger no new authentication step); on cache miss, device-code flow.
    When *on_message* is given, the device-code instructions stream to it
    instead of stderr (same contract as ``unlock_ro_group_bound``); the CLI
    path passes None and keeps the stderr print. Fails fast (no device-code
    block) when nobody can answer one (no on_message, no TTY/Jupyter).

    FAIL CLOSED: unlike the legacy password-path
    ``_unlock_rw_sync()``, a missing artifact/bundle here always raises --
    never a warning-and-return.

    ALL-OR-NOTHING (fix-084): ``lock_rw()`` runs unconditionally FIRST, right
    before injection -- so a bundle rotation exposing FEWER keys than the
    prior unlock can never strand an orphaned credential in os.environ, and a
    FAILED re-unlock (which raises before this point) never clears a working
    prior session. MEMORY-ONLY: never keyring, never disk.

    The content_key and derived password are NEVER logged, cached, or
    persisted. Returns the list of injected key NAMES (never values).
    """
    import asyncio
    import os
    import sys

    from shared.auth import AuthError, get_public_app
    from shared.http import bearer_headers, make_client

    if cfg is None:
        from shared.config import AppConfig
        cfg = AppConfig()

    # Load artifact first so we can validate mechanism before touching Graph.
    data = _load_rw_artifact(root)
    if _rw_artifact_mechanism(data) != "group":
        raise RuntimeError(
            f"{RW_KEY_ARTIFACT} in {root} does not declare mechanism 'group' -- "
            "unlock_rw_group_bound() only handles the group mechanism. Re-arm "
            "with utilities/arm-rw-bundle-group.py, or remove the artifact to "
            "use the password mechanism."
        )
    tenant_id, drive_id, drive_item_path, artifact_client_id = _resolve_rw_group_fields(data)

    # The artifact's own client_id wins when present -- whichever app was
    # actually used to arm this bundle, recorded at arm time rather than
    # trusted to match whatever AZURE_CLIENT_ID happens to be at unlock time.
    client_id = artifact_client_id or os.environ.get("AZURE_CLIENT_ID", "")
    if not client_id:
        raise RuntimeError(
            "No client_id recorded in the RW artifact and AZURE_CLIENT_ID is "
            "not set. Set AZURE_CLIENT_ID to the custom single-tenant "
            f"public-client app registered in tenant {tenant_id}, held as a "
            "member of the RW decrypt admin group."
        )

    LOG.info(
        "RW model: GROUP-BOUND (Entra group / SharePoint) -- authenticating against tenant %s",
        tenant_id,
    )
    print(
        f"[secrets] RW model: GROUP-BOUND (Entra group) -- authenticating for tenant {tenant_id}",
        file=sys.stderr,
    )

    app = get_public_app(tenant_id, client_id, cfg)
    graph_scope = "https://graph.microsoft.com/.default"

    loop = asyncio.get_running_loop()

    def _acquire_sync(on_message: Optional[Callable[[str], None]] = None) -> dict:
        """Silent first (D-07 -- an explicit click must never trigger a new
        authentication step on the frequent path), then device-code for
        headless first-run."""
        accounts = app.get_accounts()
        if accounts:
            result = app.acquire_token_silent([graph_scope], account=accounts[0])
            if result and "access_token" in result:
                return result

        # No warm silent token and nobody to show a device code to (no web SSE
        # consumer, no TTY/Jupyter) -- fail fast instead of blocking an
        # unattended caller for the full device-code timeout.
        if on_message is None and not _interactive():
            raise AuthError(
                "RW group unlock requires an interactive session (no TTY/"
                "Jupyter and no web consumer) -- device-code auth cannot be "
                "completed unattended. Run interactively once to warm the "
                "MSAL token cache, or complete the unlock via the FORGE UI, "
                "before running in a background/scheduled context."
            )

        flow = app.initiate_device_flow(scopes=[graph_scope])
        if "error" in flow:
            raise AuthError(
                f"Device-code flow initiation failed: {flow.get('error')} -- "
                f"{flow.get('error_description', '')}"
            )
        if on_message is not None:
            on_message(json.dumps({
                "message": flow["message"],
                "verification_uri": flow.get("verification_uri", ""),
                "user_code": flow.get("user_code", ""),
            }))
        else:
            print(flow["message"], file=sys.stderr, flush=True)
        result = app.acquire_token_by_device_flow(flow)
        return result

    try:
        result = await loop.run_in_executor(None, _acquire_sync, on_message)
    except AuthError:
        raise
    except Exception as exc:
        raise AuthError(f"RW group token acquisition error: {exc}") from exc

    if "error" in result:
        err = result.get("error", "unknown")
        desc = result.get("error_description", "")
        # The raw MSAL/AADSTS fields (Trace ID/Correlation ID/Timestamp live
        # inside error_description) are preserved HERE, server-side only, as
        # lazy %s args -- they must never reach the Activity Log unfiltered
        # (fix-083 pattern). ui_status="suppress" overrides RingBufferHandler's
        # WARNING+ safety net so this raw-text record stays disk-only.
        LOG.error(
            "unlock_rw_group_bound token acquisition failed: %s: %s",
            err, desc,
            extra={"ui_status": "suppress"},
        )
        raise AuthError(
            f"RW group unlock authentication failed: {err}. Ensure "
            f"AZURE_CLIENT_ID is a custom single-tenant app in tenant {tenant_id}."
        )

    access_token = result["access_token"]

    graph_url = (
        f"https://graph.microsoft.com/v1.0/drives/{drive_id}"
        f"/root:/{drive_item_path}:/content"
    )
    async with make_client(cfg) as client:
        # Graph's /root:/{path}:/content always 302s to a pre-authenticated
        # @microsoft.graph.downloadUrl -- make_client()'s shared client does
        # not set follow_redirects (httpx defaults False), so this needs it.
        resp = await client.get(
            graph_url, headers=bearer_headers(access_token), follow_redirects=True
        )

    if resp.status_code in (403, 404):
        # Fixed user-facing copy -- it never claims which
        # status code fired, only the outcome (SharePoint may 404 to avoid
        # confirming existence to non-members).
        raise AuthError(
            "Access denied — your account can see this file in SharePoint but "
            "is not a member of the RW decrypt admin group. Contact an "
            "administrator to add your account to the group."
        )
    if resp.status_code != 200:
        raise RuntimeError(
            f"Failed to fetch RW content key from drive {drive_id} "
            f"({drive_item_path!r}): HTTP {resp.status_code} {resp.text[:200]!r}."
        )

    try:
        content_key: bytes = base64.b64decode(resp.content.decode("utf-8").strip())
    except Exception as exc:
        raise RuntimeError(
            f"Drive item {drive_item_path!r} is not valid base64: {exc}"
        ) from exc

    # Derive password (never log or persist content_key or password).
    password = ""
    try:
        password = _derive_v2_password(content_key)
    finally:
        del content_key

    bundle_path = root / RW_BUNDLE
    if not bundle_path.exists():
        # Fixed user-facing copy -- it names the real
        # producer. FAILS CLOSED -- must not adopt _unlock_rw_sync()'s legacy
        # warn-and-continue branch.
        raise RuntimeError(
            f"RW group-bundle not found in {root}. Run "
            "utilities/arm-rw-bundle-group.py to provision the SharePoint "
            "content-key and secrets-rw.7z for this mechanism."
        )

    try:
        text = decrypt_7z_bytes(bundle_path.read_bytes(), password, label=RW_BUNDLE)
    except Exception as exc:
        raise RuntimeError(
            f"RW bundle decryption failed after group drive fetch: {exc}. The "
            "bundle may have been re-armed with a different content_key -- "
            "re-run arm-rw-bundle-group.py and redistribute secrets-rw.7z."
        ) from exc
    finally:
        password = ""  # noqa: F841  (reassign before del so name is always bound in finally)

    # All-or-nothing inject: nothing above this point has touched os.environ
    # or _RW_INJECTED_KEYS. Use RW's own direct os.environ loop (NOT
    # _inject_ro_env() -- RO-specific AUTO_RW/keyring branching has no RW
    # equivalent), matching _unlock_rw_via_web_sync()'s existing pattern.
    all_vars = parse_env_text(text)
    lock_rw()  # fix-084: unconditional, FIRST -- see _unlock_rw_via_web_sync
    names: list[str] = []
    for key, value in all_vars.items():
        os.environ[key] = value     # session memory ONLY -- never keyring, never disk
        names.append(key)
    global _RW_INJECTED_KEYS, _RW_LOADED
    _RW_INJECTED_KEYS = names
    _RW_LOADED = True

    LOG.info("RW unlock complete: %d variable(s) loaded (group-bound, SharePoint).", len(names))
    return names


def _interactive() -> bool:
    """True iff a raw stdin prompt (getpass/input) can plausibly be answered by a human.

    Requires an actual TTY on stdin -- a headless papermill/nbconvert run imports
    ipykernel/IPython into sys.modules but has no attached human and no real TTY, so
    module-presence alone is not sufficient (it previously let such runs pass this
    gate and then hang on getpass.getpass()/device-code with nobody to answer).

    fix-058: this check is a HEURISTIC and has a second confirmed false-positive
    beyond the ipykernel one above -- a process launched with a hidden/no-window
    console (e.g. START-FORGE.vbs's ``cmd /c ... 0, False``) still gets a
    real console object with a real ``sys.stdin`` handle, so ``isatty()`` reports
    True even though no human is present to answer a prompt. Do NOT special-case
    that condition here -- it cannot be distinguished from a genuine interactive
    terminal by inspecting stdin alone, and this function's contract for
    CLI/notebook callers (who DO have a real human at a real TTY) must stay
    exactly as-is. The FORGE server process instead sets a separate,
    orthogonal marker (see ``mark_headless_server_mode()``/
    ``_headless_server_mode()`` below) that the web-unlock dispatch functions
    check BEFORE ever consulting this function for the password branch --
    scoped narrowly to "am I the FORGE server process," not folded into this
    general-purpose TTY heuristic.
    """
    import sys
    try:
        if sys.stdin is not None and sys.stdin.isatty():
            return True
    except Exception:
        pass
    return "IPython" in sys.modules and "ipykernel" not in sys.modules


# fix-058 Layer 2 — process-level marker set once by server.py's FastAPI
# lifespan startup hook. An HTTP request handler process has NO business ever
# prompting stdin for a passphrase, independent of whatever _interactive()'s
# TTY heuristic reports for the underlying OS process (a hidden/no-window
# console still reports isatty() True -- see _interactive()'s docstring).
# Checked by unlock_ro_via_web()/_unlock_ro_v3_via_web() BEFORE _interactive()
# for the password branch, so it covers every caller that can run inside the
# live FORGE server process (the /unlock-ro SSE endpoint AND
# shared.config.ensure_secrets_loaded(), both of which reach this dispatch)
# without touching _interactive()'s own body/contract for CLI/notebook callers.
_HEADLESS_SERVER_MODE = False


def mark_headless_server_mode() -> None:
    """Mark this process as the FORGE server (fix-058) -- call once, at FastAPI
    startup (server.py's ``_lifespan()``), never from a CLI/notebook/script
    entry point. Idempotent; safe to call more than once."""
    global _HEADLESS_SERVER_MODE
    _HEADLESS_SERVER_MODE = True


def _headless_server_mode() -> bool:
    return _HEADLESS_SERVER_MODE


GETPASS_TIMEOUT_SECONDS = 60.0


def _getpass_sync_with_timeout(prompt: str, timeout: Optional[float] = None) -> str:
    """``getpass.getpass()`` with a hard wall-clock timeout — boost-003, fix-058.

    ``_interactive()`` gates entry (isatty()/IPython check) but that check can
    itself false-positive in a non-interactive launch context (its own history:
    module-presence alone previously passed a headless papermill/nbconvert run;
    fix-058 found a SECOND false-positive: a hidden/no-window console launched
    via ``cmd /c ... 0, False`` in a .vbs wrapper still allocates a real console
    object with a real (but unattended) stdin handle, so ``isatty()`` correctly
    reports True even though no human can ever answer the prompt). This is the
    last-line-of-defense backstop: if a false-positive gate lets a genuinely
    unattended process reach here, the process fails loudly after *timeout*
    seconds instead of hanging forever on stdin with nobody to answer.

    fix-058: this MUST NOT use ``concurrent.futures.ThreadPoolExecutor`` in any
    form — not even a bare, non-context-managed one. Two independent failure
    modes, both real, both confirmed:
      1. The ORIGINAL bug: ``with ThreadPoolExecutor(...) as pool:`` — when
         ``future.result(timeout=...)`` raises ``TimeoutError``, unwinding
         through the ``with`` block's ``__exit__`` calls
         ``pool.shutdown(wait=True)`` BEFORE the ``except`` clause's
         ``raise RuntimeError(...)`` can propagate. ``shutdown(wait=True)``
         JOINS the still-running (wedged) getpass worker thread — which never
         returns, because nobody is present to answer stdin — so the
         "bounded" timeout was never actually bounded: the process hangs
         forever inside ``__exit__``, and the RuntimeError is constructed but
         never raised. Confirmed live: FORGE launched headless via
         START-FORGE.vbs deadlocked here, starving the asyncio
         default-executor pool across repeated retries and causing silent,
         unlogged ARM PIM activation failures.
      2. Losing the ``with`` block does NOT fix it either — CPython registers
         an ``atexit`` hook (``concurrent.futures.thread._python_exit``) that
         unconditionally JOINS every ``ThreadPoolExecutor`` worker thread ever
         created, tracked in a module-level ``_threads_queues`` registry,
         regardless of whether ``.shutdown()`` was ever called on their pool.
         A leaked bare ``ThreadPoolExecutor`` worker therefore still hangs
         interpreter/process shutdown — deferred from "this call" to "process
         exit," same failure class. Confirmed via
         ``concurrent.futures.thread._python_exit`` source: it unconditionally
         ``t.join()``s every registered thread with no timeout.
      Only ``threading.Thread(daemon=True)`` sidesteps both: a daemon thread
      is explicitly exempted from Python's interpreter-shutdown join, so a
      leaked prompt thread cannot block process exit, and it carries no
      pool/registry state to leak into either.

      Safety of leaving the daemon thread running detached forever (rather
      than capping the count): investigation confirmed
      ``getpass.getpass()`` on Windows blocks via ``msvcrt.getwch()``, a
      C-implemented blocking OS console read — CPython releases the GIL for
      the duration of any such blocking syscall (standard behavior for
      C-implemented I/O), so a leaked daemon thread blocked in
      ``msvcrt.getwch()`` holds no GIL and cannot itself re-freeze the
      process. The asyncio default-executor SLOT this function occupies via
      its caller's ``run_in_executor(None, ...)`` IS released the moment this
      function returns/raises (see Test 2 in
      tests/test_shared_secrets_ro.py) — only the harmless, GIL-free daemon
      thread leaks, not any pool resource. No module-level leak counter/cap
      is needed under this confirmed condition; do not add one without first
      re-confirming the GIL-release premise still holds (e.g. after a Python
      version bump changes ``getpass``'s platform backend).

    *timeout* defaults to the module-level ``GETPASS_TIMEOUT_SECONDS`` — read at
    call time (not bound as a default-arg value) so tests can monkeypatch it.
    """
    if timeout is None:
        timeout = GETPASS_TIMEOUT_SECONDS
    import queue
    import threading
    import getpass as _getpass_mod

    result_q: "queue.Queue[tuple[bool, object]]" = queue.Queue(maxsize=1)

    def _run() -> None:
        try:
            result_q.put((True, _getpass_mod.getpass(prompt)))
        except BaseException as exc:  # noqa: BLE001 - re-raise verbatim in the caller
            result_q.put((False, exc))

    worker = threading.Thread(target=_run, daemon=True, name="getpass-timeout-worker")
    worker.start()
    worker.join(timeout=timeout)

    if worker.is_alive():
        # Thread keeps running detached in the background (daemon=True means it
        # does NOT block interpreter/process shutdown, unlike a
        # ThreadPoolExecutor worker — see the safety argument above).
        raise RuntimeError(
            f"Passphrase prompt timed out after {timeout:.0f}s with no input — "
            "no interactive operator answered stdin. This session will now fail "
            "closed instead of hanging indefinitely."
        )

    ok, value = result_q.get_nowait()
    if not ok:
        raise value  # type: ignore[misc]  # re-raise the worker's original exception (e.g. EOFError)
    return value  # type: ignore[return-value]


_EXPORT_PREFIX_RE = re.compile(r"^export\s+")
_INLINE_COMMENT_RE = re.compile(r"\s+#.*$")
_AFTER_CLOSING_QUOTE_RE = re.compile(r"^\s*(#.*)?$")


def _dotenv_pairs(text: str):
    """Yield (key, raw_value) for every ``KEY=...`` line: BOM dropped, ``export `` prefix dropped."""
    if text.startswith("\ufeff"):
        text = text[1:]
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = _EXPORT_PREFIX_RE.sub("", line, count=1)
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        yield key.strip(), value.strip()


def _dotenv_value(raw: str) -> str:
    """Value rules (dotenv convention). Returns "" for an unset value.

    - empty, or starting with ``#``: unset (``KEY=  # fill me``).
    - starts with a quote whose matching closing quote is followed only by whitespace and an
      optional `` # comment``: the text between the quotes, verbatim (a ``#`` inside survives).
    - otherwise: a `` # comment`` (whitespace then ``#``) is stripped (OD-4=A: an unquoted value
      is truncated there); matching surrounding quotes are removed; an unbalanced quote, or text
      glued to the closing quote, is kept verbatim. No escape processing.
    """
    if not raw or raw.startswith("#"):
        return ""
    if raw[0] in ("'", '"'):
        end = raw.find(raw[0], 1)
        if end != -1:
            rest = raw[end + 1:]
            if rest == "" or (rest[0].isspace() and _AFTER_CLOSING_QUOTE_RE.match(rest)):
                return raw[1:end]
    value = _INLINE_COMMENT_RE.sub("", raw).strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        value = value[1:-1]
    return value


def parse_env_text(text: str) -> Dict[str, str]:
    """Parse KEY=VALUE lines from .env text; return a dict of non-empty pairs.

    Accepts a leading UTF-8 BOM, an ``export `` prefix, CRLF, quoted values (a ``#`` inside
    quotes is data), and trailing `` # comments``. An unquoted value containing whitespace then
    ``#`` is truncated at the ``#``: quote such values. The last duplicate wins.

    This is the single canonical implementation; all other copies import from here
    (gate: tests/test_env_parser_hardening.py).
    """
    out: Dict[str, str] = {}
    for key, raw in _dotenv_pairs(text):
        value = _dotenv_value(raw)
        if key and value:
            out[key] = value
    return out


def parse_env_keys(text: str) -> set:
    """Every KEY named in .env text, including keys whose value is blank. Same line rules as parse_env_text."""
    return {key for key, _raw in _dotenv_pairs(text) if key}


# Private alias so call-sites within this module keep working unchanged.
_parse_env_text = parse_env_text


def _unlock_rw_sync(root: Path) -> None:
    bundle = root / RW_BUNDLE
    if not bundle.exists():
        # Migration / legacy fallback. No RW bundle on this host yet — but the RW
        # creds may already be in the session env (routed to the DPAPI keyring by a
        # legacy .env.7z import). Defer to those rather than hard-failing the action:
        # the subsequent getenv_required() succeeds if they are present, and reports
        # clearly if they are not. Emit a least-privilege WARNING so the operator
        # knows RW creds are NOT being unlocked on demand (they sit at rest in the
        # keyring) — create secrets-rw.7z to enable the session-only RW tier.
        LOG.warning(
            "%s not found in %s — RW credentials will be sourced from the existing "
            "session env/keyring (legacy provisioning), NOT unlocked on demand. "
            "Create %s to enable the session-only RW tier (RW creds off the keyring).",
            RW_BUNDLE, root, RW_BUNDLE,
        )
        return
    if not _interactive():
        raise RuntimeError(
            "RW unlock requires an interactive session (no TTY / Jupyter frontend). "
            "Run destructive actions interactively, not in a background/concurrent phase."
        )
    passphrase = _getpass_sync_with_timeout("RW passphrase: ")
    if not passphrase:
        raise RuntimeError("RW passphrase cannot be empty.")
    try:
        content = decrypt_7z_bytes(bundle.read_bytes(), passphrase, label=RW_BUNDLE)
    except (FileNotFoundError, RuntimeError):
        raise
    except Exception as exc:                 # py7zr surfaces a wrong password as a low-level parse error
        raise RuntimeError("RW passphrase incorrect (bundle decryption failed).") from exc
    for key, value in _parse_env_text(content).items():
        os.environ[key] = value              # session memory ONLY — never keyring, never disk


async def unlock_rw(root: Optional[Path] = None) -> None:
    """Lazily decrypt the RW bundle into process env. Prompts once per process
    for the password mechanism (unchanged, legacy bundle-absent WARNING branch
    intact); for the group mechanism (config.secrets-rw.local.json present,
    mechanism:"group"), performs the silent-MSAL-then-Graph-fetch unlock
    instead of prompting for a passphrase that does not exist -- so the
    incident-response scripts and the notebook RW cell keep working on a
    group-armed host.

    Idempotent (the ``_RW_LOADED`` short-circuit above applies to BOTH
    mechanisms unchanged). NEVER writes to the keyring or disk. Raises if
    non-interactive or on a wrong passphrase (password mechanism; clean
    RuntimeError, not a raw py7zr error) / non-interactive context (group
    mechanism).

    Under the group mechanism there is no passphrase, so the interactive gate
    below is the ONLY thing preserving the invariant that RW never unlocks in
    a background phase (D-07) -- a silent MSAL token from RO's warm cache
    would otherwise satisfy the whole flow unattended. This check runs BEFORE
    any token acquisition or Graph call.
    """
    global _RW_LOADED
    if _RW_LOADED:
        return
    import asyncio
    loop = asyncio.get_running_loop()
    r = root or _resolve_secrets_dir()

    try:
        data = _load_rw_artifact(r)
        mechanism = _rw_artifact_mechanism(data)
    except FileNotFoundError:
        mechanism = "password"

    if mechanism == "group":
        if not _interactive():
            raise RuntimeError(
                "RW cannot unlock in a background or concurrent context under "
                "the group mechanism (no passphrase to gate on -- the "
                "interactive check is the only safeguard preserving this "
                "invariant). Run this interactively, or unlock RW through the "
                "FORGE UI."
            )
        await unlock_rw_group_bound(r, cfg=None, on_message=None)
    else:
        await loop.run_in_executor(None, _unlock_rw_sync, r)
    _RW_LOADED = True


# ---------------------------------------------------------------------------
# Web RW unlock — the EXPLICIT loopback variant (ADR 2026-06-23, Accepted).
# Decrypts the RW bundle into process env (session memory ONLY) when the
# operator supplies the passphrase over a 127.0.0.1 request. This is a
# DIFFERENT, deliberate code path from the TTY `unlock_rw()` — its
# non-interactive refusal stays intact for every background/concurrent caller
# (the trust boundary). RW values never touch disk/keyring/logs/responses.
# ---------------------------------------------------------------------------

def _unlock_rw_via_web_sync(passphrase: str, root: Path) -> list[str]:
    if not passphrase:
        raise ValueError("RW passphrase cannot be empty.")
    bundle = root / RW_BUNDLE
    if not bundle.exists():
        raise RuntimeError(
            f"{RW_BUNDLE} not found in {root} — no RW bundle to unlock on this host. "
            f"Create it with utilities/make-rw-bundle.py (writes "
            f"%USERPROFILE%\\.secops-forge\\{RW_BUNDLE}) to enable the session-only RW tier."
        )
    try:
        content = decrypt_7z_bytes(bundle.read_bytes(), passphrase, label=RW_BUNDLE)
    except (FileNotFoundError, RuntimeError, ValueError):
        raise
    except Exception as exc:                 # py7zr surfaces a wrong password as a low-level parse error
        raise RuntimeError("RW passphrase incorrect (bundle decryption failed).") from exc
    # All-or-nothing: nothing above this point has touched os.environ or _RW_INJECTED_KEYS
    # (every step above that can raise -- bundle read, decrypt -- has already succeeded).
    # fix-084: lock_rw() runs FIRST, unconditionally, right here -- so a bundle rotation
    # exposing FEWER keys than the prior unlock can never strand an orphaned credential in
    # os.environ; the tracking list always starts from a known-empty state before this
    # unlock's keys are recorded.
    lock_rw()
    names: list[str] = []
    for key, value in _parse_env_text(content).items():
        os.environ[key] = value              # session memory ONLY — never keyring, never disk, never logged
        names.append(key)
    return names


async def unlock_rw_via_web(
    passphrase: Optional[str] = None,
    root: Optional[Path] = None,
    cfg=None,
    on_message: Optional[Callable[[str], None]] = None,
) -> list[str]:
    """Dispatch to the correct RW unlock mechanism for the artifact present.

    Single entry point -- api/secrets.py calls this and this alone; no caller
    branches on ``mechanism`` itself (mirrors ``unlock_ro_via_web()``). Reads
    RW_KEY_ARTIFACT's "mechanism" field via ``_load_rw_artifact()`` /
    ``_rw_artifact_mechanism()``; treats the ARTIFACT FILE ITSELF being absent
    (today's flat secrets-rw.7z, no artifact) as mechanism "password" -- the
    RW back-compat default, distinct from RO's "keyvault" default (which
    activates when a FIELD inside a present artifact is absent).

    For "password", *passphrase* must be supplied -- today's behavior, run via
    ``_unlock_rw_via_web_sync`` byte-for-byte unchanged (including the
    empty-passphrase ValueError). For "group", *passphrase* is ignored and
    ``unlock_rw_group_bound()`` runs instead (D-07 -- explicit click, no
    passphrase, no new sign-in on the frequent path). Any other declared
    mechanism raises RuntimeError naming the value and the two supported
    mechanisms (fail closed -- no silent degrade to password).

    Returns the list of injected key NAMES (never values). Sets the process RW
    state so the TTY ``unlock_rw()`` becomes a no-op. NEVER writes to
    keyring/disk; never logs the passphrase.
    """
    global _RW_LOADED, _RW_INJECTED_KEYS
    import asyncio
    loop = asyncio.get_running_loop()
    # FORGE/portable web-RW path (api/secrets.py calls this with no root) --
    # must resolve through the layered resolver, not a bare _repo_root(), or
    # a per-user make-rw-bundle-written secrets-rw.7z is never found.
    r = root or _resolve_secrets_dir()

    try:
        data = _load_rw_artifact(r)
        mechanism = _rw_artifact_mechanism(data)
    except FileNotFoundError:
        mechanism = "password"

    if mechanism == "password":
        # _unlock_rw_via_web_sync's own `if not passphrase: raise ValueError(...)`
        # treats "" identically to None -- coerce here only to satisfy
        # run_in_executor's str-typed positional arg, not to change behavior.
        names = await loop.run_in_executor(None, _unlock_rw_via_web_sync, passphrase or "", r)
        _RW_INJECTED_KEYS = names
        _RW_LOADED = True
        return list(names)
    elif mechanism == "group":
        # unlock_rw_group_bound() itself sets _RW_INJECTED_KEYS/_RW_LOADED on
        # success (its own all-or-nothing inject) -- no double-set here.
        names = await unlock_rw_group_bound(r, cfg, on_message=on_message)
        return list(names)
    else:
        raise RuntimeError(
            f"Unknown RW mechanism {mechanism!r} declared in {RW_KEY_ARTIFACT} "
            "-- supported mechanisms are 'password' and 'group'."
        )


def lock_rw() -> None:
    """Remove the web-injected RW credentials from process env. Idempotent.

    Only pops keys currently in ``_RW_INJECTED_KEYS`` -- never a key that was never
    tracked. Called both by the /lock-rw route AND, unconditionally, by
    ``_unlock_rw_via_web_sync`` immediately before it injects (fix-084) -- so the
    tracking list can never drift from what is actually resident in os.environ
    across a bundle rotation.
    """
    global _RW_LOADED, _RW_INJECTED_KEYS
    for key in _RW_INJECTED_KEYS:
        os.environ.pop(key, None)
    _RW_INJECTED_KEYS = []
    _RW_LOADED = False
    token_claims.clear()  # I-2: permission names observed under the credentials just dropped (every lock path)


def rw_injected_keys() -> list[str]:
    """Names of the currently web-unlocked RW credentials (never values)."""
    return list(_RW_INJECTED_KEYS)


# ---------------------------------------------------------------------------
# AUTO_RW on-demand loader (non-interactive keyring read)
# ---------------------------------------------------------------------------

_AUTO_RW_LOADED = False
_AUTO_RW_LOCK: asyncio.Lock = asyncio.Lock()


def _load_auto_rw_sync() -> None:
    """Inject AUTO_RW keys from the DPAPI keyring into os.environ (sync helper)."""
    try:
        import keyring as _kr
    except ImportError:
        # Automated-write callers have no operator watching — make the missing dep
        # observable rather than silently leaving AUTO_RW unloaded.
        LOG.warning("keyring not installed — AUTO_RW creds unavailable for the automated write tier.")
        return

    from shared.config import KEYRING_SERVICE, KEYRING_KEYS_SENTINEL

    keys_str = _kr.get_password(KEYRING_SERVICE, KEYRING_KEYS_SENTINEL) or ""
    all_keys = [k for k in keys_str.split(",") if k and k != KEYRING_KEYS_SENTINEL]
    auto_keys = [k for k in all_keys if is_auto_rw(k)]
    if not auto_keys:
        return
    for key in auto_keys:
        val = _kr.get_password(KEYRING_SERVICE, key)
        if val:
            os.environ[key] = val
            LOG.debug("AUTO_RW: loaded %s from keyring into process env.", key)


async def load_auto_rw(root: Optional[Path] = None) -> None:  # noqa: ARG001
    """Inject AUTO_RW credentials from the DPAPI keyring into os.environ.

    Non-interactive (no getpass, no TTY requirement). Idempotent — does nothing
    on a second call. If the keyring is unavailable or has no AUTO_RW keys,
    returns quietly (AUTO_RW is optional; the caller's getenv_required will
    report missing vars if needed). Never writes to the keyring or disk.

    Thread/concurrency safety: uses asyncio.Lock with double-checked locking,
    mirroring the threading.Lock pattern in shared/auth._get_token_cache().
    The outer check avoids acquiring the lock on the hot path (already loaded);
    the inner check closes the TOCTOU race when two concurrent callers both see
    _AUTO_RW_LOADED=False before either acquires the lock.
    """
    global _AUTO_RW_LOADED
    if _AUTO_RW_LOADED:          # fast path — no lock on hot path
        return
    async with _AUTO_RW_LOCK:
        if _AUTO_RW_LOADED:      # double-check inside lock — mirrors _get_token_cache()
            return
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, _load_auto_rw_sync)
        _AUTO_RW_LOADED = True
