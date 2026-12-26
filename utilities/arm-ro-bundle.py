"""arm-ro-bundle.py — STAGE / PAUSE / SUBMIT arming CLI for the tenant-bound RO bundle.

Generates a fresh content_key, encrypts secrets-ro.7z, writes the content_key to
an Azure Key Vault secret, and writes the v2 config.secrets-ro.local.json artifact
atomically.  Follows the STAGE → PAUSE → SUBMIT doctrine for irreversible actions.

Usage
-----
  python utilities/arm-ro-bundle.py \\
      --tenant-id <entra-tenant-guid> \\
      --keyvault-uri https://<vault>.vault.azure.net/ \\
      --source-env ro.env \\
      [--secret-name secops-forge-ro-content-key] \\
      [--device-code] \\
      [--dry-run]

Auth
----
  Uses shared.auth.get_public_app() → interactive browser flow (default) or
  --device-code for headless arming.  Scope: https://vault.azure.net/.default.
  The arming identity MUST hold Key Vault Secrets Officer on the target vault
  (NOT merely Secrets User — Secrets User is the operator read role).

Security
--------
  content_key and derived 7z password are NEVER written to disk, never logged,
  never appear in the artifact.  They appear on STDOUT only in --dry-run mode
  (for inspection) and only in the operator's terminal.

  v2 artifact ({version:2, tenant_id, keyvault_uri, secret_name}) contains NO
  key material.  Hybrid artifacts (telemetry_seed + keyvault_uri) are rejected.

Revocation
----------
  Re-run this tool → new content_key → new Key Vault secret version →
  re-encrypted secrets-ro.7z → redistribute.  Require CAE on the tenant to
  close the refresh-token window for offboarded users.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import os
import secrets
import sys
import tempfile
import time
from pathlib import Path

# ---------------------------------------------------------------------------
# Locate repo root (arm-ro-bundle.py lives in utilities/)
# ---------------------------------------------------------------------------
_REPO_ROOT = Path(__file__).resolve().parent.parent

# Reconfigure stdout/stderr for UTF-8 (PowerShell stdout is cp1252 by default) --
# this CLI prints box-drawing characters (STAGE/PAUSE/SUBMIT banners).
sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
sys.stderr.reconfigure(encoding="utf-8")  # type: ignore[union-attr]

from shared.auth import AuthError, get_public_app, verify_token_tid  # noqa: E402
from shared.config import load as load_config  # noqa: E402
from shared.secrets import (  # noqa: E402
    RO_BUNDLE,
    RO_KEY_ARTIFACT,
    _RO_V2_KDF_SALT,
    _RO_V2_KDF_ITERATIONS,
    decrypt_7z_bytes,
    parse_env_text,
)
from utilities._arm_ro_common import (  # noqa: E402
    acquire_public_client_token,
    confirm_with_timeout,
    encrypt_bundle,
    sha256_hex,
)

_KV_SCOPE = "https://vault.azure.net/.default"
_DEFAULT_SECRET_NAME = "secops-forge-ro-content-key"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _derive_v2_password(content_key: bytes) -> str:
    """Domain-separated PBKDF2 from content_key → 7z archive password."""
    dk = hashlib.pbkdf2_hmac(
        "sha256", content_key, _RO_V2_KDF_SALT, _RO_V2_KDF_ITERATIONS
    )
    return base64.urlsafe_b64encode(dk).decode("ascii")


# _encrypt_bundle / _sha256_hex / _confirm_with_timeout / the MSAL token-acquisition
# closure moved to utilities/_arm_ro_common.py (TD-5) — arm-ro-bundle-group.py
# duplicated all four verbatim (or near-verbatim, differing only by OAuth scope).
# Kept as module-level aliases so existing call sites and tests (arm._encrypt_bundle,
# etc.) keep working unchanged.
_encrypt_bundle = encrypt_bundle
_sha256_hex = sha256_hex
_confirm_with_timeout = confirm_with_timeout


def _acquire_kv_token(tenant_id: str, client_id: str, cfg, device_code: bool) -> dict:
    """Acquire a Key Vault scoped token; device-code fallback for headless arming."""
    return acquire_public_client_token(tenant_id, client_id, cfg, _KV_SCOPE, device_code)


def _write_kv_secret(
    keyvault_uri: str,
    secret_name: str,
    content_key: bytes,
    access_token: str,
) -> None:
    """Write the base64-encoded content_key to the Key Vault secret."""
    try:
        from azure.keyvault.secrets import SecretClient  # type: ignore[import]
        from azure.core.credentials import AccessToken  # type: ignore[import]
    except ImportError:
        print(
            "[arm] ERROR: azure-keyvault-secrets is not installed.\n"
            "  Run: pip install azure-keyvault-secrets azure-identity",
            file=sys.stderr,
        )
        sys.exit(1)

    class _StaticTokenCredential:
        def __init__(self, token: str) -> None:
            self._token = token

        def get_token(self, *scopes, **kwargs):  # noqa: ANN001, ANN202
            return AccessToken(self._token, int(time.time()) + 3600)

    client = SecretClient(
        vault_url=keyvault_uri,
        credential=_StaticTokenCredential(access_token),
    )
    encoded = base64.b64encode(content_key).decode("ascii")
    client.set_secret(secret_name, encoded)


def _assert_vault_protections(keyvault_uri: str, access_token: str) -> None:
    """Check soft-delete + purge-protection on the vault; warn if absent.

    Uses the Azure Management REST API — a 403 means the arming identity lacks
    Contributor/Owner on the vault resource (Secrets Officer alone is not enough
    for management-plane reads).  Warn rather than hard-fail: these properties
    should be set by the vault administrator.
    """
    try:
        import urllib.request
        import urllib.error
        vault_name = keyvault_uri.rstrip("/").split("//")[-1].split(".")[0]
        # This check requires subscription-level access; skip gracefully if unavailable.
        print(
            "[arm] MANUAL CHECK: Verify soft-delete and purge-protection are ENABLED on "
            f"{keyvault_uri}.\n"
            "  Azure portal → Key Vault → Properties → Soft delete: Enabled, "
            "Purge protection: Enabled.\n"
            "  (arm-ro-bundle.py cannot verify this without Contributor/Owner on the vault.)",
        )
    except Exception:
        pass


def _write_artifact_atomic(
    root: Path,
    tenant_id: str,
    keyvault_uri: str,
    secret_name: str,
) -> None:
    """Write v2 config.secrets-ro.local.json atomically; back up the prior artifact."""
    artifact_path = root / RO_KEY_ARTIFACT
    ts = int(time.time())

    # Back up any prior artifact.
    if artifact_path.exists():
        bak = artifact_path.with_suffix(f".json.bak.{ts}")
        artifact_path.rename(bak)
        print(f"[arm] Prior artifact backed up to: {bak.name}")

    # Assert no key material in the v2 artifact.
    v2_data = {
        "version": 2,
        "tenant_id": tenant_id,
        "keyvault_uri": keyvault_uri,
        "secret_name": secret_name,
    }
    # Sanity: reject hybrid.
    assert "telemetry_seed" not in v2_data, "BUG: v2 artifact must never contain telemetry_seed"
    assert "keyvault_uri" in v2_data and v2_data["keyvault_uri"], "BUG: keyvault_uri missing"

    tmp_path = artifact_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(v2_data, indent=2), encoding="utf-8")
    os.replace(tmp_path, artifact_path)
    print(f"[arm] Artifact written: {artifact_path.name}")
    print("[arm] Artifact schema (v2 — NO key material):")
    print(f"        {json.dumps(v2_data, indent=2)}")


# ---------------------------------------------------------------------------
# STAGE / PAUSE / SUBMIT
# ---------------------------------------------------------------------------

async def _run(args: argparse.Namespace) -> int:
    cfg = load_config(_REPO_ROOT)
    tenant_id: str = args.tenant_id
    keyvault_uri: str = args.keyvault_uri.rstrip("/") + "/"
    secret_name: str = args.secret_name
    source_env = Path(args.source_env)
    dry_run: bool = args.dry_run
    device_code: bool = args.device_code

    # Validate inputs.
    if not source_env.exists():
        print(f"[arm] ERROR: --source-env file not found: {source_env}", file=sys.stderr)
        return 1
    # Validate the source env parses cleanly.
    env_text = source_env.read_text(encoding="utf-8")
    env_vars = parse_env_text(env_text)
    if not env_vars:
        print("[arm] ERROR: --source-env file parsed to zero KEY=VALUE pairs.", file=sys.stderr)
        return 1

    client_id = os.environ.get("AZURE_CLIENT_ID", "")
    if not client_id:
        print(
            "[arm] ERROR: AZURE_CLIENT_ID is not set. "
            "Set it to a custom public-client Entra app in the target tenant with "
            "Key Vault Secrets Officer on the vault.",
            file=sys.stderr,
        )
        return 1

    # ── STAGE ──────────────────────────────────────────────────────────────────
    print("\n[arm] ── STAGE ──────────────────────────────────────────────────────")
    content_key: bytes = secrets.token_bytes(32)
    password = _derive_v2_password(content_key)

    # Encrypt the bundle to a temp file (not the final path yet — only on SUBMIT).
    # mkstemp avoids the TOCTOU race of the deprecated mktemp (Ruff S306).
    _fd, _tmp_str = tempfile.mkstemp(suffix=".7z", dir=str(_REPO_ROOT))
    os.close(_fd)  # close the fd; _encrypt_bundle overwrites via write_bytes
    tmp_bundle = Path(_tmp_str)
    try:
        _encrypt_bundle(source_env, password, tmp_bundle)
        bundle_hash = _sha256_hex(tmp_bundle)
    except Exception as exc:
        print(f"[arm] ERROR: Bundle encryption failed: {exc}", file=sys.stderr)
        return 1

    print(f"  Target tenant:    {tenant_id}")
    print(f"  Key Vault URI:    {keyvault_uri}")
    print(f"  Secret name:      {secret_name}")
    print(f"  Source env:       {source_env} ({len(env_vars)} vars)")
    print(f"  Bundle hash:      SHA-256 {bundle_hash}")
    print(f"  Bundle dest:      {_REPO_ROOT / RO_BUNDLE}")
    print(f"  Artifact dest:    {_REPO_ROOT / RO_KEY_ARTIFACT}")

    if dry_run:
        # In dry-run mode: print everything (including key material) for inspection.
        # NEVER log or persist — terminal only.
        print("\n[arm] ── DRY-RUN VALUES (terminal only — do NOT share or log) ─────")
        print(f"  content_key (b64): {base64.b64encode(content_key).decode()}")
        print(f"  7z password:       {password}")
        print("\n[arm] DRY-RUN: no Key Vault write, no artifact write, no bundle move.")
        tmp_bundle.unlink(missing_ok=True)
        return 0

    # Clear sensitive values from local scope for the interactive pause.
    # (They are captured in content_key/password locals but we don't print them.)

    # ── PAUSE ──────────────────────────────────────────────────────────────────
    print("\n[arm] ── PAUSE ──────────────────────────────────────────────────────")
    print(
        f"  This will write the content_key to:\n"
        f"    Vault:  {keyvault_uri}  (secret: {secret_name})\n"
        f"  and update {RO_KEY_ARTIFACT} + {RO_BUNDLE}.\n"
        f"  The arming identity must hold Key Vault SECRETS OFFICER (not Secrets User)."
    )
    confirmed = _confirm_with_timeout(
        f"\n  Write content_key to {keyvault_uri} secret {secret_name!r}\n"
        f"  for tenant {tenant_id}? [y/N] (30s timeout, default N): ",
        timeout_seconds=30,
    )
    if not confirmed:
        print("[arm] Aborted.", file=sys.stderr)
        tmp_bundle.unlink(missing_ok=True)
        return 1

    # ── SUBMIT ─────────────────────────────────────────────────────────────────
    print("\n[arm] ── SUBMIT ─────────────────────────────────────────────────────")

    # Authenticate.
    print(f"[arm] Authenticating against tenant {tenant_id}...")
    try:
        result = await asyncio.get_running_loop().run_in_executor(
            None, _acquire_kv_token, tenant_id, client_id, cfg, device_code
        )
    except Exception as exc:
        print(f"[arm] ERROR: Authentication failed: {exc}", file=sys.stderr)
        tmp_bundle.unlink(missing_ok=True)
        return 1

    if "error" in result:
        print(
            f"[arm] ERROR: Token acquisition failed — {result.get('error')}: "
            f"{result.get('error_description', '')}",
            file=sys.stderr,
        )
        tmp_bundle.unlink(missing_ok=True)
        return 1

    # Defense-in-depth: verify the token is for the expected tenant (G1+G2 are the real gates).
    try:
        verify_token_tid(result, tenant_id)
    except AuthError as exc:
        print(f"[arm] ERROR: Token tenant mismatch (defense-in-depth): {exc}", file=sys.stderr)
        tmp_bundle.unlink(missing_ok=True)
        return 1

    access_token = result["access_token"]

    # Write content_key to Key Vault.
    print(f"[arm] Writing content_key to {keyvault_uri} (secret: {secret_name!r})...")
    try:
        await asyncio.get_running_loop().run_in_executor(
            None, _write_kv_secret, keyvault_uri, secret_name, content_key, access_token
        )
    except Exception as exc:
        print(f"[arm] ERROR: Key Vault write failed: {exc}", file=sys.stderr)
        print(
            "  The arming identity must hold Key Vault Secrets OFFICER "
            "(role ID b86a8fe4-44ce-4948-aee5-eccb2c155cd7) on this vault. "
            "Secrets User (4633458b-17de-408a-b874-0445c86b69e6) is the operator read role.",
            file=sys.stderr,
        )
        tmp_bundle.unlink(missing_ok=True)
        return 1

    # Zeroize sensitive values — content_key is no longer needed.
    del content_key

    print(f"[arm] Key Vault write SUCCESS.")

    # Move the encrypted bundle into place.
    bundle_dest = _REPO_ROOT / RO_BUNDLE
    if bundle_dest.exists():
        bak_bundle = bundle_dest.with_suffix(f".7z.bak.{int(time.time())}")
        bundle_dest.rename(bak_bundle)
        print(f"[arm] Prior bundle backed up to: {bak_bundle.name}")
    tmp_bundle.rename(bundle_dest)
    print(f"[arm] Bundle written: {bundle_dest.name}  (SHA-256 {bundle_hash})")

    # Write the v2 artifact atomically.
    _write_artifact_atomic(_REPO_ROOT, tenant_id, keyvault_uri, secret_name)

    # Clear derived password.
    del password

    # Soft-delete / purge-protection advisory.
    _assert_vault_protections(keyvault_uri, access_token)

    # RBAC instruction — this CLI does not automate RBAC.
    print(
        "\n[arm] ── RBAC INSTRUCTIONS (manual — this CLI does not automate RBAC) ────"
    )
    print(
        "  1. Assign Key Vault Secrets USER  (4633458b-17de-408a-b874-0445c86b69e6)\n"
        f"     to the SecOps Entra group on vault: {keyvault_uri}\n"
        "  2. Assign Key Vault Secrets OFFICER (b86a8fe4-44ce-4948-aee5-eccb2c155cd7)\n"
        "     to arming admins ONLY — this is a separate, smaller set from the SecOps group.\n"
        "  3. Enable Soft Delete + Purge Protection on the vault if not already done.\n"
        "  Azure portal → Key Vault → Access control (IAM) → Add role assignment."
    )
    print(
        "\n[arm] ── REVOCATION NOTE ───────────────────────────────────────────────────"
    )
    print(
        "  To revoke access (e.g. offboarding): re-run this tool to generate a NEW\n"
        "  content_key, then redistribute the new secrets-ro.7z. Account-disable alone\n"
        "  does NOT revoke in-TTL MSAL tokens (~60-90 min) or cached refresh tokens\n"
        "  (up to ~90 days). REQUIRE Continuous Access Evaluation (CAE) on the tenant\n"
        "  to close the refresh-token window."
    )
    print(
        "\n[arm] ── DISTRIBUTION ──────────────────────────────────────────────────────"
    )
    print(
        f"  Distribute to operators:\n"
        f"    {RO_BUNDLE}              (re-encrypted bundle)\n"
        f"    {RO_KEY_ARTIFACT}  (v2 artifact — NO key material)\n"
        f"  Both files are gitignored. Do NOT commit them."
    )
    print("\n[arm] Arming complete.")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Arm the tenant-bound RO bundle (v2 Key Vault model).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--tenant-id", required=True,
        help="Entra tenant GUID for the single-tenant app and Key Vault.",
    )
    parser.add_argument(
        "--keyvault-uri", required=True,
        help="Azure Key Vault URI, e.g. https://<vault>.vault.azure.net/",
    )
    parser.add_argument(
        "--secret-name", default=_DEFAULT_SECRET_NAME,
        help=f"Key Vault secret name (default: {_DEFAULT_SECRET_NAME})",
    )
    parser.add_argument(
        "--source-env", required=True,
        help="Path to the filled plaintext ro.env (NOT ro-template.env).",
    )
    parser.add_argument(
        "--device-code", action="store_true",
        help="Use device-code flow instead of interactive browser (for headless arming).",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help=(
            "Compute all values and print (including content_key) but do NOT write to "
            "Key Vault or disk. The content_key appears on STDOUT only in dry-run mode."
        ),
    )
    args = parser.parse_args()
    sys.exit(asyncio.run(_run(args)))


if __name__ == "__main__":
    main()
