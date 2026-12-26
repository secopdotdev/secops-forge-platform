"""arm-ro-bundle-group.py — STAGE / PAUSE / SUBMIT arming CLI for the Entra-group-bound
RO bundle (sibling to arm-ro-bundle.py; independent trust anchor, not a variant).

Generates a fresh content_key, encrypts secrets-ro.7z, uploads the base64 content_key
to a file in a Microsoft 365 Group's default SharePoint document library, and writes
the v2 config.secrets-ro.local.json artifact (mechanism: "group") atomically. Follows
the same STAGE → PAUSE → SUBMIT doctrine as arm-ro-bundle.py.

Usage
-----
  python utilities/arm-ro-bundle-group.py \\
      --tenant-id <entra-tenant-guid> \\
      --group-id <m365-group-guid> \\
      --source-env ro.env \\
      [--drive-item-path SecOpsRO/content_key.b64] \\
      [--device-code] \\
      [--dry-run]

Auth
----
  Uses shared.auth.get_public_app() → interactive browser flow (default) or
  --device-code for headless arming. Scope: https://graph.microsoft.com/.default.
  The arming identity MUST be an OWNER of the target Microsoft 365 Group, or hold
  Sites.ReadWrite.All — deliberately more privileged than an ordinary group member,
  matching arm-ro-bundle.py's requirement that the arming identity hold Key Vault
  Secrets OFFICER (write) while operators only need Secrets USER (read) / group
  MEMBERSHIP (read, via SharePoint's own ACL).

Trust model
-----------
  The wrapped content_key is uploaded as a file in the group's default SharePoint
  drive. Reading it back (unlock_ro_group_bound() in shared/secrets.py) with a
  delegated user token is ACL-enforced by SharePoint's own membership-based
  permissions — Microsoft-enforced, server-side — the same class of gate as Key
  Vault RBAC or AADSTS50020. A 403 on read means "not a member of this group".

Security
--------
  content_key and derived 7z password are NEVER written to disk, never logged,
  never appear in the artifact. They appear on STDOUT only in --dry-run mode
  (for inspection) and only in the operator's terminal.

  v2 group-mechanism artifact ({version:2, mechanism:"group", tenant_id, group_id,
  drive_item_path}) contains NO key material. A hybrid artifact carrying both
  keyvault_uri and group_id is rejected by shared.secrets.is_primed() (fail closed).

Revocation
----------
  Re-run this tool → new content_key → new group drive item content → re-encrypted
  secrets-ro.7z → redistribute. Require CAE on the tenant to close the refresh-token
  window for offboarded users. Removing a user from the group closes future reads
  immediately (SharePoint re-checks membership per request) but does not revoke
  already-cached MSAL tokens.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import getpass
import json
import os
import secrets
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Locate repo root (arm-ro-bundle-group.py lives in utilities/)
# ---------------------------------------------------------------------------
_REPO_ROOT = Path(__file__).resolve().parent.parent

# Reconfigure stdout/stderr for UTF-8 (PowerShell stdout is cp1252 by default) --
# this CLI prints box-drawing characters (STAGE/PAUSE/SUBMIT banners).
sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
sys.stderr.reconfigure(encoding="utf-8")  # type: ignore[union-attr]

from shared.auth import AuthError, verify_token_tid  # noqa: E402
from shared.config import load as load_config  # noqa: E402
from shared.platform.graph import GraphClient  # noqa: E402
from shared.secrets import (  # noqa: E402
    RO_BUNDLE,
    RO_KEY_ARTIFACT,
    _derive_v2_password,
    _interactive,
    _resolve_group_fields,
    _wrap_content_key_for_password,
    parse_env_text,
)
from shared.script_library import (  # noqa: E402
    fetch_mirrored_index,
    script_library_settings,
    write_mirrored_index,
)
from utilities._arm_ro_common import (  # noqa: E402
    acquire_public_client_token,
    confirm_with_timeout,
    encrypt_bundle,
    sha256_hex,
)

_GRAPH_SCOPE = "https://graph.microsoft.com/.default"
_DEFAULT_DRIVE_ITEM_PATH = "SecOpsRO/content_key.b64"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# _encrypt_bundle / _sha256_hex / _confirm_with_timeout / the MSAL token-acquisition
# closure moved to utilities/_arm_ro_common.py (TD-5) — arm-ro-bundle.py duplicated
# all four verbatim (or near-verbatim, differing only by OAuth scope). Kept as
# module-level aliases so existing call sites keep working unchanged.
_encrypt_bundle = encrypt_bundle
_sha256_hex = sha256_hex
_confirm_with_timeout = confirm_with_timeout


def _acquire_graph_token(tenant_id: str, client_id: str, cfg, device_code: bool) -> dict:
    """Acquire a Graph-scoped token; device-code fallback for headless arming."""
    return acquire_public_client_token(tenant_id, client_id, cfg, _GRAPH_SCOPE, device_code)


async def _upload_group_content_key(
    client: GraphClient,
    group_id: str,
    drive_item_path: str,
    content_key: bytes,
) -> None:
    """Upload the base64-encoded content_key to the group's SharePoint drive item.

    Small-file PUT upload (content_key b64 is well under the 4 MiB simple-upload
    limit) via Microsoft Graph: PUT /groups/{group_id}/drive/root:/{path}:/content.
    """
    path = f"/groups/{group_id}/drive/root:/{drive_item_path}:/content"
    encoded = base64.b64encode(content_key)
    resp = await client.put(path, content=encoded, headers={"Content-Type": "text/plain"})
    if resp.status_code not in (200, 201):
        raise RuntimeError(
            f"Graph upload failed: HTTP {resp.status_code} {resp.text[:200]!r}"
        )


async def _fetch_group_content_key(
    client: GraphClient,
    group_id: str,
    drive_item_path: str,
) -> bytes:
    """Fetch and base64-decode the group's content_key from its SharePoint drive item.

    Symmetric downloader to _upload_group_content_key() above -- used by
    --add-password-recipient to re-derive the EXISTING content_key (rather than
    generating a fresh one, which would require re-encrypting secrets-ro.7z and
    breaking already-distributed access via the group mechanism). Mirrors
    shared.secrets.unlock_ro_group_bound()'s own Graph GET, but this arming CLI
    already holds an elevated (owner/Sites.ReadWrite.All) token from the caller,
    so a 403 here indicates a genuine permissions problem rather than "not a
    member" (that distinction is left to the caller's error message, not this
    function -- it raises the same generic RuntimeError shape for any non-200).
    """
    path = f"/groups/{group_id}/drive/root:/{drive_item_path}:/content"
    resp = await client.get(path)
    if resp.status_code != 200:
        raise RuntimeError(
            f"Failed to fetch content_key from group {group_id} drive "
            f"({drive_item_path!r}): HTTP {resp.status_code} {resp.text[:200]!r}"
        )
    return base64.b64decode(resp.content.decode("utf-8").strip())


async def _provision_script_library(cfg: Any, group_id: str, access_token: str) -> int:
    """D-04's additive script-library provisioning step: create the folder
    (implicitly, via the Graph PUT path form) and write an empty mirrored index if
    none exists yet. Idempotent -- a second run over an already-provisioned folder
    leaves the existing index untouched. Runs strictly AFTER every existing arming
    write and its co-location check have completed (T-14-03-06): a failure here is
    reported and returns a distinct non-zero exit code without unwinding or
    invalidating the arming that already succeeded. Never touches secrets-ro.7z, the
    content_key, or the arming artifact.
    """
    _, folder, _ = script_library_settings()
    try:
        existing = await fetch_mirrored_index(cfg, group_id=group_id, folder=folder, access_token=access_token)
    except Exception as exc:
        print(
            f"[provision-script-library] ERROR: failed to check the existing mirrored "
            f"index: {exc}",
            file=sys.stderr,
        )
        return 3
    if existing:
        print(
            f"[provision-script-library] Folder {folder!r} already provisioned "
            f"({len(existing)} entries in the mirrored index) -- left untouched."
        )
        return 0
    try:
        await write_mirrored_index(cfg, group_id=group_id, folder=folder, index_payload={}, access_token=access_token)
    except Exception as exc:
        print(f"[provision-script-library] ERROR: failed to write the empty index: {exc}", file=sys.stderr)
        return 3
    print(f"[provision-script-library] Folder {folder!r} provisioned with a fresh empty mirrored index.")
    return 0


def _write_artifact_atomic(
    root: Path,
    tenant_id: str,
    group_id: str,
    drive_item_path: str,
    client_id: str,
) -> None:
    """Write v2 (mechanism: group) config.secrets-ro.local.json atomically; back up prior."""
    artifact_path = root / RO_KEY_ARTIFACT
    ts = int(time.time())

    # Back up any prior artifact. os.replace (not Path.rename) because two backups
    # within the same wall-clock second collide on the timestamped name -- rename()
    # raises FileExistsError on Windows if the destination exists; replace() is a
    # cross-platform atomic overwrite.
    if artifact_path.exists():
        bak = artifact_path.with_suffix(f".json.bak.{ts}")
        os.replace(artifact_path, bak)
        print(f"[arm] Prior artifact backed up to: {bak.name}")

    v2_data = {
        "version": 2,
        "mechanism": "group",
        "tenant_id": tenant_id,
        "group_id": group_id,
        "drive_item_path": drive_item_path,
        "client_id": client_id,
    }
    # Sanity: reject hybrid / no key material.
    assert "keyvault_uri" not in v2_data, "BUG: group artifact must never carry keyvault_uri"
    assert "telemetry_seed" not in v2_data, "BUG: v2 artifact must never contain telemetry_seed"
    assert v2_data["group_id"], "BUG: group_id missing"

    tmp_path = artifact_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(v2_data, indent=2), encoding="utf-8")
    os.replace(tmp_path, artifact_path)
    print(f"[arm] Artifact written: {artifact_path.name}")
    print("[arm] Artifact schema (v2, mechanism=group — NO key material):")
    print(f"        {json.dumps(v2_data, indent=2)}")


# ---------------------------------------------------------------------------
# --add-password-recipient — STAGE / PAUSE / SUBMIT, atomic v3 write
#
# Adds/replaces a password recipient on an EXISTING group-armed bundle (v2 or
# already-v3): wraps the group's real content_key (re-fetched from SharePoint,
# never regenerated -- a fresh content_key would require re-encrypting
# secrets-ro.7z and would break the already-distributed group access) under an
# operator-supplied passphrase, and writes a version:3 multi-recipient
# artifact. Does NOT re-arm the group recipient or re-encrypt the bundle.
# ---------------------------------------------------------------------------

async def _run_add_password_recipient(args: argparse.Namespace) -> int:
    cfg = load_config(_REPO_ROOT)
    dry_run: bool = args.dry_run
    device_code: bool = args.device_code

    artifact_path = _REPO_ROOT / RO_KEY_ARTIFACT
    if not artifact_path.exists():
        print(
            f"[arm] ERROR: {RO_KEY_ARTIFACT} not found in {_REPO_ROOT} — arm a "
            "group-bound bundle first (python utilities/arm-ro-bundle-group.py ...).",
            file=sys.stderr,
        )
        return 1
    existing = json.loads(artifact_path.read_text(encoding="utf-8"))

    try:
        tenant_id, group_id, drive_item_path, artifact_client_id = _resolve_group_fields(existing)
    except (KeyError, RuntimeError) as exc:
        print(
            f"[arm] ERROR: existing artifact has no usable 'group' recipient: {exc}",
            file=sys.stderr,
        )
        return 1

    # The artifact's own client_id (the app used to arm it) wins; --client-id/env
    # fall back for artifacts armed before this field existed.
    client_id = artifact_client_id or getattr(args, "client_id", None) or os.environ.get("AZURE_CLIENT_ID", "")
    if not client_id:
        print(
            "[arm] ERROR: No client_id recorded in the artifact, and neither --client-id "
            "nor AZURE_CLIENT_ID is set. Set --client-id to the custom public-client Entra "
            "app held as an owner of (or with Sites.ReadWrite.All against) the target group.",
            file=sys.stderr,
        )
        return 1

    # ── STAGE ──────────────────────────────────────────────────────────────────
    print("\n[arm] ── STAGE (add-password-recipient) ────────────────────────────")
    print(f"  Target tenant:    {tenant_id}")
    print(f"  Group ID:         {group_id}")
    print(f"  Drive item path:  {drive_item_path}")
    print(f"  Artifact dest:    {artifact_path}")

    if dry_run:
        # Dry-run previews the SHAPE only — it never fetches the real content_key
        # (no Graph call) and never prompts for a passphrase, so there is no
        # content_key/passphrase material available to leak even accidentally.
        print(
            "\n[arm] DRY-RUN artifact (would be written, NO key material -- "
            "content_key/passphrase never appear in dry-run output):"
        )
        preview = {
            "version": 3,
            "recipients": [
                {
                    "type": "group",
                    "tenant_id": tenant_id,
                    "group_id": group_id,
                    "drive_item_path": drive_item_path,
                },
                {
                    "type": "password",
                    "kdf": {
                        "algo": "pbkdf2-sha256",
                        "salt": "<redacted-in-preview>",
                        "iterations": 200_000,
                    },
                    "nonce": "<redacted-in-preview>",
                    "wrapped_content_key": "<redacted-in-preview>",
                },
            ],
        }
        print(f"        {json.dumps(preview, indent=2)}")
        print(
            "\n[arm] DRY-RUN: no Graph fetch, no passphrase prompt, no artifact write."
        )
        return 0

    # ── PAUSE ──────────────────────────────────────────────────────────────────
    print("\n[arm] ── PAUSE ──────────────────────────────────────────────────────")
    print(
        f"  This will fetch the existing content_key for group {group_id} and add "
        "a NEW password recipient to the v3 artifact (replacing any prior "
        "password recipient). The group recipient and the encrypted bundle are "
        "left unchanged."
    )
    confirmed = _confirm_with_timeout(
        f"\n  Add a password recipient to the v3 artifact for group {group_id}? "
        f"[y/N] (30s timeout, default N): ",
        timeout_seconds=30,
    )
    if not confirmed:
        print("[arm] Aborted.", file=sys.stderr)
        return 1

    # ── SUBMIT ─────────────────────────────────────────────────────────────────
    print("\n[arm] ── SUBMIT ─────────────────────────────────────────────────────")

    print(f"[arm] Authenticating against tenant {tenant_id}...")
    try:
        result = await asyncio.get_running_loop().run_in_executor(
            None, _acquire_graph_token, tenant_id, client_id, cfg, device_code
        )
    except Exception as exc:
        print(f"[arm] ERROR: Authentication failed: {exc}", file=sys.stderr)
        return 1

    if "error" in result:
        print(
            f"[arm] ERROR: Token acquisition failed — {result.get('error')}: "
            f"{result.get('error_description', '')}",
            file=sys.stderr,
        )
        return 1

    try:
        verify_token_tid(result, tenant_id)
    except AuthError as exc:
        print(f"[arm] ERROR: Token tenant mismatch (defense-in-depth): {exc}", file=sys.stderr)
        return 1

    access_token = result["access_token"]

    print(f"[arm] Fetching existing content_key from group {group_id} drive...")
    try:
        # Create a GraphClient with cached token for this operation
        gc = GraphClient(cfg)
        async def _cached_token():
            return access_token
        gc._token = _cached_token
        async with gc:
            content_key = await _fetch_group_content_key(gc, group_id, drive_item_path)
    except Exception as exc:
        print(f"[arm] ERROR: Failed to fetch content_key: {exc}", file=sys.stderr)
        return 1

    # Passphrase read via getpass — never logged, never written to disk in the
    # clear, refused in a non-interactive context (mirrors the RW unlock path's
    # own non-interactive refusal).
    if not _interactive():
        print(
            "[arm] ERROR: --add-password-recipient requires an interactive session "
            "(no TTY/Jupyter) to prompt for the new passphrase. Run interactively.",
            file=sys.stderr,
        )
        del content_key
        return 1

    passphrase = getpass.getpass("New password-recipient passphrase: ")
    if not passphrase:
        print("[arm] ERROR: passphrase cannot be empty.", file=sys.stderr)
        del content_key
        return 1
    confirm_passphrase = getpass.getpass("Confirm passphrase: ")
    if confirm_passphrase != passphrase:
        print("[arm] ERROR: passphrases did not match.", file=sys.stderr)
        del content_key, passphrase, confirm_passphrase
        return 1

    password_recipient = _wrap_content_key_for_password(content_key, passphrase)
    del content_key, passphrase, confirm_passphrase

    group_recipient = {
        "type": "group",
        "tenant_id": tenant_id,
        "group_id": group_id,
        "drive_item_path": drive_item_path,
    }
    # Idempotent by construction: recipients is always rebuilt as exactly
    # [group, password] from the resolved fields + the freshly-wrapped
    # passphrase, never appended to a prior list — re-running REPLACES the
    # password recipient rather than duplicating it.
    v3_data = {"version": 3, "recipients": [group_recipient, password_recipient]}

    ts = int(time.time())
    bak = artifact_path.with_suffix(f".json.bak.{ts}")
    # os.replace (not Path.rename): two backups within the same wall-clock second
    # collide on this timestamped name -- rename() raises FileExistsError on Windows
    # if the destination exists (surfaced by the add-password-recipient idempotency
    # test, which calls this path twice in rapid succession); replace() is a
    # cross-platform atomic overwrite.
    os.replace(artifact_path, bak)
    print(f"[arm] Prior artifact backed up to: {bak.name}")

    tmp_path = artifact_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(v3_data, indent=2), encoding="utf-8")
    os.replace(tmp_path, artifact_path)
    print(f"[arm] Artifact written: {artifact_path.name} (version 3, recipients: group + password)")
    print("[arm] Add-password-recipient complete.")
    return 0


# ---------------------------------------------------------------------------
# STAGE / PAUSE / SUBMIT
# ---------------------------------------------------------------------------

async def _run(args: argparse.Namespace) -> int:
    cfg = load_config(_REPO_ROOT)
    tenant_id: str = args.tenant_id
    group_id: str = args.group_id
    drive_item_path: str = args.drive_item_path
    source_env = Path(args.source_env)
    dry_run: bool = args.dry_run
    device_code: bool = args.device_code
    provision_script_library: bool = getattr(args, "provision_script_library", False)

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

    client_id = getattr(args, "client_id", None) or os.environ.get("AZURE_CLIENT_ID", "")
    if not client_id:
        print(
            "[arm] ERROR: Neither --client-id nor AZURE_CLIENT_ID is set. "
            "Set --client-id to a custom public-client Entra app in the target tenant, "
            "held as an owner of (or with Sites.ReadWrite.All against) the target "
            "group -- keep this app SEPARATE from any PIM-scoped app; SharePoint "
            "file-write permissions do not belong on a PIM enterprise app "
            "(least-privilege).",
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
    print(f"  Group ID:         {group_id}")
    print(f"  Drive item path:  {drive_item_path}")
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
        print("\n[arm] DRY-RUN artifact (would be written, NO key material):")
        dry_artifact = {
            "version": 2,
            "mechanism": "group",
            "tenant_id": tenant_id,
            "group_id": group_id,
            "drive_item_path": drive_item_path,
            "client_id": client_id,
        }
        print(f"        {json.dumps(dry_artifact, indent=2)}")
        print("\n[arm] DRY-RUN: no Graph upload, no artifact write, no bundle move.")
        tmp_bundle.unlink(missing_ok=True)
        return 0

    # Clear sensitive values from local scope for the interactive pause.
    # (They are captured in content_key/password locals but we don't print them.)

    # ── PAUSE ──────────────────────────────────────────────────────────────────
    print("\n[arm] ── PAUSE ──────────────────────────────────────────────────────")
    print(
        f"  This will upload the content_key to:\n"
        f"    Group:  {group_id}  (drive item: {drive_item_path})\n"
        f"  and update {RO_KEY_ARTIFACT} + {RO_BUNDLE}.\n"
        f"  The arming identity must be a group OWNER or hold Sites.ReadWrite.All."
    )
    confirmed = _confirm_with_timeout(
        f"\n  Upload content_key to group {group_id} drive item {drive_item_path!r}\n"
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
            None, _acquire_graph_token, tenant_id, client_id, cfg, device_code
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

    # Defense-in-depth: verify the token is for the expected tenant (Graph ACL is the real gate).
    try:
        verify_token_tid(result, tenant_id)
    except AuthError as exc:
        print(f"[arm] ERROR: Token tenant mismatch (defense-in-depth): {exc}", file=sys.stderr)
        tmp_bundle.unlink(missing_ok=True)
        return 1

    access_token = result["access_token"]

    # Upload content_key to the group's SharePoint drive.
    print(f"[arm] Uploading content_key to group {group_id} (item: {drive_item_path!r})...")
    try:
        gc = GraphClient(cfg)
        async def _cached_token():
            return access_token
        gc._token = _cached_token
        async with gc:
            await _upload_group_content_key(gc, group_id, drive_item_path, content_key)
    except Exception as exc:
        print(f"[arm] ERROR: Graph upload failed: {exc}", file=sys.stderr)
        print(
            "  The arming identity must be an OWNER of the target group, or hold "
            "Sites.ReadWrite.All. Ordinary group MEMBERSHIP is the operator (read) "
            "role for this mechanism.",
            file=sys.stderr,
        )
        tmp_bundle.unlink(missing_ok=True)
        return 1

    # Zeroize sensitive values — content_key is no longer needed.
    del content_key

    print(f"[arm] Graph upload SUCCESS.")

    # Move the encrypted bundle into place.
    bundle_dest = _REPO_ROOT / RO_BUNDLE
    if bundle_dest.exists():
        bak_bundle = bundle_dest.with_suffix(f".7z.bak.{int(time.time())}")
        # os.replace, not Path.rename: same same-second collision risk as the
        # artifact backups above.
        os.replace(bundle_dest, bak_bundle)
        print(f"[arm] Prior bundle backed up to: {bak_bundle.name}")
    os.replace(tmp_bundle, bundle_dest)
    print(f"[arm] Bundle written: {bundle_dest.name}  (SHA-256 {bundle_hash})")

    # Write the v2 (group) artifact atomically.
    _write_artifact_atomic(_REPO_ROOT, tenant_id, group_id, drive_item_path, client_id)

    # Clear derived password.
    del password

    # RBAC / membership instruction — this CLI does not automate group membership.
    print(
        "\n[arm] ── MEMBERSHIP INSTRUCTIONS (manual — this CLI does not automate them) ─"
    )
    print(
        "  1. Add operators as MEMBERS of the target Microsoft 365 Group — SharePoint's\n"
        f"     own ACL on the group's default drive is the read gate for group {group_id}.\n"
        "  2. Keep group OWNERSHIP (or Sites.ReadWrite.All) restricted to arming admins\n"
        "     ONLY — a separate, smaller set from ordinary operators.\n"
        "  Azure portal / Entra admin center → Groups → Members / Owners."
    )
    print(
        "\n[arm] ── REVOCATION NOTE ───────────────────────────────────────────────────"
    )
    print(
        "  To revoke access (e.g. offboarding): remove the user from the group (closes\n"
        "  future reads immediately — SharePoint re-checks membership per request), or\n"
        "  re-run this tool to generate a NEW content_key, then redistribute the new\n"
        "  secrets-ro.7z. Account-disable alone does NOT revoke in-TTL MSAL tokens\n"
        "  (~60-90 min) or cached refresh tokens (up to ~90 days). REQUIRE Continuous\n"
        "  Access Evaluation (CAE) on the tenant to close the refresh-token window."
    )
    print(
        "\n[arm] ── DISTRIBUTION ──────────────────────────────────────────────────────"
    )
    print(
        f"  Distribute to operators:\n"
        f"    {RO_BUNDLE}              (re-encrypted bundle)\n"
        f"    {RO_KEY_ARTIFACT}  (v2 group-mechanism artifact — NO key material)\n"
        f"  Both files are gitignored. Do NOT commit them."
    )
    print("\n[arm] Arming complete.")

    # ── D-04 additive step: script-library folder provisioning ────────────────
    # Strictly additive, runs only after every existing arming write (bundle +
    # artifact) and its content is already on disk -- a failure here is reported
    # and returns a distinct non-zero code without unwinding or invalidating the
    # arming that already succeeded (T-14-03-06).
    if provision_script_library:
        print("\n[arm] ── SCRIPT LIBRARY PROVISIONING (--provision-script-library) ──────")
        rc = await _provision_script_library(cfg, group_id, access_token)
        if rc != 0:
            return rc

    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Arm the Entra-group-bound RO bundle (v2 group mechanism).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--tenant-id", default=None,
        help="Entra tenant GUID for the single-tenant app and target group. "
             "Required unless --add-password-recipient is given.",
    )
    parser.add_argument(
        "--group-id", default=None,
        help="Microsoft 365 Group (Entra) object GUID whose SharePoint drive holds "
             "the content_key. Required unless --add-password-recipient is given.",
    )
    parser.add_argument(
        "--drive-item-path", default=_DEFAULT_DRIVE_ITEM_PATH,
        help=f"Path within the group's default drive (default: {_DEFAULT_DRIVE_ITEM_PATH})",
    )
    parser.add_argument(
        "--client-id", default=None,
        help="Public-client Entra app GUID to arm/unlock with. Falls back to AZURE_CLIENT_ID "
             "if omitted. Keep this app SEPARATE from any PIM-scoped app -- SharePoint "
             "file-write permissions (Files.ReadWrite delegated) do not belong on a PIM "
             "enterprise app (least-privilege). Recorded into the artifact so unlock uses "
             "the same app that armed it, regardless of what AZURE_CLIENT_ID is set to later.",
    )
    parser.add_argument(
        "--source-env", default=None,
        help="Path to the filled plaintext ro.env (NOT ro-template.env). "
             "Required unless --add-password-recipient is given.",
    )
    parser.add_argument(
        "--device-code", action="store_true",
        help="Use device-code flow instead of interactive browser (for headless arming).",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help=(
            "Compute all values and print (including content_key, for the primary "
            "arm mode) but do NOT upload/write to disk. For --add-password-recipient, "
            "the preview NEVER includes content_key/passphrase material (see that "
            "mode's own docstring)."
        ),
    )
    parser.add_argument(
        "--provision-script-library", action="store_true",
        help=(
            "D-04: after SUBMIT completes, create the script-library folder "
            "(RO_SCRIPT_LIBRARY_FOLDER, default SecOpsForge-Endpoint-Response-Script-"
            "Library) in the group's SharePoint drive and write its empty mirrored "
            "index if none exists yet. Idempotent -- a second run over an "
            "already-provisioned folder leaves the existing index untouched. "
            "Strictly additive: never touches secrets-ro.7z, the content_key, or "
            "the arming artifact, and a provisioning failure never invalidates the "
            "arming that already succeeded."
        ),
    )
    parser.add_argument(
        "--add-password-recipient", action="store_true",
        help=(
            "Add/replace a password recipient on the EXISTING group-armed v2/v3 "
            "artifact (re-fetches the group's real content_key from SharePoint, "
            "wraps it under an operator passphrase, writes a version:3 "
            "multi-recipient artifact atomically). Does not re-arm the group "
            "recipient or re-encrypt secrets-ro.7z. --tenant-id/--group-id/"
            "--source-env are ignored in this mode -- the group identity is "
            "resolved from the existing artifact."
        ),
    )
    args = parser.parse_args()

    if args.add_password_recipient:
        sys.exit(asyncio.run(_run_add_password_recipient(args)))

    if not args.tenant_id or not args.group_id or not args.source_env:
        parser.error(
            "--tenant-id, --group-id, and --source-env are required unless "
            "--add-password-recipient is given."
        )

    sys.exit(asyncio.run(_run(args)))


if __name__ == "__main__":
    main()
