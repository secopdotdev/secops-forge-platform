"""arm-rw-bundle-group.py — STAGE / PAUSE / SUBMIT arming CLI for the Entra-group-bound
RW bundle (sibling to arm-ro-bundle-group.py; the RW-tier producer for the same
group-methodology v2 pattern, over a Teams private-channel SharePoint drive instead
of a Microsoft 365 Group's default drive).

Generates a fresh content_key, encrypts secrets-rw.7z, uploads the base64 content_key
to a file in a Teams private channel's SharePoint document library, and writes the
v2 config.secrets-rw.local.json artifact (mechanism: "group") atomically. Follows the
same STAGE → PAUSE → SUBMIT doctrine as arm-ro-bundle-group.py.

Usage
-----
  python utilities/arm-rw-bundle-group.py \\
      --tenant-id <entra-tenant-guid> \\
      --source-env rw.env \\
      [--team-id <teams-team-guid>] \\
      [--channel-id <teams-private-channel-guid>] \\
      [--drive-item-path SecOpsRW/content_key.b64] \\
      [--client-id <public-client-app-guid>] \\
      [--device-code] \\
      [--dry-run]

  --team-id/--channel-id fall back to RW_GROUP_TEAM_ID/RW_GROUP_CHANNEL_ID (filled
  once in rw-template.env's "SHAREPOINT / TEAMS PRIVATE CHANNEL" section) when
  omitted -- pass the flags directly only to override.

Preconditions
-------------
  The Team, the private channel, and the admin Entra security group whose roster
  governs channel membership MUST already exist — this CLI consumes them, it does
  not create them (D-10). Before the FIRST arm, a human must open the private
  channel's Files tab at least once in the Teams desktop or web client: the
  channel's backing SharePoint site is lazily provisioned, and Graph's
  ``filesFolder`` lookup 404s until that first visit has happened
  (the site is provisioned lazily).

Auth
----
  Uses shared.auth.get_public_app() → interactive browser flow (default) or
  --device-code for headless arming. Scope: https://graph.microsoft.com/.default.
  The arming identity MUST be a channel OWNER, or hold Sites.ReadWrite.All. The
  filesFolder driveId resolution (GET /teams/{id}/channels/{id}/filesFolder)
  needs only the already-consented delegated Files.Read.All scope — same as
  the unlock path, no new permission there. The content_key upload
  (PUT /drives/{drive_id}/root:/{path}:/content) needs Files.ReadWrite-class
  write access, which Sites.ReadWrite.All already covers as a superset — no
  separate grant is required. An AZURE_CLIENT_ID app that already arms the RO bundle
  (arm-ro-bundle-group.py performs the identical class of driveItem content write)
  therefore needs no --client-id override, matching arm-ro-bundle-group.py's group-OWNER
  requirement and arm-ro-bundle.py's Key Vault Secrets OFFICER (write) vs USER
  (read) split. No Teams/Channel permission and no new Graph permission grant is
  required anywhere in this flow.

Trust model
-----------
  The wrapped content_key is uploaded as a file in the drive backing the private
  channel's SharePoint site (its driveId is resolved ONCE, at arm time, from
  --team-id/--channel-id via filesFolder — never re-resolved at unlock time).
  Reading it back (unlock_rw_group_bound() in shared/secrets.py) with a
  delegated user token is ACL-enforced by SharePoint's own membership-based
  permissions — Microsoft-enforced, server-side, the same class of gate as the
  RO group mechanism. A 403 OR a 404 on read means "not a member" (private-
  channel sites may 404 non-members to avoid confirming existence).

Security
--------
  content_key and derived 7z password are NEVER written to disk, never logged,
  never appear in the artifact. They appear on STDOUT only in --dry-run mode
  (for inspection) and only in the operator's terminal.

  v2 group-mechanism artifact ({version:2, mechanism:"group", tenant_id, drive_id,
  drive_item_path, client_id}) contains NO key material.

Residual risk
-------------
  The Entra security group is an administrative ROSTER ONLY. Teams private
  channels support per-user membership only — there is no API or UI path to add
  a security group as a channel member, so keeping the channel's member list
  matched to the group roster is a manual (or separately-scripted, out-of-scope)
  operator responsibility that this code does NOT enforce
  (D-04). As with the RO group mechanism, removing a user
  from the Entra group alone closes future reads immediately (SharePoint
  re-checks membership per request) but does NOT revoke an already-cached MSAL
  token — for THIS mechanism the channel membership must be independently
  removed too, since the group roster and the channel roster are not
  API-linked.

Revocation
----------
  Re-run this tool → new content_key → new drive item content → re-encrypted
  secrets-rw.7z → redistribute. Require CAE on the tenant to close the
  refresh-token window for offboarded users.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import secrets
import sys
import tempfile
import time
from pathlib import Path

# ---------------------------------------------------------------------------
# Locate repo root (arm-rw-bundle-group.py lives in utilities/)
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
    RW_BUNDLE,
    RW_KEY_ARTIFACT,
    _derive_v2_password,
    _resolve_secrets_dir,
    _resolve_secrets_write_dir,
    parse_env_text,
)
from utilities._arm_ro_common import (  # noqa: E402
    acquire_public_client_token,
    confirm_with_timeout,
    encrypt_bundle,
    sha256_hex,
)

_GRAPH_SCOPE = "https://graph.microsoft.com/.default"
_DEFAULT_DRIVE_ITEM_PATH = "SecOpsRW/content_key.b64"

# Module-level aliases (matches arm-ro-bundle-group.py's own convention) so
# call sites read naturally and existing tests can monkeypatch a single name.
_encrypt_bundle = encrypt_bundle
_sha256_hex = sha256_hex
_confirm_with_timeout = confirm_with_timeout


def _acquire_graph_token(tenant_id: str, client_id: str, cfg, device_code: bool) -> dict:
    """Acquire a Graph-scoped token; device-code fallback for headless arming."""
    return acquire_public_client_token(tenant_id, client_id, cfg, _GRAPH_SCOPE, device_code)


async def _resolve_drive_id(
    client: GraphClient,
    team_id: str,
    channel_id: str,
) -> str:
    """Resolve the driveId backing a Teams private channel's SharePoint site, ONCE.

    GET /teams/{team_id}/channels/{channel_id}/filesFolder -> parentReference.driveId.

    Least-privileged delegated permission for this call is Files.Read.All --
    the SAME scope the frequent unlock path already relies on (Microsoft Learn,
    "Get filesFolder": https://learn.microsoft.com/graph/api/channel-get-filesfolder).
    No Channel.ReadBasic.All (or any Teams/Channel permission) is required here
    (corrected 2026-08-19). It
    runs at arm time only (rare); keeping it out of the unlock path
    (shared.secrets.unlock_rw_group_bound(), which is driveId-addressed using
    the value this function returns, persisted into the artifact) is what
    keeps the frequent unlock path scope-minimal.
    """
    path = f"/teams/{team_id}/channels/{channel_id}/filesFolder"
    resp = await client.get(path)
    if resp.status_code == 404:
        raise RuntimeError(
            "filesFolder resolution 404 -- the private channel's SharePoint site may "
            "not be provisioned yet. A human must open the channel's Files tab in the "
            "Teams desktop or web client at least once before arming "
            "(lazy site provisioning)."
        )
    if resp.status_code != 200:
        raise RuntimeError(
            f"filesFolder resolution failed: HTTP {resp.status_code} {resp.text[:200]!r}"
        )
    return resp.json()["parentReference"]["driveId"]


async def _upload_group_content_key(
    client: GraphClient,
    drive_id: str,
    drive_item_path: str,
    content_key: bytes,
) -> None:
    """Upload the base64-encoded content_key to the channel drive's item.

    Small-file PUT upload (content_key b64 is well under the 4 MiB simple-upload
    limit) via Microsoft Graph: PUT /drives/{drive_id}/root:/{path}:/content --
    driveId-addressed, mirroring arm-ro-bundle-group.py's
    _upload_group_content_key() at L121-147, differing only in the drive
    addressing (driveId vs. groupId).

    Least-privileged delegated permission: Files.ReadWrite (Microsoft Learn,
    "Upload or replace the contents of a driveItem":
    https://learn.microsoft.com/graph/api/driveitem-put-content). No new grant
    is required to make this call: Sites.ReadWrite.All (the arming-identity
    permission already required above) is a superset that covers this same
    driveItem content write. arm-ro-bundle-group.py makes the same class of
    PUT /groups/{group_id}/drive/root:/{path}:/content call, so an app that
    arms the RO bundle needs no --client-id override here.
    """
    path = f"/drives/{drive_id}/root:/{drive_item_path}:/content"
    encoded = base64.b64encode(content_key)
    resp = await client.put(path, content=encoded, headers={"Content-Type": "text/plain"})
    if resp.status_code not in (200, 201):
        raise RuntimeError(
            f"Graph upload failed: HTTP {resp.status_code} {resp.text[:200]!r}"
        )


def _write_rw_artifact_atomic(
    root: Path,
    tenant_id: str,
    drive_id: str,
    drive_item_path: str,
    client_id: str,
) -> None:
    """Write v2 (mechanism: group) config.secrets-rw.local.json atomically; back up prior."""
    artifact_path = root / RW_KEY_ARTIFACT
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
        "drive_id": drive_id,
        "drive_item_path": drive_item_path,
        "client_id": client_id,
    }
    # Sanity: no key material of any kind.
    for forbidden in ("content_key", "password", "passphrase", "secret"):
        assert forbidden not in v2_data, f"BUG: RW group artifact must never carry {forbidden!r}"
    assert v2_data["drive_id"], "BUG: drive_id missing"

    tmp_path = artifact_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(v2_data, indent=2), encoding="utf-8")
    os.replace(tmp_path, artifact_path)
    print(f"[arm] Artifact written: {artifact_path.name}")
    print("[arm] Artifact schema (v2, mechanism=group — NO key material):")
    print(f"        {json.dumps(v2_data, indent=2)}")


# ---------------------------------------------------------------------------
# STAGE / PAUSE / SUBMIT
# ---------------------------------------------------------------------------

async def _run(args: argparse.Namespace) -> int:
    cfg = load_config(_REPO_ROOT)
    tenant_id: str = args.tenant_id
    team_id = getattr(args, "team_id", None) or os.environ.get("RW_GROUP_TEAM_ID", "")
    channel_id = getattr(args, "channel_id", None) or os.environ.get("RW_GROUP_CHANNEL_ID", "")
    drive_item_path: str = args.drive_item_path
    source_env = Path(args.source_env)
    dry_run: bool = args.dry_run
    device_code: bool = args.device_code

    # Validate inputs.
    if not team_id:
        print(
            "[arm] ERROR: Neither --team-id nor RW_GROUP_TEAM_ID is set. "
            "Fill RW_GROUP_TEAM_ID in rw-template.env (SHAREPOINT / TEAMS section) "
            "or pass --team-id directly.",
            file=sys.stderr,
        )
        return 1
    if not channel_id:
        print(
            "[arm] ERROR: Neither --channel-id nor RW_GROUP_CHANNEL_ID is set. "
            "Fill RW_GROUP_CHANNEL_ID in rw-template.env (SHAREPOINT / TEAMS section) "
            "or pass --channel-id directly.",
            file=sys.stderr,
        )
        return 1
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
            "Normally AZURE_CLIENT_ID covers arming when it holds Sites.ReadWrite.All "
            "(arm-ro-bundle-group.py performs the identical class of "
            "driveItem write), so no additional "
            "Graph permission grant is needed. If using a different --client-id app instead, "
            "it must be a channel OWNER or hold Sites.ReadWrite.All -- keep it SEPARATE from "
            "any PIM-scoped app; SharePoint file-write permissions do not belong on a PIM "
            "enterprise app (least-privilege).",
            file=sys.stderr,
        )
        return 1

    write_dir = _resolve_secrets_write_dir()

    # ── STAGE ──────────────────────────────────────────────────────────────────
    print("\n[arm] ── STAGE ──────────────────────────────────────────────────────")
    content_key: bytes = secrets.token_bytes(32)
    password = _derive_v2_password(content_key)

    # Encrypt the bundle to a temp file (not the final path yet — only on SUBMIT).
    # mkstemp avoids the TOCTOU race of the deprecated mktemp (Ruff S306).
    _fd, _tmp_str = tempfile.mkstemp(suffix=".7z", dir=str(write_dir))
    os.close(_fd)  # close the fd; _encrypt_bundle overwrites via write_bytes
    tmp_bundle = Path(_tmp_str)
    try:
        _encrypt_bundle(source_env, password, tmp_bundle)
        bundle_hash = _sha256_hex(tmp_bundle)
    except Exception as exc:
        print(f"[arm] ERROR: Bundle encryption failed: {exc}", file=sys.stderr)
        tmp_bundle.unlink(missing_ok=True)
        return 1

    print(f"  Target tenant:    {tenant_id}")
    print(f"  Team ID:          {team_id}")
    print(f"  Channel ID:       {channel_id}")
    print(f"  Drive item path:  {drive_item_path}")
    print(f"  Source env:       {source_env} ({len(env_vars)} vars)")
    print(f"  Bundle hash:      SHA-256 {bundle_hash}")
    print(f"  Write directory:  {write_dir}")
    print(f"  Bundle dest:      {write_dir / RW_BUNDLE}")
    print(f"  Artifact dest:    {write_dir / RW_KEY_ARTIFACT}")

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
            "drive_id": "<resolved-at-arm-time-only>",
            "drive_item_path": drive_item_path,
            "client_id": client_id,
        }
        print(f"        {json.dumps(dry_artifact, indent=2)}")
        print(
            "\n[arm] DRY-RUN: no filesFolder resolution, no Graph upload, no artifact "
            "write, no bundle move."
        )
        tmp_bundle.unlink(missing_ok=True)
        return 0

    # ── PAUSE ──────────────────────────────────────────────────────────────────
    print("\n[arm] ── PAUSE ──────────────────────────────────────────────────────")
    print(
        f"  This will resolve the driveId for team {team_id} / channel {channel_id},\n"
        f"  upload the content_key to drive item {drive_item_path!r}, and update\n"
        f"  {RW_KEY_ARTIFACT} + {RW_BUNDLE} in {write_dir}.\n"
        f"  The arming identity must be a channel OWNER or hold Sites.ReadWrite.All."
    )
    confirmed = _confirm_with_timeout(
        f"\n  Upload content_key to team {team_id} / channel {channel_id}\n"
        f"  (drive item {drive_item_path!r}) for tenant {tenant_id}? "
        f"[y/N] (30s timeout, default N): ",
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

    # Resolve the driveId ONCE, at arm time.
    print(f"[arm] Resolving driveId for team {team_id} / channel {channel_id}...")
    try:
        gc = GraphClient(cfg)
        async def _cached_token():
            return access_token
        gc._token = _cached_token
        async with gc:
            drive_id = await _resolve_drive_id(gc, team_id, channel_id)
    except Exception as exc:
        print(f"[arm] ERROR: {exc}", file=sys.stderr)
        tmp_bundle.unlink(missing_ok=True)
        return 1
    print(f"[arm] Resolved driveId: {drive_id}")

    # Upload content_key to the channel's SharePoint drive.
    print(f"[arm] Uploading content_key to drive {drive_id} (item: {drive_item_path!r})...")
    try:
        gc = GraphClient(cfg)
        async def _cached_token():
            return access_token
        gc._token = _cached_token
        async with gc:
            await _upload_group_content_key(gc, drive_id, drive_item_path, content_key)
    except Exception as exc:
        print(f"[arm] ERROR: Graph upload failed: {exc}", file=sys.stderr)
        print(
            "  The arming identity must be an OWNER of the target channel, or hold "
            "Sites.ReadWrite.All. Ordinary channel MEMBERSHIP is the operator (read) "
            "role for this mechanism.",
            file=sys.stderr,
        )
        tmp_bundle.unlink(missing_ok=True)
        return 1

    # Zeroize sensitive values — content_key is no longer needed.
    del content_key

    print("[arm] Graph upload SUCCESS.")

    # Move the encrypted bundle into place.
    bundle_dest = write_dir / RW_BUNDLE
    if bundle_dest.exists():
        bak_bundle = bundle_dest.with_suffix(f".7z.bak.{int(time.time())}")
        # os.replace, not Path.rename: same same-second collision risk as the
        # artifact backups above.
        os.replace(bundle_dest, bak_bundle)
        print(f"[arm] Prior bundle backed up to: {bak_bundle.name}")
    os.replace(tmp_bundle, bundle_dest)
    print(f"[arm] Bundle written: {bundle_dest.name}  (SHA-256 {bundle_hash})")

    # Write the v2 (group) artifact atomically -- SAME directory as the bundle.
    _write_rw_artifact_atomic(write_dir, tenant_id, drive_id, drive_item_path, client_id)

    # Clear derived password.
    del password

    # Write-directory / read-resolution co-location check (the correctness
    # trap this plan calls out explicitly): if the read-time resolver would
    # pick a DIFFERENT directory than the one just armed, a higher-precedence
    # secrets-rw.7z elsewhere silently shadows this arming and the group
    # mechanism degrades to whatever mechanism (or lack of one) lives there.
    read_dir = _resolve_secrets_dir()
    if read_dir != write_dir:
        print(
            f"[arm] ERROR: Arming SUCCEEDED and was written to {write_dir}, but the "
            f"read-time resolver would pick {read_dir} instead -- a higher-precedence "
            f"secrets-rw.7z there will SHADOW this arming and silently degrade the "
            f"group mechanism to whatever (or nothing) lives at {read_dir}. Remove or "
            f"relocate the shadowing bundle, or set SECOPS_FORGE_SECRETS_DIR / "
            f"SECOPS_FORGE_HOME to make the two directories agree, then re-verify.",
            file=sys.stderr,
        )
        return 1

    # RBAC / membership instruction — this CLI does not automate group membership.
    print(
        "\n[arm] ── MEMBERSHIP INSTRUCTIONS (manual — this CLI does not automate them) ─"
    )
    print(
        "  1. Add each admin-group member as a per-user MEMBER of the private channel --\n"
        "     Teams private channels do NOT support a security group as a member, so the\n"
        "     Entra group is a roster, not an automatic binding.\n"
        "  2. Keep channel OWNERSHIP (or Sites.ReadWrite.All) restricted to arming admins\n"
        "     ONLY -- a separate, smaller set from ordinary operators.\n"
        "  Teams client -> private channel -> Manage channel -> Members."
    )
    print(
        "\n[arm] ── REVOCATION NOTE ───────────────────────────────────────────────────"
    )
    print(
        "  To revoke access (e.g. offboarding): remove the user from BOTH the Entra\n"
        "  group AND the private-channel member list (the two rosters are NOT linked --\n"
        "  removing only the group does not remove channel access). Or re-run this tool\n"
        "  to generate a NEW content_key, then redistribute the new secrets-rw.7z.\n"
        "  Account-disable alone does NOT revoke in-TTL MSAL tokens (~60-90 min) or\n"
        "  cached refresh tokens (up to ~90 days). REQUIRE Continuous Access Evaluation\n"
        "  (CAE) on the tenant to close the refresh-token window."
    )
    print(
        "\n[arm] ── DISTRIBUTION ──────────────────────────────────────────────────────"
    )
    print(
        f"  Distribute to operators:\n"
        f"    {RW_BUNDLE}              (re-encrypted bundle)\n"
        f"    {RW_KEY_ARTIFACT}  (v2 group-mechanism artifact — NO key material)\n"
        f"  Both live in {write_dir} and are gitignored. Do NOT commit them."
    )
    print("\n[arm] Arming complete.")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Arm the Entra-group-bound RW bundle (v2 group mechanism, "
        "Teams private-channel SharePoint drive).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--tenant-id", required=True,
        help="Entra tenant GUID for the single-tenant app and target team/channel.",
    )
    parser.add_argument(
        "--team-id", default=None,
        help="Teams Team GUID hosting the private channel (per D-02 this need not be "
             "the Team backing the RO group). Falls back to RW_GROUP_TEAM_ID if omitted.",
    )
    parser.add_argument(
        "--channel-id", default=None,
        help="Teams private channel GUID whose SharePoint drive holds the content_key. "
             "Falls back to RW_GROUP_CHANNEL_ID if omitted.",
    )
    parser.add_argument(
        "--drive-item-path", default=_DEFAULT_DRIVE_ITEM_PATH,
        help=f"Path within the channel's drive (default: {_DEFAULT_DRIVE_ITEM_PATH}, "
             f"symmetric with the RO analog's SecOpsRO/content_key.b64).",
    )
    parser.add_argument(
        "--client-id", default=None,
        help="Public-client Entra app GUID to arm/unlock with. Falls back to AZURE_CLIENT_ID "
             "if omitted. Recorded into the artifact so unlock uses the same app that armed "
             "it, regardless of what AZURE_CLIENT_ID is set to later.",
    )
    parser.add_argument(
        "--source-env", required=True,
        help="Path to the filled plaintext rw.env (NOT rw-template.env).",
    )
    parser.add_argument(
        "--device-code", action="store_true",
        help="Use device-code flow instead of interactive browser (for headless arming).",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Compute all values and print (including content_key) but do NOT resolve "
             "driveId, upload, or write to disk.",
    )
    args = parser.parse_args()
    sys.exit(asyncio.run(_run(args)))


if __name__ == "__main__":
    main()
