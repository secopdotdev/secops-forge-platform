"""shared/script_library.py -- version-managed Defender live response script library.

A durable local
index (this module's AUTHORITY for the reuse-versus-new-version decision, D-03), the
version-decision rule itself (D-01/D-02), and a SharePoint/Teams durable mirror of the
versioned content plus a mirrored index (D-04). The live tenant-library check
(``shared/live_response.py::list_library_files``, consumed by
``incident-response/defender-rtr-script.py``) is a RECONCILIATION step against reality,
never a competing source of truth: when the local index says a file exists but the
tenant's own library does not have it, the caller re-uploads under the SAME name and
version rather than bumping the version -- the body has not changed, only the tenant's
copy is missing.

Filenames are version-suffixed, never content-hash-suffixed (D-02) -- this naming scheme
is written into every tenant's Defender live response library and into both index stores
(local + SharePoint mirror); changing it later orphans every previously-uploaded file
(see this module's own `<reversibility>` note).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from shared.http import bearer_headers, make_client
from shared.io import atomic_write_text

# Defender's documented live response library filename charset: alphanumeric plus
# hyphen, underscore, and period (learn.microsoft.com
# defender-endpoint/api/upload-library -- "File name can contain letters, numbers,
# hyphens, underscores, and periods").
LIBRARY_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")

_FALLBACK_BASE_NAME = "script"
_DISALLOWED_RE = re.compile(r"[^a-z0-9._-]+")
_HYPHEN_RUN_RE = re.compile(r"-+")

_DEFAULT_FOLDER = "SecOpsForge-Endpoint-Response-Script-Library"


# ---------------------------------------------------------------------------
# Naming (D-02)
# ---------------------------------------------------------------------------

def sanitize_base_name(name: str) -> str:
    """Reduce an operator-supplied script name to a safe, version-suffixable base name.

    Strips a trailing ``.ps1`` suffix, lowercases, replaces every character outside
    :data:`LIBRARY_NAME_RE`'s charset with a hyphen, collapses hyphen runs, and trims
    leading/trailing hyphens. A name that sanitizes to the empty string falls back to
    a fixed literal so a filename is always producible (path separators, traversal
    sequences, and colons cannot survive this -- T-14-03-03).
    """
    stem = name
    if stem.lower().endswith(".ps1"):
        stem = stem[: -len(".ps1")]
    stem = stem.lower()
    stem = _DISALLOWED_RE.sub("-", stem)
    stem = _HYPHEN_RUN_RE.sub("-", stem).strip("-")
    return stem or _FALLBACK_BASE_NAME


def version_file_name(base_name: str, version: int) -> str:
    """Build the D-02 version-suffixed library filename: ``{base}-v{n}.ps1``."""
    return f"{base_name}-v{version}.ps1"


# ---------------------------------------------------------------------------
# Version decision (D-01/D-02) -- pure, no I/O
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ScriptVersion:
    """One recorded upload of a base name: its version number, resulting file name,
    body hash, upload timestamp, and every tenant it has been uploaded to."""
    base_name: str
    version: int
    file_name: str
    sha256: str
    uploaded_at: str
    tenant_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class VersionDecision:
    """The version-decision outcome for a given base name + body hash."""
    file_name: str
    version: int
    is_new: bool
    reason: str


def decide_version(index: "LocalScriptIndex", base_name: str, body_sha256: str) -> VersionDecision:
    """Decide whether ``body_sha256`` reuses the latest recorded version of
    ``base_name`` or needs a new one.

    Pure function over an already-loaded index -- no I/O -- so the version rule is
    directly testable without touching disk. Only the LATEST recorded version is
    compared: a hash matching an OLDER, non-latest version still yields a new version
    number (append-only history, not deduplication across the whole history) -- a
    revert to a prior body gets its own version rather than resurrecting an old file
    name.
    """
    latest = index.latest(base_name)
    if latest is None:
        return VersionDecision(
            file_name=version_file_name(base_name, 1), version=1, is_new=True,
            reason="no existing entry for this base name",
        )
    if latest.sha256 == body_sha256:
        return VersionDecision(
            file_name=latest.file_name, version=latest.version, is_new=False,
            reason="body hash matches the latest recorded version",
        )
    new_version = latest.version + 1
    return VersionDecision(
        file_name=version_file_name(base_name, new_version), version=new_version, is_new=True,
        reason="body hash differs from the latest recorded version",
    )


# ---------------------------------------------------------------------------
# LocalScriptIndex (D-03) -- the durable, crash-safe AUTHORITY
# ---------------------------------------------------------------------------

def _default_index_path() -> Path:
    """Resolve %USERPROFILE%\\.secops-forge\\script-library\\index.json (or
    ~/.secops-forge\\script-library\\index.json) -- read live from os.environ on every
    call, never cached at import, so a test monkeypatching USERPROFILE redirects it
    immediately (the same convention api/actions.py::_jobs_dir uses)."""
    base = Path(os.environ.get("USERPROFILE", str(Path.home())))
    return base / ".secops-forge" / "script-library" / "index.json"


class LocalScriptIndex:
    """The durable local index of every uploaded script's name/version/hash (D-03) --
    the AUTHORITY for the reuse-versus-new-version decision. The live tenant-library
    check is a reconciliation step against reality, never a competing source of
    truth (see this module's own docstring above).
    """

    def __init__(self, path: Path, data: dict[str, list[ScriptVersion]]) -> None:
        self._path = path
        self._data = data

    @classmethod
    def load(cls, path: Path | None = None) -> "LocalScriptIndex":
        resolved = path or _default_index_path()
        if not resolved.exists():
            return cls(resolved, {})
        try:
            raw = json.loads(resolved.read_text(encoding="utf-8"))
            data: dict[str, list[ScriptVersion]] = {}
            for base_name, entries in raw.items():
                data[base_name] = [
                    ScriptVersion(
                        base_name=e["base_name"], version=int(e["version"]),
                        file_name=e["file_name"], sha256=e["sha256"],
                        uploaded_at=e["uploaded_at"],
                        tenant_ids=tuple(e.get("tenant_ids", ()) or ()),
                    )
                    for e in entries
                ]
            return cls(resolved, data)
        except (json.JSONDecodeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
            # fix-295: a syntactically valid but non-dict-top-level index.json
            # (e.g. `[]`) raises AttributeError on `raw.items()` above, not one
            # of the previously-caught types -- that crash used to escape this
            # handler entirely instead of triggering the corrupt-index recovery
            # below, breaking STAGE until an operator manually deleted the file.
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
            bak = resolved.with_suffix(resolved.suffix + f".bak.{ts}")
            try:
                resolved.rename(bak)
            except OSError:
                pass
            _LOG_CORRUPT_INDEX(resolved, bak, exc)
            return cls(resolved, {})

    def latest(self, base_name: str) -> ScriptVersion | None:
        versions = self._data.get(base_name)
        return versions[-1] if versions else None

    def versions(self, base_name: str) -> tuple[ScriptVersion, ...]:
        return tuple(self._data.get(base_name, ()))

    def record(self, version: ScriptVersion) -> None:
        """Upsert ``version`` by ``(base_name, version_number)`` -- replaces an
        existing entry for the same version number (e.g. adding a tenant id to an
        already-uploaded version's tenant_ids), or appends a genuinely new one."""
        entries = self._data.setdefault(version.base_name, [])
        for i, existing in enumerate(entries):
            if existing.version == version.version:
                entries[i] = version
                return
        entries.append(version)

    def to_payload(self) -> dict[str, list[dict[str, Any]]]:
        """Return the plain-dict serialization of the whole index -- the same shape
        :meth:`save` writes to disk. Used both by ``save`` and by callers that mirror
        this index's content elsewhere (D-04's SharePoint mirror) without wanting to
        re-read it from disk immediately after a write."""
        return {
            base_name: [
                {
                    "base_name": v.base_name, "version": v.version,
                    "file_name": v.file_name, "sha256": v.sha256,
                    "uploaded_at": v.uploaded_at, "tenant_ids": list(v.tenant_ids),
                }
                for v in versions
            ]
            for base_name, versions in self._data.items()
        }

    def save(self) -> bool:
        """Write the index atomically (shared.io.atomic_write_text -- tmp file +
        os.replace, mirroring IntervalRegulator's crash-safe write shape). Never
        raises -- a write failure is reported False, the caller decides how to react."""
        try:
            atomic_write_text(self._path, json.dumps(self.to_payload(), indent=2))
            return True
        except Exception:  # noqa: BLE001 -- must never raise, mirrors IntervalRegulator._save_state
            return False


def _LOG_CORRUPT_INDEX(path: Path, bak: Path, exc: Exception) -> None:
    """Best-effort warning on a corrupt index recovery -- never raises."""
    import logging
    logging.getLogger(__name__).warning("Corrupt script-library index archived to %s: %s", bak, exc)


# ---------------------------------------------------------------------------
# SharePoint/Teams durable mirror (D-04)
# ---------------------------------------------------------------------------

async def _put_group_drive_item(
    client: Any, group_id: str, path: str, content: bytes, content_type: str, access_token: str,
) -> None:
    """PUT /groups/{group_id}/drive/root:/{path}:/content -- the same URL shape,
    bearer_headers, make_client context manager, and non-200-raises-RuntimeError
    discipline as utilities/arm-ro-bundle-group.py::_upload_group_content_key, but a
    DIFFERENT caller identity: this write runs under the caller's DEFENDER_RW
    application credentials (defender-rtr-script.py's mirror_token), which needs its
    own Sites.ReadWrite.All (Graph) grant -- see rw-template.env#defender. Do not
    assume AZURE_CLIENT_ID's Sites.ReadWrite.All covers this call; that app is never
    in this code path.
    """
    url = f"https://graph.microsoft.com/v1.0/groups/{group_id}/drive/root:/{path}:/content"
    headers = bearer_headers(access_token)
    headers["Content-Type"] = content_type
    resp = await client.put(url, headers=headers, content=content)
    if resp.status_code not in (200, 201):
        raise RuntimeError(
            f"SharePoint script-library mirror upload failed for {path!r}: "
            f"HTTP {resp.status_code} {resp.text[:200]!r}"
        )


async def mirror_script_to_sharepoint(
    cfg: Any, *, group_id: str, folder: str, file_name: str, body: str,
    index_payload: dict[str, Any], access_token: str,
) -> None:
    """Write the versioned script body and the mirrored index to the group's
    SharePoint drive (D-04) -- two driveItems under ``folder``:
    ``{folder}/{file_name}`` (the script body, text/plain) and ``{folder}/index.json``
    (the mirrored index, application/json).

    The Graph PUT path form creates intermediate folders implicitly, so a first
    mirror into a not-yet-existing folder succeeds rather than 404ing -- arming-time
    provisioning (utilities/arm-ro-bundle-group.py's --provision-script-library)
    exists to make the folder visible/permissioned ahead of first use, not because
    this runtime write requires it. A mirror failure here is the caller's to treat
    as non-fatal (a warning recorded in the run's results) -- the local index (D-03)
    remains the authority regardless of mirror outcome.
    """
    async with make_client(cfg) as client:
        await _put_group_drive_item(
            client, group_id, f"{folder}/{file_name}", body.encode("utf-8"), "text/plain", access_token,
        )
        await _put_group_drive_item(
            client, group_id, f"{folder}/index.json",
            json.dumps(index_payload, indent=2).encode("utf-8"), "application/json", access_token,
        )


async def write_mirrored_index(
    cfg: Any, *, group_id: str, folder: str, index_payload: dict[str, Any], access_token: str,
) -> None:
    """Write ONLY the mirrored index.json (no script body) -- used by
    utilities/arm-ro-bundle-group.py's --provision-script-library step to create an
    empty mirrored index at arming time, and reusable anywhere else that only needs
    to update the index without also re-uploading a script body."""
    async with make_client(cfg) as client:
        await _put_group_drive_item(
            client, group_id, f"{folder}/index.json",
            json.dumps(index_payload, indent=2).encode("utf-8"), "application/json", access_token,
        )


async def fetch_mirrored_index(cfg: Any, *, group_id: str, folder: str, access_token: str) -> dict[str, Any]:
    """GET the mirrored index at ``{folder}/index.json``. Returns an empty mapping on
    a 404 (nothing mirrored yet) -- never an error, since a fresh deployment has no
    prior mirror. Raises RuntimeError on any other non-200."""
    url = f"https://graph.microsoft.com/v1.0/groups/{group_id}/drive/root:/{folder}/index.json:/content"
    async with make_client(cfg) as client:
        resp = await client.get(url, headers=bearer_headers(access_token))
    if resp.status_code == 404:
        return {}
    if resp.status_code != 200:
        raise RuntimeError(
            f"Failed to fetch mirrored script-library index from group {group_id} "
            f"({folder!r}): HTTP {resp.status_code} {resp.text[:200]!r}"
        )
    return json.loads(resp.content.decode("utf-8") if isinstance(resp.content, bytes) else resp.content)


def script_library_settings() -> tuple[str, str, str]:
    """Resolve the D-04 script-library group/folder/site settings from the environment.

    Returns ``(group_id, folder, site)``:
      - ``RO_SCRIPT_LIBRARY_GROUP_ID`` wins on either site if set.
      - ``RO_SCRIPT_LIBRARY_FOLDER`` defaults to the literal
        ``SecOpsForge-Endpoint-Response-Script-Library`` the operator named verbatim.
      - ``RO_SCRIPT_LIBRARY_SITE`` accepts ``ro`` (default, per D-04's "default
        location is the RO Teams/SharePoint site") or ``rw``. On ``rw`` with
        ``RO_SCRIPT_LIBRARY_GROUP_ID`` unset, falls back to ``RW_GROUP_TEAM_ID`` --
        there is no separate plain-env RO group-id key elsewhere in this codebase to
        fall back to for the ``ro`` site (the RO group id lives only inside the
        group-mechanism artifact, config.secrets-ro.local.json, not a dotenv key);
        RW_GROUP_TEAM_ID is the closest existing analog, already used by
        utilities/arm-rw-bundle-group.py for the RW site's own group identity.
    """
    site = (os.environ.get("RO_SCRIPT_LIBRARY_SITE") or "ro").strip().lower()
    folder = os.environ.get("RO_SCRIPT_LIBRARY_FOLDER") or _DEFAULT_FOLDER
    explicit_group_id = os.environ.get("RO_SCRIPT_LIBRARY_GROUP_ID", "")
    if explicit_group_id:
        group_id = explicit_group_id
    elif site == "rw":
        group_id = os.environ.get("RW_GROUP_TEAM_ID", "")
    else:
        group_id = ""
    return group_id, folder, site


__all__ = [
    "LIBRARY_NAME_RE",
    "ScriptVersion",
    "VersionDecision",
    "LocalScriptIndex",
    "sanitize_base_name",
    "version_file_name",
    "decide_version",
    "mirror_script_to_sharepoint",
    "write_mirrored_index",
    "fetch_mirrored_index",
    "script_library_settings",
]
