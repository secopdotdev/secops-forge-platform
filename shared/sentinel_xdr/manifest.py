"""Validate a local Sentinel to XDR translation run before consuming queries."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path

WINDOWS_RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
                          *(f"COM{i}" for i in '123456789¹²³'),
                          *(f"LPT{i}" for i in '123456789¹²³')}

MAX_MANIFEST_BYTES = 5 * 1024 * 1024
MAX_QUERY_BYTES = 1024 * 1024
MAX_TOTAL_QUERY_BYTES = 100 * 1024 * 1024


class ManifestError(ValueError):
    """A run manifest or referenced query is unsafe or inconsistent."""


def checked_manifest_bytes(folder: Path) -> bytes:
    """Read at most 5 MiB from a regular manifest without following links."""
    try:
        if not stat.S_ISDIR(folder.lstat().st_mode):
            raise ManifestError("run folder must be a real directory")
        path = folder / "manifest.json"
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_MANIFEST_BYTES:
            raise ManifestError("manifest must be a regular file of at most 5 MiB")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            opened = os.fstat(fd)
            if (not stat.S_ISREG(opened.st_mode)
                    or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                    or opened.st_size > MAX_MANIFEST_BYTES):
                raise ManifestError("manifest changed during read")
            data = os.read(fd, MAX_MANIFEST_BYTES + 1)
        finally:
            os.close(fd)
        if len(data) > MAX_MANIFEST_BYTES:
            raise ManifestError("manifest exceeds 5 MiB")
        return data
    except OSError as exc:
        raise ManifestError("manifest cannot be read") from exc


def validate_query_basename(filename: str) -> None:
    if (not isinstance(filename, str) or filename != Path(filename).name
            or not filename.endswith('.kql') or filename in {'.kql', '..kql'}
            or re.search(r'[<>:"/\\|?*\x00-\x1f]', filename)
            or filename.endswith((' ', '.'))
            or filename.split('.')[0].rstrip(' ').upper() in WINDOWS_RESERVED_NAMES):
        raise ManifestError("query_file must be a portable .kql basename")


def checked_query_bytes(folder: Path, filename: str, expected_sha256: str) -> bytes:
    """Return digest-verified bytes from a regular file opened without following links."""
    validate_query_basename(filename)
    path = folder / filename
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or folder.resolve() not in path.resolve().parents:
            raise ManifestError("query_file escapes run folder")
        if info.st_size > MAX_QUERY_BYTES:
            raise ManifestError("query_file exceeds 1 MiB")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise ManifestError("query_file changed during read")
            data = os.read(fd, MAX_QUERY_BYTES + 1)
        finally:
            os.close(fd)
        if len(data) > MAX_QUERY_BYTES or hashlib.sha256(data).hexdigest() != expected_sha256:
            raise ManifestError("query_file size or digest mismatch")
        data.decode("utf-8")
        return data
    except (OSError, UnicodeError) as exc:
        raise ManifestError("query_file cannot be read as UTF-8") from exc


def checked_query_file(folder: Path, filename: str, expected_sha256: str) -> str:
    return checked_query_bytes(folder, filename, expected_sha256).decode("utf-8")


def load_manifest(folder: Path) -> dict:
    """Read and verify a complete run, including every referenced query."""
    try:
        data = checked_manifest_bytes(folder)
        manifest = json.loads(data.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ManifestError("manifest cannot be read") from exc
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1 or not isinstance(manifest.get("rules"), list):
        raise ManifestError("unsupported manifest schema")
    guids: set[str] = set()
    filenames: set[str] = set()
    total = 0
    files: list[tuple[str, str]] = []
    for row in manifest["rules"]:
        if not isinstance(row, dict) or not isinstance(row.get("source_rule_id"), str):
            raise ManifestError("invalid rule row")
        guid = row["source_rule_id"].casefold()
        if not guid or guid in guids:
            raise ManifestError("duplicate source rule ID")
        guids.add(guid)
        filename = row.get("query_file")
        if filename is None:
            if row.get("query_sha256") is not None:
                raise ManifestError("digest without query file")
            continue
        if not isinstance(filename, str) or filename.casefold() in filenames:
            raise ManifestError("duplicate query filename")
        filenames.add(filename.casefold())
        validate_query_basename(filename)
        try:
            info = (folder / filename).lstat()
        except OSError as exc:
            raise ManifestError("query_file cannot be read") from exc
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_QUERY_BYTES:
            raise ManifestError("query_file must be a regular file of at most 1 MiB")
        total += info.st_size
        if total > MAX_TOTAL_QUERY_BYTES:
            raise ManifestError("query files exceed 100 MiB in total")
        digest = row.get("query_sha256")
        if not isinstance(digest, str) or len(digest) != 64:
            raise ManifestError("query_file digest is missing or malformed")
        files.append((filename, digest))
    for filename, digest in files:
        checked_query_file(folder, filename, digest)
    return manifest
