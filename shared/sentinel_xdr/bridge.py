"""Translate every deployed Sentinel analytics query into an atomic local run."""
from __future__ import annotations

import hashlib
import json
import os
import ctypes
import errno
import re
import shutil
import sys
import unicodedata
import uuid
from datetime import datetime, timezone
from pathlib import Path

from shared.kql_translate.mapping import MappingDB
from shared.kql_translate.translate import _default_mapping_dir, translate
from shared.platform.arm import ArmClient
from shared.platform.graph import GraphClient
from shared.sentinel_xdr.export import fetch_rules
from shared.sentinel_xdr.manifest import load_manifest, WINDOWS_RESERVED_NAMES
from shared.sentinel_xdr.validation import validate_target_query

SOURCE_FIELDS = ("description", "severity", "queryFrequency", "queryPeriod", "tactics", "techniques", "recommendedActions")


def safe_stem(display_name: str, source_guid: str) -> str:
    name = unicodedata.normalize("NFC", display_name)
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(" .")
    return source_guid if not name or name.split(".")[0].rstrip(" ").upper() in WINDOWS_RESERVED_NAMES else name


def new_run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]


def publish_new_directory(staging: Path, destination: Path) -> None:
    """Atomically publish a complete run without replacing a concurrent destination."""
    if sys.platform == 'win32':
        # Windows os.rename atomically refuses any existing destination.
        # https://docs.python.org/3/library/os.html#os.rename
        os.rename(staging, destination)
        return
    if sys.platform != 'linux':
        raise OSError(errno.ENOSYS, "atomic no-replace directory rename is unavailable")
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        renameat2 = libc.renameat2
    except AttributeError as exc:
        raise OSError(errno.ENOSYS, "atomic no-replace directory rename is unavailable") from exc
    renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    renameat2.restype = ctypes.c_int
    at_fdcwd = -100
    rename_noreplace = 1
    if renameat2(at_fdcwd, os.fsencode(staging), at_fdcwd,
                 os.fsencode(destination), rename_noreplace) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), str(destination))


async def bridge_rules(arm: ArmClient, sub: str, rg: str, ws: str, output_dir: Path,
                       graph: GraphClient | None = None, target_tenant_id: str | None = None) -> dict:
    """Fetch all rules and publish a validated run only after every write completes."""
    if target_tenant_id is not None and graph is None:
        raise ValueError("Graph client is required for target validation")
    if graph is not None and not target_tenant_id:
        raise ValueError("target tenant is required for validation")
    output_dir = Path(output_dir)
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    staging = output_dir.parent / f".tmp-{uuid.uuid4().hex}"
    staging.mkdir()
    try:
        rules = sorted(await fetch_rules(arm, sub, rg, ws), key=lambda r: str(r.get("name", "")).casefold())
        db = MappingDB(_default_mapping_dir())
        used: set[str] = set()
        rows: list[dict] = []
        for rule in rules:
            props = rule.get("properties") or {}
            guid = str(rule.get("name", ""))
            name = str(props.get("displayName") or guid)
            query = props.get("query")
            row = {
                "source_rule_id": guid, "display_name": name, "kind": rule.get("kind"),
                "template_name": props.get("alertRuleTemplateName"), "source_enabled": props.get("enabled"),
                "query_file": None, "query_sha256": None, "translation_verdict": None,
                "translation_warnings": [], "status": "skipped_no_query",
                "source": {key: props[key] for key in SOURCE_FIELDS if key in props},
            }
            if isinstance(query, str) and query.strip():
                try:
                    result = translate(query, frm="sentinel", to="xdr", db=db)
                except Exception as exc:
                    row["status"] = "translation_error"
                    row["error"] = f"{type(exc).__name__}: {exc}"[:300]
                else:
                    base = safe_stem(name, guid)
                    stem = base
                    if stem.casefold() in used:
                        stem = f"{base}-{guid}"
                        suffix = 2
                        while stem.casefold() in used:
                            stem = f"{base}-{guid}-{suffix}"
                            suffix += 1
                    used.add(stem.casefold())
                    filename = f"{stem}.kql"
                    data = result.text.encode("utf-8")
                    (staging / filename).write_bytes(data)
                    row.update(query_file=filename, query_sha256=hashlib.sha256(data).hexdigest(),
                               translation_verdict=result.verdict, translation_warnings=result.warnings,
                               status="translated")
                    if graph is not None and target_tenant_id is not None:
                        row["target_validation"] = await validate_target_query(
                            graph, row, data.decode("utf-8"), target_tenant_id)
            rows.append(row)
        summary = {"total": len(rows), "fetched": len(rules),
                   "translated": sum(r["status"] == "translated" for r in rows),
                   "skipped": sum(r["status"] == "skipped_no_query" for r in rows),
                   "errors": sum(r["status"] == "translation_error" for r in rows)}
        manifest = {"schema_version": 1, "run_id": output_dir.name,
                    "exported_at_utc": datetime.now(timezone.utc).isoformat(),
                    "source_subscription": sub, "source_resource_group": rg, "source_workspace": ws,
                    "summary": summary, "rules": rows}
        (staging / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
        load_manifest(staging)
        if output_dir.exists() or output_dir.is_symlink():
            raise FileExistsError(output_dir)
        publish_new_directory(staging, output_dir)
        return manifest
    finally:
        if staging.exists():
            shutil.rmtree(staging)
