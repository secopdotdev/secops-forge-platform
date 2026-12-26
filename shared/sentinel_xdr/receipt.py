"""Immutable, local review receipts for staged custom detections."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from shared.sentinel_xdr.manifest import ManifestError, checked_manifest_bytes, checked_query_bytes, load_manifest


MAX_RECEIPT_BYTES = 64 * 1024
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")
DEFAULT_ROOT = Path("outputs/sentinel-xdr/.review-receipts")
BOOLEAN_OPTIONS = frozenset({"enable", "allow_approximate", "accept_unvalidated", "accept_lookback"})


class ReviewMismatch(ValueError):
    """Review is expired, unsafe, or no longer matches the staged inputs."""


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("utf-8")


class ReceiptStore:
    def __init__(self, root: Path, now: Callable[[], datetime] | None = None) -> None:
        self.root = root
        self.now = now or (lambda: datetime.now(timezone.utc))

    def _receipt_path(self, token: str) -> Path:
        if not isinstance(token, str) or TOKEN_PATTERN.fullmatch(token) is None:
            raise ReviewMismatch("Review receipt is invalid or expired")
        if not stat.S_ISDIR(self.root.lstat().st_mode):
            raise ReviewMismatch("Review receipt is invalid or expired")
        path = self.root / f"{token}.json"
        if path.resolve().parent != self.root.resolve():
            raise ReviewMismatch("Review receipt is invalid or expired")
        return path

    def _read(self, token: str) -> dict:
        try:
            path = self._receipt_path(token)
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_RECEIPT_BYTES:
                raise ReviewMismatch("Review receipt is invalid or expired")
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                opened = os.fstat(fd)
                if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    raise ReviewMismatch("Review receipt is invalid or expired")
                data = os.read(fd, MAX_RECEIPT_BYTES + 1)
            finally:
                os.close(fd)
            if len(data) > MAX_RECEIPT_BYTES:
                raise ReviewMismatch("Review receipt is invalid or expired")
            receipt = json.loads(data)
            if not isinstance(receipt, dict) or receipt.get("version") != 1:
                raise ReviewMismatch("Review receipt is invalid or expired")
            expiry = datetime.fromisoformat(receipt["expires_at"])
            if expiry.tzinfo is None or self.now().astimezone(timezone.utc) >= expiry.astimezone(timezone.utc):
                raise ReviewMismatch("Review receipt is invalid or expired")
            return receipt
        except (OSError, UnicodeError, ValueError, KeyError, TypeError) as exc:
            raise ReviewMismatch("Review receipt is invalid or expired") from exc

    def issue_review(self, folder: Path, selected_ids: list[str], options: dict,
                     *, actor: str, tenant_id: str) -> str:
        try:
            bound, _ = self._snapshot(folder, selected_ids, options, actor, tenant_id)
            expiry = self.now().astimezone(timezone.utc) + timedelta(minutes=30)
            receipt = {"version": 1, "expires_at": expiry.isoformat(), **bound}
            data = _canonical(receipt)
            if len(data) > MAX_RECEIPT_BYTES:
                raise ReviewMismatch("Review receipt is invalid or expired")
            self.root.mkdir(parents=True, exist_ok=True)
            if not stat.S_ISDIR(self.root.lstat().st_mode):
                raise ReviewMismatch("Review receipt is invalid or expired")
            token = secrets.token_urlsafe(32)
            for _ in range(64):  # a leading '-' would be parsed by argparse as an option in `--stage-token <token>`
                if not token.startswith("-"):
                    break
                token = secrets.token_urlsafe(32)
            else:
                raise ReviewMismatch("Review receipt is invalid or expired")
            path = self._receipt_path(token)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
            except BaseException:
                path.unlink(missing_ok=True)
                raise
            return token
        except (ManifestError, OSError, TypeError, ValueError) as exc:
            raise ReviewMismatch("Review receipt is invalid or expired") from exc

    def read_selected_ids(self, token: str) -> list[str]:
        selected = self._read(token).get("selected_ids")
        if not isinstance(selected, list) or any(not isinstance(item, str) for item in selected):
            raise ReviewMismatch("Review receipt is invalid or expired")
        return selected

    def verify_review(self, token: str, folder: Path, selected_ids: list[str], options: dict,
                      *, actor: str, tenant_id: str) -> dict:
        receipt = self._read(token)
        try:
            bound, snapshot = self._snapshot(folder, selected_ids, options, actor, tenant_id)
            if any(receipt.get(key) != value for key, value in bound.items()):
                raise ReviewMismatch("Review receipt is invalid or expired")
            return snapshot
        except (ManifestError, OSError, TypeError, ValueError) as exc:
            raise ReviewMismatch("Review receipt is invalid or expired") from exc

    def _snapshot(self, folder: Path, selected_ids: list[str], options: dict,
                  actor: str, tenant_id: str) -> tuple[dict, dict]:
        if not isinstance(selected_ids, list) or any(not isinstance(item, str) for item in selected_ids):
            raise ReviewMismatch("Review receipt is invalid or expired")
        if (not isinstance(options, dict) or any(key not in BOOLEAN_OPTIONS | {"frequency"} for key in options)
                or any(type(options[key]) is not bool for key in BOOLEAN_OPTIONS if key in options)
                or ("frequency" in options and options["frequency"] is not None
                    and options["frequency"] not in {"PT1H", "PT3H", "PT12H", "P1D"})):
            raise ReviewMismatch("Review receipt is invalid or expired")
        before = checked_manifest_bytes(folder)
        manifest = load_manifest(folder)
        rows = {row["source_rule_id"]: row for row in manifest["rules"]}
        if len(selected_ids) != len(set(selected_ids)) or any(item not in rows for item in selected_ids):
            raise ReviewMismatch("Review receipt is invalid or expired")
        queries: dict[str, bytes] = {}
        digests: dict[str, str] = {}
        for row in manifest["rules"]:
            digest = row.get("query_sha256")
            if digest:
                digests[row["source_rule_id"]] = digest
        for item in selected_ids:
            row = rows[item]
            if row.get("query_file") and row.get("query_sha256"):
                queries[item] = checked_query_bytes(folder, row["query_file"], row["query_sha256"])
        after = checked_manifest_bytes(folder)
        if before != after:
            raise ReviewMismatch("Review receipt is invalid or expired")
        bound = {"folder": str(folder.resolve()), "manifest_sha256": hashlib.sha256(after).hexdigest(),
                 "query_sha256": digests, "selected_ids": selected_ids, "sorted_ids": sorted(selected_ids),
                 "options": json.loads(_canonical(options)),
                 "actor": actor, "tenant_id": tenant_id}
        return bound, {"manifest": manifest, "queries": queries, "selected_ids": selected_ids.copy()}


_default_store = ReceiptStore(DEFAULT_ROOT)


def issue_review(folder: Path, selected_ids: list[str], options: dict,
                 *, actor: str, tenant_id: str) -> str:
    return _default_store.issue_review(folder, selected_ids, options, actor=actor, tenant_id=tenant_id)


def read_selected_ids(token: str) -> list[str]:
    return _default_store.read_selected_ids(token)


def verify_review(token: str, folder: Path, selected_ids: list[str], options: dict,
                  *, actor: str, tenant_id: str) -> dict:
    return _default_store.verify_review(token, folder, selected_ids, options,
                                        actor=actor, tenant_id=tenant_id)
