"""Manifest loader rejects unsafe or corrupted artifacts."""
import hashlib
import json
import os

import pytest

from shared.sentinel_xdr import manifest as manifest_module
from shared.sentinel_xdr.manifest import ManifestError, checked_manifest_bytes, load_manifest


def folder_with_manifest(tmp_path, filename="rule.kql", content=b"test"):
    folder = tmp_path / "run"
    folder.mkdir()
    (folder / "rule.kql").write_bytes(content)
    manifest = {"schema_version": 1, "run_id": "run", "rules": [
        {"source_rule_id": "00000000-0000-0000-0000-000000000001", "query_file": filename,
         "query_sha256": hashlib.sha256(content).hexdigest()}]}
    (folder / "manifest.json").write_text(json.dumps(manifest))
    return folder, manifest


@pytest.mark.parametrize("filename", ["../x.kql", "C:\\x.kql", "/tmp/x.kql", "x.txt"])
def test_loader_rejects_unsafe_names(tmp_path, filename):
    folder, _ = folder_with_manifest(tmp_path, filename)
    with pytest.raises(ManifestError):
        load_manifest(folder)


def test_loader_rejects_symlink(tmp_path):
    folder, manifest = folder_with_manifest(tmp_path)
    (folder / "rule.kql").unlink()
    (folder / "rule.kql").symlink_to(tmp_path / "outside")
    with pytest.raises(ManifestError):
        load_manifest(folder)


def test_loader_rejects_duplicate_guid_and_digest(tmp_path):
    folder, manifest = folder_with_manifest(tmp_path)
    manifest["rules"].append(dict(manifest["rules"][0]))
    (folder / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(ManifestError):
        load_manifest(folder)
    manifest["rules"].pop()
    manifest["rules"][0]["query_sha256"] = "0" * 64
    (folder / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(ManifestError):
        load_manifest(folder)


@pytest.mark.parametrize("target", ["manifest", "query"])
def test_loader_enforces_size_limits(tmp_path, target):
    folder, manifest = folder_with_manifest(tmp_path)
    if target == "manifest":
        (folder / "manifest.json").write_bytes(b" " * (5 * 1024 * 1024 + 1))
    else:
        (folder / "rule.kql").write_bytes(b"x" * (1024 * 1024 + 1))
    with pytest.raises(ManifestError):
        load_manifest(folder)


def test_loader_rejects_more_than_100_mib_before_reading_queries(tmp_path):
    folder, manifest = folder_with_manifest(tmp_path)
    (folder / "rule.kql").unlink()
    manifest["rules"] = []
    for i in range(101):
        name = f"rule-{i}.kql"
        with (folder / name).open("wb") as file:
            file.truncate(1024 * 1024)
        manifest["rules"].append({"source_rule_id": f"{i:032x}", "query_file": name,
                                  "query_sha256": "0" * 64})
    (folder / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(ManifestError, match="100 MiB"):
        load_manifest(folder)


def test_manifest_bytes_are_bounded(tmp_path):
    folder, _ = folder_with_manifest(tmp_path)
    (folder / "manifest.json").write_bytes(b"x" * (5 * 1024 * 1024 + 1))
    with pytest.raises(ManifestError):
        checked_manifest_bytes(folder)


def test_manifest_bytes_reject_symlink(tmp_path):
    folder, _ = folder_with_manifest(tmp_path)
    original = (folder / "manifest.json").read_bytes()
    outside = tmp_path / "outside.json"
    outside.write_bytes(original)
    (folder / "manifest.json").unlink()
    (folder / "manifest.json").symlink_to(outside)
    with pytest.raises(ManifestError):
        checked_manifest_bytes(folder)


def test_loader_rejects_manifest_replaced_between_lstat_and_open(tmp_path, monkeypatch):
    folder, _ = folder_with_manifest(tmp_path)
    path = folder / "manifest.json"
    outside = tmp_path / "outside.json"
    outside.write_bytes(path.read_bytes())
    real_open = os.open

    def replace_then_open(candidate, flags, *args, **kwargs):
        if candidate == path:
            path.unlink()
            path.symlink_to(outside)
        return real_open(candidate, flags, *args, **kwargs)

    monkeypatch.setattr(manifest_module.os, "open", replace_then_open)
    with pytest.raises(ManifestError):
        load_manifest(folder)


@pytest.mark.parametrize('filename', ['CON.kql', 'con.extra.kql', 'PRN.kql', 'AUX.kql', 'NUL.kql',
    'COM1.kql', 'LPT9.kql', 'COM¹.kql', 'LPT².kql', 'bad?.kql', 'bad*.kql', 'bad|.kql',
    'bad<.kql', 'bad>.kql', 'bad".kql', 'bad\x01.kql', 'bad\x1f.kql', '.kql', '..kql'])
def test_loader_rejects_existing_windows_special_file(tmp_path, filename):
    folder, manifest = folder_with_manifest(tmp_path, filename)
    (folder / 'rule.kql').rename(folder / filename)
    with pytest.raises(ManifestError, match='basename'):
        load_manifest(folder)
