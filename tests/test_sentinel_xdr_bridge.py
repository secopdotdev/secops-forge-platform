"""Bridge publication and translation contracts."""
import hashlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from shared.sentinel_xdr.bridge import bridge_rules, safe_stem


class FakeArm:
    def __init__(self, rules):
        self.rules = rules

    async def paginate(self, path, *, params=None):
        for rule in self.rules:
            yield rule


def test_safe_stem_normalizes_invalid_and_reserved_names():
    guid = "00000000-0000-0000-0000-000000000001"
    assert safe_stem("Bad/Name:Here. ", guid) == "Bad_Name_Here"
    assert safe_stem("CON.txt", guid) == guid
    assert safe_stem(" . ", guid) == guid
    assert safe_stem("e\u0301", guid) == "\u00e9"


@pytest.mark.asyncio
async def test_bridge_records_every_rule_and_unique_query_files(tmp_path):
    rules = [
        {"name": f"00000000-0000-0000-0000-00000000000{i}", "kind": "Scheduled",
         "properties": {"displayName": name, "query": query}}
        for i, name, query in [
            (1, "Same", "Heartbeat | take 1"),
            (2, "same", "Heartbeat | take 2"),
            (3, "Bad/Name:Here", "Heartbeat | take 3"),
            (4, "Queryless", ""),
            (5, "Mapped", "SigninLogs | take 4"),
        ]
    ]
    folder = tmp_path / "run"
    manifest = await bridge_rules(FakeArm(rules), "sub", "rg", "ws", folder)
    rows = manifest["rules"]
    names = [row["query_file"] for row in rows if row["query_file"]]
    assert len(rows) == 5
    assert len(names) == len(set(name.casefold() for name in names)) == 4
    assert len(list(folder.glob("*.kql"))) == 4
    assert (folder / "manifest.json").is_file()
    assert rows[3]["status"] == "skipped_no_query"
    assert rows[4]["translation_verdict"] == "APPROXIMATE"
    assert rows[4]["translation_warnings"]
    assert all(row["query_sha256"] == hashlib.sha256((folder / row["query_file"]).read_bytes()).hexdigest()
               for row in rows if row["query_file"])


@pytest.mark.asyncio
async def test_bridge_refuses_existing_folder(tmp_path):
    folder = tmp_path / "run"
    folder.mkdir()
    with pytest.raises(FileExistsError):
        await bridge_rules(FakeArm([]), "sub", "rg", "ws", folder)


@pytest.mark.asyncio
async def test_bridge_cleans_private_directory_on_write_failure(tmp_path, monkeypatch):
    original = Path.write_bytes

    def fail_kql(self, data):
        if self.suffix == ".kql":
            raise OSError("disk full")
        return original(self, data)

    monkeypatch.setattr(Path, "write_bytes", fail_kql)
    rule = {"name": "00000000-0000-0000-0000-000000000001", "kind": "Scheduled",
            "properties": {"displayName": "Rule", "query": "Heartbeat | take 1"}}
    with pytest.raises(OSError):
        await bridge_rules(FakeArm([rule]), "sub", "rg", "ws", tmp_path / "run")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_bridge_records_translator_exception_and_continues(tmp_path, monkeypatch):
    from shared.sentinel_xdr import bridge

    original = bridge.translate

    def failing_first(query, **kwargs):
        if "take 1" in query:
            raise RuntimeError("translator failed")
        return original(query, **kwargs)

    monkeypatch.setattr(bridge, "translate", failing_first)
    rules = [{"name": f"00000000-0000-0000-0000-00000000000{i}", "kind": "Scheduled",
              "properties": {"displayName": f"Rule {i}", "query": f"Heartbeat | take {i}"}}
             for i in (1, 2)]
    manifest = await bridge_rules(FakeArm(rules), "sub", "rg", "ws", tmp_path / "run")
    assert [row["status"] for row in manifest["rules"]] == ["translation_error", "translated"]
    assert "translator failed" in manifest["rules"][0]["error"]
    assert manifest["summary"] == {"total": 2, "fetched": 2, "translated": 1, "skipped": 0, "errors": 1}


@pytest.mark.asyncio
async def test_collision_with_guid_suffixed_display_name_gets_stable_fallback(tmp_path):
    guid3 = "00000000-0000-0000-0000-000000000003"
    names = [f"Same-{guid3}", "Same", "same"]
    rules = [{"name": f"00000000-0000-0000-0000-00000000000{i}", "kind": "Scheduled",
              "properties": {"displayName": name, "query": f"Heartbeat | take {i}"}}
             for i, name in enumerate(names, 1)]
    folder = tmp_path / "run"
    manifest = await bridge_rules(FakeArm(rules), "sub", "rg", "ws", folder)
    files = [row["query_file"] for row in manifest["rules"]]
    assert files == [f"Same-{guid3}.kql", "Same.kql", f"same-{guid3}-2.kql"]
    assert len(list(folder.glob("*.kql"))) == 3


@pytest.mark.asyncio
async def test_destination_created_at_publication_is_preserved(tmp_path, monkeypatch):
    from shared.sentinel_xdr import bridge

    publish = bridge.publish_new_directory

    def racing_publish(staging, destination):
        destination.mkdir()
        publish(staging, destination)

    monkeypatch.setattr(bridge, "publish_new_directory", racing_publish)
    destination = tmp_path / "run"
    with pytest.raises(FileExistsError):
        await bridge_rules(FakeArm([]), "sub", "rg", "ws", destination)
    assert destination.is_dir()
    assert list(destination.iterdir()) == []
    assert list(tmp_path.iterdir()) == [destination]


@pytest.mark.asyncio
async def test_requested_validation_records_exact_file_digest_in_published_manifest(tmp_path):
    rule = {"name": "00000000-0000-0000-0000-000000000001", "kind": "Scheduled",
            "properties": {"displayName": "Rule", "query": "DeviceEvents | take 0"}}
    graph = SimpleNamespace(run_hunting_query_with_schema=AsyncMock(return_value={
        "schema": [{"name": name} for name in ("Timestamp", "ReportId", "DeviceId", "TenantId")],
        "results": []}))
    folder = tmp_path / "run"
    manifest = await bridge_rules(FakeArm([rule]), "sub", "rg", "ws", folder,
                                  graph=graph, target_tenant_id="tenant-a")
    row = manifest["rules"][0]
    evidence = row["target_validation"]
    assert evidence["state"] == "validated"
    assert evidence["query_sha256"] == hashlib.sha256((folder / row["query_file"]).read_bytes()).hexdigest()
    assert evidence["tenant_id"] == "tenant-a"
    assert "DeviceEvents | take 0" not in (folder / "manifest.json").read_text()


@pytest.mark.asyncio
async def test_requested_validation_refuses_missing_graph_before_staging(tmp_path):
    folder = tmp_path / "run"
    with pytest.raises(ValueError, match="Graph client"):
        await bridge_rules(FakeArm([]), "sub", "rg", "ws", folder,
                           target_tenant_id="tenant-a")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_graph_failure_cleans_staging_and_does_not_publish(tmp_path):
    rule = {"name": "00000000-0000-0000-0000-000000000001", "kind": "Scheduled",
            "properties": {"displayName": "Rule", "query": "DeviceEvents | take 0"}}
    graph = SimpleNamespace(run_hunting_query_with_schema=AsyncMock(side_effect=OSError("offline")))
    with pytest.raises(OSError):
        await bridge_rules(FakeArm([rule]), "sub", "rg", "ws", tmp_path / "run",
                           graph=graph, target_tenant_id="tenant-a")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize('racing', [False, True])
def test_windows_publication_uses_native_no_replace(tmp_path, monkeypatch, racing):
    from shared.sentinel_xdr import bridge
    from unittest.mock import Mock
    staging, destination = tmp_path / 'staging', tmp_path / 'published'
    staging.mkdir()
    (staging / 'complete').write_text('complete')
    native_rename = bridge.os.rename
    def windows_rename(src, dst):
        if racing:
            dst.mkdir()
            (dst / 'other').write_text('other')
            raise FileExistsError(dst)
        native_rename(src, dst)
    monkeypatch.setattr(bridge, 'sys', SimpleNamespace(platform='win32'), raising=False)
    monkeypatch.setattr(bridge.os, 'rename', windows_rename)
    monkeypatch.setattr(bridge.ctypes, 'CDLL', Mock(side_effect=AssertionError('Windows loaded libc')))
    if racing:
        with pytest.raises(FileExistsError):
            bridge.publish_new_directory(staging, destination)
        assert (destination / 'other').read_text() == 'other'
        assert (staging / 'complete').exists()
    else:
        bridge.publish_new_directory(staging, destination)
        assert (destination / 'complete').read_text() == 'complete'
        assert not staging.exists()


def test_unsupported_publication_platform_fails_closed(tmp_path, monkeypatch):
    from shared.sentinel_xdr import bridge
    monkeypatch.setattr(bridge, 'sys', SimpleNamespace(platform='darwin'), raising=False)
    with pytest.raises(OSError, match='unavailable'):
        bridge.publish_new_directory(tmp_path / 'source', tmp_path / 'destination')


def test_linux_without_renameat2_fails_closed(tmp_path, monkeypatch):
    from shared.sentinel_xdr import bridge
    from unittest.mock import Mock
    monkeypatch.setattr(bridge, 'sys', SimpleNamespace(platform='linux'))
    monkeypatch.setattr(bridge.ctypes, 'CDLL', lambda *a, **kw: SimpleNamespace())
    rename = Mock(side_effect=AssertionError('unsafe fallback'))
    monkeypatch.setattr(bridge.os, 'rename', rename)
    with pytest.raises(OSError, match='unavailable'):
        bridge.publish_new_directory(tmp_path / 'source', tmp_path / 'destination')
    rename.assert_not_called()


def test_producer_sanitizes_extended_windows_device_stems():
    for name in ['CON .txt', 'COM¹', 'LPT²', 'CONIN$', 'CONOUT$']:
        assert safe_stem(name, 'guid') == 'guid'
