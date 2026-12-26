"""Tests for shared/script_library.py -- D-01..D-04 version-managed script library.

Hermetic -- LocalScriptIndex resolves its default path from USERPROFILE at call time
(never cached at import), so every test that touches the default path monkeypatches
USERPROFILE to a tmp_path and never touches the developer's actual home directory.
SharePoint mirror tests (added in a later section) mock httpx at
shared.script_library.make_client -- zero real network I/O.
"""
from __future__ import annotations

import pytest

from shared.script_library import (
    LIBRARY_NAME_RE,
    LocalScriptIndex,
    ScriptVersion,
    decide_version,
    sanitize_base_name,
    version_file_name,
)


# ---------------------------------------------------------------------------
# sanitize_base_name / version_file_name / LIBRARY_NAME_RE
# ---------------------------------------------------------------------------

def test_sanitize_base_name_strips_suffix_and_lowercases():
    assert sanitize_base_name("Remediate.ps1") == "remediate"


def test_version_file_name_is_v_suffixed():
    assert version_file_name("remediate", 1) == "remediate-v1.ps1"


@pytest.mark.parametrize("hostile", [
    "my script.ps1",
    "1leading-digit.ps1",
    "amp&ersand.ps1",
    "a/slash.ps1",
    "a\\backslash.ps1",
    "a:colon.ps1",
    "café.ps1",
])
def test_sanitize_then_version_always_satisfies_library_charset(hostile):
    name = version_file_name(sanitize_base_name(hostile), 3)
    assert LIBRARY_NAME_RE.match(name)


def test_empty_after_sanitization_falls_back_to_fixed_literal():
    base = sanitize_base_name("!!!.ps1")
    assert base  # non-empty fallback
    name = version_file_name(base, 1)
    assert LIBRARY_NAME_RE.match(name)


# ---------------------------------------------------------------------------
# decide_version
# ---------------------------------------------------------------------------

def _version(base_name: str, version: int, sha256: str) -> ScriptVersion:
    return ScriptVersion(
        base_name=base_name, version=version, file_name=version_file_name(base_name, version),
        sha256=sha256, uploaded_at="2026-01-01T00:00:00Z", tenant_ids=(),
    )


def test_decide_version_no_entry_yields_version_1(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    index = LocalScriptIndex.load()
    decision = decide_version(index, "remediate", "hash-a")
    assert decision.version == 1
    assert decision.is_new is True
    assert decision.file_name == "remediate-v1.ps1"


def test_decide_version_matching_latest_hash_reuses_version(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    index = LocalScriptIndex.load()
    index.record(_version("remediate", 1, "hash-a"))
    decision = decide_version(index, "remediate", "hash-a")
    assert decision.version == 1
    assert decision.is_new is False
    assert decision.file_name == "remediate-v1.ps1"


def test_decide_version_differing_latest_hash_bumps_version(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    index = LocalScriptIndex.load()
    index.record(_version("remediate", 1, "hash-a"))
    decision = decide_version(index, "remediate", "hash-b")
    assert decision.version == 2
    assert decision.is_new is True
    assert decision.file_name == "remediate-v2.ps1"


def test_decide_version_hash_matching_non_latest_still_yields_new_version(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    index = LocalScriptIndex.load()
    index.record(_version("remediate", 1, "hash-a"))
    index.record(_version("remediate", 2, "hash-b"))
    # A revert back to hash-a (matching the NON-latest version 1) still gets a new
    # version 3, never resurrecting "remediate-v1.ps1" -- append-only history, not
    # dedup across the whole history.
    decision = decide_version(index, "remediate", "hash-a")
    assert decision.version == 3
    assert decision.is_new is True
    assert decision.file_name == "remediate-v3.ps1"


# ---------------------------------------------------------------------------
# LocalScriptIndex durability
# ---------------------------------------------------------------------------

def test_record_save_load_round_trip(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    index = LocalScriptIndex.load()
    version = _version("remediate", 1, "hash-a")
    index.record(version)
    assert index.save() is True

    reloaded = LocalScriptIndex.load()
    latest = reloaded.latest("remediate")
    assert latest == version


def test_corrupt_index_json_archives_and_returns_empty(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    index_path = tmp_path / ".secops-forge" / "script-library" / "index.json"
    index_path.parent.mkdir(parents=True, exist_ok=True)
    index_path.write_text("{not valid json", encoding="utf-8")

    index = LocalScriptIndex.load()
    assert index.latest("remediate") is None

    backups = list(index_path.parent.glob("index.json.bak.*"))
    assert len(backups) == 1


# ---------------------------------------------------------------------------
# SharePoint mirror (D-04)
# ---------------------------------------------------------------------------

class _FakeResp:
    def __init__(self, status_code: int, body: bytes = b"") -> None:
        self.status_code = status_code
        self.content = body
        self.text = body.decode("utf-8", errors="ignore")


class _FakeGraphClient:
    def __init__(self, get_status: int = 200, get_body: bytes = b"{}") -> None:
        self.puts: list[dict] = []
        self._get_status = get_status
        self._get_body = get_body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def put(self, url, headers=None, content=None, **kwargs):
        self.puts.append({"url": url, "headers": headers, "content": content})
        return _FakeResp(200)

    async def get(self, url, headers=None, **kwargs):
        return _FakeResp(self._get_status, self._get_body)


async def test_mirror_script_to_sharepoint_issues_two_puts(monkeypatch):
    import shared.script_library as sl

    fake = _FakeGraphClient()
    monkeypatch.setattr(sl, "make_client", lambda cfg: fake)
    await sl.mirror_script_to_sharepoint(
        cfg=None, group_id="grp-1", folder="MyFolder", file_name="remediate-v1.ps1",
        body="Write-Host hi", index_payload={"remediate": []}, access_token="tok",
    )
    assert len(fake.puts) == 2
    urls = [p["url"] for p in fake.puts]
    assert any(u.endswith("MyFolder/remediate-v1.ps1:/content") for u in urls)
    assert any(u.endswith("MyFolder/index.json:/content") for u in urls)


async def test_fetch_mirrored_index_returns_empty_on_404(monkeypatch):
    import shared.script_library as sl

    fake = _FakeGraphClient(get_status=404)
    monkeypatch.setattr(sl, "make_client", lambda cfg: fake)
    result = await sl.fetch_mirrored_index(cfg=None, group_id="grp-1", folder="MyFolder", access_token="tok")
    assert result == {}


async def test_fetch_mirrored_index_raises_on_500(monkeypatch):
    import shared.script_library as sl

    fake = _FakeGraphClient(get_status=500)
    monkeypatch.setattr(sl, "make_client", lambda cfg: fake)
    with pytest.raises(RuntimeError):
        await sl.fetch_mirrored_index(cfg=None, group_id="grp-1", folder="MyFolder", access_token="tok")


def test_script_library_settings_default_folder(monkeypatch):
    import shared.script_library as sl

    monkeypatch.delenv("RO_SCRIPT_LIBRARY_FOLDER", raising=False)
    monkeypatch.delenv("RO_SCRIPT_LIBRARY_SITE", raising=False)
    monkeypatch.delenv("RO_SCRIPT_LIBRARY_GROUP_ID", raising=False)
    group_id, folder, site = sl.script_library_settings()
    assert folder == "SecOpsForge-Endpoint-Response-Script-Library"
    assert site == "ro"


def test_script_library_settings_rw_site_uses_rw_group_id(monkeypatch):
    import shared.script_library as sl

    monkeypatch.delenv("RO_SCRIPT_LIBRARY_GROUP_ID", raising=False)
    monkeypatch.setenv("RO_SCRIPT_LIBRARY_SITE", "rw")
    monkeypatch.setenv("RW_GROUP_TEAM_ID", "rw-team-123")
    group_id, folder, site = sl.script_library_settings()
    assert site == "rw"
    assert group_id == "rw-team-123"
