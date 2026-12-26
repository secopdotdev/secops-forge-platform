"""A staged review binds the exact local inputs consumed by Submit."""
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest

from shared.sentinel_xdr.receipt import ReceiptStore, ReviewMismatch


GUID = "00000000-0000-0000-0000-000000000001"
NOW = datetime(2026, 9, 25, tzinfo=timezone.utc)


def run(tmp_path):
    folder = tmp_path / "run"
    folder.mkdir()
    query = b"DeviceEvents | take 1"
    (folder / "Rule.kql").write_bytes(query)
    manifest = {"schema_version": 1, "rules": [{"source_rule_id": GUID,
                "query_file": "Rule.kql", "query_sha256": hashlib.sha256(query).hexdigest()}]}
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return folder, manifest


def store(tmp_path, now=NOW):
    return ReceiptStore(tmp_path / "outputs" / "sentinel-xdr" / ".review-receipts", now=lambda: now)


def issue(tmp_path):
    folder, manifest = run(tmp_path)
    receipt_store = store(tmp_path)
    options = {"enable": False, "frequency": "PT1H", "allow_approximate": False}
    token = receipt_store.issue_review(folder, [GUID], options, actor="analyst", tenant_id="tenant-a")
    return receipt_store, token, folder, manifest, options


def verify(receipt_store, token, folder, options, *, ids=None, actor="analyst", tenant="tenant-a"):
    return receipt_store.verify_review(token, folder, [GUID] if ids is None else ids, options,
                                       actor=actor, tenant_id=tenant)


def test_valid_receipt_returns_selected_query_snapshot(tmp_path):
    receipt_store, token, folder, _, options = issue(tmp_path)
    snapshot = verify(receipt_store, token, folder, options)
    assert snapshot["queries"][GUID] == b"DeviceEvents | take 1"
    assert receipt_store.read_selected_ids(token) == [GUID]
    receipt_path = receipt_store.root / f"{token}.json"
    assert receipt_path.stat().st_mode & 0o777 == 0o600
    raw = receipt_path.read_text()
    assert "DeviceEvents" not in raw and "secret" not in raw
    assert json.loads(raw)["sorted_ids"] == [GUID]


def test_expired_receipt_rejected_by_both_reads(tmp_path):
    receipt_store, token, folder, _, options = issue(tmp_path)
    receipt_store.now = lambda: NOW + timedelta(minutes=31)
    with pytest.raises(ReviewMismatch):
        receipt_store.read_selected_ids(token)
    with pytest.raises(ReviewMismatch):
        verify(receipt_store, token, folder, options)


def test_changed_query_invalidates_review(tmp_path):
    receipt_store, token, folder, _, options = issue(tmp_path)
    (folder / "Rule.kql").write_text("DeviceEvents | take 2", encoding="utf-8")
    with pytest.raises(ReviewMismatch):
        verify(receipt_store, token, folder, options)


def test_changed_manifest_invalidates_review(tmp_path):
    receipt_store, token, folder, manifest, options = issue(tmp_path)
    manifest["run_id"] = "changed"
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ReviewMismatch):
        verify(receipt_store, token, folder, options)


def test_changed_selected_ids_invalidates_review(tmp_path):
    receipt_store, token, folder, _, options = issue(tmp_path)
    with pytest.raises(ReviewMismatch):
        verify(receipt_store, token, folder, options, ids=[])


@pytest.mark.parametrize("change", [{"enable": True}, {"frequency": "PT3H"},
                                     {"allow_approximate": True}])
def test_changed_options_invalidate_review(tmp_path, change):
    receipt_store, token, folder, _, options = issue(tmp_path)
    with pytest.raises(ReviewMismatch):
        verify(receipt_store, token, folder, options | change)


@pytest.mark.parametrize("identity", [{"actor": "other"}, {"tenant": "tenant-b"}])
def test_changed_identity_invalidates_review(tmp_path, identity):
    receipt_store, token, folder, _, options = issue(tmp_path)
    with pytest.raises(ReviewMismatch):
        verify(receipt_store, token, folder, options, **identity)


def test_token_path_traversal_rejected(tmp_path):
    receipt_store = store(tmp_path)
    with pytest.raises(ReviewMismatch):
        receipt_store.read_selected_ids("../other")


def test_symlink_receipt_rejected(tmp_path):
    receipt_store, token, folder, _, options = issue(tmp_path)
    path = receipt_store.root / f"{token}.json"
    copy = tmp_path / "copy.json"
    copy.write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(copy)
    with pytest.raises(ReviewMismatch):
        verify(receipt_store, token, folder, options)


def test_receipt_size_limit(tmp_path):
    receipt_store, token, folder, _, options = issue(tmp_path)
    (receipt_store.root / f"{token}.json").write_bytes(b"x" * (64 * 1024 + 1))
    with pytest.raises(ReviewMismatch):
        verify(receipt_store, token, folder, options)


def test_receipt_rejects_unknown_options_instead_of_storing_secrets(tmp_path):
    folder, _ = run(tmp_path)
    with pytest.raises(ReviewMismatch):
        store(tmp_path).issue_review(folder, [GUID], {"client_secret": "secret-value"},
                                     actor="analyst", tenant_id="tenant-a")


def _dash_first_token_urlsafe(monkeypatch):
    import secrets
    real = secrets.token_urlsafe
    calls = []

    def fake(nbytes=None):
        calls.append(nbytes)
        return "-" + "A" * 42 if len(calls) == 1 else real(nbytes)

    monkeypatch.setattr(secrets, "token_urlsafe", fake)
    return calls


def test_issued_token_never_starts_with_dash_when_first_draw_does(tmp_path, monkeypatch):
    calls = _dash_first_token_urlsafe(monkeypatch)
    _, token, *_ = issue(tmp_path)
    assert not token.startswith("-") and len(token) == 43
    assert len(calls) == 2


def test_500_issued_tokens_never_start_with_dash(tmp_path):
    folder, _ = run(tmp_path)
    receipt_store = store(tmp_path)
    options = {"enable": False, "frequency": "PT1H", "allow_approximate": False}
    for _ in range(500):
        token = receipt_store.issue_review(folder, [GUID], options, actor="analyst", tenant_id="tenant-a")
        assert not token.startswith("-") and len(token) == 43
