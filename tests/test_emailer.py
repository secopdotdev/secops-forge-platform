"""Tests for utilities/emailer.py."""
from __future__ import annotations

import importlib.util
import pathlib
import sys
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

_SCRIPT = pathlib.Path(__file__).parent.parent / "utilities" / "emailer.py"
_spec = importlib.util.spec_from_file_location("emailer", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("emailer", _mod)
_spec.loader.exec_module(_mod)

_resolve_recipients     = _mod._resolve_recipients
_MAX_ATTACHMENT_BYTES   = _mod._MAX_ATTACHMENT_BYTES
_MAX_UPLOAD_BYTES       = _mod._MAX_UPLOAD_BYTES
_send                   = _mod._send
_send_large             = _mod._send_large


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_resp(status: int, body: dict | None = None) -> MagicMock:
    """Build a minimal mock httpx.Response."""
    resp = MagicMock()
    resp.status_code = status
    resp.text = f"status={status}"
    if body is not None:
        resp.json = MagicMock(return_value=body)
    return resp


def _mock_httpx_client(
    *,
    post_responses: list[MagicMock],
    put_responses: list[MagicMock],
    delete_response: MagicMock | None = None,
) -> MagicMock:
    """Build a mock httpx.AsyncClient pre-wired with sequenced responses."""
    client = MagicMock()
    client.post = AsyncMock(side_effect=post_responses)
    client.put = AsyncMock(side_effect=put_responses)
    client.delete = AsyncMock(
        return_value=delete_response if delete_response is not None else _make_resp(204)
    )
    return client


# ---------------------------------------------------------------------------
# _resolve_recipients
# ---------------------------------------------------------------------------

class TestResolveRecipients:
    def test_space_separated(self):
        assert _resolve_recipients(["a@x.com", "b@x.com"]) == ["a@x.com", "b@x.com"]

    def test_comma_separated_single_arg(self):
        result = _resolve_recipients(["a@x.com,b@x.com,c@x.com"])
        assert result == ["a@x.com", "b@x.com", "c@x.com"]

    def test_mixed_whitespace_stripped(self):
        result = _resolve_recipients([" a@x.com ", " b@x.com "])
        assert result == ["a@x.com", "b@x.com"]

    def test_empty_entries_skipped(self):
        result = _resolve_recipients(["a@x.com,,b@x.com"])
        assert "" not in result
        assert len(result) == 2


# ---------------------------------------------------------------------------
# _send — 150 MiB ceiling guard (monkeypatched so no real 150 MiB allocation)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_send_rejects_above_150mib_ceiling(tmp_path, monkeypatch):
    monkeypatch.setattr(_mod, "_MAX_UPLOAD_BYTES", 10)
    big = tmp_path / "toobig.csv"
    big.write_bytes(b"x" * 11)
    with pytest.raises(ValueError, match="150 MiB Graph upload session ceiling"):
        await _send(
            tenant_id="t", client_id="c", client_secret="s",
            sender_upn="a@b.com", to_addresses=["x@y.com"],
            subject="Test", body_text="hi", csv_path=big,
        )


# ---------------------------------------------------------------------------
# _send — inline path (≤ 3 MiB): sendMail via GraphClient
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_send_calls_graph_send_mail(tmp_path):
    csv_file = tmp_path / "results.csv"
    csv_file.write_text("col1,col2\nval1,val2\n", encoding="utf-8")

    mock_resp = MagicMock()
    mock_resp.status_code = 202

    mock_graph_client = AsyncMock()
    mock_graph_client.post = AsyncMock(return_value=mock_resp)
    mock_graph_client.__aenter__ = AsyncMock(return_value=mock_graph_client)
    mock_graph_client.__aexit__ = AsyncMock(return_value=False)

    with (
        patch.object(_mod, "get_confidential_app") as mock_get_app,
        patch.object(_mod.GraphClient, "from_app", return_value=mock_graph_client),
    ):
        await _send(
            tenant_id="tenant", client_id="cid", client_secret="secret",
            sender_upn="sender@corp.com", to_addresses=["to@corp.com"],
            subject="Test Subject", body_text="Hello", csv_path=csv_file,
        )

    mock_graph_client.post.assert_awaited_once()
    call_args = mock_graph_client.post.call_args
    path = call_args.args[0]
    json_body = call_args.kwargs["json"]

    assert path == "/users/sender@corp.com/sendMail"
    assert json_body["message"]["subject"] == "Test Subject"
    assert len(json_body["message"]["toRecipients"]) == 1
    assert json_body["message"]["toRecipients"][0]["emailAddress"]["address"] == "to@corp.com"
    assert len(json_body["message"]["attachments"]) == 1
    assert json_body["message"]["attachments"][0]["name"] == "results.csv"
    assert json_body["saveToSentItems"] is False


@pytest.mark.asyncio
async def test_send_uses_upn_in_path(tmp_path):
    """App-only sendMail flow must use the UPN directly in the path."""
    csv_file = tmp_path / "r.csv"
    csv_file.write_text("a\n1\n", encoding="utf-8")

    mock_resp = MagicMock()
    mock_resp.status_code = 202

    mock_graph_client = AsyncMock()
    mock_graph_client.post = AsyncMock(return_value=mock_resp)
    mock_graph_client.__aenter__ = AsyncMock(return_value=mock_graph_client)
    mock_graph_client.__aexit__ = AsyncMock(return_value=False)

    with (
        patch.object(_mod, "get_confidential_app"),
        patch.object(_mod.GraphClient, "from_app", return_value=mock_graph_client),
    ):
        await _send(
            tenant_id="t", client_id="c", client_secret="s",
            sender_upn="bot@corp.com", to_addresses=["x@corp.com"],
            subject="S", body_text="B", csv_path=csv_file,
        )

    call_args = mock_graph_client.post.call_args
    path = call_args.args[0]
    assert path == "/users/bot@corp.com/sendMail"
    assert "me" not in path  # should use UPN, not /me


# ---------------------------------------------------------------------------
# _send_large — upload session happy path
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_send_large_draft_session_chunks_send(tmp_path, monkeypatch):
    """Four HTTP calls happen in order: POST draft, POST session, PUT chunks, POST send.
    Content-Range is correct; Authorization is absent from PUT headers."""
    monkeypatch.setattr(_mod, "_CHUNK_SIZE", 5)

    csv_bytes = b"abcdefghij"  # 10 bytes → 2 chunks of 5
    csv_file = tmp_path / "data.csv"
    csv_file.write_bytes(csv_bytes)

    # Mock the underlying httpx client for chunk uploads
    mock_httpx_client = _mock_httpx_client(
        post_responses=[],  # not used in this path
        put_responses=[
            _make_resp(200),  # chunk 1 (intermediate)
            _make_resp(201),  # chunk 2 (final)
        ],
    )

    # Mock GraphClient
    mock_graph_client = AsyncMock()
    mock_graph_client._client = mock_httpx_client
    mock_graph_client._base = "https://graph.microsoft.com/v1.0"
    mock_graph_client._token = AsyncMock(return_value="bearer-tok")
    mock_graph_client.post = AsyncMock(side_effect=[
        _make_resp(201, {"id": "msg-xyz"}),                           # draft
        _make_resp(201, {"uploadUrl": "https://upload.example.com"}),  # session
        _make_resp(202),                                               # send
    ])

    await _send_large(
        graph_client=mock_graph_client,
        sender_upn="bot@corp.com",
        to_addresses=["dest@corp.com"],
        subject="Big Report",
        body_text="See attached",
        csv_path=csv_file,
        csv_bytes=csv_bytes,
    )

    # POST: draft, session, send (via GraphClient.post)
    assert mock_graph_client.post.await_count == 3
    # PUT: 2 chunks (via underlying httpx client)
    assert mock_httpx_client.put.await_count == 2
    # No cleanup needed on success
    mock_httpx_client.delete.assert_not_awaited()

    # Draft path
    draft_call = mock_graph_client.post.call_args_list[0]
    assert draft_call.args[0] == "/users/bot@corp.com/messages"

    # Session path
    session_call = mock_graph_client.post.call_args_list[1]
    assert "createUploadSession" in session_call.args[0]
    assert "msg-xyz" in session_call.args[0]

    # Send path
    send_call = mock_graph_client.post.call_args_list[2]
    assert send_call.args[0].endswith("/send")
    assert "msg-xyz" in send_call.args[0]

    # Chunk 1: Content-Range bytes 0-4/10, no Authorization
    chunk1_headers = mock_httpx_client.put.call_args_list[0].kwargs["headers"]
    assert chunk1_headers["Content-Range"] == "bytes 0-4/10"
    assert chunk1_headers["Content-Type"] == "application/octet-stream"
    assert "Authorization" not in chunk1_headers

    # Chunk 2: Content-Range bytes 5-9/10
    chunk2_headers = mock_httpx_client.put.call_args_list[1].kwargs["headers"]
    assert chunk2_headers["Content-Range"] == "bytes 5-9/10"


@pytest.mark.asyncio
async def test_send_large_single_chunk_file(tmp_path, monkeypatch):
    """File fits in one chunk → single PUT returns 201."""
    monkeypatch.setattr(_mod, "_CHUNK_SIZE", 1000)

    csv_bytes = b"col1,col2\nval1,val2\n"
    csv_file = tmp_path / "small_large.csv"
    csv_file.write_bytes(csv_bytes)

    total = len(csv_bytes)
    mock_httpx_client = _mock_httpx_client(
        post_responses=[],
        put_responses=[_make_resp(201)],
    )

    mock_graph_client = AsyncMock()
    mock_graph_client._client = mock_httpx_client
    mock_graph_client._base = "https://graph.microsoft.com/v1.0"
    mock_graph_client._token = AsyncMock(return_value="tok")
    mock_graph_client.post = AsyncMock(side_effect=[
        _make_resp(201, {"id": "msg-single"}),
        _make_resp(201, {"uploadUrl": "https://upload.example.com/sess"}),
        _make_resp(202),
    ])

    await _send_large(
        graph_client=mock_graph_client, sender_upn="s@c.com",
        to_addresses=["r@c.com"], subject="S", body_text="B",
        csv_path=csv_file, csv_bytes=csv_bytes,
    )

    assert mock_httpx_client.put.await_count == 1
    chunk_headers = mock_httpx_client.put.call_args_list[0].kwargs["headers"]
    assert chunk_headers["Content-Range"] == f"bytes 0-{total - 1}/{total}"


# ---------------------------------------------------------------------------
# _send_large — draft cleanup on failure
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_send_large_deletes_draft_on_session_failure(tmp_path):
    """If createUploadSession fails, the orphaned draft must be deleted."""
    csv_bytes = b"a,b\n1,2\n"
    csv_file = tmp_path / "data.csv"
    csv_file.write_bytes(csv_bytes)

    mock_httpx_client = _mock_httpx_client(
        post_responses=[],
        put_responses=[],
    )

    mock_graph_client = AsyncMock()
    mock_graph_client._client = mock_httpx_client
    mock_graph_client._base = "https://graph.microsoft.com/v1.0"
    mock_graph_client._token = AsyncMock(return_value="tok")
    mock_graph_client.post = AsyncMock(side_effect=[
        _make_resp(201, {"id": "msg-cleanup"}),  # draft succeeds
        _make_resp(500),                          # session fails
    ])

    with pytest.raises(RuntimeError, match="Upload session creation failed"):
        await _send_large(
            graph_client=mock_graph_client, sender_upn="bot@corp.com",
            to_addresses=["x@corp.com"], subject="S", body_text="B",
            csv_path=csv_file, csv_bytes=csv_bytes,
        )

    mock_httpx_client.delete.assert_awaited_once()
    deleted_url = mock_httpx_client.delete.call_args.args[0]
    assert "msg-cleanup" in deleted_url


@pytest.mark.asyncio
async def test_send_large_deletes_draft_on_chunk_failure(tmp_path, monkeypatch):
    """If a PUT chunk fails, the draft is deleted before the exception propagates."""
    monkeypatch.setattr(_mod, "_CHUNK_SIZE", 5)
    csv_bytes = b"abcdefgh"  # 8 bytes → 2 chunks
    csv_file = tmp_path / "data.csv"
    csv_file.write_bytes(csv_bytes)

    mock_httpx_client = _mock_httpx_client(
        post_responses=[],
        put_responses=[
            _make_resp(200),  # chunk 1 ok
            _make_resp(400),  # chunk 2 fails
        ],
    )

    mock_graph_client = AsyncMock()
    mock_graph_client._client = mock_httpx_client
    mock_graph_client._base = "https://graph.microsoft.com/v1.0"
    mock_graph_client._token = AsyncMock(return_value="tok")
    mock_graph_client.post = AsyncMock(side_effect=[
        _make_resp(201, {"id": "msg-chunk-fail"}),
        _make_resp(201, {"uploadUrl": "https://upload.example.com/s"}),
        # send is never reached
    ])

    with pytest.raises(RuntimeError, match="Chunk upload failed"):
        await _send_large(
            graph_client=mock_graph_client, sender_upn="bot@corp.com",
            to_addresses=["x@corp.com"], subject="S", body_text="B",
            csv_path=csv_file, csv_bytes=csv_bytes,
        )

    mock_httpx_client.delete.assert_awaited_once()
    assert "msg-chunk-fail" in mock_httpx_client.delete.call_args.args[0]


# ---------------------------------------------------------------------------
# CLI: -h must not crash under a non-UTF-8 (cp1252) console  (regression: BUG-1)
# ---------------------------------------------------------------------------

def test_help_does_not_crash_under_cp1252():
    """`emailer.py -h` prints help text containing non-ASCII (e.g. "≤ 3 MiB"). Under the
    default Windows console codepage (cp1252) that raised UnicodeEncodeError. The module
    forces UTF-8 stdio, so -h must exit 0 with no encoding error even when the child
    interpreter starts with PYTHONIOENCODING=cp1252."""
    import os
    import subprocess

    repo_root = _SCRIPT.parent.parent
    env = dict(
        os.environ,
        PYTHONIOENCODING="cp1252",
        PYTHONPATH=str(repo_root),
    )
    result = subprocess.run(
        [sys.executable, str(_SCRIPT), "-h"],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        env=env, timeout=60,
    )
    combined = result.stdout + result.stderr
    assert result.returncode == 0, combined
    assert "UnicodeEncodeError" not in combined


@pytest.mark.asyncio
async def test_send_builds_graph_client_via_from_app(tmp_path):
    csv_file = tmp_path / "results.csv"
    csv_file.write_text("col1,col2\nval1,val2\n", encoding="utf-8")

    mock_resp = MagicMock()
    mock_resp.status_code = 202

    mock_graph_client = AsyncMock()
    mock_graph_client.post = AsyncMock(return_value=mock_resp)
    mock_graph_client.__aenter__ = AsyncMock(return_value=mock_graph_client)
    mock_graph_client.__aexit__ = AsyncMock(return_value=False)

    fake_app = object()
    from_app_calls = []

    def fake_get_confidential_app(tenant_id, client_id, client_secret, cfg):
        return fake_app

    def fake_from_app(cfg, app):
        from_app_calls.append(app)
        return mock_graph_client

    mock_graph_class = MagicMock()
    mock_graph_class.from_app = fake_from_app
    mock_graph_class.return_value = mock_graph_client

    with (
        patch.object(_mod, "get_confidential_app", fake_get_confidential_app),
        patch.object(_mod, "GraphClient", mock_graph_class),
    ):
        await _send(
            tenant_id="tenant", client_id="cid", client_secret="secret",
            sender_upn="sender@corp.com", to_addresses=["to@corp.com"],
            subject="Test Subject", body_text="Hello", csv_path=csv_file,
        )

    assert from_app_calls == [fake_app]
