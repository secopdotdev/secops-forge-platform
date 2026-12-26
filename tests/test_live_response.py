"""Tests for shared/live_response.py -- the Defender Live Response API client.

Hermetic — httpx.AsyncClient is a fake exposing only the methods the module calls
(``get``/``post``), same convention as ``tests/test_resolve.py``'s ``_FakeAsyncClient``.
No network, no credentials.
"""
from __future__ import annotations

import pytest

from shared.live_response import (
    FORBIDDEN_ARG_CHARS,
    LR_TERMINAL_STATUSES,
    LiveResponseError,
    RunScriptTranscript,
    ScriptArgsError,
    build_commands,
    delete_library_file,
    fetch_command_result,
    list_library_files,
    parse_runscript_transcript,
    poll_machine_action,
    run_live_response,
    upload_library_file,
    validate_script_args,
)


class _FakeResp:
    def __init__(self, status_code: int, js: object = None, text: str = "") -> None:
        self.status_code = status_code
        self._js = js
        self.text = text if text else str(js if js is not None else "")
        self.headers: dict[str, str] = {}

    def json(self) -> object:
        return self._js


class _FakeAsyncClient:
    """Fake httpx.AsyncClient — ``handler(method, url, **kwargs) -> (status_code, json|None, text)``."""

    def __init__(self, handler) -> None:
        self._handler = handler
        self.calls: list[dict] = []

    async def get(self, url, headers=None, **kwargs):
        self.calls.append({"method": "get", "url": url, "headers": headers, **kwargs})
        status, js, text = self._handler("get", url, headers=headers, **kwargs)
        return _FakeResp(status, js, text)

    async def post(self, url, headers=None, **kwargs):
        self.calls.append({"method": "post", "url": url, "headers": headers, **kwargs})
        status, js, text = self._handler("post", url, headers=headers, **kwargs)
        return _FakeResp(status, js, text)

    async def delete(self, url, headers=None, **kwargs):
        self.calls.append({"method": "delete", "url": url, "headers": headers, **kwargs})
        status, js, text = self._handler("delete", url, headers=headers, **kwargs)
        return _FakeResp(status, js, text)


# ---------------------------------------------------------------------------
# build_commands (D-25 order)
# ---------------------------------------------------------------------------

def test_build_commands_full_chain_order():
    cmds = build_commands(library_file_name="remediate-v1.ps1", args="", get_file_path="C:\\out.txt")
    assert [c["type"] for c in cmds] == ["PutFile", "RunScript", "GetFile"]


def test_build_commands_omits_get_file_when_path_is_none():
    cmds = build_commands(library_file_name="remediate-v1.ps1", args="")
    assert [c["type"] for c in cmds] == ["PutFile", "RunScript"]


def test_build_commands_put_file_carries_file_name():
    cmds = build_commands(library_file_name="remediate-v1.ps1")
    put = cmds[0]
    assert {"key": "FileName", "value": "remediate-v1.ps1"} in put["params"]


def test_build_commands_run_script_carries_script_name_and_args_only_when_nonempty():
    cmds = build_commands(library_file_name="remediate-v1.ps1", args="")
    run = cmds[1]
    keys = [p["key"] for p in run["params"]]
    assert keys == ["ScriptName"]

    cmds2 = build_commands(library_file_name="remediate-v1.ps1", args="-Foo Bar")
    run2 = cmds2[1]
    keys2 = [p["key"] for p in run2["params"]]
    assert keys2 == ["ScriptName", "Args"]
    assert {"key": "Args", "value": "-Foo Bar"} in run2["params"]


def test_build_commands_get_file_carries_path():
    cmds = build_commands(library_file_name="remediate-v1.ps1", get_file_path="C:\\out.txt")
    get = cmds[2]
    assert {"key": "Path", "value": "C:\\out.txt"} in get["params"]


# ---------------------------------------------------------------------------
# run_live_response
# ---------------------------------------------------------------------------

async def test_run_live_response_returns_machine_action_id():
    def handler(method, url, **kwargs):
        assert method == "post"
        assert url.endswith("/machines/dev1/runliveresponse")
        assert kwargs["json"]["Commands"][0]["type"] == "PutFile"
        return 201, {"id": "ma-123", "status": "Pending"}, ""

    client = _FakeAsyncClient(handler)
    cmds = build_commands(library_file_name="x.ps1")
    ma_id = await run_live_response(client, "tok", machine_id="dev1", commands=cmds, comment="c")
    assert ma_id == "ma-123"


async def test_run_live_response_raises_on_429_without_leaking_token():
    def handler(method, url, **kwargs):
        return 429, {"error": "TooManyRequests"}, "TooManyRequests token=SECRET-tok-VALUE"

    client = _FakeAsyncClient(handler)
    cmds = build_commands(library_file_name="x.ps1")
    with pytest.raises(LiveResponseError) as excinfo:
        await run_live_response(client, "SECRET-tok-VALUE", machine_id="dev1", commands=cmds, comment="c")
    assert excinfo.value.status_code == 429
    assert "SECRET-tok-VALUE" not in str(excinfo.value)
    assert "SECRET-tok-VALUE" not in excinfo.value.body_excerpt


# ---------------------------------------------------------------------------
# poll_machine_action
# ---------------------------------------------------------------------------

async def test_poll_machine_action_returns_terminal_status():
    def handler(method, url, **kwargs):
        return 200, {"status": "Succeeded"}, ""

    client = _FakeAsyncClient(handler)
    status = await poll_machine_action(client, "tok", machine_action_id="ma-1", deadline_s=10)
    assert status == "Succeeded"
    assert status in LR_TERMINAL_STATUSES


async def test_poll_machine_action_times_out_without_raising():
    def handler(method, url, **kwargs):
        return 200, {"status": "InProgress"}, ""   # never terminal

    client = _FakeAsyncClient(handler)
    status = await poll_machine_action(client, "tok", machine_action_id="ma-1", deadline_s=0)
    assert status == "TimeOut"


async def test_poll_machine_action_raises_on_non_2xx():
    def handler(method, url, **kwargs):
        return 403, {}, "Forbidden"

    client = _FakeAsyncClient(handler)
    with pytest.raises(LiveResponseError) as excinfo:
        await poll_machine_action(client, "tok", machine_action_id="ma-1", deadline_s=10)
    assert excinfo.value.status_code == 403


# ---------------------------------------------------------------------------
# list_library_files / upload_library_file
# ---------------------------------------------------------------------------

async def test_list_library_files_returns_value_list():
    def handler(method, url, **kwargs):
        assert url.endswith("/api/libraryfiles")
        return 200, {"value": [{"fileName": "a.ps1"}]}, ""

    client = _FakeAsyncClient(handler)
    files = await list_library_files(client, "tok")
    assert files == [{"fileName": "a.ps1"}]


async def test_list_library_files_empty_value_key_returns_empty_list():
    def handler(method, url, **kwargs):
        return 200, {}, ""

    client = _FakeAsyncClient(handler)
    files = await list_library_files(client, "tok")
    assert files == []


async def test_upload_library_file_sends_multipart_fields():
    captured = {}

    def handler(method, url, **kwargs):
        captured.update(kwargs)
        return 201, {"fileName": "x-v1.ps1"}, ""

    client = _FakeAsyncClient(handler)
    result = await upload_library_file(
        client, "tok", file_name="x-v1.ps1", content="Write-Host hi",
        description="uploaded by defender-rtr-script",
    )
    assert result["fileName"] == "x-v1.ps1"
    assert captured["data"]["OverrideIfExists"] == "false"
    assert captured["files"]["File"][0] == "x-v1.ps1"


# ---------------------------------------------------------------------------
# fetch_command_result
# ---------------------------------------------------------------------------

async def test_fetch_command_result_follows_download_link():
    def handler(method, url, **kwargs):
        if "GetLiveResponseResultDownloadLink" in url:
            assert "index=1" in url
            return 200, {"value": "https://blob.example/download"}, ""
        assert url == "https://blob.example/download"
        return 200, None, '{"script_name": "x.ps1", "exit_code": 0, "script_output": "ok", "script_errors": ""}'

    client = _FakeAsyncClient(handler)
    text = await fetch_command_result(client, "tok", machine_action_id="ma-1", index=1)
    assert "script_output" in text


async def test_fetch_command_result_raises_when_no_link():
    def handler(method, url, **kwargs):
        return 200, {}, ""

    client = _FakeAsyncClient(handler)
    with pytest.raises(LiveResponseError):
        await fetch_command_result(client, "tok", machine_action_id="ma-1", index=0)


# ---------------------------------------------------------------------------
# parse_runscript_transcript
# ---------------------------------------------------------------------------

def test_parse_runscript_transcript_maps_fields():
    payload = {
        "script_name": "x.ps1", "exit_code": 0, "script_output": "hi", "script_errors": "",
    }
    t = parse_runscript_transcript(payload)
    assert t == RunScriptTranscript(script_name="x.ps1", exit_code=0, script_output="hi", script_errors="")


def test_parse_runscript_transcript_coerces_missing_exit_code_to_none():
    t = parse_runscript_transcript({"script_name": "x.ps1", "script_output": "hi"})
    assert t.exit_code is None


def test_parse_runscript_transcript_coerces_non_integer_exit_code_to_none():
    t = parse_runscript_transcript({"script_name": "x.ps1", "exit_code": "not-a-number"})
    assert t.exit_code is None


# ---------------------------------------------------------------------------
# delete_library_file (D-06 opt-in cleanup)
# ---------------------------------------------------------------------------

async def test_delete_library_file_returns_true_on_success():
    def handler(method, url, **kwargs):
        assert method == "delete"
        assert url.endswith("/api/libraryfiles/remediate-v1.ps1")
        return 200, {}, ""

    client = _FakeAsyncClient(handler)
    result = await delete_library_file(client, "tok", file_name="remediate-v1.ps1")
    assert result is True


async def test_delete_library_file_404_is_success_not_error():
    def handler(method, url, **kwargs):
        return 404, {}, "not found"

    client = _FakeAsyncClient(handler)
    result = await delete_library_file(client, "tok", file_name="remediate-v1.ps1")
    assert result is True  # an already-absent file is a successful cleanup outcome


async def test_delete_library_file_raises_on_other_non_2xx():
    def handler(method, url, **kwargs):
        return 500, {}, "server error"

    client = _FakeAsyncClient(handler)
    with pytest.raises(LiveResponseError):
        await delete_library_file(client, "tok", file_name="remediate-v1.ps1")


# ---------------------------------------------------------------------------
# validate_script_args (D-23)
# ---------------------------------------------------------------------------

def test_validate_script_args_returns_clean_input_unchanged():
    assert validate_script_args("-Path C:\\temp -Force") == "-Path C:\\temp -Force"


@pytest.mark.parametrize("bad_char", sorted(FORBIDDEN_ARG_CHARS))
def test_validate_script_args_rejects_each_forbidden_character(bad_char):
    with pytest.raises(ScriptArgsError):
        validate_script_args(f"-Path C:\\temp{bad_char}bad")


def test_validate_script_args_names_every_violation_with_offsets():
    raw = "-Path;C:\\temp&bad|arg"
    with pytest.raises(ScriptArgsError) as excinfo:
        validate_script_args(raw)
    message = str(excinfo.value)
    # Three distinct forbidden characters, each named with its own offset.
    assert ";" in message and "&" in message and "|" in message
    assert str(raw.index(";")) in message
    assert str(raw.index("&")) in message
    assert str(raw.index("|")) in message


def test_validate_script_args_none_and_whitespace_normalize_to_empty_string():
    assert validate_script_args(None) == ""
    assert validate_script_args("   ") == ""


def test_build_commands_with_empty_validated_args_omits_args_key():
    normalized = validate_script_args(None)
    cmds = build_commands(library_file_name="remediate-v1.ps1", args=normalized)
    run = cmds[1]
    keys = [p["key"] for p in run["params"]]
    assert keys == ["ScriptName"]
    assert "Args" not in keys
