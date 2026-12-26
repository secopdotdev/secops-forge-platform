"""Tests for incident-response/falcon-rtr-run.py.

Tests for: tier routing, FalconClient migration.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import AsyncMock, create_autospec

import pytest


def _import_module():
    script = (
        Path(__file__).resolve().parent.parent / "incident-response" / "falcon-rtr-run.py"
    )
    spec = importlib.util.spec_from_file_location("falcon_rtr_run", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_module()


# ---------------------------------------------------------------------------
# FalconClient migration
# ---------------------------------------------------------------------------

def test_module_imports_falcon_client():
    """Regression test: module must import FalconClient after migration."""
    source = Path(__file__).resolve().parent.parent / "incident-response" / "falcon-rtr-run.py"
    source_text = source.read_text(encoding="utf-8")
    assert "from shared.platform.falcon import FalconClient" in source_text


# ---------------------------------------------------------------------------
# Tier routing (pure functions)
# ---------------------------------------------------------------------------

def test_tier_for_read_active_admin(mod):
    assert mod._tier_for("ps") == "read"
    assert mod._tier_for("get C:\\x") == "active_responder"   # get is active-responder, NOT read
    assert mod._tier_for("runscript -Raw='x'") == "admin"


def test_tier_for_unknown_rejected(mod):
    with pytest.raises(ValueError):
        mod._tier_for("definitely-not-a-command")


def test_base_command_strips_args(mod):
    assert mod._base_command("ps -aux") == "ps"
    assert mod._base_command("  ls  /tmp  ") == "ls"


def test_base_command_empty_gives_empty(mod):
    assert mod._base_command("") == ""
    assert mod._base_command("   ") == ""


def test_first_resource_extracts_first_dict_from_resources(mod):
    resp = {"body": {"resources": [{"id": "x"}, {"id": "y"}]}}
    assert mod._first_resource(resp) == {"id": "x"}


def test_batch_resource_extracts_from_combined_or_flat(mod):
    body_combined = {"combined": {"resources": {"d1": {"s": "s1"}}}}
    assert mod._batch_resource(body_combined, "d1") == {"s": "s1"}

    body_flat = {"resources": {"d1": {"s": "s1"}}}
    assert mod._batch_resource(body_flat, "d1") == {"s": "s1"}

    body_flat_string = {"resources": {"d1": "session-str"}}
    assert mod._batch_resource(body_flat_string, "d1") == {"session_id": "session-str"}


def test_sha256_helper_hashes_utf8_script_body(mod):
    import hashlib
    body = "Write-Host 'hi'"
    assert mod._script_sha256(body) == hashlib.sha256(body.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# ONE FALCON PATH -- _build_rtr is removed as dead code -- every
# caller (CLI main() and the in-process addon wrapper) now builds its write-scope
# FalconClient through ctx.client("falcon", write=True). mod no longer defines
# _build_rtr at all.
# ---------------------------------------------------------------------------

def test_module_has_no_build_rtr_dead_code(mod):
    """Regression guard: _build_rtr must not reappear -- ONE FALCON PATH means every
    caller builds its write-scope client through ctx.client("falcon", write=True)."""
    assert not hasattr(mod, "_build_rtr")


# ---------------------------------------------------------------------------
# _upload_script / _cleanup_script — extracted from main()'s inline script-upload
# path onto FalconClient.call (AF-03 chain, re-expressed on FalconClient)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_upload_script_returns_id_via_falcon_call(mod):
    falcon = create_autospec(mod.FalconClient, instance=True)
    falcon.call = AsyncMock(return_value=[{"id": "script-123"}])
    script_id = await mod._upload_script(falcon, "my-script", "Write-Host hi")
    assert script_id == "script-123"
    falcon.call.assert_awaited_once_with(
        "RealTimeResponseAdmin", "create_scripts_v2",
        name="my-script",
        description="secops-forge fleet-exec upload",
        permission_type="group",
        content="Write-Host hi",
        platform=["windows"],
    )


@pytest.mark.asyncio
async def test_upload_script_raises_when_no_id_returned(mod):
    falcon = create_autospec(mod.FalconClient, instance=True)
    falcon.call = AsyncMock(return_value=[])
    with pytest.raises(RuntimeError, match="no script id"):
        await mod._upload_script(falcon, "my-script", "body")


@pytest.mark.asyncio
async def test_cleanup_script_calls_delete_scripts_with_singular_id(mod):
    falcon = create_autospec(mod.FalconClient, instance=True)
    falcon.call = AsyncMock(return_value=[])
    await mod._cleanup_script(falcon, "script-123")
    falcon.call.assert_awaited_once_with("RealTimeResponseAdmin", "delete_scripts", ids="script-123")


@pytest.mark.asyncio
async def test_cleanup_script_never_raises_on_failure(mod):
    falcon = create_autospec(mod.FalconClient, instance=True)
    falcon.call = AsyncMock(side_effect=RuntimeError("boom"))
    await mod._cleanup_script(falcon, "script-123")  # must not raise


# ---------------------------------------------------------------------------
# execute_rtr — extracted RTR execution core (AF-03), re-expressed on FalconClient.
# Exercises the real orchestration (no patching of execute_rtr itself) against an
# autospec'd FalconClient so an arity/shape mismatch between the extracted core and
# _run_batch_read/_run_on_host/_upload_script/_cleanup_script would fail loudly.
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_execute_rtr_read_tier_calls_batch_read_and_reports_per_host(mod):
    falcon = create_autospec(mod.FalconClient, instance=True)

    def _call_raw(service_class, method, **kw):
        if method == "batch_init_sessions":
            return {"batch_id": "b1", "combined": {"resources": {
                "d1": {"session_id": "s1"}, "d2": {"session_id": "s2"},
            }}}
        assert method == "batch_command"
        return {"combined": {"resources": {
            "d1": {"complete": True, "stdout": "out1"},
            "d2": {"complete": True, "stdout": "out2"},
        }}}

    falcon.call_raw = AsyncMock(side_effect=_call_raw)
    falcon.call = AsyncMock(return_value=[])  # delete_session teardown

    done: list[tuple[str, int]] = []
    rows = await mod.execute_rtr(
        falcon, ["d1", "d2"], ["ps"], "read",
        queue_offline=False, poll_timeout=5, persist=False, concurrency=5,
        on_host_done=lambda d, r: done.append((d, len(r))),
    )
    assert {r.device_id for r in rows} == {"d1", "d2"}
    assert all(r.status == "ok" for r in rows)
    assert sorted(done) == [("d1", 1), ("d2", 1)]


@pytest.mark.asyncio
async def test_execute_rtr_admin_tier_uploads_runs_and_cleans_up_once(mod):
    falcon = create_autospec(mod.FalconClient, instance=True)
    calls: list[str] = []

    async def _upload(f, name, body):
        calls.append("upload")
        return "script-id"

    async def _cleanup(f, script_id):
        calls.append(f"cleanup:{script_id}")

    async def _run_on_host(f, device_id, command, tier, queue_offline, poll_timeout, **kw):
        calls.append(f"run:{device_id}")
        return mod.RtrResultRow.ok(device_id=device_id, command=command)

    orig_upload, orig_cleanup, orig_run_on_host = (
        mod._upload_script, mod._cleanup_script, mod._run_on_host,
    )
    mod._upload_script = _upload
    mod._cleanup_script = _cleanup
    mod._run_on_host = _run_on_host
    try:
        rows = await mod.execute_rtr(
            falcon, ["d1", "d2"], ["runscript -CloudFile='n'"], "admin",
            queue_offline=False, poll_timeout=5, persist=False, concurrency=5,
            script_name="n", script_body="Write-Host hi",
        )
    finally:
        # Restore the module's real functions -- `mod` is module-scoped, so leaving
        # these overridden would leak into every later test in this file.
        mod._upload_script = orig_upload
        mod._cleanup_script = orig_cleanup
        mod._run_on_host = orig_run_on_host

    assert {r.device_id for r in rows} == {"d1", "d2"}
    assert calls[0] == "upload"
    assert calls[-1] == "cleanup:script-id"
    assert {"run:d1", "run:d2"} <= set(calls)


@pytest.mark.asyncio
async def test_execute_rtr_upload_failure_returns_single_unattributed_error_row(mod):
    falcon = create_autospec(mod.FalconClient, instance=True)

    async def _upload(f, name, body):
        raise RuntimeError("create_scripts_v2 failed: boom")

    orig = mod._upload_script
    mod._upload_script = _upload
    try:
        rows = await mod.execute_rtr(
            falcon, ["d1"], ["runscript -CloudFile='n'"], "admin",
            queue_offline=False, poll_timeout=5, persist=False, concurrency=5,
            script_name="n", script_body="Write-Host hi",
        )
    finally:
        mod._upload_script = orig

    assert len(rows) == 1
    assert rows[0].status == "error"
    assert rows[0].device_id == ""
    assert "upload_script failed" in rows[0].detail
