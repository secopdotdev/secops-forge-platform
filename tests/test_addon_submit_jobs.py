# tests/test_addon_submit_jobs.py
import asyncio
import json
import threading

import pytest
from fastapi import HTTPException

import api.actions as act
from shared.addons.spec import AddonSpec, InputSpec, ScriptSpec


@pytest.fixture
def unlocked(monkeypatch):
    import api.secrets as sec
    monkeypatch.setattr(sec, "rw_is_unlocked", lambda: True)
    monkeypatch.setattr(sec, "touch_rw_activity", lambda: None)


@pytest.fixture
def audit(monkeypatch):
    events = []
    monkeypatch.setattr("shared.audit.append_audit_event", lambda ev: events.append(ev))
    return events


def _register(monkeypatch, spec):
    monkeypatch.setitem(act._ADDONS_BY_ID, spec.id, spec)
    monkeypatch.setitem(act._ALL_SPECS_BY_ID, spec.id, spec)


async def _submit(action_id, **body):
    resp = await act.submit_action(action_id, act.RunBody(confirm=True, **body))
    assert resp.status_code == 202
    data = json.loads(resp.body)
    await act._JOBS[data["job_id"]]
    return data, act._read_job_file(data["job_id"])


def _input_spec(run, **kw):
    return AddonSpec(id="t-sub", title="T", category="response", tier="rw", run=run, summary="s",
                     input=InputSpec(kind="csv", label="Devices", id_columns=("device_id",)), **kw)


@pytest.mark.asyncio
async def test_submit_returns_202_and_applies_rows(monkeypatch, tmp_jobs_dir, unlocked, audit):
    async def run(ctx, *, dry_run, input_text):
        assert dry_run is False
        ctx.progress("d1", "running", "")
        return [{"target_id": "d1", "status": "ok", "detail": "done"},
                {"target_id": "d2", "status": "error", "detail": "HTTP 403"}]
    _register(monkeypatch, _input_spec(run))
    data, job = await _submit("t-sub", input_text="device_id\nd1\nd2\n")
    assert data["target_count"] == 2
    assert job["state"] == "error"
    assert {r["target_id"]: r["status"] for r in job["targets"]} == {"d1": "ok", "d2": "error"}
    assert len(audit) == 1 and audit[0].action_id == "t-sub" and audit[0].target_count == 2


@pytest.mark.asyncio
async def test_submit_unreported_target_is_error(monkeypatch, tmp_jobs_dir, unlocked, audit):
    async def run(ctx, *, dry_run, input_text):
        return [{"target_id": "d1", "status": "ok"}, {"target_id": "zz", "status": "ok"}]
    _register(monkeypatch, _input_spec(run))
    _, job = await _submit("t-sub", input_text="device_id\nd1\nd2\n")
    rows = {r["target_id"]: r for r in job["targets"]}
    assert rows["d1"]["status"] == "ok"
    assert rows["d2"]["status"] == "error" and "no result reported" in rows["d2"]["detail"]
    assert "zz" not in rows


@pytest.mark.asyncio
async def test_submit_empty_result_is_job_error(monkeypatch, tmp_jobs_dir, unlocked, audit):
    async def run(ctx, *, dry_run=False):
        return []
    _register(monkeypatch, AddonSpec(id="t-empty", title="T", category="response", tier="rw",
                                     run=run, summary="s"))
    _, job = await _submit("t-empty")
    assert job["state"] == "error" and "nothing was done" in job["error"]
    assert job["targets"][0]["status"] == "error"


@pytest.mark.asyncio
async def test_submit_no_input_single_row_aggregates(monkeypatch, tmp_jobs_dir, unlocked, audit):
    async def run(ctx, *, dry_run=False):
        return [{"status": "ok"}, {"status": "error", "detail": "x"}]
    _register(monkeypatch, AddonSpec(id="t-agg", title="T", category="response", tier="rw",
                                     run=run, summary="s"))
    _, job = await _submit("t-agg")
    assert [r["target_id"] for r in job["targets"]] == ["t-agg"]
    assert job["targets"][0]["status"] == "error" and "1/2 ok" in job["targets"][0]["detail"]


@pytest.mark.asyncio
async def test_submit_job_system_exit_becomes_job_error(monkeypatch, tmp_jobs_dir, unlocked, audit):
    async def run(ctx, *, dry_run, input_text):
        raise SystemExit("[x] refused")
    _register(monkeypatch, _input_spec(run))
    _, job = await _submit("t-sub", input_text="device_id\nd1\n")
    assert job["state"] == "error" and "refused" in job["error"] and len(audit) == 1


@pytest.mark.asyncio
async def test_submit_header_only_input_is_422_and_no_job_file(monkeypatch, tmp_jobs_dir, unlocked, audit):
    async def run(ctx, *, dry_run, input_text):
        return []
    _register(monkeypatch, _input_spec(run))
    with pytest.raises(HTTPException) as exc:
        await act.submit_action("t-sub", act.RunBody(confirm=True, input_text="device_id\n"))
    assert exc.value.status_code == 422
    assert not tmp_jobs_dir.exists() or not any(tmp_jobs_dir.iterdir())
    assert audit == []


@pytest.mark.asyncio
async def test_submit_bad_params_is_422_before_job(monkeypatch, tmp_jobs_dir, unlocked, audit):
    async def run(ctx, *, dry_run, input_text):
        return []
    _register(monkeypatch, _input_spec(run))
    with pytest.raises(HTTPException) as exc:
        await act.submit_action("t-sub", act.RunBody(confirm=True, input_text="device_id\nd1\n",
                                                     params={"nope": 1}))
    assert exc.value.status_code == 422 and audit == []


@pytest.mark.asyncio
async def test_progress_callback_threadsafe_and_filters_extras(monkeypatch, tmp_jobs_dir, unlocked, audit):
    async def run(ctx, *, dry_run, input_text):
        t = threading.Thread(target=lambda: ctx.progress("d1", "running", "", hostname="h", secret="x"))
        t.start()
        t.join()
        await asyncio.sleep(0.05)
        return [{"target_id": "d1", "status": "ok"}]
    _register(monkeypatch, _input_spec(run))
    _, job = await _submit("t-sub", input_text="device_id\nd1\n")
    row = job["targets"][0]
    assert row["hostname"] == "h" and "secret" not in row


@pytest.mark.asyncio
async def test_submit_resolved_target_id_rename(monkeypatch, tmp_jobs_dir, unlocked, audit):
    async def run(ctx, *, dry_run, input_text):
        ctx.progress("host-a", "running", "", resolved_target_id="t1:dev1")
        return [{"target_id": "t1:dev1", "status": "ok"}]
    spec = AddonSpec(id="t-tok", title="T", category="response", tier="rw", run=run, summary="s",
                     input=InputSpec(kind="tokens", label="Hosts"))
    _register(monkeypatch, spec)
    _, job = await _submit("t-tok", input_text="host-a")
    assert [(r["target_id"], r["status"]) for r in job["targets"]] == [("t1:dev1", "ok")]


@pytest.mark.asyncio
async def test_submit_script_hash_in_audit(monkeypatch, tmp_jobs_dir, unlocked, audit):
    async def run(ctx, *, dry_run, input_text, script_text):
        return [{"target_id": "h1", "status": "ok"}]
    spec = AddonSpec(id="t-scr", title="T", category="response", tier="rw", run=run, summary="s",
                     input=InputSpec(kind="tokens", label="Hosts"), script=ScriptSpec(label="S"))
    _register(monkeypatch, spec)
    await _submit("t-scr", input_text="h1", script_text="Get-Date")
    import hashlib
    assert audit[0].script_sha256 == hashlib.sha256(b"Get-Date").hexdigest()


@pytest.mark.asyncio
@pytest.mark.parametrize("statuses", [("ok", "ok"), ("ok", "error"), ("error", "error"), ()])
async def test_job_envelope_matches_selected_target_outcomes(monkeypatch, tmp_jobs_dir, unlocked, audit, statuses):
    async def run(ctx, *, dry_run, input_text):
        return [{"target_id": f"d{i+1}", "status": status,
                 "outcome": "created" if status == "ok" else "create_error"}
                for i, status in enumerate(statuses)]
    _register(monkeypatch, _input_spec(run))
    _, job = await _submit("t-sub", input_text="device_id\nd1\nd2\n")
    success = statuses.count("ok")
    failed = 2 - success
    assert job["state"] == ("error" if failed else "done")
    payload = job["result"]
    assert payload["status"] == ("error" if failed else "ok")
    assert (payload["success_count"], payload["error_count"]) == (success, failed)
    assert {r["target_id"]: r["status"] for r in payload["rows"]} == {
        "d1": statuses[0] if statuses else "error",
        "d2": statuses[1] if statuses else "error"}
    assert [r["status"] for r in job["targets"]] == [r["status"] for r in payload["rows"]]
    if not statuses:
        assert all("no result reported" in r["detail"] for r in payload["rows"])
    assert len(audit) == 1 and audit[0].target_count == 2


@pytest.mark.asyncio
async def test_progress_success_without_final_result_is_missing_result_error(monkeypatch, tmp_jobs_dir, unlocked, audit):
    async def run(ctx, *, dry_run, input_text):
        ctx.progress("d1", "ok", "intermediate")
        return []
    _register(monkeypatch, _input_spec(run))
    _, job = await _submit("t-sub", input_text="device_id\nd1\n")
    assert job["targets"][0]["status"] == job["result"]["rows"][0]["status"] == "error"


@pytest.mark.asyncio
async def test_progress_ok_kept_when_result_rows_have_no_target_id(monkeypatch, tmp_jobs_dir, unlocked, audit):
    from shared.result import LiveResponseResultRow

    async def run(ctx, *, dry_run, input_text):
        ctx.progress("d1", "ok", "1/1 ok", resolved_target_id="t1:dev1")
        ctx.progress("d2", "ok", "1/1 ok", resolved_target_id="t1:dev2")
        return [LiveResponseResultRow.ok(tenant_id="t1", device_id="dev1").to_dict(),
                LiveResponseResultRow.ok(tenant_id="t1", device_id="dev2").to_dict()]
    _register(monkeypatch, _input_spec(run))
    _, job = await _submit("t-sub", input_text="device_id\nd1\nd2\n")
    assert job["state"] == "done"
    assert [t["status"] for t in job["targets"]] == ["ok", "ok"]


@pytest.mark.asyncio
async def test_unreported_target_errors_while_progress_ok_target_kept(monkeypatch, tmp_jobs_dir, unlocked, audit):
    async def run(ctx, *, dry_run, input_text):
        ctx.progress("d1", "ok", "done")
        return [{"status": "ok"}]
    _register(monkeypatch, _input_spec(run))
    _, job = await _submit("t-sub", input_text="device_id\nd1\nd2\n")
    by_id = {t["target_id"]: t for t in job["targets"]}
    assert by_id["d1"]["status"] == "ok"
    assert by_id["d2"]["status"] == "error"
    assert by_id["d2"]["detail"] == "no result reported by addon"
    assert job["state"] == "error"


@pytest.mark.asyncio
async def test_keyless_error_row_fails_job_and_rows_survive(monkeypatch, tmp_jobs_dir, unlocked, audit):
    async def run(ctx, *, dry_run, input_text):
        ctx.progress("d1", "ok", "done")
        ctx.progress("d2", "ok", "done")
        return [{"status": "error", "detail": "row err", "tenant_name": "T1"},
                {"status": "ok", "exit_code": 0}]
    _register(monkeypatch, _input_spec(run))
    _, job = await _submit("t-sub", input_text="device_id\nd1\nd2\n")
    assert job["state"] == "error"
    rows = job["result"]["rows"]
    assert {"status": "error", "detail": "row err", "tenant_name": "T1"} in rows
    assert {"status": "ok", "exit_code": 0} in rows
    assert len(rows) == 2
    assert job["result"]["error_count"] == 1


@pytest.mark.asyncio
async def test_real_result_rows_keep_extra_columns(monkeypatch, tmp_jobs_dir, unlocked, audit):
    from shared.result import LiveResponseResultRow
    originals = [
        LiveResponseResultRow.ok(tenant_id="t1", device_id="dev1", exit_code=0,
                                 output_head="hello", transcript_path="/x/1.txt").to_dict(),
        LiveResponseResultRow.ok(tenant_id="t1", device_id="dev2", exit_code=0,
                                 output_head="hi", transcript_path="/x/2.txt").to_dict(),
    ]

    async def run(ctx, *, dry_run, input_text):
        ctx.progress("d1", "ok", "ok", resolved_target_id="t1:dev1")
        ctx.progress("d2", "ok", "ok", resolved_target_id="t1:dev2")
        return originals
    _register(monkeypatch, _input_spec(run))
    _, job = await _submit("t-sub", input_text="device_id\nd1\nd2\n")
    assert job["state"] == "done"
    assert [t["status"] for t in job["targets"]] == ["ok", "ok"]
    rows = job["result"]["rows"]
    assert len(rows) == 2
    for r in rows:
        assert "exit_code" in r and "output_head" in r and "transcript_path" in r
    assert {r["output_head"] for r in rows} == {"hello", "hi"}


@pytest.mark.asyncio
async def test_progress_cancelled_target_with_keyless_rows_stays_cancelled(monkeypatch, tmp_jobs_dir, unlocked, audit):
    async def run(ctx, *, dry_run, input_text):
        ctx.progress("d1", "cancelled", "operator cancelled")
        return [{"status": "ok"}]
    _register(monkeypatch, _input_spec(run))
    _, job = await _submit("t-sub", input_text="device_id\nd1\n")
    assert job["targets"][0]["status"] == "cancelled"
    assert job["targets"][0]["detail"] != "no result reported by addon"
    assert job["state"] == "error"


def _lr_rows(extra):
    from shared.result import LiveResponseResultRow
    return [
        LiveResponseResultRow.ok(tenant_id="t1", device_id="dev1", exit_code=0,
                                 output_head="a", transcript_path="/x/1.txt").to_dict(),
        LiveResponseResultRow.ok(tenant_id="t1", device_id="dev2", exit_code=0,
                                 output_head="b", transcript_path="/x/2.txt").to_dict(),
        extra,
    ]


@pytest.mark.asyncio
async def test_keyless_skipped_row_is_non_failing(monkeypatch, tmp_jobs_dir, unlocked, audit):
    from shared.result import LiveResponseResultRow
    extra = LiveResponseResultRow.skipped(
        tenant_id="", device_id="", script_name="s.ps1", detail="SharePoint mirror failed (non-fatal): x").to_dict()

    async def run(ctx, *, dry_run, input_text):
        ctx.progress("d1", "ok", "ok", resolved_target_id="t1:dev1")
        ctx.progress("d2", "ok", "ok", resolved_target_id="t1:dev2")
        return _lr_rows(extra)
    _register(monkeypatch, _input_spec(run))
    _, job = await _submit("t-sub", input_text="device_id\nd1\nd2\n")
    assert job["state"] == "done"
    assert [t["status"] for t in job["targets"]] == ["ok", "ok"]
    assert any(r.get("status") == "skipped" for r in job["result"]["rows"])
    assert job["result"]["error_count"] == 0


@pytest.mark.asyncio
async def test_keyless_error_live_response_row_still_fails_job(monkeypatch, tmp_jobs_dir, unlocked, audit):
    from shared.result import LiveResponseResultRow
    extra = LiveResponseResultRow.error("boom", tenant_id="", device_id="", script_name="s.ps1").to_dict()

    async def run(ctx, *, dry_run, input_text):
        ctx.progress("d1", "ok", "ok", resolved_target_id="t1:dev1")
        ctx.progress("d2", "ok", "ok", resolved_target_id="t1:dev2")
        return _lr_rows(extra)
    _register(monkeypatch, _input_spec(run))
    _, job = await _submit("t-sub", input_text="device_id\nd1\nd2\n")
    assert job["state"] == "error"
    assert job["result"]["error_count"] == 1


@pytest.mark.asyncio
async def test_keyed_skipped_row_for_ok_target_is_non_failing(monkeypatch, tmp_jobs_dir, unlocked, audit):
    async def run(ctx, *, dry_run, input_text):
        ctx.progress("d1", "ok", "ok")
        ctx.progress("d2", "ok", "ok")
        return [{"target_id": "d1", "status": "ok"},
                {"target_id": "d2", "status": "skipped", "detail": "nothing to do"}]
    _register(monkeypatch, _input_spec(run))
    _, job = await _submit("t-sub", input_text="device_id\nd1\nd2\n")
    assert job["state"] == "done"
    assert job["result"]["error_count"] == 0


@pytest.mark.asyncio
async def test_no_input_aggregate_does_not_count_skipped_as_ok(monkeypatch, tmp_jobs_dir, unlocked, audit):
    async def run(ctx, *, dry_run=False):
        return [{"status": "skipped"}, {"status": "ok"}]
    _register(monkeypatch, AddonSpec(id="t-agg2", title="T", category="response", tier="rw",
                                     run=run, summary="s"))
    _, job = await _submit("t-agg2")
    assert [r["target_id"] for r in job["targets"]] == ["t-agg2"]
    assert job["targets"][0]["status"] == "error" and "1/2 ok" in job["targets"][0]["detail"]
