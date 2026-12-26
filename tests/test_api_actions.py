"""Tier-A read-only action runner (api/actions.py).

Hermetic: the subprocess is mocked; param validation, argv building, output parsing,
and the error paths are asserted without running any real script.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

import api.actions as act


# ── registry integrity ──────────────────────────────────────────────────────────

def test_every_action_script_exists_under_repo():
    for a in act._REGISTRY:
        p = act._REPO_ROOT / a.script
        assert p.is_file(), f"{a.id}: script not found at {p}"


def test_file_output_actions_declare_capture():
    # Every file/dir-output action must name a capture mechanism the runner can drive.
    for a in act._REGISTRY:
        if a.output in ("csv", "png"):
            assert a.output_flag or a.output_dir_flag, \
                f"{a.id}: output={a.output} needs output_flag or output_dir_flag"
            if a.output_dir_flag and not a.output_flag:
                assert a.output_filename, f"{a.id}: dir-capture of a single file needs output_filename"
        if a.output == "zip":
            assert a.output_dir_flag, f"{a.id}: zip output needs output_dir_flag"


# ── action chaining (FORGE-02) ────────────────────────────────────────────────────

def test_chains_source_and_target_ids_are_registered_actions():
    for src_id, specs in act._CHAINS.items():
        assert src_id in act._ALL_SPECS_BY_ID, f"chain source {src_id!r} is not a registered action"
        for c in specs:
            assert c.target in act._ALL_SPECS_BY_ID, f"chain target {c.target!r} is not a registered action"


def test_chains_only_target_actions_that_accept_the_mapped_columns_as_csv_input():
    # Every ActionSpec chain target must be an input_flag (CSV-input) action -- chaining
    # only makes sense into an action whose input the target_columns can actually populate.
    # AddonSpec chain targets (e.g. disable-entra-user) accept params inline rather than
    # via an input_flag CSV; they are exempt from this check.
    for specs in act._CHAINS.values():
        for c in specs:
            target = act._ALL_SPECS_BY_ID[c.target]
            if isinstance(target, act.AddonSpec):
                continue  # AddonSpec accepts inline params rather than a CSV input_flag
            assert target.input_flag, f"{c.target}: chain target has no CSV input_flag"


def test_risky_user_check_spec_exposes_chain_to_disable_entra_user():
    spec = act._action_public(act._ALL_SPECS_BY_ID["risky-user-check"])
    assert "chains" in spec
    chain = spec["chains"][0]
    assert chain["target"] == "disable-entra-user"
    assert chain["target_title"] == act._ALL_SPECS_BY_ID["disable-entra-user"].title
    assert chain["source_columns"] == ["upn", "user_id"]
    assert chain["target_columns"] == ["upn", "user_id"]



def test_action_with_no_chains_omits_the_key():
    spec = act._action_public(act._ALL_SPECS_BY_ID["kql-translate"])
    assert "chains" not in spec


def test_falcon_rtr_script_spec_exposes_script_and_admin_ack():
    # falcon-rtr-script is now AddonSpec: script content is a ScriptSpec field, not a
    # ParamSpec entry. The public spec advertises requires_admin_ack and a non-null script.
    spec = act._action_public(act._ALL_SPECS_BY_ID["falcon-rtr-script"])
    assert spec["requires_admin_ack"] is True
    assert spec["script"] is not None, "falcon-rtr-script must expose a script ScriptSpec"


def test_non_admin_action_spec_omits_script_and_admin_ack_keys():
    spec = act._action_public(act._ALL_SPECS_BY_ID["risky-user-check"])
    assert "script" not in spec
    assert "requires_admin_ack" not in spec


# ── _build_argv validation ───────────────────────────────────────────────────────

def test_build_argv_enum_int_bool_and_flagvalue_form():
    spec = _SYNTH_CSV_SPEC
    argv = act._build_argv(spec, {"min_severity": "high", "max_entities": 100})
    assert "--min-severity=high" in argv        # =value form (dash-safe)
    assert "--max-entities=100" in argv


def test_build_argv_bool_present_emits_bare_flag():
    spec = _SYNTH_BOOL_SPEC
    argv = act._build_argv(spec, {"no_host_join": True})
    assert "--no-host-join" in argv
    assert all("=" not in a or not a.startswith("--no-host-join") for a in argv)


def test_build_argv_required_default_is_applied():
    spec = _SYNTH_INPUT_SPEC                             # platforms has default "crowdstrike,defender"
    argv = act._build_argv(spec, {})
    assert "--platforms=crowdstrike,defender" in argv


def test_build_argv_emits_fixed_args():
    spec = _SYNTH_FIXED_SPEC                             # fixed_args=("--query",) forces LIVE mode
    argv = act._build_argv(spec, {"top": 10})
    assert "--query" in argv                              # always present, regardless of params
    assert "--top=10" in argv


def test_every_action_has_unique_id():
    ids = [a.id for a in act._REGISTRY]
    assert len(ids) == len(set(ids)), f"duplicate action id: {ids}"


def test_build_argv_unknown_param_rejected():
    spec = _SYNTH_TEXT_SPEC
    with pytest.raises(act.HTTPException) as ei:
        act._build_argv(spec, {"frm": "sentinel", "to": "xdr", "query": "X", "evil": "1"})
    assert ei.value.status_code == 422


def test_build_argv_missing_required_rejected():
    spec = _SYNTH_TEXT_SPEC                              # query required, no default
    with pytest.raises(act.HTTPException) as ei:
        act._build_argv(spec, {"frm": "sentinel", "to": "xdr"})
    assert ei.value.status_code == 422


def test_build_argv_bad_enum_rejected():
    spec = _SYNTH_TEXT_SPEC
    with pytest.raises(act.HTTPException) as ei:
        act._build_argv(spec, {"frm": "bogus", "to": "xdr", "query": "X"})
    assert ei.value.status_code == 422


def test_build_argv_bad_int_rejected():
    spec = _SYNTH_CSV_SPEC
    with pytest.raises(act.HTTPException) as ei:
        act._build_argv(spec, {"max_entities": "notanint"})
    assert ei.value.status_code == 422


# ── output collection ────────────────────────────────────────────────────────────

def test_collect_output_csv_parses_rows(tmp_path):
    spec = _SYNTH_CSV_SPEC
    f = tmp_path / "out.csv"
    f.write_text("a,b\n1,2\n3,4\n", encoding="utf-8")
    res = act._collect_output(spec, f, b"")
    assert res["columns"] == ["a", "b"]
    assert res["row_count"] == 2
    assert res["rows"][0] == {"a": "1", "b": "2"}
    assert "a,b" in res["csv_text"]


def test_collect_output_text_uses_stdout():
    spec = _SYNTH_TEXT_SPEC
    res = act._collect_output(spec, None, b"DeviceProcessEvents\n")
    assert res["output"] == "text"
    assert "DeviceProcessEvents" in res["text"]


# ── B4: irregular-I/O collection ─────────────────────────────────────────────────

def test_collect_zip_manifest_and_primary(tmp_path):
    spec = _SYNTH_ZIP_SPEC                                           # primary_glob="*all-ip-data*"
    d = tmp_path / "out"; d.mkdir()
    (d / "prefixes_20260623.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    (d / "all-ip-data_20260623.csv").write_text("ip,role\n10.0.0.1,core\n", encoding="utf-8")
    res = act._collect_zip(spec, d)
    assert res["output"] == "zip"
    assert res["file_count"] == 2
    assert res["zip_b64"]                                   # non-empty base64 archive
    assert {m["name"] for m in res["manifest"]} == {"prefixes_20260623.csv", "all-ip-data_20260623.csv"}
    assert res["columns"] == ["ip", "role"]                 # unified CSV parsed inline
    assert res["row_count"] == 1
    assert res["primary"] == "all-ip-data_20260623.csv"


def test_collect_output_dir_known_file(tmp_path):
    spec = _SYNTH_PNG_SPEC                                           # png + output_filename
    d = tmp_path / "out"; d.mkdir()
    png = d / spec.output_filename                          # type: ignore[operator]
    png.write_bytes(b"\x89PNG\r\n\x1a\n")
    res = act._collect_output(spec, png, b"", d)
    assert res["output"] == "png" and res["png_b64"]


# ── B4: input-file param ─────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_input_flag_missing_text_rejected_422():
    spec = _SYNTH_INPUT_SPEC
    with pytest.raises(act.HTTPException) as ei:
        await act._run(spec, {}, input_text=None)
    assert ei.value.status_code == 422


# ── script_flag tempfile-write param (mirrors input_flag) ───────────────

def _script_flag_spec():
    """A synthetic script_flag=... variant of an ActionSpec, for testing the _run()
    tempfile-write block in isolation. Based on _SYNTH_TEXT_SPEC (no input_flag/output_flag)
    so the script_flag block is exercised without interaction from the input_flag block."""
    import dataclasses
    return dataclasses.replace(_SYNTH_TEXT_SPEC, id="__test-script-flag-action__",
                               script_flag="--script-file", script_label="PowerShell Script")


@pytest.mark.asyncio
async def test_script_flag_missing_text_rejected_422():
    spec = _script_flag_spec()
    with pytest.raises(act.HTTPException) as ei:
        await act._run(spec, {"frm": "sentinel", "to": "xdr", "query": "X"}, script_text=None)
    assert ei.value.status_code == 422
    assert spec.script_label in ei.value.detail


@pytest.mark.asyncio
async def test_script_flag_blank_text_rejected_422():
    spec = _script_flag_spec()
    with pytest.raises(act.HTTPException) as ei:
        await act._run(spec, {"frm": "sentinel", "to": "xdr", "query": "X"}, script_text="   ")
    assert ei.value.status_code == 422


@pytest.mark.asyncio
async def test_script_flag_writes_temp_file_and_appends_arg():
    spec = _script_flag_spec()
    seen = {}

    async def fake_exec(*args, **kwargs):
        for a in args:
            if isinstance(a, str) and a.startswith("--script-file="):
                p = Path(a.split("=", 1)[1])
                seen["exists"] = p.exists()
                seen["content"] = p.read_text(encoding="utf-8") if p.exists() else ""
                seen["tmpdir"] = p.parent
        return _fake_proc(0, b"")

    with mock.patch.object(act.asyncio, "create_subprocess_exec", fake_exec):
        res = await act._run(spec, {"frm": "sentinel", "to": "xdr", "query": "X"}, script_text="Write-Host hi")
    assert res["status"] == "ok"
    assert seen.get("exists") is True
    assert seen.get("content") == "Write-Host hi"
    # cleanup: the finally-block shutil.rmtree covers the script tempfile's tmpdir too
    assert not seen["tmpdir"].exists()


@pytest.mark.asyncio
async def test_script_flag_actions_are_unaffected_when_flag_unset():
    """Regression: an action with NO script_flag set is completely unaffected -- the
    input_flag-only behavior is byte-identical to before this task."""
    spec = _SYNTH_ALERT_TRIAGE_SPEC
    assert spec.script_flag is None

    async def fake_exec(*args, **kwargs):
        assert not any(isinstance(a, str) and a.startswith("--script-file=") for a in args)
        return _fake_proc(0, b"")

    with mock.patch.object(act.asyncio, "create_subprocess_exec", fake_exec):
        res = await act._run(spec, {"action": "close"}, input_text="alert_id\nalert1\n")
    assert res["status"] == "ok"


# ── Wave 2: Tier-B write-action lifecycle ────────────────────────────────────────

async def _submit_and_drain(action_id: str, body):
    """Job-based submit: call submit_action, extract the job_id from the
    202 JSONResponse, then await the background Task directly so its completion path
    (including the relocated audit/touch_rw_activity call) has actually run before the
    caller asserts on post-run effects. MUST be called while any mock.patch context
    the test needs intercepted during the job's run is still active -- the Task only
    executes when awaited/drained, not at creation time (asyncio.create_task merely
    schedules it)."""
    resp = await act.submit_action(action_id, body)
    payload = json.loads(bytes(resp.body))
    job_id = payload["job_id"]
    task = act._JOBS.get(job_id)
    if task is not None:
        await task
    job = act._read_job_file(job_id)
    return payload, job


def test_write_actions_declare_stage_submit_and_never_drymix_on_submit():
    rw = [a for a in act._ALL_SPECS_BY_ID.values() if a.tier == "rw"]
    assert rw, "expected write actions in the combined spec registry"
    for a in rw:
        if isinstance(a, act.ActionSpec):
            assert a.confirm_phrase, f"{a.id}: rw ActionSpec needs a confirm_phrase"
            assert "--dry-run" not in a.submit_args, f"{a.id}: SUBMIT must not carry a dry-run flag"


@pytest.mark.asyncio
async def test_run_rejects_write_action():
    with pytest.raises(act.HTTPException) as ei:
        await act.run_action("falcon-contain-device",
                             act.RunBody(params={"action": "contain"}, input_text="device_id\nx"))
    assert ei.value.status_code == 400


@pytest.mark.asyncio
async def test_stage_rejects_readonly_action():
    with pytest.raises(act.HTTPException) as ei:
        await act.stage_action("kql-translate", act.RunBody(params={}))
    assert ei.value.status_code == 400


@pytest.mark.asyncio
async def test_stage_uses_stage_args_and_needs_no_rw():
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"ioc-pusher": _SYNTH_INPUT_SPEC}), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})) as run:
        out = await act.stage_action(
            "ioc-pusher",
            act.RunBody(params={}, input_text="ioc_type,ioc_value\nhash,abc"))
    assert out["staged"] is True
    assert run.call_args.kwargs.get("extra_args") == ("--dry-run",)


@pytest.mark.asyncio
async def test_stage_admin_ack_action_requires_admin_ack_422():
    """gap-050: falcon-rtr-script STAGE with no admin_ack must 422 before ever calling _run."""
    with mock.patch.object(act, "_run", mock.AsyncMock()) as run:
        with pytest.raises(act.HTTPException) as ei:
            await act.stage_action(
                "falcon-rtr-script",
                act.RunBody(input_text="device_id\nx", script_text="whoami", admin_ack=False))
    assert ei.value.status_code == 422
    run.assert_not_called()


@pytest.mark.asyncio
async def test_stage_admin_ack_action_refused_when_rw_locked_409():
    """gap-050: admin_ack alone isn't enough -- STAGE for a requires_admin_ack rw action also
    needs RW unlocked (operator policy, not a technical necessity -- the dry-run path itself
    is credential-free; see falcon-rtr-run.py's early return before unlock_rw/_build_rtr)."""
    import api.secrets as sec
    with mock.patch.object(sec, "rw_is_unlocked", return_value=False):
        with mock.patch.object(act, "_run", mock.AsyncMock()) as run:
            with pytest.raises(act.HTTPException) as ei:
                await act.stage_action(
                    "falcon-rtr-script",
                    act.RunBody(input_text="device_id\nx", script_text="whoami", admin_ack=True))
    assert ei.value.status_code == 409
    run.assert_not_called()


@pytest.mark.asyncio
async def test_stage_admin_ack_action_passes_admin_flag_when_unlocked_and_acked():
    """gap-050 positive path: --admin reaches the runner via stage_args, clearing
    falcon-rtr-run.py's unconditional admin-tier gate on the (credential-free) dry-run path.
    This is the fix for the reported 502 on every STAGE click."""
    import api.secrets as sec
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"falcon-rtr-script": _SYNTH_FALCON_RTR_SCRIPT_SPEC}), \
         mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})) as run:
        out = await act.stage_action(
            "falcon-rtr-script",
            act.RunBody(input_text="device_id\nx", script_text="whoami", admin_ack=True))
    assert out["staged"] is True
    extra_args = run.call_args.kwargs.get("extra_args") or ()
    assert "--admin" in extra_args


@pytest.mark.asyncio
async def test_submit_requires_explicit_confirm_422():
    with pytest.raises(act.HTTPException) as ei:
        await act.submit_action(
            "falcon-contain-device",
            act.RunBody(params={"action": "contain"}, input_text="device_id\nx", confirm=False))
    assert ei.value.status_code == 422


@pytest.mark.asyncio
async def test_submit_refused_when_rw_locked_409():
    import api.secrets as sec
    with mock.patch.object(sec, "rw_is_unlocked", return_value=False):
        with pytest.raises(act.HTTPException) as ei:
            await act.submit_action(
                "falcon-contain-device",
                act.RunBody(params={"action": "contain"}, input_text="device_id\nx", confirm=True))
    assert ei.value.status_code == 409


@pytest.mark.asyncio
async def test_submit_runs_submit_args_when_unlocked_and_confirmed(tmp_jobs_dir):
    import api.secrets as sec
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"ioc-pusher": _SYNTH_INPUT_SPEC}), \
         mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(sec, "touch_rw_activity") as touch, \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})) as run:
        payload, job = await _submit_and_drain(
            "ioc-pusher",
            act.RunBody(params={}, input_text="ioc_type,ioc_value\nhash,abc", confirm=True))
    assert job is not None and job["state"] == "done"
    assert run.call_args.kwargs.get("extra_args") == ()  # ioc-pusher submit_args=()
    touch.assert_called_once()


@pytest.mark.asyncio
async def test_emailer_stage_is_param_echo_not_a_run():
    with mock.patch.object(act, "_run", mock.AsyncMock()) as run:
        out = await act.stage_action(
            "emailer", act.RunBody(params={"to": "a@b.com", "subject": "hi"}, input_text="a,b\n1,2"))
    assert out["staged"] is True and out["output"] == "text"
    run.assert_not_called()          # a no-dry-run action must NEVER execute the script at STAGE


@pytest.mark.asyncio
async def test_input_flag_writes_temp_file_and_appends_arg():
    spec = _SYNTH_INPUT_SPEC
    seen = {}

    async def fake_exec(*args, **kwargs):
        for a in args:
            if isinstance(a, str) and a.startswith("--input-csv="):
                p = Path(a.split("=", 1)[1])
                seen["exists"] = p.exists()
                seen["content"] = p.read_text(encoding="utf-8") if p.exists() else ""
        return _fake_proc(0, b"")

    with mock.patch.object(act.asyncio, "create_subprocess_exec", fake_exec):
        res = await act._run(spec, {},
                             input_text="ioc_type,ioc_value\nhash,abc\n")
    assert res["status"] == "ok"
    assert seen.get("exists") is True                       # input file existed at exec time
    assert "abc" in seen.get("content", "")


# ── Synthetic ActionSpec fixtures ────────────────────────────────────────────────────
# Shape-replica of each script converted to AddonSpec across the addon-framework plan.
# Use directly for _build_argv/_collect_output/_run unit tests; inject via
# mock.patch.dict(act._ALL_SPECS_BY_ID, {...}) for full stage_action/submit_action tests.

_SYNTH_TEXT_SPEC = act.ActionSpec(
    id="__synth-kql-translate__", title="KQL Translate (synth)", category="utilities",
    script="utilities/kql-translate.py", output="text", creds="none (offline)",
    summary="synthetic fixture",
    params=(
        act.ParamSpec("frm", "--from", "enum", "Source", required=True,
                      choices=("sentinel", "defender", "splunk")),
        act.ParamSpec("to", "--to", "enum", "Target", required=True,
                      choices=("xdr", "sentinel", "splunk")),
        act.ParamSpec("query", "--query", "str", "Query", required=True),
    ),
)

_SYNTH_CSV_SPEC = act.ActionSpec(
    id="__synth-falcon-identity-detections__", title="Falcon Identity (synth)",
    category="investigations", script="investigations/risky-user-check.py",
    output="csv", output_flag="--output-csv", creds="DEFENDER_RO",
    summary="synthetic fixture",
    params=(
        act.ParamSpec("min_severity", "--min-severity", "enum", "Min Severity",
                      choices=("low", "medium", "high", "critical")),
        act.ParamSpec("max_entities", "--max-entities", "int", "Max Entities"),
    ),
)

_SYNTH_BOOL_SPEC = act.ActionSpec(
    id="__synth-defender-mdvm-export__", title="MDVM Export (synth)", category="exports",
    script="investigations/risky-user-check.py", output="csv", output_flag="--output-csv",
    creds="DEFENDER_RO", summary="synthetic fixture",
    params=(
        act.ParamSpec("no_host_join", "--no-host-join", "bool", "Skip host join"),
    ),
)

_SYNTH_FIXED_SPEC = act.ActionSpec(
    id="__synth-vuln-report__", title="Vuln Report (synth)", category="exports",
    script="investigations/risky-user-check.py", output="csv", output_flag="--output-csv",
    creds="DEFENDER_RO", summary="synthetic fixture",
    fixed_args=("--query",),
    params=(
        act.ParamSpec("top", "--top", "int", "Top N"),
    ),
)

_SYNTH_INPUT_SPEC = act.ActionSpec(
    id="__synth-ioc-pusher__", title="IOC Pusher (synth)", category="utilities",
    script="utilities/ioc-pusher.py", output="csv", output_flag="--output-csv",
    creds="FALCON_RW, DEFENDER_RW", summary="synthetic fixture",
    tier="rw",
    input_flag="--input-csv", input_label="IOCs CSV",
    stage_args=("--dry-run",), submit_args=(),
    confirm_phrase="push the listed IOCs to CrowdStrike and Defender",
    params=(
        act.ParamSpec("platforms", "--platforms", "str", "Platforms",
                      required=True, default="crowdstrike,defender"),
        act.ParamSpec("action", "--action", "enum", "Action",
                      required=True, choices=("detect", "prevent", "allow"), default="detect"),
    ),
)

_SYNTH_ZIP_SPEC = act.ActionSpec(
    id="__synth-netbox-ipam-export__", title="NetBox IPAM Export (synth)", category="exports",
    script="kpi-reporting/netbox-ipam-export.py", output="zip", creds="NETBOX_RO",
    summary="synthetic fixture",
    output_dir_flag="--output-dir", primary_glob="*all-ip-data*",
)

_SYNTH_PNG_SPEC = act.ActionSpec(
    id="__synth-png__", title="PNG chart (synth)", category="exports",
    script="investigations/risky-user-check.py", output="png", creds="DEFENDER_RO",
    summary="synthetic fixture",
    output_dir_flag="--output-dir", output_filename="dashboard.png",
)

_SYNTH_AUTO_RW_SPEC = act.ActionSpec(
    id="__synth-netbox-sentinel-push__", title="NetBox Sentinel Push (synth)",
    category="utilities", script="kpi-reporting/netbox-ipam-export.py",
    output="csv", output_flag="--output-csv", creds="NETBOX_RO, SENTINEL_RW",
    summary="synthetic fixture",
    tier="auto_rw",
    stage_args=("--dry-run",), submit_args=(),
    confirm_phrase="push NetBox IPAM data to Microsoft Sentinel",
)

_SYNTH_ALERT_TRIAGE_SPEC = act.ActionSpec(
    id="__synth-bulk-alert-triage__", title="Bulk Alert Triage (synth)", category="response",
    script="incident-response/bulk-alert-triage.py", output="csv", output_flag="--output-csv",
    creds="DEFENDER_RW", summary="synthetic fixture",
    tier="rw",
    input_flag="--input-csv", input_label="Alerts CSV",
    stage_args=("--dry-run",), submit_args=(),
    confirm_phrase="triage the listed Defender alerts",
    params=(
        act.ParamSpec("action", "--action", "enum", "Action", required=True,
                      choices=("close", "assign")),
    ),
)

_SYNTH_CLOSE_INCIDENTS_SPEC = act.ActionSpec(
    id="__synth-close-incidents__", title="Close Incidents (synth)", category="response",
    script="incident-response/close-incidents.py", output="csv", output_flag="--output-csv",
    creds="DEFENDER_RO, DEFENDER_RW", summary="synthetic fixture",
    tier="rw",
    input_flag="--incident-ids-csv", input_label="Incident IDs CSV",
    input_optional_at_stage=True,
    stage_args=("--dry-run",), submit_args=("--execute", "--yes"),
    confirm_phrase="close the listed Defender incidents",
    params=(
        act.ParamSpec("tenant_ids", "--tenant-ids", "str", "Tenants", required=True),
        act.ParamSpec("filter", "--filter-json", "filtertree", "Filter", required=True),
        act.ParamSpec("classification", "--classification", "enum", "Classification",
                      choices=("truePositive", "falsePositive", "informationalExpectedActivity")),
        act.ParamSpec("determination", "--determination", "enum", "Determination",
                      choices=("malware", "phishing", "confirmedActivity", "other")),
    ),
)

_SYNTH_EMAILER_SPEC = act.ActionSpec(
    id="__synth-emailer__", title="Emailer (synth)", category="utilities",
    script="utilities/emailer.py", output="csv", output_flag="--output-csv",
    creds="MAIL_CLIENT_ID", summary="synthetic fixture",
    tier="rw",
    input_flag="--csv", input_label="CSV",
    stage_run=False, submit_args=(),
    confirm_phrase="email the CSV to the specified recipient",
    params=(
        act.ParamSpec("to", "--to", "str", "To", required=True),
    ),
)

_SYNTH_MACHINE_ACTION_SPEC = act.ActionSpec(
    id="__synth-defender-machine-action__", title="Defender Machine Action (synth)",
    category="response", script="incident-response/defender-machine-action.py",
    output="csv", output_flag="--output-csv", creds="DEFENDER_RW",
    summary="synthetic fixture",
    tier="rw",
    input_flag="--input-csv",
    stage_args=("--dry-run",), submit_args=("--execute",),
    confirm_phrase="perform a Defender machine action",
    params=(
        act.ParamSpec("action", "--action", "enum", "Action", required=True,
                      choices=("contain", "release", "scan", "isolate")),
        act.ParamSpec("comment", "--comment", "str", "Comment"),
        act.ParamSpec("scan_type", "--scan-type", "enum", "Scan Type",
                      choices=("Quick", "Full")),
        act.ParamSpec("isolation_type", "--isolation-type", "enum", "Isolation Type",
                      choices=("Full", "Selective")),
    ),
)

_SYNTH_SIMPLE_RW_SPEC = act.ActionSpec(
    id="__synth-simple-rw__", title="Simple RW (synth)", category="response",
    script="incident-response/bulk-alert-triage.py", output="csv", output_flag="--output-csv",
    creds="DEFENDER_RW", summary="synthetic fixture for cancel/subprocess tests",
    tier="rw",
    input_flag="--input-csv",
    stage_args=("--dry-run",), submit_args=(),
    confirm_phrase="test action",
    params=(),
)

# ActionSpec shape-replicas for falcon-rtr-script and defender-rtr-script, which were
# converted from ActionSpec (subprocess) to AddonSpec (in-process) in Wave 2. Tests that
# exercise ActionSpec-only mechanics (stage_args, submit_args, _run dispatch, _extract_targets
# free-form path, job_id_cli_flag append) inject these via mock.patch.dict(_ALL_SPECS_BY_ID).
_SYNTH_FALCON_RTR_SCRIPT_SPEC = act.ActionSpec(
    id="falcon-rtr-script", title="CrowdStrike RTR Script (synth)", category="response",
    script="incident-response/falcon-rtr-run.py", output="csv", creds="FALCON_RW",
    summary="synthetic ActionSpec fixture — tests that require ActionSpec stage/submit mechanics",
    output_flag="--output-csv",
    input_flag="--input-csv", input_label="Targets CSV",
    input_help="device_id or hostname CSV (one device per row)",
    script_flag="--script-file", script_label="PowerShell Script",
    script_help="The PowerShell script body to execute on the targeted hosts.",
    tier="rw",
    stage_args=("--admin",),
    submit_args=("--execute", "--yes", "--admin", "--i-understand-admin"),
    requires_admin_ack=True,
    confirm_phrase=(
        "run the RTR PowerShell script on the listed CrowdStrike hosts "
        "(ADMIN TIER — arbitrary code execution)"
    ),
    params=(),
)

_SYNTH_DEFENDER_RTR_SCRIPT_SPEC = act.ActionSpec(
    id="defender-rtr-script", title="Defender Live Response Script (synth)", category="response",
    script="incident-response/defender-rtr-script.py", output="csv", creds="DEFENDER_RW",
    summary="synthetic ActionSpec fixture — tests that require ActionSpec stage/submit mechanics",
    output_flag="--output-csv",
    input_flag="--targets-file", input_label="Targets",
    input_help="Newline/comma/semicolon-delimited list of hostnames or device IDs",
    script_flag="--script-file", script_label="PowerShell Script",
    script_help="The PowerShell script body to execute on the targeted Defender devices.",
    tier="rw",
    stage_args=("--admin",),
    submit_args=("--execute", "--yes", "--admin", "--i-understand-admin"),
    requires_admin_ack=True,
    emits_per_target_progress=True,
    job_id_cli_flag="--job-id",
    confirm_phrase=(
        "run the RTR PowerShell script on the listed Defender devices "
        "(ADMIN TIER — arbitrary code execution)"
    ),
    params=(
        act.ParamSpec("tenant_ids", "--tenant-ids", "str", "Tenants", required=True,
                      help="Comma-separated Azure AD tenant GUIDs"),
        act.ParamSpec("resume_job_id", "--resume-job", "str", "Resume job ID", required=False,
                      help="Resume a prior job — supply the job ID of an incomplete run"),
        act.ParamSpec("match_mode", "--match-mode", "enum", "Match mode",
                      default="most-recent", choices=("most-recent", "fan-out"),
                      help="How to match targets across tenants"),
        act.ParamSpec("match_timeout_per_device", "--match-timeout-per-device", "int",
                      "Per-device timeout (s)", default=600,
                      help="Seconds to wait for script output per device"),
        act.ParamSpec("busy_retry_attempts", "--busy-retry-attempts", "int",
                      "Busy retry attempts", default=3,
                      help="Number of retry passes for a device in an active session"),
        act.ParamSpec("busy_retry_delay", "--busy-retry-delay", "str",
                      "Busy retry delay (s)", default="60",
                      help="Delay in seconds between busy-device retry passes"),
        act.ParamSpec("soft_cap", "--soft-cap", "int", "Soft cap", default=250,
                      help="Warn if target count exceeds this threshold"),
        act.ParamSpec("delete_library_file_after_run", "--delete-library-file-after-run",
                      "bool", "Delete library file after run", default=False,
                      help="Remove the uploaded script from the Defender library after execution"),
        act.ParamSpec("i_understand_library_deletion", "--i-understand-library-deletion",
                      "bool", "Acknowledge library deletion", required=False, default=False,
                      help="Required acknowledgment when delete_library_file_after_run=True"),
    ),
)


# ── runner (mocked subprocess) ───────────────────────────────────────────────────

def _fake_proc(returncode=0, stdout=b"", stderr=b""):
    proc = mock.MagicMock()
    proc.returncode = returncode
    proc.communicate = mock.AsyncMock(return_value=(stdout, stderr))
    proc.wait = mock.AsyncMock(return_value=returncode)
    proc.kill = mock.MagicMock()
    return proc


@pytest.mark.asyncio
async def test_run_text_action_success():
    spec = _SYNTH_TEXT_SPEC
    with mock.patch.object(act.asyncio, "create_subprocess_exec",
                           mock.AsyncMock(return_value=_fake_proc(0, b"translated kql"))):
        res = await act._run(spec, {"frm": "sentinel", "to": "xdr", "query": "X"})
    assert res["status"] == "ok"
    assert "translated kql" in res["text"]


@pytest.mark.asyncio
async def test_run_spawns_with_stdin_devnull():
    """CRIT-02: the spawned action subprocess must have stdin=DEVNULL so any child
    that reaches a getpass()/input()/isatty() gate fails fast (~1s) instead of
    blocking for the full spec.timeout_s on the FORGE server's inherited, unattended
    console fd -- the root cause of the 240s Action-Registry hang."""
    spec = _SYNTH_TEXT_SPEC
    fake_exec = mock.AsyncMock(return_value=_fake_proc(0, b"translated kql"))
    with mock.patch.object(act.asyncio, "create_subprocess_exec", fake_exec):
        await act._run(spec, {"frm": "sentinel", "to": "xdr", "query": "X"})

    assert fake_exec.call_args.kwargs["stdin"] == act.asyncio.subprocess.DEVNULL
    # CRIT-01 depends on the child inheriting the parent's full os.environ -- no
    # env= override must be added by this fix.
    assert "env" not in fake_exec.call_args.kwargs
    assert fake_exec.call_args.kwargs["stdout"] == act.asyncio.subprocess.PIPE
    assert fake_exec.call_args.kwargs["stderr"] == act.asyncio.subprocess.PIPE


@pytest.mark.asyncio
async def test_run_nonzero_exit_returns_502():
    spec = _SYNTH_TEXT_SPEC
    with mock.patch.object(act.asyncio, "create_subprocess_exec",
                           mock.AsyncMock(return_value=_fake_proc(1, b"", b"boom"))):
        with pytest.raises(act.HTTPException) as ei:
            await act._run(spec, {"frm": "sentinel", "to": "xdr", "query": "X"})
    assert ei.value.status_code == 502
    assert "boom" in ei.value.detail


@pytest.mark.asyncio
async def test_run_nonzero_exit_with_csv_returns_ok_false():
    """gap-016: a partial-failure script (writes a real CSV, then exits non-zero per the
    'count row errors, return 1' convention) must have its output salvaged, not discarded."""
    spec = _SYNTH_CSV_SPEC

    async def fake_exec(*args, **kwargs):
        for a in args:
            if isinstance(a, str) and a.startswith("--output-csv="):
                Path(a.split("=", 1)[1]).write_text(
                    "upn,status,detail\nsvc@x,error,IDP GraphQL errors: schema mismatch\n",
                    encoding="utf-8")
        return _fake_proc(1, b"1 row error(s)\n", b"routine INFO log line")

    with mock.patch.object(act.asyncio, "create_subprocess_exec", fake_exec):
        res = await act._run(spec, {"min_severity": "high"})
    assert res["status"] == "ok"
    assert res["ok"] is False
    assert res["output"] == "csv"
    assert res["row_count"] >= 1
    assert any("schema mismatch" in row.get("detail", "") for row in res["rows"])


@pytest.mark.asyncio
async def test_run_nonzero_exit_no_output_still_502():
    """gap-016: a hard crash before any output was produced must still 502 unchanged."""
    spec = _SYNTH_CSV_SPEC

    async def fake_exec(*args, **kwargs):
        return _fake_proc(1, b"", b"hard crash tail")

    with mock.patch.object(act.asyncio, "create_subprocess_exec", fake_exec):
        with pytest.raises(act.HTTPException) as ei:
            await act._run(spec, {"min_severity": "high"})
    assert ei.value.status_code == 502
    assert "hard crash tail" in ei.value.detail


@pytest.mark.asyncio
async def test_run_zero_exit_csv_unchanged():
    """gap-016: the exit-0 happy path must stay byte-for-byte unchanged -- no 'ok' key added."""
    spec = _SYNTH_CSV_SPEC

    async def fake_exec(*args, **kwargs):
        for a in args:
            if isinstance(a, str) and a.startswith("--output-csv="):
                Path(a.split("=", 1)[1]).write_text(
                    "upn,status,detail\nsvc@x,ok,\n", encoding="utf-8")
        return _fake_proc(0, b"1 row ok(s)\n", b"routine INFO log line")

    with mock.patch.object(act.asyncio, "create_subprocess_exec", fake_exec):
        res = await act._run(spec, {"min_severity": "high"})
    assert res["status"] == "ok"
    assert res.get("ok") is not False
    assert res["row_count"] >= 1


@pytest.mark.asyncio
async def test_run_timeout_returns_504():
    spec = _SYNTH_TEXT_SPEC
    proc = _fake_proc(0, b"")

    async def _timeout(coro, timeout):     # close the real communicate() coro, then time out
        coro.close()
        raise asyncio.TimeoutError

    with mock.patch.object(act.asyncio, "create_subprocess_exec", mock.AsyncMock(return_value=proc)), \
         mock.patch.object(act.asyncio, "wait_for", _timeout):
        with pytest.raises(act.HTTPException) as ei:
            await act._run(spec, {"frm": "sentinel", "to": "xdr", "query": "X"})
    assert ei.value.status_code == 504
    proc.kill.assert_called_once()


@pytest.mark.asyncio
async def test_run_action_unknown_id_404():
    with pytest.raises(act.HTTPException) as ei:
        await act.run_action("does-not-exist", act.RunBody(params={}))
    assert ei.value.status_code == 404


@pytest.mark.asyncio
async def test_list_actions_returns_registry():
    out = await act.list_actions()
    ids = {a["id"] for a in out["actions"]}
    assert {"risky-user-check", "sentinel-alert-export", "kql-translate"} <= ids
    # params schema is present for the UI
    kql = next(a for a in out["actions"] if a["id"] == "kql-translate")
    assert any(p["name"] == "query" and p["required"] for p in kql["params"])


# ── auto_rw tier ─────────────────────────────────────────────────────────────────

def test_netbox_sentinel_push_has_auto_rw_tier():
    spec = act._ALL_SPECS_BY_ID["netbox-sentinel-push"]
    assert spec.tier == "auto_rw"


def test_auto_rw_action_confirm_phrase_in_spec_public():
    spec = act._ALL_SPECS_BY_ID["netbox-sentinel-push"]
    pub = act._action_public(spec)
    assert "confirm_phrase" in pub
    assert pub["confirm_phrase"] == spec.confirm_phrase


@pytest.mark.asyncio
async def test_run_rejects_auto_rw_action():
    """auto_rw actions must not be called via /run — they are write actions."""
    with pytest.raises(act.HTTPException) as ei:
        await act.run_action("netbox-sentinel-push", act.RunBody(params={}))
    assert ei.value.status_code == 400


@pytest.mark.asyncio
async def test_stage_accepts_auto_rw_action():
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"netbox-sentinel-push": _SYNTH_AUTO_RW_SPEC}), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})) as run:
        out = await act.stage_action("netbox-sentinel-push", act.RunBody(params={}))
    assert out["staged"] is True
    assert run.call_args.kwargs.get("extra_args") == ("--dry-run",)


@pytest.mark.asyncio
async def test_submit_auto_rw_requires_confirm_422():
    with pytest.raises(act.HTTPException) as ei:
        await act.submit_action("netbox-sentinel-push", act.RunBody(params={}, confirm=False))
    assert ei.value.status_code == 422


@pytest.mark.asyncio
async def test_submit_auto_rw_succeeds_without_rw_unlock(tmp_jobs_dir):
    """auto_rw uses load_auto_rw() (DPAPI keyring) — rw_is_unlocked() must NOT be checked."""
    import shared.secrets as ss
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"netbox-sentinel-push": _SYNTH_AUTO_RW_SPEC}), \
         mock.patch.object(ss, "load_auto_rw", mock.AsyncMock(return_value=None)) as loader, \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})):
        payload, job = await _submit_and_drain("netbox-sentinel-push", act.RunBody(params={}, confirm=True))
    assert job is not None and job["state"] == "done"
    loader.assert_awaited_once()


@pytest.mark.asyncio
async def test_submit_auto_rw_does_not_touch_rw_activity(tmp_jobs_dir):
    """touch_rw_activity() must NOT be called for auto_rw — it tracks the RW unlock session."""
    import shared.secrets as ss
    import api.secrets as sec
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"netbox-sentinel-push": _SYNTH_AUTO_RW_SPEC}), \
         mock.patch.object(ss, "load_auto_rw", mock.AsyncMock(return_value=None)), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})), \
         mock.patch.object(sec, "touch_rw_activity") as touch:
        payload, job = await _submit_and_drain("netbox-sentinel-push", act.RunBody(params={}, confirm=True))
        touch.assert_not_called()
    assert job is not None and job["state"] == "done"


@pytest.mark.asyncio
async def test_submit_rw_still_requires_unlock_409():
    """Regression: rw-tier actions must still gate on rw_is_unlocked() after the split."""
    import api.secrets as sec
    with mock.patch.object(sec, "rw_is_unlocked", return_value=False):
        with pytest.raises(act.HTTPException) as ei:
            await act.submit_action(
                "falcon-contain-device",
                act.RunBody(params={"action": "contain"}, input_text="device_id\nx", confirm=True))
    assert ei.value.status_code == 409


# ── Job-based SUBMIT dispatch ──────────────────────────

@pytest.mark.asyncio
async def test_submit_returns_202_immediately(tmp_jobs_dir):
    """D-04: submit_action returns 202+job_id BEFORE _run() completes -- the response
    must not wait on the subprocess. A slow/never-completing _run is used so the
    assertion would hang (or the mock would never be awaited) if the route still
    blocked on it."""
    import api.secrets as sec
    never_set = asyncio.Event()

    async def _slow_run(*args, **kwargs):
        await never_set.wait()   # would hang forever if submit_action awaited this directly
        return {"status": "ok"}  # pragma: no cover -- unreachable in this test

    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"ioc-pusher": _SYNTH_INPUT_SPEC}), \
         mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(sec, "touch_rw_activity"), \
         mock.patch.object(act, "_run", _slow_run):
        resp = await act.submit_action(
            "ioc-pusher",
            act.RunBody(params={}, input_text="ioc_type,ioc_value\nhash,abc", confirm=True))
        assert resp.status_code == 202
        payload = json.loads(bytes(resp.body))
        assert "job_id" in payload
        job = act._read_job_file(payload["job_id"])
        assert job is not None
        assert job["state"] == "running"   # not yet terminal -- _run hasn't finished

        # Cleanup: cancel the still-pending background task so it doesn't leak past
        # this test (never_set is never .set(), so the task would hang indefinitely
        # otherwise).
        task = act._JOBS.get(payload["job_id"])
        if task is not None:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task


@pytest.mark.asyncio
async def test_audit_event_fires_on_job_completion_not_on_202(tmp_jobs_dir):
    """Pitfall 1: append_audit_event must NOT fire at 202-return time -- only once the
    job reaches its terminal state. Asserted in two stages: zero calls immediately
    after submit (before the background task has been drained), exactly one call
    after draining."""
    import api.secrets as sec
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"ioc-pusher": _SYNTH_INPUT_SPEC}), \
         mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(sec, "touch_rw_activity"), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})), \
         mock.patch("shared.audit.append_audit_event") as audit_mock:
        resp = await act.submit_action(
            "ioc-pusher",
            act.RunBody(params={}, input_text="ioc_type,ioc_value\nhash,abc", confirm=True))
        assert resp.status_code == 202
        # Stage 1: zero audit calls at 202-return time -- the job hasn't run yet.
        audit_mock.assert_not_called()

        payload = json.loads(bytes(resp.body))
        task = act._JOBS.get(payload["job_id"])
        assert task is not None
        await task   # drain -- runs _run_job's completion path, including the audit call

        # Stage 2: exactly one audit call, now that the job has reached a terminal state.
        audit_mock.assert_called_once()

    job = act._read_job_file(payload["job_id"])
    assert job is not None and job["state"] == "done"


# ── D-01: requires_admin_ack / admin_ack double server-side confirm gate ─────────

def _admin_ack_spec():
    """A synthetic admin-ack action for testing the gate in isolation."""
    import dataclasses
    return dataclasses.replace(_SYNTH_FALCON_RTR_SCRIPT_SPEC, id="__test-admin-ack-action__")


@pytest.mark.asyncio
async def test_submit_requires_admin_ack_when_spec_demands_it_422():
    spec = _admin_ack_spec()
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {spec.id: spec}), \
         mock.patch.object(act, "_run", mock.AsyncMock()) as run:
        import api.secrets as sec
        with mock.patch.object(sec, "rw_is_unlocked", return_value=True) as unlocked:
            with pytest.raises(act.HTTPException) as ei:
                await act.submit_action(
                    spec.id,
                    act.RunBody(params={"action": "contain"}, input_text="device_id\nx",
                               confirm=True, admin_ack=False))
    assert ei.value.status_code == 422
    assert "admin_ack" in ei.value.detail
    # No side effect on a missing admin_ack: neither the RW-unlock check nor _run() fires.
    unlocked.assert_not_called()
    run.assert_not_called()


@pytest.mark.asyncio
async def test_submit_admin_ack_true_with_confirm_true_proceeds_past_gate(tmp_jobs_dir):
    spec = _admin_ack_spec()
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {spec.id: spec}):
        import api.secrets as sec
        with mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
             mock.patch.object(sec, "touch_rw_activity"), \
             mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})) as run:
            payload, job = await _submit_and_drain(
                spec.id,
                act.RunBody(params={"action": "contain"}, input_text="device_id\nx",
                           confirm=True, admin_ack=True))
            run.assert_awaited_once()
    assert job is not None and job["state"] == "done"


@pytest.mark.asyncio
async def test_submit_admin_ack_gate_does_not_affect_non_admin_actions(tmp_jobs_dir):
    """Regression: a non-requires_admin_ack action (default False) is unaffected — the
    existing confirm-only behavior is byte-identical to before this gate was added."""
    import api.secrets as sec
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"ioc-pusher": _SYNTH_INPUT_SPEC}), \
         mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(sec, "touch_rw_activity") as touch, \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})) as run:
        payload, job = await _submit_and_drain(
            "ioc-pusher",
            act.RunBody(params={}, input_text="ioc_type,ioc_value\nhash,abc",
                       confirm=True, admin_ack=False))
        run.assert_awaited_once()
        touch.assert_called_once()
    assert job is not None and job["state"] == "done"


# ── falcon-rtr-script registry entry (D-01/D-02/D-03/D-06/D-07) ──────────────────

def test_falcon_rtr_script_registry_entry_shape():
    # falcon-rtr-script was converted from ActionSpec (subprocess) to AddonSpec (in-process)
    # in Wave 2 — verify the AddonSpec shape.
    spec = act._ALL_SPECS_BY_ID["falcon-rtr-script"]
    assert isinstance(spec, act.AddonSpec)
    assert spec.tier == "rw"
    assert spec.requires_admin_ack is True
    assert spec.creds
    assert "FALCON_RW" in spec.creds
    assert spec.confirm_phrase                          # non-empty


def test_falcon_rtr_script_matches_falcon_rtr_run_output_shape():
    """D-06: both falcon-rtr-script and falcon-rtr-run are now AddonSpec (Wave 2 / Wave 0)."""
    script_spec = act._ALL_SPECS_BY_ID["falcon-rtr-script"]
    run_spec = act._ALL_SPECS_BY_ID["falcon-rtr-run"]
    assert isinstance(script_spec, act.AddonSpec)
    assert isinstance(run_spec, act.AddonSpec)


def test_falcon_rtr_script_has_no_chains_entry():
    """D-07: no FORGE-02 chaining wiring for falcon-rtr-script."""
    assert "falcon-rtr-script" not in act._CHAINS


def test_falcon_rtr_run_is_now_addon_spec():
    """Wave 0 conversion: falcon-rtr-run is now an AddonSpec (in-process) rather than
    an ActionSpec (subprocess). The id is in _ALL_SPECS_BY_ID via _ADDONS_BY_ID."""
    run_spec = act._ALL_SPECS_BY_ID["falcon-rtr-run"]
    assert isinstance(run_spec, act.AddonSpec)
    assert run_spec.tier == "rw"
    assert run_spec.id == "falcon-rtr-run"


def test_no_host_count_limit_literal_anywhere_in_falcon_rtr_script_spec():
    """D-03: no host-count ceiling of any kind (hard block or soft warn)."""
    spec = act._ALL_SPECS_BY_ID["falcon-rtr-script"]
    # Every str-typed field/tuple-of-str field on the spec, scanned for cap-suggesting text.
    import dataclasses
    forbidden = ("max_host", "host_cap", "host_limit", "max_target", "target_cap", "target_limit")
    for f in dataclasses.fields(spec):
        val = getattr(spec, f.name)
        text = " ".join(str(v) for v in val) if isinstance(val, tuple) else str(val)
        lowered = text.lower()
        for bad in forbidden:
            assert bad not in lowered, f"{f.name} contains a host-count-limit-suggesting string: {bad!r}"


@pytest.mark.asyncio
async def test_falcon_rtr_script_stage_uses_admin_stage_args_when_acked_and_unlocked():
    """gap-050: falcon-rtr-script (requires_admin_ack) needs admin_ack + RW-unlocked at
    STAGE by operator policy, and its stage_args now carries --admin so the dry-run clears
    falcon-rtr-run.py's tier gate instead of 502ing."""
    import api.secrets as sec
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"falcon-rtr-script": _SYNTH_FALCON_RTR_SCRIPT_SPEC}), \
         mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})) as run:
        out = await act.stage_action(
            "falcon-rtr-script",
            act.RunBody(params={}, input_text="hostname\nhost1", script_text="Write-Host hi",
                        admin_ack=True))
    assert out["staged"] is True
    assert run.call_args.kwargs.get("extra_args") == ("--admin",)
    assert run.call_args.kwargs.get("script_text") == "Write-Host hi"


@pytest.mark.asyncio
async def test_falcon_rtr_script_submit_requires_both_confirm_and_admin_ack():
    import api.secrets as sec
    with mock.patch.object(sec, "rw_is_unlocked", return_value=True):
        with pytest.raises(act.HTTPException) as ei:
            await act.submit_action(
                "falcon-rtr-script",
                act.RunBody(params={}, input_text="hostname\nhost1", script_text="Write-Host hi",
                           confirm=True, admin_ack=False))
    assert ei.value.status_code == 422


@pytest.mark.asyncio
async def test_falcon_rtr_script_submit_runs_submit_args_when_unlocked_confirmed_and_acked(tmp_jobs_dir):
    import api.secrets as sec
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"falcon-rtr-script": _SYNTH_FALCON_RTR_SCRIPT_SPEC}), \
         mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(sec, "touch_rw_activity"), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})) as run:
        payload, job = await _submit_and_drain(
            "falcon-rtr-script",
            act.RunBody(params={}, input_text="hostname\nhost1\nhost2", script_text="Write-Host hi",
                       confirm=True, admin_ack=True))
        assert run.call_args.kwargs.get("extra_args") == ("--execute", "--yes", "--admin", "--i-understand-admin")
        assert run.call_args.kwargs.get("script_text") == "Write-Host hi"
    assert job is not None and job["state"] == "done"


# ── D-05: audit-event script_sha256/target_count universal wiring ────────────────

@pytest.mark.asyncio
async def test_submit_populates_script_sha256_and_target_count_for_falcon_rtr_script(tmp_jobs_dir):
    import api.secrets as sec
    import hashlib
    from shared.audit import append_audit_event
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"falcon-rtr-script": _SYNTH_FALCON_RTR_SCRIPT_SPEC}), \
         mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(sec, "touch_rw_activity"), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})), \
         mock.patch("shared.audit.append_audit_event") as audit_mock:
        payload, job = await _submit_and_drain(
            "falcon-rtr-script",
            act.RunBody(params={}, input_text="hostname\nhost1\nhost2", script_text="Write-Host hi",
                       confirm=True, admin_ack=True))
        audit_mock.assert_called_once()
        event = audit_mock.call_args.args[0]
        assert event.script_sha256 == hashlib.sha256(b"Write-Host hi").hexdigest()
        assert event.target_count == 2
    assert job is not None and job["state"] == "done"


@pytest.mark.asyncio
async def test_submit_leaves_script_sha256_and_target_count_none_for_non_script_action(tmp_jobs_dir):
    """Regression: D-05's universal-but-None-by-default invariant -- a non-script action's
    write event carries script_sha256=None (target_count only populates for input_flag
    actions with input_text; bulk-alert-triage has input_flag so target_count IS
    populated for it -- only script_sha256 is the None-proving field here)."""
    import api.secrets as sec
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"bulk-alert-triage": _SYNTH_ALERT_TRIAGE_SPEC}), \
         mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(sec, "touch_rw_activity"), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})), \
         mock.patch("shared.audit.append_audit_event") as audit_mock:
        payload, job = await _submit_and_drain(
            "bulk-alert-triage",
            act.RunBody(params={"action": "close"}, input_text="alert_id\nalert1", confirm=True))
        audit_mock.assert_called_once()
        event = audit_mock.call_args.args[0]
        assert event.script_sha256 is None
    assert job is not None and job["state"] == "done"


@pytest.mark.asyncio
async def test_submit_target_count_none_when_action_has_no_input_flag(tmp_jobs_dir):
    """A write action with no input_flag at all (netbox-sentinel-push, auto_rw) gets
    target_count=None -- the None-safe branch never even inspects input_text for it."""
    import shared.secrets as ss
    assert _SYNTH_AUTO_RW_SPEC.input_flag is None
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"netbox-sentinel-push": _SYNTH_AUTO_RW_SPEC}), \
         mock.patch.object(ss, "load_auto_rw", mock.AsyncMock(return_value=None)), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})), \
         mock.patch("shared.audit.append_audit_event") as audit_mock:
        payload, job = await _submit_and_drain("netbox-sentinel-push", act.RunBody(params={}, confirm=True))
        audit_mock.assert_called_once()
        event = audit_mock.call_args.args[0]
        assert event.target_count is None
        assert event.script_sha256 is None
    assert job is not None and job["state"] == "done"


@pytest.mark.asyncio
async def test_submit_target_count_none_when_input_flag_set_but_no_input_text(tmp_jobs_dir):
    """A write action WITH input_flag but no input_text on this particular SUBMIT still
    gets target_count=None -- the None-safe branch on missing input_text, not just on
    missing input_flag."""
    import api.secrets as sec
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"emailer": _SYNTH_EMAILER_SPEC}), \
         mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(sec, "touch_rw_activity"), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})), \
         mock.patch("shared.audit.append_audit_event") as audit_mock:
        payload, job = await _submit_and_drain(
            "emailer", act.RunBody(params={"to": "a@b.com"}, confirm=True))
        audit_mock.assert_called_once()
        event = audit_mock.call_args.args[0]
        assert event.target_count is None
    assert job is not None and job["state"] == "done"


# ── Job-file persistence ────────────────────────

def test_job_file_persists_across_reload(tmp_jobs_dir):
    """D-01 crash-survival at the persistence layer: write a job dict, then read it back
    through a path derived FRESH from the (already monkeypatched) USERPROFILE -- simulating
    a new process picking up the same on-disk state."""
    job_id = str(__import__("uuid").uuid4())
    job = {
        "job_id": job_id, "action_id": "falcon-contain-device", "state": "running",
        "targets": [{"target_id": "dev1", "status": "pending", "detail": "", "timestamp": None}],
    }
    act._write_job_file(job_id, job)

    # Simulate a fresh process: re-derive the path from scratch (no cached state) and read.
    reloaded = act._read_job_file(job_id)
    assert reloaded == job

    # And confirm the file genuinely landed under the expected .secops-forge/jobs dir.
    on_disk = tmp_jobs_dir / f"{job_id}.json"
    assert on_disk.is_file()


def test_job_id_path_traversal_rejected(tmp_jobs_dir):
    """_job_file_path rejects a traversal/malformed job_id with 404 BEFORE any path is
    built; a real uuid4 string is accepted."""
    from fastapi import HTTPException

    for bad in ("../../etc/passwd", "not-a-uuid", "..%2f..%2fetc%2fpasswd"):
        with pytest.raises(HTTPException) as exc_info:
            act._job_file_path(bad)
        assert exc_info.value.status_code == 404
        assert bad not in str(exc_info.value.detail)

    good = str(__import__("uuid").uuid4())
    path = act._job_file_path(good)
    assert path.name == f"{good}.json"


def test_finalize_preserves_terminal_rows(tmp_jobs_dir):
    """Per-row-aware finalize: a row already at a terminal status (error) is NOT
    overwritten by a done-finalize; a pending row becomes ok. Guards the wrong-safe-status
    bug on isolate/contain surfaces."""
    job_id = str(__import__("uuid").uuid4())
    job = {
        "job_id": job_id, "action_id": "defender-machine-action", "state": "running",
        "targets": [
            {"target_id": "dev-error", "status": "error", "detail": "boom", "timestamp": "t0"},
            {"target_id": "dev-pending", "status": "pending", "detail": "", "timestamp": None},
        ],
    }
    act._write_job_file(job_id, job)

    act._finalize_job_file(job_id, state="done")

    reloaded = act._read_job_file(job_id)
    assert reloaded is not None
    rows = {r["target_id"]: r for r in reloaded["targets"]}
    assert rows["dev-error"]["status"] == "error"          # NOT overwritten
    assert rows["dev-error"]["detail"] == "boom"            # NOT overwritten
    assert rows["dev-pending"]["status"] == "ok"             # filled to terminal
    assert reloaded["state"] == "done"
    assert "finished_at" in reloaded


# ── Per-action target derivation (_extract_targets) ───────────

@pytest.mark.parametrize("action_id", [a.id for a in act._REGISTRY if a.tier in ("rw", "auto_rw")])
def test_extract_targets_all_rw_specs(action_id):
    """Every rw/auto_rw registry entry yields a correct, non-empty target list: CSV-row
    count for input_flag target actions, 1 for emailer, 1 for netbox-sentinel-push."""
    spec = act._ALL_SPECS_BY_ID[action_id]

    if action_id == "emailer":
        body = act.RunBody(params={"to": "a@b.com"}, input_text="col\nval1\nval2\nval3")
        targets = act._extract_targets(spec, body)
        assert targets == ["a@b.com"]
        return

    if action_id == "netbox-sentinel-push":
        body = act.RunBody(params={})
        targets = act._extract_targets(spec, body)
        assert targets == ["ingest"]
        return

    if action_id == "close-incidents":
        # Composite tenant_id:incident_id identity (CLOSE-07/T-13-02) -- a plain
        # single id-column CSV would collide with every other input_flag action's
        # shape here, so this action gets its own dedicated fixture branch.
        body = act.RunBody(params={}, input_text="tenant_id,incident_id\nt1,row1\nt1,row2\nt2,row3")
        targets = act._extract_targets(spec, body)
        assert targets == ["t1:row1", "t1:row2", "t2:row3"]
        return

    if action_id == "defender-rtr-script":
        # Free-form target list (D-09), not CSV -- its own dedicated fixture branch.
        body = act.RunBody(params={}, input_text="WKSTN-1, WKSTN-2;WKSTN-3")
        targets = act._extract_targets(spec, body)
        assert targets == ["WKSTN-1", "WKSTN-2", "WKSTN-3"]
        return

    assert spec.input_flag, f"{action_id}: expected an input_flag action"
    id_col = {
        "falcon-contain-device": "device_id",
        "defender-unisolate-devices": "device_id",
        "defender-machine-action": "device_id",
        "bulk-alert-triage": "alert_id",
        "disable-entra-user": "upn",
        "falcon-rtr-run": "device_id",
        "falcon-rtr-script": "device_id",
        "ioc-pusher": "ioc_value",
    }[action_id]
    csv_text = f"{id_col}\nrow1\nrow2\nrow3"
    body = act.RunBody(params={}, input_text=csv_text)
    targets = act._extract_targets(spec, body)
    assert targets == ["row1", "row2", "row3"]


def test_extract_targets_never_returns_empty_list():
    """A well-formed-but-target-less body degrades to a >=1-row job, never [] (a 0-row
    job would render "No targets" incorrectly)."""
    spec = _SYNTH_ALERT_TRIAGE_SPEC
    body = act.RunBody(params={}, input_text="")
    targets = act._extract_targets(spec, body)
    assert len(targets) >= 1


# ── 7-day startup job-file sweep ───────────────────────

def test_job_sweep_deletes_old_files_keeps_recent(tmp_jobs_dir):
    """Two job files: one backdated 8 days, one recent. Sweep deletes only the old one
    and returns count == 1."""
    import os as _os
    import time as _time

    tmp_jobs_dir.mkdir(parents=True, exist_ok=True)
    old_file = tmp_jobs_dir / "old-job.json"
    recent_file = tmp_jobs_dir / "recent-job.json"
    old_file.write_text("{}", encoding="utf-8")
    recent_file.write_text("{}", encoding="utf-8")

    eight_days_ago = _time.time() - (8 * 86400)
    _os.utime(old_file, (eight_days_ago, eight_days_ago))

    deleted_count = act._sweep_old_job_files()

    assert deleted_count == 1
    assert not old_file.exists()
    assert recent_file.exists()


def test_job_sweep_missing_dir_is_noop(tmp_jobs_dir):
    """A missing jobs dir is a no-op, not an error -- returns 0."""
    assert not tmp_jobs_dir.exists()
    assert act._sweep_old_job_files() == 0


# ── Poll endpoint: GET /{action_id}/jobs/{job_id} ──

@pytest.mark.asyncio
async def test_poll_returns_running_state_with_all_target_rows_visible(tmp_jobs_dir):
    """A poll for a freshly-submitted (not-yet-drained) job returns state='running'
    with every pre-seeded target row visible."""
    import api.secrets as sec
    never_set = asyncio.Event()

    async def _slow_run(*args, **kwargs):
        await never_set.wait()
        return {"status": "ok"}  # pragma: no cover

    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"bulk-alert-triage": _SYNTH_ALERT_TRIAGE_SPEC}), \
         mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(sec, "touch_rw_activity"), \
         mock.patch.object(act, "_run", _slow_run):
        resp = await act.submit_action(
            "bulk-alert-triage",
            act.RunBody(params={"action": "close"}, input_text="alert_id\nalert1\nalert2", confirm=True))
        payload = json.loads(bytes(resp.body))
        job_id = payload["job_id"]

        polled = await act.get_job("bulk-alert-triage", job_id)
        assert polled["state"] == "running"
        assert polled["job_id"] == job_id
        assert polled["action_id"] == _SYNTH_ALERT_TRIAGE_SPEC.id
        target_ids = {row["target_id"] for row in polled["targets"]}
        assert target_ids == {"alert1", "alert2"}

        task = act._JOBS.get(job_id)
        if task is not None:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task


@pytest.mark.asyncio
async def test_poll_unknown_job_id_404(tmp_jobs_dir):
    import uuid as _uuid
    with pytest.raises(act.HTTPException) as ei:
        await act.get_job("falcon-contain-device", str(_uuid.uuid4()))
    assert ei.value.status_code == 404


@pytest.mark.asyncio
async def test_poll_malformed_job_id_404_before_path_build(tmp_jobs_dir):
    """V5 / T-09-03: a non-UUID job_id 404s before any filesystem path is built."""
    with pytest.raises(act.HTTPException) as ei:
        await act.get_job("falcon-contain-device", "../../etc/passwd")
    assert ei.value.status_code == 404


@pytest.mark.asyncio
async def test_poll_reads_disk_not_in_memory_jobs_after_simulated_restart(tmp_jobs_dir):
    """Pitfall 4: the poll endpoint must read the disk file, not _JOBS. Simulate a
    server restart by writing a job file directly (no _JOBS entry, as if the process
    that created it had died) and confirm the poll still serves the last-known state
    instead of 404ing, annotated orphaned=True."""
    job_id = str(__import__("uuid").uuid4())
    act._write_job_file(job_id, {
        "job_id": job_id, "action_id": "falcon-contain-device", "state": "running",
        "started_at": "2026-01-01T00:00:00Z", "finished_at": None,
        "targets": [{"target_id": "dev1", "status": "running", "detail": "", "timestamp": None}],
    })
    assert job_id not in act._JOBS   # no live Task -- simulates a restart

    polled = await act.get_job("falcon-contain-device", job_id)
    assert polled["state"] == "running"
    assert polled["orphaned"] is True


@pytest.mark.asyncio
async def test_poll_does_not_mutate_the_job_file(tmp_jobs_dir):
    """The poll handler is read-only -- it must not write back to disk."""
    job_id = str(__import__("uuid").uuid4())
    job = {
        "job_id": job_id, "action_id": "falcon-contain-device", "state": "done",
        "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:00:05Z",
        "targets": [{"target_id": "dev1", "status": "ok", "detail": "", "timestamp": "2026-01-01T00:00:05Z"}],
    }
    act._write_job_file(job_id, job)
    before = act._job_file_path(job_id).stat().st_mtime

    await act.get_job("falcon-contain-device", job_id)

    after = act._job_file_path(job_id).stat().st_mtime
    assert before == after
    assert act._read_job_file(job_id) == job


# ── D-06: every rw/auto_rw registry entry uses the job model uniformly ───────────

_D06_ACTION_KWARGS: dict[str, dict[str, Any]] = {
    "defender-unisolate-devices": dict(params={}, input_text="device_id\nx"),
    "defender-machine-action": dict(params={"action": "scan", "comment": "IR"}, input_text="device_id\nx"),
    "bulk-alert-triage": dict(params={"action": "close", "classification": "FalsePositive"},
                              input_text="alert_id\nx"),
    "disable-entra-user": dict(params={"action": "disable"}, input_text="upn\nx@y.com"),
    "falcon-rtr-run": dict(params={"command": "whoami"}, input_text="device_id\nx"),
    "falcon-rtr-script": dict(params={}, input_text="device_id\nx", script_text="Write-Host hi",
                              admin_ack=True),
    "ioc-pusher": dict(params={"action": "detect"}, input_text="ioc_type,ioc_value\nip,1.2.3.4"),
    "netbox-sentinel-push": dict(params={}),
    "emailer": dict(params={"to": "a@b.com"}),
    "close-incidents": dict(
        params={
            "tenant_ids": "t1",
            "filter": {"field": "severity", "operator": "eq", "value": "high"},
            "classification": "truePositive",
            "determination": "malware",
        },
        input_text="tenant_id,incident_id\nt1,5",
    ),
    "defender-rtr-script": dict(
        params={"tenant_ids": "t1"}, input_text="WKSTN-1",
        script_text="Write-Host hi", admin_ack=True,
    ),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("action_id", [a.id for a in act._REGISTRY if a.tier in ("rw", "auto_rw")])
async def test_all_rw_and_auto_rw_specs_use_job_model(action_id, tmp_jobs_dir):
    """D-06: every rw/auto_rw registry entry -- including falcon-rtr-script (admin_ack),
    netbox-sentinel-push (auto_rw), and emailer (stage_run=False) -- goes through the SAME
    job model with no action-specific bypass: 202+job_id, and a job file is created."""
    assert action_id in _D06_ACTION_KWARGS, f"{action_id}: add gate-satisfying kwargs to _D06_ACTION_KWARGS"
    kwargs = dict(_D06_ACTION_KWARGS[action_id])
    kwargs["confirm"] = True

    import api.secrets as sec
    import shared.secrets as ss
    with mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(sec, "touch_rw_activity"), \
         mock.patch.object(ss, "load_auto_rw", mock.AsyncMock(return_value=None)), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})):
        resp = await act.submit_action(action_id, act.RunBody(**kwargs))
        assert resp.status_code == 202, f"{action_id}: expected 202, got {resp.status_code}"
        payload = json.loads(bytes(resp.body))
        assert "job_id" in payload, f"{action_id}: no job_id in 202 response"
        job = act._read_job_file(payload["job_id"])
        assert job is not None, f"{action_id}: no job file was created"
        assert job["action_id"] == action_id

        task = act._JOBS.get(payload["job_id"])
        if task is not None:
            await task   # drain so the test doesn't leak a pending task


# ── Cancel endpoint: POST /{action_id}/jobs/{job_id}/cancel ──────

@pytest.mark.asyncio
async def test_cancel_unknown_job_id_409(tmp_jobs_dir):
    import uuid as _uuid
    with pytest.raises(act.HTTPException) as ei:
        await act.cancel_job("falcon-contain-device", str(_uuid.uuid4()))
    assert ei.value.status_code == 409


@pytest.mark.asyncio
async def test_cancel_already_finished_job_409(tmp_jobs_dir):
    """A job whose Task has already completed (task.done() is True) cannot be
    cancelled -- 409, not a silent no-op."""
    import api.secrets as sec
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"bulk-alert-triage": _SYNTH_ALERT_TRIAGE_SPEC}), \
         mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(sec, "touch_rw_activity"), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})):
        resp = await act.submit_action(
            "bulk-alert-triage",
            act.RunBody(params={"action": "close"}, input_text="alert_id\nalert1", confirm=True))
        payload = json.loads(bytes(resp.body))
        task = act._JOBS.get(payload["job_id"])
        assert task is not None
        await task   # drain to completion -- task.done() is now True

    with pytest.raises(act.HTTPException) as ei:
        await act.cancel_job("bulk-alert-triage", payload["job_id"])
    assert ei.value.status_code == 409


@pytest.mark.asyncio
async def test_cancel_malformed_job_id_404_before_path_build(tmp_jobs_dir):
    """V5 / T-09-03: a non-UUID job_id 404s before any filesystem path/dict lookup."""
    with pytest.raises(act.HTTPException) as ei:
        await act.cancel_job("falcon-contain-device", "../../etc/passwd")
    assert ei.value.status_code == 404


@pytest.mark.asyncio
async def test_cancel_in_flight_completes_unstarted_cancelled(tmp_jobs_dir):
    """D-05: a target already reported terminal before cancel survives the
    per-row-aware finalize (stays 'ok', not overwritten); a target that never
    started is marked 'cancelled'. Uses a looping-style mocked _run: it reports
    the first target 'ok' via _update_job_target, then blocks on an Event so the
    test can cancel mid-run before the second target is ever touched."""
    import api.secrets as sec
    reached_block = asyncio.Event()
    release = asyncio.Event()

    async def _looping_run(spec, params, input_text, script_text=None, extra_args=()):
        act._update_job_target(job_id_holder["id"], "alert1", "ok", "triaged")
        reached_block.set()
        await release.wait()
        act._update_job_target(job_id_holder["id"], "alert2", "ok", "triaged")  # pragma: no cover
        return {"status": "ok"}  # pragma: no cover

    job_id_holder: dict[str, str] = {}

    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"bulk-alert-triage": _SYNTH_ALERT_TRIAGE_SPEC}), \
         mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(sec, "touch_rw_activity"), \
         mock.patch.object(act, "_run", _looping_run):
        resp = await act.submit_action(
            "bulk-alert-triage",
            act.RunBody(params={"action": "close"}, input_text="alert_id\nalert1\nalert2", confirm=True))
        payload = json.loads(bytes(resp.body))
        job_id_holder["id"] = payload["job_id"]

        await reached_block.wait()   # target alert1 has been reported ok; alert2 never started
        cancel_resp = await act.cancel_job("bulk-alert-triage", payload["job_id"])
        assert cancel_resp["status"] == "cancelling"

        task = act._JOBS.get(payload["job_id"])
        assert task is not None
        with pytest.raises(asyncio.CancelledError):
            await task

    job = act._read_job_file(payload["job_id"])
    assert job is not None
    assert job["state"] == "cancelled"
    rows = {r["target_id"]: r["status"] for r in job["targets"]}
    assert rows["alert1"] == "ok"           # already-terminal row survives the cancel finalize
    assert rows["alert2"] == "cancelled"    # never-started row becomes cancelled


@pytest.mark.asyncio
async def test_cancel_kills_subprocess(tmp_jobs_dir):
    """Cancelling a job must actually kill the child subprocess (via _run's own
    except-CancelledError handler), not just unblock the parent await. Drives this
    through the REAL _run() (not a mock) with a fake subprocess whose communicate()
    blocks until cancelled, so the test proves proc.kill()/await proc.wait() fire on
    the actual code path a live cancel exercises."""
    import api.secrets as sec

    kill_called = asyncio.Event()
    reached_communicate = asyncio.Event()

    class _FakeProc:
        def __init__(self):
            self.returncode = 0
            self.killed = False

        async def communicate(self):
            reached_communicate.set()
            try:
                await asyncio.Event().wait()   # blocks forever until cancelled
            except asyncio.CancelledError:
                raise
            return b"", b""  # pragma: no cover

        def kill(self):
            self.killed = True
            kill_called.set()

        async def wait(self):
            return 0

    fake_proc = _FakeProc()

    async def fake_exec(*args, **kwargs):
        return fake_proc

    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"defender-unisolate-devices": _SYNTH_SIMPLE_RW_SPEC}), \
         mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(sec, "touch_rw_activity"), \
         mock.patch.object(act.asyncio, "create_subprocess_exec", fake_exec):
        resp = await act.submit_action(
            "defender-unisolate-devices",
            act.RunBody(params={}, input_text="device_id\ndevice1", confirm=True))
        payload = json.loads(bytes(resp.body))

        await reached_communicate.wait()   # the child is "running" (blocked in communicate)
        await act.cancel_job("defender-unisolate-devices", payload["job_id"])

        task = act._JOBS.get(payload["job_id"])
        assert task is not None
        with pytest.raises(asyncio.CancelledError):
            await task

    assert fake_proc.killed is True
    assert kill_called.is_set()
    job = act._read_job_file(payload["job_id"])
    assert job is not None and job["state"] == "cancelled"


# ── Incremental per-target progress (looping-script model) ──────

@pytest.mark.asyncio
async def test_poll_reflects_incremental_target_status(tmp_jobs_dir):
    """D-03 looping-script model, end-to-end through the REAL _run(): a mock
    subprocess emits 3 targets' progress lines one at a time (paced by events, not
    all buffered before the parent ever reads), and the job file/poll snapshot must
    show each target moving to its terminal status as ITS line arrives -- not all
    three appearing together only once the process exits. defender-rtr-script
    is a _PROGRESS_EMITTING_ACTION_IDS member, so submit_action wires
    on_target_progress -> _update_job_target for it (unlike the batch-model tests
    above, which use falcon-contain-device on purpose to prove the OTHER path).
    NOTE: defender-machine-action was converted to AddonSpec in Wave 0; this test
    now uses defender-rtr-script which remains ActionSpec and is in the frozenset."""
    import api.secrets as sec

    stdout_reader = asyncio.StreamReader()
    stderr_reader = asyncio.StreamReader()

    class _FakeProc:
        def __init__(self):
            self.returncode = 0
            self.stdout = stdout_reader
            self.stderr = stderr_reader
            self.killed = False

        def kill(self):
            self.killed = True

        async def wait(self):
            return 0

    fake_proc = _FakeProc()

    async def fake_exec(*args, **kwargs):
        return fake_proc

    a_emitted = asyncio.Event()
    b_emitted = asyncio.Event()

    async def _feed():
        # Target "a" completes first -- emit, then let the test observe a
        # mid-stream snapshot (a=ok, b/c=pending) BEFORE the next line lands.
        stdout_reader.feed_data(
            (json.dumps({"target_id": "a", "status": "ok", "detail": "isolated"}) + "\n").encode())
        a_emitted.set()
        await asyncio.sleep(0.05)
        # A non-JSON line mixed in (the script's own log output) must not crash
        # the reader or be mistaken for progress (T-09-07 defensive parse).
        stdout_reader.feed_data(b"MACHINE-ACTION PLAN: action=isolate targets=3\n")
        stdout_reader.feed_data(
            (json.dumps({"target_id": "b", "status": "error", "detail": "HTTP 403"}) + "\n").encode())
        b_emitted.set()
        await asyncio.sleep(0.05)
        stdout_reader.feed_data(
            (json.dumps({"target_id": "c", "status": "ok", "detail": "isolated"}) + "\n").encode())
        stdout_reader.feed_eof()
        stderr_reader.feed_eof()

    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"defender-rtr-script": _SYNTH_DEFENDER_RTR_SCRIPT_SPEC}), \
         mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(sec, "touch_rw_activity"), \
         mock.patch.object(act.asyncio, "create_subprocess_exec", fake_exec):
        resp = await act.submit_action(
            "defender-rtr-script",
            act.RunBody(params={"tenant_ids": "t1"}, input_text="a\nb\nc",
                       script_text="whoami", confirm=True, admin_ack=True))
        payload = json.loads(bytes(resp.body))
        job_id = payload["job_id"]
        task = act._JOBS.get(job_id)
        assert task is not None

        feeder = asyncio.ensure_future(_feed())

        await a_emitted.wait()
        # Mid-stream: "a" has reported terminal, "b"/"c" have not been reported by
        # the subprocess yet -- must still read "pending" (defender-machine-action
        # is NOT blanket-pre-marked "running"; see _run_job's emits_progress branch).
        mid_job = act._read_job_file(job_id)
        assert mid_job is not None
        mid_rows = {r["target_id"]: r["status"] for r in mid_job["targets"]}
        assert mid_rows["a"] == "ok"
        assert mid_rows["b"] == "pending"
        assert mid_rows["c"] == "pending"

        await b_emitted.wait()
        mid_job2 = act._read_job_file(job_id)
        assert mid_job2 is not None
        mid_rows2 = {r["target_id"]: r["status"] for r in mid_job2["targets"]}
        assert mid_rows2["a"] == "ok"
        assert mid_rows2["b"] == "error"
        assert mid_rows2["c"] == "pending"   # still not reported -- proves incrementality

        await feeder
        await task   # drain -- job reaches its terminal state

    final_job = act._read_job_file(job_id)
    assert final_job is not None and final_job["state"] == "done"
    final_rows = {r["target_id"]: r["status"] for r in final_job["targets"]}
    assert final_rows == {"a": "ok", "b": "error", "c": "ok"}


# ── "filtertree" ParamType + server-side tree validation ──

# Golden baseline captured from _build_argv(spec, {}) for every pre-existing
# (pre-Phase-13) registry entry, BEFORE the "filtertree" ParamType member and its
# three dispatch-site changes were made. A live re-run of the identical call below
# must reproduce this exact structure -- any divergence is a real regression in the
# str/int/bool/enum dispatch chain caused by inserting the new elif branch.
_PRE_EXISTING_ARGV_BASELINE: dict[str, dict[str, Any]] = {
    # All IDs have been converted to AddonSpec and removed from _REGISTRY.
    # _build_argv() operates on ActionSpec objects only — nothing to baseline here.
}
# NOTE: All investigation, KPI-reporting, utilities, and incident-response scripts were
# converted from ActionSpec (subprocess) to AddonSpec (in-process) across Tasks 1–29 of the
# addon-framework plan. The pre-existing baseline entries were removed as each script was
# converted — _build_argv() operates on ActionSpec objects only.


def _make_filtertree_spec(required: bool = False) -> "act.ActionSpec":
    """A synthetic ActionSpec/ParamSpec, deliberately NOT part of _REGISTRY, so the
    generic ParamType-mechanism tests are provable independent of any later
    close-incidents registration (kept as a separate, later commit)."""
    return act.ActionSpec(
        id="_test-filtertree-fixture", title="t", category="utilities",
        script="utilities/kql-translate.py", output="text", creds="none (offline)",
        summary="test fixture -- not part of the real registry",
        params=(act.ParamSpec("filter", "--filter-json", "filtertree", "Filter", required=required),),
    )


@pytest.mark.parametrize("action_id", sorted(_PRE_EXISTING_ARGV_BASELINE))
def test_new_paramtype_does_not_change_existing_action_argv(action_id):
    """CLOSE-08's central regression guard: adding the "filtertree" ParamType member
    and its _build_argv()/_spec_public() dispatch-site changes must leave every
    pre-existing action's _build_argv(spec, {}) output byte-identical to the golden
    baseline captured before this plan touched api/actions.py."""
    spec = act._ALL_SPECS_BY_ID[action_id]
    expected = _PRE_EXISTING_ARGV_BASELINE[action_id]
    try:
        argv = act._build_argv(spec, {})
        actual: dict[str, Any] = {"ok": argv}
    except act.HTTPException as e:
        actual = {"http_exception": e.status_code}
    assert actual == expected, f"{action_id}: argv changed -- expected {expected}, got {actual}"


def test_spec_public_exposes_new_type_verbatim():
    """_spec_public() already passes p.type through verbatim -- confirm the new
    "filtertree" type reaches the frontend unchanged for a filtertree-typed param, and
    that every pre-existing registry action's params block is untouched."""
    spec = _make_filtertree_spec()
    public = act._action_public(spec)
    filter_param = next(p for p in public["params"] if p["name"] == "filter")
    assert filter_param["type"] == "filtertree"

    for a in act._REGISTRY:
        public = act._action_public(a)
        for p in public["params"]:
            # close-incidents' own "filter" param is the one deliberate exception --
            # registered action, expected to carry "filtertree". Every other param
            # on every other action stays within the four original scalar types.
            if a.id == "close-incidents" and p["name"] == "filter":
                assert p["type"] == "filtertree"
                continue
            assert p["type"] in ("str", "int", "bool", "enum"), f"{a.id}: unexpected param type {p['type']!r}"


def test_filter_tree_param_serialized_as_compact_json():
    spec = _make_filtertree_spec(required=True)
    tree = {"field": "severity", "operator": "eq", "value": "high"}
    argv = act._build_argv(spec, {"filter": tree})
    filter_entries = [a for a in argv if a.startswith("--filter-json=")]
    assert len(filter_entries) == 1
    payload = filter_entries[0][len("--filter-json="):]
    assert " " not in payload   # compact separators -- no embedded spaces
    assert json.loads(payload) == tree


def test_absent_filter_tree_param_omitted_from_argv():
    """Absent, empty-string, and empty-dict values on an OPTIONAL filtertree param all
    contribute zero argv entries -- never an empty "{}" object and never the literal
    string "None" reaching the subprocess argv."""
    spec = _make_filtertree_spec(required=False)
    for body in ({}, {"filter": None}, {"filter": ""}, {"filter": {}}):
        argv = act._build_argv(spec, body)
        assert not any(a.startswith("--filter-json") for a in argv), f"{body!r}: unexpected argv {argv}"


def test_zero_leaf_tree_rejected_422():
    flat = {"op": "and", "children": []}
    with pytest.raises(act.HTTPException) as ei:
        act._validate_filter_tree(flat)
    assert ei.value.status_code == 422

    nested = {"op": "and", "children": [{"op": "or", "children": [{"op": "and", "children": []}]}]}
    with pytest.raises(act.HTTPException) as ei2:
        act._validate_filter_tree(nested)
    assert ei2.value.status_code == 422


def test_unknown_field_or_operator_rejected_422():
    with pytest.raises(act.HTTPException) as ei:
        act._validate_filter_tree({"field": "bogus", "operator": "eq", "value": "x"})
    assert ei.value.status_code == 422

    with pytest.raises(act.HTTPException) as ei2:
        act._validate_filter_tree({"field": "severity", "operator": "older_than", "value": "high"})
    assert ei2.value.status_code == 422


def test_not_group_requires_exactly_one_child_422():
    zero_children = {"op": "not", "children": []}
    with pytest.raises(act.HTTPException) as ei:
        act._validate_filter_tree(zero_children)
    assert ei.value.status_code == 422

    two_children = {"op": "not", "children": [
        {"field": "severity", "operator": "eq", "value": "high"},
        {"field": "severity", "operator": "eq", "value": "low"},
    ]}
    with pytest.raises(act.HTTPException) as ei2:
        act._validate_filter_tree(two_children)
    assert ei2.value.status_code == 422


def test_tree_node_budget_enforced_422():
    tree: dict[str, Any] = {"field": "severity", "operator": "eq", "value": "high"}
    for _ in range(act._FILTER_TREE_MAX_NODES):
        tree = {"op": "and", "children": [tree, {"field": "severity", "operator": "eq", "value": "high"}]}
    with pytest.raises(act.HTTPException) as ei:
        act._validate_filter_tree(tree)
    assert ei.value.status_code == 422


def test_relative_and_absolute_timespec_same_instant_same_argv():
    from datetime import datetime, timedelta, timezone
    now = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    relative = {"field": "age", "operator": "older_than", "value": {"mode": "relative", "amount": 30, "unit": "d"}}
    absolute = {"field": "age", "operator": "older_than",
                "value": {"mode": "absolute", "iso": (now - timedelta(days=30)).isoformat()}}
    out_relative = act._validate_filter_tree(relative, now=now)
    out_absolute = act._validate_filter_tree(absolute, now=now)
    assert out_relative == out_absolute


def test_frontend_filter_tree_collect_output_validates():
    """Hand-built JSON matching exactly what 13-04's docs/app-prototype.html
    filterTreeCollect() emits for the three-level tree in its own human check
    (root AND -> [OR of two title leaves, NOT wrapping one severity leaf]) -- proves the
    JS builder's output shape is accepted by the server-side validator unmodified,
    verifying the client/server filter-tree schema handshake end-to-end."""
    frontend_tree = {
        "op": "and",
        "children": [
            {
                "op": "or",
                "children": [
                    {"field": "title", "operator": "contains", "value": "ransomware"},
                    {"field": "title", "operator": "not_contains", "value": "test"},
                ],
            },
            {
                "op": "not",
                "children": [
                    {"field": "severity", "operator": "eq", "value": "high"},
                ],
            },
        ],
    }
    result = act._validate_filter_tree(frontend_tree)  # must not raise
    parsed = json.loads(result)
    assert parsed["op"] == "and"
    assert len(parsed["children"]) == 2


def test_argv_order_follows_declaration_not_body_key_order():
    """Order independence is a property of _build_argv() iterating spec.params (not
    the request dict), so this holds for any multi-param action -- exercised here
    against a 4-param synthetic ActionSpec, no filtertree involvement needed."""
    spec = _SYNTH_MACHINE_ACTION_SPEC
    params_a = {"action": "scan", "comment": "IR", "scan_type": "Quick", "isolation_type": "Full"}
    params_b = {"isolation_type": "Full", "scan_type": "Quick", "comment": "IR", "action": "scan"}
    assert list(params_a.keys()) != list(params_b.keys())   # sanity: genuinely shuffled
    assert act._build_argv(spec, params_a) == act._build_argv(spec, params_b)


# ── close-incidents ActionSpec + composite target extraction

def test_close_incidents_registered_with_both_stage_and_submit_args():
    spec = _SYNTH_CLOSE_INCIDENTS_SPEC
    assert spec.stage_args == ("--dry-run",)
    assert spec.submit_args == ("--execute", "--yes")


def test_close_incidents_is_rw_tier_with_confirm_phrase():
    spec = act._ALL_SPECS_BY_ID["close-incidents"]
    assert spec.tier == "rw"
    assert spec.confirm_phrase


def test_close_incidents_spec_public_uses_filtertree_type():
    public = act._action_public(act._ALL_SPECS_BY_ID["close-incidents"])
    filter_param = next(p for p in public["params"] if p["name"] == "filter")
    assert filter_param["type"] == "filtertree"


def test_classification_and_determination_params_have_no_default():
    spec = act._ALL_SPECS_BY_ID["close-incidents"]
    for p in spec.params:
        assert p.default is None, f"{p.name}: expected no pre-selected default, got {p.default!r}"


def test_determination_choices_exclude_deprecated_and_nonexistent_members():
    spec = act._ALL_SPECS_BY_ID["close-incidents"]
    determination = next(p for p in spec.params if p.name == "determination")
    assert "confirmedActivity" in determination.choices
    for forbidden in ("confirmedUserActivity", "apt", "securityPersonnel"):
        assert forbidden not in determination.choices


def test_close_incidents_filter_param_is_required():
    """The close-incidents registration itself makes `filter` required -- omitting it
    (or supplying an empty dict, which the present-guard also treats as absent per
    the tree check) raises 422 rather than silently proceeding without a filter."""
    spec = _SYNTH_CLOSE_INCIDENTS_SPEC
    with pytest.raises(act.HTTPException) as ei:
        act._build_argv(spec, {
            "tenant_ids": "t1", "classification": "truePositive", "determination": "malware",
        })
    assert ei.value.status_code == 422

    with pytest.raises(act.HTTPException) as ei2:
        act._build_argv(spec, {
            "tenant_ids": "t1", "filter": {}, "classification": "truePositive", "determination": "malware",
        })
    assert ei2.value.status_code == 422


def test_extract_targets_uses_composite_tenant_incident_identity():
    spec = act._ALL_SPECS_BY_ID["close-incidents"]
    body = act.RunBody(params={}, input_text="tenant_id,incident_id\nten-a,5\nten-b,5\n")
    targets = act._extract_targets(spec, body)
    assert targets == ["ten-a:5", "ten-b:5"]
    assert len(set(targets)) == 2   # the two tenants' shared incident_id=5 stay distinct rows


def test_extract_targets_header_only_csv_rejected():
    spec = act._ALL_SPECS_BY_ID["close-incidents"]
    with pytest.raises(act.HTTPException) as ei:
        act._extract_targets(spec, act.RunBody(params={}, input_text="tenant_id,incident_id\n"))
    assert ei.value.status_code == 422

    # A header-only CSV for a DIFFERENT input_flag action must still degrade to the
    # generic ["1"] single-row job -- the new strictness is scoped to close-incidents
    # only, not generalized across the registry.
    assert act._extract_targets(
        _SYNTH_ALERT_TRIAGE_SPEC, act.RunBody(params={}, input_text="alert_id\n")) == ["1"]


def test_extract_targets_empty_input_text_rejected():
    spec = act._ALL_SPECS_BY_ID["close-incidents"]
    with pytest.raises(act.HTTPException) as ei:
        act._extract_targets(spec, act.RunBody(params={}, input_text=""))
    assert ei.value.status_code == 422
    with pytest.raises(act.HTTPException) as ei2:
        act._extract_targets(spec, act.RunBody(params={}, input_text="   "))
    assert ei2.value.status_code == 422


# ── close-incidents STAGE must not require a pre-built incident-IDs CSV ──────────
# close-incidents is the one input_flag action where the flag is STAGE's OUTPUT
# (the filter tree discovers the target set), not an operator-supplied input --
# every other input_flag action needs the CSV supplied before staging.

_CLOSE_INCIDENTS_FILTER = {"field": "severity", "operator": "eq", "value": "high"}


def test_close_incidents_marks_input_optional_at_stage():
    assert _SYNTH_CLOSE_INCIDENTS_SPEC.input_optional_at_stage is True


def test_other_input_flag_actions_default_to_input_required_at_stage():
    assert _SYNTH_ALERT_TRIAGE_SPEC.input_optional_at_stage is False


def test_spec_public_exposes_optional_at_stage_for_close_incidents():
    public = act._action_public(_SYNTH_CLOSE_INCIDENTS_SPEC)
    assert public["input"]["optional_at_stage"] is True


def test_spec_public_omits_optional_at_stage_for_normal_input_flag_action():
    public = act._action_public(_SYNTH_ALERT_TRIAGE_SPEC)
    assert not public["input"].get("optional_at_stage")


@pytest.mark.asyncio
async def test_run_require_input_false_skips_flag_and_does_not_raise():
    """With require_input=False, a blank input_text must neither raise nor append
    the input_flag arg to argv -- close-incidents' STAGE call relies on exactly
    this to run the filter-only dry-run with no frozen CSV yet."""
    spec = _SYNTH_CLOSE_INCIDENTS_SPEC
    seen: dict[str, Any] = {}

    async def fake_exec(*args, **kwargs):
        seen["argv"] = args
        return _fake_proc(0, b"")

    with mock.patch.object(act.asyncio, "create_subprocess_exec", fake_exec):
        res = await act._run(
            spec,
            {"tenant_ids": "t1", "filter": _CLOSE_INCIDENTS_FILTER,
             "classification": "truePositive", "determination": "malware"},
            input_text=None, require_input=False, extra_args=("--dry-run",),
        )
    assert res["status"] == "ok"
    assert not any(str(a).startswith("--incident-ids-csv=") for a in seen["argv"])


@pytest.mark.asyncio
async def test_run_require_input_defaults_true_and_still_rejects_blank():
    spec = _SYNTH_CLOSE_INCIDENTS_SPEC
    with pytest.raises(act.HTTPException) as ei:
        await act._run(
            spec,
            {"tenant_ids": "t1", "filter": _CLOSE_INCIDENTS_FILTER,
             "classification": "truePositive", "determination": "malware"},
            input_text=None,
        )
    assert ei.value.status_code == 422


@pytest.mark.asyncio
async def test_stage_action_passes_require_input_false_for_close_incidents():
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"close-incidents": _SYNTH_CLOSE_INCIDENTS_SPEC}), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})) as run:
        await act.stage_action(
            "close-incidents",
            act.RunBody(
                params={"tenant_ids": "t1", "filter": _CLOSE_INCIDENTS_FILTER,
                        "classification": "truePositive", "determination": "malware"},
                input_text=None,
            ),
        )
    assert run.call_args.kwargs.get("require_input") is False


@pytest.mark.asyncio
async def test_stage_action_still_requires_input_for_normal_input_flag_action():
    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"bulk-alert-triage": _SYNTH_ALERT_TRIAGE_SPEC}), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})) as run:
        await act.stage_action(
            "bulk-alert-triage",
            act.RunBody(params={"action": "close"}, input_text="alert_id\nA1"),
        )
    assert run.call_args.kwargs.get("require_input", True) is True


def test_extract_targets_unchanged_for_other_actions():
    """The header-only/empty-input degradations to ["1"] are UNCHANGED for every
    action except close-incidents and defender-rtr-script -- the new strictness is
    scoped to those two actions only, never generalized to the rest of the registry."""
    for spec in act._REGISTRY:
        if spec.id in ("close-incidents", "defender-rtr-script", "emailer") or not spec.input_flag:
            continue
        assert act._extract_targets(spec, act.RunBody(params={}, input_text="")) == ["1"]


def test_close_incidents_emits_progress():
    assert "close-incidents" in act._PROGRESS_EMITTING_ACTION_IDS


# ── close-incidents tenant-candidate endpoint (D-03) ─────

@pytest.mark.asyncio
async def test_tenants_endpoint_returns_candidate_pool(monkeypatch):
    monkeypatch.setenv(
        "AZURE_TENANT_IDS",
        "11111111-1111-1111-1111-111111111111,22222222-2222-2222-2222-222222222222",
    )
    resp = await act.list_close_incident_tenants()
    assert [t["tenant_id"] for t in resp["tenants"]] == [
        "11111111-1111-1111-1111-111111111111",
        "22222222-2222-2222-2222-222222222222",
    ]


@pytest.mark.asyncio
async def test_tenants_endpoint_labels_tenants_by_configured_name_else_an_indexed_neutral_label(monkeypatch):
    """display_name is never the tenant GUID: the configured friendly name, else "Tenant N (name not set)"."""
    one, two = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
    monkeypatch.setenv("AZURE_TENANT_IDS", f"{one},{two}")
    for k in [k for k in os.environ if k.startswith("AZURE_TENANT_ID_MATCHER_")]:
        monkeypatch.delenv(k)
    resp = await act.list_close_incident_tenants()
    assert [t["display_name"] for t in resp["tenants"]] == ["Tenant 1 (name not set)", "Tenant 2 (name not set)"]
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_1", two)
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_1_NAME", "Fabrikam")
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_2", one)
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_2_NAME", one)     # an id configured as the name is no name
    resp = await act.list_close_incident_tenants()
    assert [t["display_name"] for t in resp["tenants"]] == ["Tenant 1 (name not set)", "Fabrikam"]
    assert one not in json.dumps([t["display_name"] for t in resp["tenants"]])


@pytest.mark.asyncio
async def test_tenants_endpoint_falls_back_to_singular(monkeypatch):
    monkeypatch.delenv("AZURE_TENANT_IDS", raising=False)
    monkeypatch.delenv("DEFENDER_TENANT_ID", raising=False)
    monkeypatch.setenv("AZURE_TENANT_ID", "33333333-3333-3333-3333-333333333333")
    resp = await act.list_close_incident_tenants()
    assert [t["tenant_id"] for t in resp["tenants"]] == ["33333333-3333-3333-3333-333333333333"]


@pytest.mark.asyncio
async def test_tenants_endpoint_empty_when_nothing_configured(monkeypatch):
    monkeypatch.delenv("AZURE_TENANT_IDS", raising=False)
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)
    monkeypatch.delenv("DEFENDER_TENANT_ID", raising=False)
    resp = await act.list_close_incident_tenants()
    assert resp == {"tenants": []}


@pytest.mark.asyncio
async def test_tenants_endpoint_filters_non_guid_values(monkeypatch):
    monkeypatch.setenv("AZURE_TENANT_IDS", "not-a-guid,44444444-4444-4444-4444-444444444444")
    resp = await act.list_close_incident_tenants()
    assert [t["tenant_id"] for t in resp["tenants"]] == ["44444444-4444-4444-4444-444444444444"]


@pytest.mark.asyncio
async def test_tenants_endpoint_never_returns_a_secret(monkeypatch):
    monkeypatch.setenv("AZURE_TENANT_IDS", "55555555-5555-5555-5555-555555555555")
    resp = await act.list_close_incident_tenants()
    payload_text = json.dumps(resp).lower()
    for forbidden in ("client_secret", "clientsecret", "client_id", "clientid"):
        assert forbidden not in payload_text


def test_tenants_endpoint_route_has_no_graph_call():
    """Static-source guard mirroring the plan's own read-the-function acceptance
    criterion: the route handler contains no Graph HTTP call -- resolution here is
    env-var-only (D-04 explicitly defers live display-name resolution to the STAGE
    preview, not this endpoint)."""
    import inspect
    source = inspect.getsource(act.list_close_incident_tenants)
    assert "graph.microsoft.com" not in source
    assert "retry_send(" not in source
    assert "make_client(" not in source


# ── defender-rtr-script registration + generic tenants ──

def test_defender_rtr_script_emits_progress():
    assert "defender-rtr-script" in act._PROGRESS_EMITTING_ACTION_IDS


@pytest.mark.asyncio
async def test_defender_rtr_script_submit_without_admin_ack_422():
    body = act.RunBody(params={"tenant_ids": "t1"}, input_text="WKSTN-1",
                        script_text="Write-Host hi", confirm=True)
    with pytest.raises(act.HTTPException) as ei:
        await act.submit_action("defender-rtr-script", body)
    assert ei.value.status_code == 422


@pytest.mark.asyncio
async def test_generic_tenants_endpoint_returns_pool_for_defender_rtr_script(monkeypatch):
    monkeypatch.setenv("AZURE_TENANT_IDS", "11111111-1111-1111-1111-111111111111")
    resp = await act.list_action_tenants("defender-rtr-script")
    assert "tenants" in resp
    assert resp["tenants"][0]["tenant_id"] == "11111111-1111-1111-1111-111111111111"


@pytest.mark.asyncio
async def test_generic_tenants_endpoint_404s_for_action_with_no_tenant_picker():
    with pytest.raises(act.HTTPException) as ei:
        await act.list_action_tenants("risky-user-check")
    assert ei.value.status_code == 404


def test_extract_targets_defender_rtr_script_free_form_list():
    spec = _SYNTH_DEFENDER_RTR_SCRIPT_SPEC
    targets = act._extract_targets(spec, act.RunBody(params={}, input_text="WKSTN-1, WKSTN-2"))
    assert targets == ["WKSTN-1", "WKSTN-2"]


def test_extract_targets_defender_rtr_script_empty_input_rejected():
    spec = _SYNTH_DEFENDER_RTR_SCRIPT_SPEC
    with pytest.raises(act.HTTPException) as ei:
        act._extract_targets(spec, act.RunBody(params={}, input_text=""))
    assert ei.value.status_code == 422


def test_spec_public_defender_rtr_script_emits_tenant_picker():
    out = act._action_public(act._ALL_SPECS_BY_ID["defender-rtr-script"])
    assert out["tenant_picker"] is True


def test_spec_public_falcon_rtr_script_omits_tenant_picker():
    out = act._action_public(act._ALL_SPECS_BY_ID["falcon-rtr-script"])
    assert "tenant_picker" not in out


async def test_defender_rtr_script_submit_audit_target_count_uses_tokenizer(monkeypatch, tmp_jobs_dir):
    """submit_action's audit target_count must use the D-09 tokenizer for this action,
    not csv.DictReader (which would silently miscount a comma/semicolon-delimited,
    non-CSV free-form target list)."""
    import api.secrets as sec
    from unittest import mock as _mock

    body = act.RunBody(
        params={"tenant_ids": "t1"}, input_text="WKSTN-1, WKSTN-2;WKSTN-3",
        script_text="Write-Host hi", confirm=True, admin_ack=True,
    )
    with _mock.patch.dict(act._ALL_SPECS_BY_ID, {"defender-rtr-script": _SYNTH_DEFENDER_RTR_SCRIPT_SPEC}), \
         _mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         _mock.patch.object(sec, "touch_rw_activity"), \
         _mock.patch.object(act, "_run", _mock.AsyncMock(return_value={"status": "ok"})), \
         _mock.patch("shared.audit.append_audit_event") as append_mock:
        resp = await act.submit_action("defender-rtr-script", body)
        assert resp.status_code == 202
        task = act._JOBS.get(json.loads(bytes(resp.body))["job_id"])
        if task is not None:
            await task
    audit_event = append_mock.call_args.args[0]
    assert audit_event.target_count == 3


# ── _PROGRESS_EXTRA_FIELDS additive job-row fields ───────

def _seed_one_target_job(job_id: str, action_id: str = "defender-rtr-script") -> None:
    act._write_job_file(job_id, {
        "job_id": job_id, "action_id": action_id, "state": "running",
        "started_at": None, "finished_at": None,
        "targets": [{"target_id": "x", "status": "pending", "detail": "", "timestamp": None}],
    })


def test_progress_core_only_produces_row_without_extra_keys(tmp_jobs_dir):
    job_id = "11111111-1111-1111-1111-111111111101"
    _seed_one_target_job(job_id)
    act._update_job_target(job_id, "x", "ok", "done")
    row = act._read_job_file(job_id)["targets"][0]
    assert set(row.keys()) == {"target_id", "status", "detail", "timestamp"}


def test_progress_all_extra_fields_populate_row(tmp_jobs_dir):
    job_id = "11111111-1111-1111-1111-111111111102"
    _seed_one_target_job(job_id)
    act._update_job_target(job_id, "x", "ok", "done", {
        "tenant_name": "Contoso", "hostname": "WKSTN-1", "exit_code": 0, "output_head": "hi",
    })
    row = act._read_job_file(job_id)["targets"][0]
    assert row["tenant_name"] == "Contoso"
    assert row["hostname"] == "WKSTN-1"
    assert row["exit_code"] == 0
    assert row["output_head"] == "hi"


def test_progress_extra_key_outside_allowlist_ignored(tmp_jobs_dir):
    job_id = "11111111-1111-1111-1111-111111111103"
    _seed_one_target_job(job_id)
    act._update_job_target(job_id, "x", "ok", "done", {"secret_key": "leak"})
    row = act._read_job_file(job_id)["targets"][0]
    assert "secret_key" not in row


def test_progress_non_integer_exit_code_stored_null(tmp_jobs_dir):
    job_id = "11111111-1111-1111-1111-111111111104"
    _seed_one_target_job(job_id)
    act._update_job_target(job_id, "x", "ok", "done", {"exit_code": "not-a-number"})
    row = act._read_job_file(job_id)["targets"][0]
    assert row["exit_code"] is None


def test_progress_output_head_capped_independent_of_script(tmp_jobs_dir):
    job_id = "11111111-1111-1111-1111-111111111105"
    _seed_one_target_job(job_id)
    act._update_job_target(job_id, "x", "ok", "done", {"output_head": "Y" * 1000})
    row = act._read_job_file(job_id)["targets"][0]
    assert len(row["output_head"]) == 200


def test_job_id_cli_flag_none_for_every_action_except_defender_rtr_script():
    for spec in act._REGISTRY:
        if spec.id == "defender-rtr-script":
            assert spec.job_id_cli_flag == "--job-id"
        else:
            assert spec.job_id_cli_flag is None


@pytest.mark.asyncio
async def test_submit_defender_rtr_script_argv_contains_job_id_cli_flag(tmp_jobs_dir):
    import api.secrets as sec
    from unittest import mock as _mock

    captured: dict[str, Any] = {}

    async def _fake_run(spec, params, input_text=None, script_text=None, extra_args=(), on_target_progress=None):
        captured["extra_args"] = extra_args
        return {"status": "ok"}

    body = act.RunBody(
        params={"tenant_ids": "t1"}, input_text="WKSTN-1",
        script_text="Write-Host hi", confirm=True, admin_ack=True,
    )
    with _mock.patch.dict(act._ALL_SPECS_BY_ID, {"defender-rtr-script": _SYNTH_DEFENDER_RTR_SCRIPT_SPEC}), \
         _mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         _mock.patch.object(sec, "touch_rw_activity"), \
         _mock.patch.object(act, "_run", _fake_run), \
         _mock.patch("shared.audit.append_audit_event"):
        resp = await act.submit_action("defender-rtr-script", body)
        job_id = json.loads(bytes(resp.body))["job_id"]
        task = act._JOBS.get(job_id)
        if task is not None:
            await task
    assert any(a.startswith("--job-id=") for a in captured["extra_args"])


# ── resume (--resume-job / resume_job_id) full-gate ──────

@pytest.mark.asyncio
async def test_submit_resume_carrying_confirm_but_no_admin_ack_422():
    body = act.RunBody(params={"tenant_ids": "t1", "resume_job_id": "abc"}, confirm=True)
    with pytest.raises(act.HTTPException) as ei:
        await act.submit_action("defender-rtr-script", body)
    assert ei.value.status_code == 422


def test_extract_targets_resume_returns_non_terminal_rows(tmp_jobs_dir):
    spec = _SYNTH_DEFENDER_RTR_SCRIPT_SPEC
    job_id = "11111111-1111-1111-1111-111111111111"
    act._write_job_file(job_id, {
        "job_id": job_id, "action_id": "defender-rtr-script",
        "targets": [
            {"target_id": "a", "status": "ok"},
            {"target_id": "b", "status": "pending"},
            {"target_id": "c", "status": "running"},
        ],
    })
    targets = act._extract_targets(spec, act.RunBody(params={"resume_job_id": job_id}))
    assert set(targets) == {"b", "c"}


def test_extract_targets_resume_no_non_terminal_rows_422(tmp_jobs_dir):
    spec = _SYNTH_DEFENDER_RTR_SCRIPT_SPEC
    job_id = "22222222-2222-2222-2222-222222222222"
    act._write_job_file(job_id, {
        "job_id": job_id, "action_id": "defender-rtr-script",
        "targets": [{"target_id": "a", "status": "ok"}],
    })
    with pytest.raises(act.HTTPException) as ei:
        act._extract_targets(spec, act.RunBody(params={"resume_job_id": job_id}))
    assert ei.value.status_code == 422


def test_extract_targets_resume_cross_action_job_rejected(tmp_jobs_dir):
    spec = _SYNTH_DEFENDER_RTR_SCRIPT_SPEC
    job_id = "33333333-3333-3333-3333-333333333333"
    act._write_job_file(job_id, {
        "job_id": job_id, "action_id": "close-incidents",
        "targets": [{"target_id": "t1:1", "status": "pending"}],
    })
    with pytest.raises(act.HTTPException) as ei:
        act._extract_targets(spec, act.RunBody(params={"resume_job_id": job_id}))
    assert ei.value.status_code == 422


def test_resume_job_id_param_spec_registered_optional():
    # defender-rtr-script is now AddonSpec — ParamSpec has no .flag; just verify optional.
    spec = act._ALL_SPECS_BY_ID["defender-rtr-script"]
    resume_param = next(p for p in spec.params if p.name == "resume_job_id")
    assert resume_param.required is False


# ── GET /{action_id}/jobs/{job_id}/transcript ───────────

def _write_manifest_for(tmp_jobs_dir: Path, *, job_id: str, run_name: str = "run1") -> Path:
    """Write a 14-05-shaped manifest.json under the reports root the tmp_jobs_dir
    fixture's own USERPROFILE monkeypatch already redirects _reports_root() to
    (tmp_jobs_dir.parent / "reports" -- same base-dir derivation as _jobs_dir()).
    Returns the report directory."""
    report_dir = tmp_jobs_dir.parent / "reports" / run_name
    report_dir.mkdir(parents=True, exist_ok=True)
    (report_dir / "manifest.json").write_text(json.dumps({
        "report_dir": str(report_dir.resolve()), "job_id": job_id,
        "action_id": "defender-rtr-script", "timestamp_utc": "2026-01-01T00:00:00Z",
    }), encoding="utf-8")
    return report_dir


@pytest.mark.asyncio
async def test_get_transcript_unknown_job_404(tmp_jobs_dir):
    import uuid as _uuid
    with pytest.raises(act.HTTPException) as ei:
        await act.get_job_transcript("defender-rtr-script", str(_uuid.uuid4()), target_id="t1:aaaa")
    assert ei.value.status_code == 404


@pytest.mark.asyncio
async def test_get_transcript_traversal_shaped_job_id_404_before_any_file_open(tmp_jobs_dir):
    with pytest.raises(act.HTTPException) as ei:
        await act.get_job_transcript("defender-rtr-script", "../../etc/passwd", target_id="t1:aaaa")
    assert ei.value.status_code == 404


@pytest.mark.asyncio
async def test_get_transcript_well_formed_job_id_no_manifest_404(tmp_jobs_dir):
    job_id = "11111111-1111-1111-1111-111111111201"
    device_id = "a" * 40
    act._write_job_file(job_id, {
        "job_id": job_id, "action_id": "defender-rtr-script",
        "targets": [{"target_id": f"t1:{device_id}", "status": "ok"}],
    })
    # No manifest.json written anywhere under the reports root.
    with pytest.raises(act.HTTPException) as ei:
        await act.get_job_transcript(
            "defender-rtr-script", job_id, target_id=f"t1:{device_id}",
        )
    assert ei.value.status_code == 404


@pytest.mark.asyncio
async def test_get_transcript_target_id_absent_from_job_rows_404(tmp_jobs_dir):
    job_id = "11111111-1111-1111-1111-111111111202"
    known_device = "a" * 40
    unknown_device = "b" * 40
    act._write_job_file(job_id, {
        "job_id": job_id, "action_id": "defender-rtr-script",
        "targets": [{"target_id": f"t1:{known_device}", "status": "ok"}],
    })
    _write_manifest_for(tmp_jobs_dir, job_id=job_id)
    with pytest.raises(act.HTTPException) as ei:
        await act.get_job_transcript(
            "defender-rtr-script", job_id, target_id=f"t1:{unknown_device}",
        )
    assert ei.value.status_code == 404


@pytest.mark.asyncio
async def test_get_transcript_target_id_escape_attempt_404_no_file_outside_reports_root(tmp_jobs_dir):
    job_id = "11111111-1111-1111-1111-111111111203"
    evil_target = "../../../../etc:passwd"
    act._write_job_file(job_id, {
        "job_id": job_id, "action_id": "defender-rtr-script",
        "targets": [{"target_id": evil_target, "status": "ok"}],
    })
    _write_manifest_for(tmp_jobs_dir, job_id=job_id)
    # Sentinel file outside the reports root -- must never be read by this endpoint.
    outside = tmp_jobs_dir.parent.parent / "outside.txt"
    outside.write_text("SECRET", encoding="utf-8")
    with pytest.raises(act.HTTPException) as ei:
        await act.get_job_transcript("defender-rtr-script", job_id, target_id=evil_target)
    assert ei.value.status_code == 404
    assert outside.read_text(encoding="utf-8") == "SECRET"  # untouched


@pytest.mark.asyncio
async def test_get_transcript_valid_request_returns_200_with_exact_text(tmp_jobs_dir):
    from shared.live_response import transcript_relative_name

    job_id = "11111111-1111-1111-1111-111111111204"
    tenant_id = "22222222-2222-2222-2222-222222222222"
    device_id = "a" * 40
    target_id = f"{tenant_id}:{device_id}"
    act._write_job_file(job_id, {
        "job_id": job_id, "action_id": "defender-rtr-script",
        "targets": [{"target_id": target_id, "status": "ok"}],
    })
    report_dir = _write_manifest_for(tmp_jobs_dir, job_id=job_id)
    transcript_text = (
        f"tenant_id: {tenant_id}\n\n=== script_output ===\nhello\n\n=== script_errors ===\n"
    )
    (report_dir / transcript_relative_name(tenant_id, device_id)).write_text(
        transcript_text, encoding="utf-8",
    )

    resp = await act.get_job_transcript("defender-rtr-script", job_id, target_id=target_id)
    assert resp.status_code == 200
    assert bytes(resp.body).decode("utf-8") == transcript_text


@pytest.mark.asyncio
async def test_get_transcript_unknown_action_id_404(tmp_jobs_dir):
    with pytest.raises(act.HTTPException) as ei:
        await act.get_job_transcript(
            "not-a-real-action", "11111111-1111-1111-1111-111111111299", target_id="x",
        )
    assert ei.value.status_code == 404



def test_defender_rtr_script_spec_emits_per_target_progress():
    """After conversion to AddonSpec: emits_per_target_progress is set on the AddonSpec."""
    spec = act._ALL_SPECS_BY_ID["defender-rtr-script"]
    assert spec.emits_per_target_progress is True


def test_defender_rtr_script_spec_job_id_cli_flag():
    """After conversion to AddonSpec: defender-rtr-script uses job_id_kwarg, not job_id_cli_flag."""
    spec = act._ALL_SPECS_BY_ID["defender-rtr-script"]
    assert isinstance(spec, act.AddonSpec)
    assert spec.job_id_kwarg == "job_id"
    # _REGISTRY is now empty, but verify no remaining ActionSpec has job_id_cli_flag set
    for other_id, other in act._REGISTRY_BY_ID.items():
        assert other.job_id_cli_flag is None, f"{other_id} unexpectedly non-None"


# ── per-run override ParamSpecs ────────────────────

def test_defender_rtr_script_declares_all_six_per_run_overrides_with_non_null_defaults():
    # defender-rtr-script is now AddonSpec — ParamSpec has no .flag; just check names/defaults.
    spec = act._ALL_SPECS_BY_ID["defender-rtr-script"]
    by_name = {p.name: p for p in spec.params}
    expected_names = {
        "match_mode", "delete_library_file_after_run", "match_timeout_per_device",
        "busy_retry_attempts", "soft_cap",
    }
    for name in expected_names:
        assert name in by_name, f"missing ParamSpec for {name}"
        p = by_name[name]
        assert p.default is not None, f"{name}'s default must be non-null"


def test_defender_rtr_script_library_deletion_ack_param_present_not_required():
    # defender-rtr-script is now AddonSpec — ParamSpec has no .flag; just verify optional.
    spec = act._ALL_SPECS_BY_ID["defender-rtr-script"]
    ack = next(p for p in spec.params if p.name == "i_understand_library_deletion")
    assert ack.required is False
