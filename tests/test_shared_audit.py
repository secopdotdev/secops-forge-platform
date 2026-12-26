"""Tests for shared/audit.py -- append-only JSONL accountability log (LIVE-03).

Covers: multi-event append/read-back atomicity, the auto_rw write-without-unlock-
correlation edge case (Pitfall 4), the structural no-secret-field guarantee, and the
submit_action() write-event wiring in api/actions.py.
"""
from __future__ import annotations

import dataclasses
import json

import pytest

import api.actions as _act
from shared.audit import AuditEvent, append_audit_event

# Minimal synthetic ActionSpec stubs for tests that drive the submit_action() code path
# (which requires ActionSpec to create a job file and return 202+job_id).
_SYNTH_INPUT_SPEC = _act.ActionSpec(
    id="__synth-ioc-pusher__", title="IOC Pusher (synth)", category="utilities",
    script="utilities/ioc-pusher.py", output="csv", output_flag="--output-csv",
    creds="FALCON_RW, DEFENDER_RW", summary="synthetic fixture",
    tier="rw",
    input_flag="--input-csv", input_label="IOCs CSV",
    stage_args=("--dry-run",), submit_args=(),
    confirm_phrase="push the listed IOCs to CrowdStrike and Defender",
    params=(
        _act.ParamSpec("platforms", "--platforms", "str", "Platforms",
                       required=True, default="crowdstrike,defender"),
        _act.ParamSpec("action", "--action", "enum", "Action",
                       required=True, choices=("detect", "prevent", "allow")),
    ),
)

_SYNTH_AUTO_RW_SPEC = _act.ActionSpec(
    id="__synth-netbox-sentinel-push__", title="NetBox Sentinel Push (synth)",
    category="utilities", script="kpi-reporting/netbox-ipam-export.py",
    output="csv", output_flag="--output-csv", creds="NETBOX_RO, SENTINEL_RW",
    summary="synthetic fixture",
    tier="auto_rw",
    stage_args=("--dry-run",), submit_args=(),
    confirm_phrase="push NetBox IPAM data to Microsoft Sentinel",
)


def _read_lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def test_append_and_readback_multiple_events(tmp_path):
    """Append N distinct events; read back exactly N lines, in append order."""
    log_path = tmp_path / "audit.jsonl"
    events = [
        AuditEvent(event_type="unlock", timestamp_utc=f"2026-07-03T00:00:0{i}Z",
                   tier="rw", mechanism="password", action_id=None,
                   actor="operator", key_count=7)
        for i in range(5)
    ]
    for event in events:
        append_audit_event(event, path=log_path)

    lines = _read_lines(log_path)
    assert len(lines) == 5
    parsed = [json.loads(line) for line in lines]
    for i, record in enumerate(parsed):
        assert isinstance(record, dict)
        assert record["timestamp_utc"] == f"2026-07-03T00:00:0{i}Z"
    # last written = last line (append order preserved)
    assert parsed[-1]["timestamp_utc"] == "2026-07-03T00:00:04Z"


def test_write_event_without_unlock_correlation(tmp_path):
    """auto_rw write events (netbox-sentinel-push) carry mechanism=None and NO
    required unlock-foreign-key field -- independent event records, not a strict
    parent-child unlock->write relationship (Pitfall 4)."""
    log_path = tmp_path / "audit.jsonl"
    event = AuditEvent(
        event_type="write",
        timestamp_utc="2026-07-03T01:00:00Z",
        tier="auto_rw",
        mechanism=None,
        action_id="netbox-sentinel-push",
        actor="operator",
        key_count=None,
    )
    append_audit_event(event, path=log_path)

    lines = _read_lines(log_path)
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["event_type"] == "write"
    assert record["action_id"] == "netbox-sentinel-push"
    assert record.get("mechanism") is None
    # no unlock-correlation / foreign-key field exists on the schema at all
    field_names = {f.name for f in dataclasses.fields(AuditEvent)}
    assert not any("unlock_id" in name or "correlation" in name for name in field_names)


def test_event_schema_cannot_hold_a_secret():
    """Structural guarantee: AuditEvent has NO field named/typed to carry a
    passphrase, token, client_secret, or write-action parameter VALUE -- only
    metadata (event_type/timestamp_utc/tier/mechanism/action_id/actor/key_count/
    script_sha256/target_count)."""
    field_names = {f.name for f in dataclasses.fields(AuditEvent)}
    allowed = {
        "event_type", "timestamp_utc", "tier", "mechanism", "action_id", "actor",
        "key_count", "script_sha256", "target_count", "trigger",
    }
    assert field_names == allowed

    forbidden_substrings = ("secret", "passphrase", "password", "token", "credential", "value", "param")
    for name in field_names:
        lowered = name.lower()
        for bad in forbidden_substrings:
            assert bad not in lowered, f"AuditEvent field {name!r} could hold a secret-shaped value"


def test_script_sha256_and_target_count_round_trip(tmp_path):
    """D-05: a write event populated with script_sha256 + target_count round-trips
    both values exactly through append_audit_event() + JSONL readback."""
    log_path = tmp_path / "audit.jsonl"
    event = AuditEvent(
        event_type="write",
        timestamp_utc="2026-07-17T00:00:00Z",
        tier="rw",
        mechanism="password",
        action_id="falcon-rtr-script",
        actor="operator",
        key_count=None,
        script_sha256="a" * 64,
        target_count=42,
    )
    append_audit_event(event, path=log_path)

    lines = _read_lines(log_path)
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["script_sha256"] == "a" * 64
    assert record["target_count"] == 42


def test_script_sha256_and_target_count_default_none(tmp_path):
    """A write event constructed WITHOUT the two new kwargs round-trips with both
    fields None -- every pre-08-03 write event (and every future non-script action)
    is unaffected by this schema extension."""
    log_path = tmp_path / "audit.jsonl"
    event = AuditEvent(
        event_type="write",
        timestamp_utc="2026-07-17T00:00:01Z",
        tier="rw",
        mechanism="password",
        action_id="falcon-contain-device",
        actor="operator",
        key_count=None,
    )
    append_audit_event(event, path=log_path)

    lines = _read_lines(log_path)
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["script_sha256"] is None
    assert record["target_count"] is None


def test_audit_event_is_frozen():
    event = AuditEvent(event_type="unlock", timestamp_utc="t", tier="ro",
                        mechanism="password", action_id=None, actor=None, key_count=3)
    with pytest.raises(dataclasses.FrozenInstanceError):
        event.tier = "rw"  # type: ignore[misc]


def test_append_audit_event_creates_parent_dir(tmp_path):
    log_path = tmp_path / "nested" / "dir" / "audit.jsonl"
    event = AuditEvent(event_type="unlock", timestamp_utc="t", tier="ro",
                        mechanism="password", action_id=None, actor=None, key_count=1)
    append_audit_event(event, path=log_path)
    assert log_path.exists()


# ── api/secrets.py + api/actions.py wiring ─────────────────────────────


@pytest.mark.asyncio
async def test_submit_action_appends_write_event(tmp_jobs_dir, monkeypatch):
    """submit_action() appends exactly one write event on the success path, with the
    correct action_id and tier; no write event on the 422/409 early-return paths.

    Note: submit_action is now job-based (202+job_id, background Task) -- the
    audit event fires in the background task's completion path, so the test must
    drain the Task before asserting the event was appended."""
    import shared.audit as audit_mod
    import api.actions as act
    import api.secrets as sec

    appended = []

    def _fake_append(event, path=None):
        appended.append(event)

    monkeypatch.setattr(audit_mod, "append_audit_event", _fake_append)

    from unittest import mock

    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"ioc-pusher": _SYNTH_INPUT_SPEC}), \
         mock.patch.object(sec, "rw_is_unlocked", return_value=True), \
         mock.patch.object(sec, "touch_rw_activity"), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})):
        resp = await act.submit_action(
            "ioc-pusher",
            act.RunBody(params={},
                        input_text="ioc_type,ioc_value\nhash,abc", confirm=True))
        payload = json.loads(bytes(resp.body))
        task = act._JOBS.get(payload["job_id"])
        assert task is not None
        await task

    write_events = [e for e in appended if e.event_type == "write"]
    assert len(write_events) == 1
    assert write_events[0].action_id == _SYNTH_INPUT_SPEC.id
    assert write_events[0].tier == "rw"


@pytest.mark.asyncio
async def test_submit_action_no_write_event_on_missing_confirm(monkeypatch):
    import shared.audit as audit_mod
    import api.actions as act

    appended = []
    monkeypatch.setattr(audit_mod, "append_audit_event", lambda event, path=None: appended.append(event))

    with pytest.raises(act.HTTPException) as ei:
        await act.submit_action(
            "falcon-contain-device",
            act.RunBody(params={"action": "contain"}, input_text="device_id\nx", confirm=False))
    assert ei.value.status_code == 422
    assert appended == []


@pytest.mark.asyncio
async def test_submit_action_no_write_event_when_rw_locked(monkeypatch):
    import shared.audit as audit_mod
    import api.actions as act
    import api.secrets as sec

    from unittest import mock

    appended = []
    monkeypatch.setattr(audit_mod, "append_audit_event", lambda event, path=None: appended.append(event))

    with mock.patch.object(sec, "rw_is_unlocked", return_value=False):
        with pytest.raises(act.HTTPException) as ei:
            await act.submit_action(
                "falcon-contain-device",
                act.RunBody(params={"action": "contain"}, input_text="device_id\nx", confirm=True))
    assert ei.value.status_code == 409
    assert appended == []


@pytest.mark.asyncio
async def test_submit_action_auto_rw_write_event_has_no_mechanism(tmp_jobs_dir, monkeypatch):
    """netbox-sentinel-push (auto_rw) appends a write event with mechanism=None.

    Note: submit_action is job-based -- drain the background Task before
    asserting the (relocated) audit event was appended."""
    import shared.audit as audit_mod
    import api.actions as act
    import shared.secrets as ss

    from unittest import mock

    appended = []
    monkeypatch.setattr(audit_mod, "append_audit_event", lambda event, path=None: appended.append(event))

    with mock.patch.dict(act._ALL_SPECS_BY_ID, {"netbox-sentinel-push": _SYNTH_AUTO_RW_SPEC}), \
         mock.patch.object(ss, "load_auto_rw", mock.AsyncMock(return_value=None)), \
         mock.patch.object(act, "_run", mock.AsyncMock(return_value={"status": "ok"})):
        resp = await act.submit_action("netbox-sentinel-push", act.RunBody(params={}, confirm=True))
        payload = json.loads(bytes(resp.body))
        task = act._JOBS.get(payload["job_id"])
        assert task is not None
        await task

    write_events = [e for e in appended if e.event_type == "write"]
    assert len(write_events) == 1
    assert write_events[0].tier == "auto_rw"
    assert write_events[0].mechanism is None


@pytest.mark.asyncio
async def test_unlock_rw_appends_unlock_event(monkeypatch):
    """The unlock_rw handler's success path calls append_audit_event with
    event_type='unlock' and the right tier/mechanism."""
    import shared.audit as audit_mod
    import api.secrets as sec

    from unittest import mock

    appended = []
    monkeypatch.setattr(audit_mod, "append_audit_event", lambda event, path=None: appended.append(event))

    with mock.patch.object(sec._secrets, "unlock_rw_via_web", mock.AsyncMock(return_value=None)), \
         mock.patch.object(sec._secrets, "rw_injected_keys", return_value=["A", "B"]):
        await sec.unlock_rw(sec.UnlockBody(passphrase="x"))

    unlock_events = [e for e in appended if e.event_type == "unlock"]
    assert len(unlock_events) == 1
    assert unlock_events[0].tier == "rw"
    assert unlock_events[0].key_count == 2
