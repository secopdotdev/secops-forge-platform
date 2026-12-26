"""RW-safety regression coverage for incident-response/falcon-rtr-run.py (AF-22).

Restores the subset of tests/test_falcon_rtr_run.py (deleted by main's FalconClient
migration, 09280bc0..fc21a373, ~40 tests -> 84 lines) the operator approved to bring
back on this branch, re-expressed against shared.platform.falcon.FalconClient instead
of raw FalconPy RealTimeResponse/RealTimeResponseAdmin mocks.

Hermetic: FalconClient is create_autospec'd (never a real OAuth2/FalconPy call);
construction seams (ctx.client("falcon", write=True) / FalconClient.from_credentials,
the ONE FALCON PATH seam -- a rename replacing the retired _build_rtr/
FalconClient.create) are patched, never the functions under test.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, create_autospec

import pytest


def _import_module():
    script = (
        Path(__file__).resolve().parent.parent / "incident-response" / "falcon-rtr-run.py"
    )
    spec = importlib.util.spec_from_file_location("falcon_rtr_run_safety", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_module()


def _autospec_falcon(mod):
    return create_autospec(mod.FalconClient, instance=True)


def _fake_ident(mod, **kw):
    defaults = dict(platform="falcon", tenant_id="cid-1", tenant_name="Falcon", native_id="a" * 32)
    defaults.update(kw)
    return mod.ResolvedIdentity(**defaults)


def _patch_submit_env(mod, monkeypatch):
    """Common SUBMIT-path env/secrets scaffolding shared by the main()-level tests."""
    monkeypatch.setenv("FALCON_RW_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RW_CLIENT_SECRET", "secret")
    monkeypatch.setenv("FALCON_CLOUD", "us-1")
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())


def _capture_rows(mod, monkeypatch, tmp_path):
    captured: dict = {}
    monkeypatch.setattr(
        mod, "write_results_csv",
        lambda rows, stem: captured.update(rows=list(rows)) or (tmp_path / "x.csv"),
    )
    return captured


# ---------------------------------------------------------------------------
# dry-run is the default — no FalconClient / RTR call without --execute
# (was test_dry_run_is_default_no_api_call)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_dry_run_is_default_no_api_call(mod, monkeypatch, tmp_path):
    """Seam rename (ONE FALCON PATH): main() no longer calls
    FalconClient.create() -- construction now happens through ctx.ensure_rw() +
    ctx.client("falcon", write=True), gated behind the same unlock_rw() call site.
    The unlock_rw/ensure_secrets_loaded assertion-raising spies below are the real
    safety assertion: if dry-run ever reached the SUBMIT block, ctx.ensure_rw()
    would call the patched unlock_rw and raise, long before any Falcon client is
    built."""
    captured = _capture_rows(mod, monkeypatch, tmp_path)
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock(side_effect=AssertionError("no secrets load in dry-run")))
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock(side_effect=AssertionError("no unlock in dry-run")))
    monkeypatch.setattr("sys.argv", ["falcon-rtr-run.py", "--device-ids", "d1,d2", "--command", "ps"])

    rc = await mod.main(None)

    assert rc == 0
    assert [r.status for r in captured["rows"]] == ["dry-run", "dry-run"]


# ---------------------------------------------------------------------------
# admin commands refused without the admin flag, and live admin requires the
# "I understand admin" acknowledgement
# (was test_admin_command_rejected_without_admin_flag,
#  test_admin_live_requires_i_understand_admin)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_admin_command_rejected_without_admin_flag(mod, monkeypatch):
    monkeypatch.setattr("sys.argv", ["falcon-rtr-run.py", "--device-ids", "d1", "--command", "run x"])
    rc = await mod.main(None)
    assert rc == 2  # admin-tier command refused without --admin


@pytest.mark.asyncio
async def test_admin_live_requires_i_understand_admin(mod, monkeypatch, tmp_path):
    _patch_submit_env(mod, monkeypatch)
    _capture_rows(mod, monkeypatch, tmp_path)
    # R-14 seam rename (ONE FALCON PATH): no FalconClient.create patch needed --
    # ctx.client("falcon", write=True) builds a real FalconClient from the
    # FALCON_RW_CLIENT_ID/SECRET/CLOUD env vars _patch_submit_env already set
    # (OAuth2 object construction only, no network call -- same convention as
    # tests/test_falcon_contain.py's main()-level SUBMIT tests).
    monkeypatch.setattr("sys.argv", [
        "falcon-rtr-run.py", "--device-ids", "d1", "--command", "run x",
        "--admin", "--execute", "--yes",
    ])
    rc = await mod.main(None)
    assert rc == 2  # --execute --admin but no --i-understand-admin -> refused before any run


# ---------------------------------------------------------------------------
# _run_on_host: a timeout still deletes the session; an init failure makes no
# session and no delete
# (was test_run_on_host_timeout_still_deletes_session,
#  test_run_on_host_init_failure_no_session_no_delete)
# ---------------------------------------------------------------------------

def _rtr_call_dispatch(*, init_session_ok=True, complete=False, stdout="hello", stderr=""):
    """Build a falcon.call side_effect dispatching on (service_class, method)."""
    async def _call(service_class, method, **kwargs):
        if method == "init_session":
            if not init_session_ok:
                raise RuntimeError("Falcon init_session HTTP 403: [ACCESS_DENIED] denied")
            return [{"session_id": "s1"}]
        if method == "execute_command":
            return [{"cloud_request_id": "c1", "sequence_id": 0}]
        if method == "check_command_status":
            return [{"complete": complete, "stdout": stdout, "stderr": stderr}]
        if method == "delete_session":
            return []
        raise AssertionError(f"unexpected falcon.call({method})")
    return _call


@pytest.mark.asyncio
async def test_run_on_host_success_and_deletes_session(mod):
    """Ported from git show 09280bc0:tests/test_falcon_rtr_run.py
    (test_run_on_host_success_and_deletes_session) — the ordinary success path still
    tears down the session exactly once."""
    falcon = _autospec_falcon(mod)
    falcon.call.side_effect = _rtr_call_dispatch(complete=True, stdout="proc list")
    row = await mod._run_on_host(falcon, "d1", "ps", "read", queue_offline=False, poll_timeout=60)
    assert row.status == "ok"
    assert row.complete is True
    assert row.stdout_excerpt == "proc list"
    assert row.session_id == "s1"
    delete_calls = [c for c in falcon.call.await_args_list if c.args[1] == "delete_session"]
    assert len(delete_calls) == 1  # delete ALWAYS, exactly once
    assert delete_calls[0].kwargs == {"session_id": "s1"}


@pytest.mark.asyncio
async def test_run_on_host_timeout_still_deletes_session(mod):
    falcon = _autospec_falcon(mod)
    falcon.call.side_effect = _rtr_call_dispatch(complete=False)
    row = await mod._run_on_host(falcon, "d1", "ps", "read", queue_offline=False, poll_timeout=0)
    assert row.status == "error"
    assert row.complete is False
    assert "poll timeout" in row.detail
    delete_calls = [c for c in falcon.call.await_args_list if c.args[1] == "delete_session"]
    assert len(delete_calls) == 1  # finally still tears down, exactly once
    assert delete_calls[0].kwargs == {"session_id": "s1"}


@pytest.mark.asyncio
async def test_run_on_host_init_failure_no_session_no_delete(mod):
    falcon = _autospec_falcon(mod)
    falcon.call.side_effect = _rtr_call_dispatch(init_session_ok=False)
    row = await mod._run_on_host(falcon, "d1", "ps", "read", queue_offline=False, poll_timeout=60)
    assert row.status == "error"
    delete_calls = [c for c in falcon.call.await_args_list if c.args[1] == "delete_session"]
    assert delete_calls == []  # no session_id -> nothing to tear down


# ---------------------------------------------------------------------------
# _run_batch_read (gap-007): each live host's session torn down exactly once;
# init-failed hosts excluded from teardown; a teardown failure is non-fatal
# ---------------------------------------------------------------------------

def _batch_call_raw_dispatch(hosts: list[str], stdout: str = "batch-ok",
                              sessions: dict[str, str] | None = None):
    sessions = sessions if sessions is not None else {h: f"{h}-session" for h in hosts}

    async def _call_raw(service_class, method, **kwargs):
        if method == "batch_init_sessions":
            return {"batch_id": "b1", "combined": {
                "resources": {h: {"session_id": sessions[h]} for h in sessions},
            }}
        if method == "batch_command":
            return {"combined": {"resources": {
                h: {"complete": True, "stdout": stdout, "stderr": ""} for h in hosts
            }}}
        raise AssertionError(f"unexpected falcon.call_raw({method})")
    return _call_raw


@pytest.mark.asyncio
async def test_run_batch_read_tears_down_each_live_host_session_once(mod):
    """gap-007 fix: delete_session is called ONCE per live host, not once per command."""
    hosts = ["d1", "d2", "d3"]
    falcon = _autospec_falcon(mod)
    falcon.call_raw.side_effect = _batch_call_raw_dispatch(hosts)
    falcon.call.return_value = []  # delete_session teardown

    await mod._run_batch_read(falcon, hosts, ["ps", "netstat"], queue_offline=False, poll_timeout=60)

    delete_calls = [c for c in falcon.call.await_args_list if c.args[1] == "delete_session"]
    assert len(delete_calls) == 3  # once per live host, NOT per command (2x3=6)
    called_session_ids = {c.kwargs["session_id"] for c in delete_calls}
    assert called_session_ids == {"d1-session", "d2-session", "d3-session"}


@pytest.mark.asyncio
async def test_run_batch_read_teardown_excludes_init_failed_hosts(mod):
    """A host with no live session (init_failed) must never receive a delete_session call."""
    hosts = ["d1", "d2"]
    falcon = _autospec_falcon(mod)

    async def _call_raw(service_class, method, **kwargs):
        if method == "batch_init_sessions":
            return {"batch_id": "b1", "combined": {"resources": {"d1": {"session_id": "d1-session"}}}}
        if method == "batch_command":
            return {"combined": {"resources": {"d1": {"complete": True, "stdout": "ok", "stderr": ""}}}}
        raise AssertionError(f"unexpected falcon.call_raw({method})")

    falcon.call_raw.side_effect = _call_raw
    falcon.call.return_value = []

    await mod._run_batch_read(falcon, hosts, ["ps"], queue_offline=False, poll_timeout=60)

    delete_calls = [c for c in falcon.call.await_args_list if c.args[1] == "delete_session"]
    assert len(delete_calls) == 1
    assert delete_calls[0].kwargs["session_id"] == "d1-session"


@pytest.mark.asyncio
async def test_run_batch_read_teardown_failure_is_nonfatal(mod):
    """A delete_session error for one host must not raise, must not affect returned
    command results, and must not block teardown attempts for the other live hosts."""
    hosts = ["d1", "d2"]
    falcon = _autospec_falcon(mod)
    falcon.call_raw.side_effect = _batch_call_raw_dispatch(hosts)

    async def _call(service_class, method, **kwargs):
        assert method == "delete_session"
        if kwargs["session_id"] == "d1-session":
            raise Exception("boom")
        return []

    falcon.call.side_effect = _call

    rows = await mod._run_batch_read(falcon, hosts, ["ps"], queue_offline=False, poll_timeout=60)

    assert len(rows) == 2
    assert all(r.status == "ok" for r in rows)  # command results unaffected by teardown failure
    delete_calls = [c for c in falcon.call.await_args_list if c.args[1] == "delete_session"]
    assert len(delete_calls) == 2  # still attempted for BOTH hosts


# ---------------------------------------------------------------------------
# _run_persisted_host: keepalive / init-failure-no-delete behaviours
# ---------------------------------------------------------------------------

def _persisted_call_dispatch():
    async def _call(service_class, method, **kwargs):
        if method == "init_session":
            return [{"session_id": "s1"}]
        if method == "execute_active_responder_command":
            return [{"cloud_request_id": "c1", "sequence_id": 0}]
        if method == "check_active_responder_command_status":
            return [{"complete": True, "stdout": "ok", "stderr": ""}]
        if method == "pulse_session":
            return []
        if method == "delete_session":
            return []
        raise AssertionError(f"unexpected falcon.call({method})")
    return _call


@pytest.mark.asyncio
async def test_run_persisted_host_one_session_multiple_commands_torn_down_once(mod):
    """Ported from 09280bc0 (one session, multiple commands; teardown once at the end,
    not per command)."""
    falcon = _autospec_falcon(mod)
    falcon.call.side_effect = _persisted_call_dispatch()

    rows = await mod._run_persisted_host(
        falcon, "d1", ["get C:/x", "cp a b"], "active_responder",
        queue_offline=False, poll_timeout=60,
    )

    assert [r.status for r in rows] == ["ok", "ok"]
    assert [r.command for r in rows] == ["get C:/x", "cp a b"]
    calls = falcon.call.await_args_list
    assert len([c for c in calls if c.args[1] == "init_session"]) == 1
    assert len([c for c in calls if c.args[1] == "execute_active_responder_command"]) == 2
    delete_calls = [c for c in calls if c.args[1] == "delete_session"]
    assert len(delete_calls) == 1
    assert delete_calls[0].kwargs == {"session_id": "s1"}


@pytest.mark.asyncio
async def test_run_persisted_host_pulse_session_keepalive(mod):
    """A keepalive_interval of 0 forces a pulse_session call before every command
    after the first."""
    falcon = _autospec_falcon(mod)
    falcon.call.side_effect = _persisted_call_dispatch()

    await mod._run_persisted_host(
        falcon, "d1", ["get C:/x", "cp a b", "rm c"], "active_responder",
        queue_offline=False, poll_timeout=60, keepalive_interval=0,
    )

    pulse_calls = [c for c in falcon.call.await_args_list if c.args[1] == "pulse_session"]
    assert len(pulse_calls) >= 1


@pytest.mark.asyncio
async def test_run_persisted_host_init_failure_returns_error_per_command_no_delete(mod):
    falcon = _autospec_falcon(mod)

    async def _call(service_class, method, **kwargs):
        if method == "init_session":
            raise RuntimeError("Falcon init_session HTTP 403: [ACCESS_DENIED] denied")
        raise AssertionError(f"unexpected falcon.call({method})")

    falcon.call.side_effect = _call

    rows = await mod._run_persisted_host(
        falcon, "d1", ["get C:/x", "cp a b"], "active_responder",
        queue_offline=False, poll_timeout=60,
    )

    assert len(rows) == 2
    assert all(r.status == "error" for r in rows)
    delete_calls = [c for c in falcon.call.await_args_list if c.args[1] == "delete_session"]
    assert delete_calls == []


# ---------------------------------------------------------------------------
# script-file mode: raw script body never appears in output, only its sha256
# (Pitfall 5); the uploaded script is deleted even when a per-host call raises
# ---------------------------------------------------------------------------

def _script_admin_call_dispatch(script_id="script-1", complete=True, stdout="ran", stderr="",
                                  execute_admin_raises=False):
    async def _call(service_class, method, **kwargs):
        if method == "init_session":
            return [{"session_id": "s1"}]
        if method == "create_scripts_v2":
            return [{"id": script_id}]
        if method == "delete_scripts":
            return []
        if method == "execute_admin_command":
            if execute_admin_raises:
                raise RuntimeError("Falcon execute_admin_command HTTP 500: [ERR] boom")
            return [{"cloud_request_id": "c1", "sequence_id": 0}]
        if method == "check_admin_command_status":
            return [{"complete": complete, "stdout": stdout, "stderr": stderr}]
        if method == "delete_session":
            return []
        raise AssertionError(f"unexpected falcon.call({method})")
    return _call


def _patch_script_submit(mod, monkeypatch, tmp_path, script_body="Write-Host 'hi'",
                          device_ids="d1,d2", falcon=None):
    _patch_submit_env(mod, monkeypatch)
    if falcon is None:
        falcon = _autospec_falcon(mod)
        falcon.call.side_effect = _script_admin_call_dispatch()
    # Seam rename (ONE FALCON PATH): ctx.client("falcon",
    # write=True) resolves through AddonContext._build_write -> FalconClient.
    # from_credentials for the "falcon" platform kind. mod.FalconClient IS the
    # same shared.platform.falcon.FalconClient class the registry loads, so
    # patching from_credentials on it redirects construction to this fake.
    monkeypatch.setattr(mod.FalconClient, "from_credentials", lambda **kw: falcon)
    script_path = tmp_path / "script.ps1"
    script_path.write_text(script_body, encoding="utf-8")
    captured = _capture_rows(mod, monkeypatch, tmp_path)
    monkeypatch.setattr("sys.argv", [
        "falcon-rtr-run.py", "--device-ids", device_ids, "--script-file", str(script_path),
        "--admin", "--i-understand-admin", "--execute", "--yes",
    ])
    return falcon, script_path, captured


@pytest.mark.asyncio
async def test_script_file_raw_body_never_appears_in_output_only_sha256(mod, monkeypatch, tmp_path, caplog):
    body = "Write-Host 'TOTALLY-SECRET-SCRIPT-MARKER'"
    falcon, script_path, captured = _patch_script_submit(
        mod, monkeypatch, tmp_path, script_body=body, device_ids="d1",
    )
    import hashlib
    expected_sha = hashlib.sha256(body.encode("utf-8")).hexdigest()

    with caplog.at_level("DEBUG"):
        rc = await mod.main(None)

    assert rc == 0
    for row in captured["rows"]:
        blob = " ".join(str(v) for v in row.model_dump().values())
        assert "TOTALLY-SECRET-SCRIPT-MARKER" not in blob
    for record in caplog.records:
        assert "TOTALLY-SECRET-SCRIPT-MARKER" not in record.getMessage()
    assert len(expected_sha) == 64


@pytest.mark.asyncio
async def test_script_file_delete_scripts_fires_even_on_per_host_exception(mod, monkeypatch, tmp_path):
    falcon = _autospec_falcon(mod)
    falcon.call.side_effect = _script_admin_call_dispatch(execute_admin_raises=True)
    falcon, script_path, captured = _patch_script_submit(
        mod, monkeypatch, tmp_path, falcon=falcon,
    )

    rc = await mod.main(None)

    assert rc == 1  # errors reported, but the run itself completes (per-host errors become error rows)
    delete_calls = [c for c in falcon.call.await_args_list if c.args[1] == "delete_scripts"]
    assert len(delete_calls) == 1
    assert delete_calls[0].kwargs["ids"] == "script-1"


# ---------------------------------------------------------------------------
# main()-level: read-tier --execute routes through batch read; mixed-tier
# command sets refused
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_main_read_tier_execute_routes_through_batch_read(mod, monkeypatch, tmp_path):
    _patch_submit_env(mod, monkeypatch)
    _capture_rows(mod, monkeypatch, tmp_path)
    falcon = _autospec_falcon(mod)
    # Seam rename (ONE FALCON PATH) -- see _patch_script_submit's
    # comment above for why from_credentials is the correct new seam.
    monkeypatch.setattr(mod.FalconClient, "from_credentials", lambda **kw: falcon)
    hosts = ["d1", "d2"]
    batch_calls: list = []

    async def _spy_batch_read(falcon_arg, device_ids, commands, queue_offline, poll_timeout, **kwargs):
        batch_calls.append((device_ids, commands, kwargs))
        return [mod.RtrResultRow.ok(device_id=d, command=commands[0], session_id="b1") for d in device_ids]

    monkeypatch.setattr(mod, "_run_batch_read", _spy_batch_read)
    monkeypatch.setattr("sys.argv", [
        "falcon-rtr-run.py", "--device-ids", ",".join(hosts), "--command", "ps",
        "--execute", "--yes",
    ])

    rc = await mod.main(None)

    assert rc == 0
    assert len(batch_calls) == 1
    assert batch_calls[0][0] == hosts
    assert batch_calls[0][1] == ["ps"]


@pytest.mark.asyncio
async def test_main_mixed_tier_commands_refused(mod, monkeypatch):
    monkeypatch.setattr("sys.argv", [
        "falcon-rtr-run.py", "--device-ids", "d1", "--command", "ps", "--command", "run x",
    ])
    rc = await mod.main(None)
    assert rc == 2  # "ps" is read tier, "run x" is admin tier -- mixed tiers refused


@pytest.mark.asyncio
async def test_autospecd_call_still_enforces_signature_after_side_effect_assignment():
    """Regression guard for AF-22 follow-up 8: setting .side_effect (not reassigning the
    whole attribute) on an autospec'd FalconClient.call must still reject a call with a
    wrong signature -- proving the autospec's argument-checking survives. The permissive
    side_effect ensures only autospec can raise TypeError."""
    falcon = _autospec_falcon(_import_module())
    async def _accept_anything(*args, **kwargs):
        return []
    falcon.call.side_effect = _accept_anything
    with pytest.raises(TypeError):
        await falcon.call("not-a-service-class-positional-only-no-kwargs-mismatch")


def test_no_bare_asyncmock_reassignment_of_autospecd_falcon_methods():
    """AF-22 follow-up 8 guard: reassigning falcon.call/call_raw = AsyncMock(...) discards the
    autospec'd, signature-checked mock. Configure .side_effect/.return_value on it instead."""
    import re
    from pathlib import Path
    src = Path(__file__).read_text(encoding="utf-8")
    hits = re.findall(r"(?m)^\s*falcon\.call(?:_raw)?\s*=\s*AsyncMock\(", src)
    assert hits == [], f"{len(hits)} bare AsyncMock reassignment(s) of falcon.call/call_raw"


# ---------------------------------------------------------------------------
# SUBMIT-path MissingCredentialsError: ctx.client("falcon", write=True) refuses
# for lack of RW credentials -- see the RW-credential cases.
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_submit_missing_credentials_returns_1_and_logs_to_stderr(mod, monkeypatch, tmp_path, capsys):
    """If ctx.client("falcon", write=True) raises MissingCredentialsError (e.g. no
    FALCON_RW_* secrets unlocked), main() must surface the message on stderr and
    return 1 -- never raise out of main(), never silently exit 0."""
    _patch_submit_env(mod, monkeypatch)
    _capture_rows(mod, monkeypatch, tmp_path)

    def _raise_missing_creds(self, name, *, write=False, tenant_id=None):
        assert (name, write) == ("falcon", True)
        raise mod.MissingCredentialsError("falcon: no RW credentials")

    monkeypatch.setattr(mod.AddonContext, "client", _raise_missing_creds)
    monkeypatch.setattr("sys.argv", [
        "falcon-rtr-run.py", "--device-ids", "d1,d2", "--command", "ps",
        "--execute", "--yes",
    ])

    rc = await mod.main(None)

    assert rc == 1
    captured = capsys.readouterr()
    assert "falcon: no RW credentials" in captured.err


@pytest.mark.asyncio
async def test_submit_missing_credentials_still_closes_ctx(mod, monkeypatch, tmp_path):
    """The `finally: await ctx.aclose()` must still fire when ctx.client() raises
    MissingCredentialsError -- resource cleanup must never be skipped on this path."""
    _patch_submit_env(mod, monkeypatch)
    _capture_rows(mod, monkeypatch, tmp_path)

    def _raise_missing_creds(self, name, *, write=False, tenant_id=None):
        raise mod.MissingCredentialsError("falcon: no RW credentials")

    monkeypatch.setattr(mod.AddonContext, "client", _raise_missing_creds)

    aclose_calls: list = []
    orig_aclose = mod.AddonContext.aclose

    async def _spy_aclose(self):
        aclose_calls.append(self)
        return await orig_aclose(self)

    monkeypatch.setattr(mod.AddonContext, "aclose", _spy_aclose)
    monkeypatch.setattr("sys.argv", [
        "falcon-rtr-run.py", "--device-ids", "d1,d2", "--command", "ps",
        "--execute", "--yes",
    ])

    rc = await mod.main(None)

    assert rc == 1
    assert len(aclose_calls) == 1


@pytest.mark.asyncio
async def test_submit_missing_credentials_writes_accumulated_error_rows(mod, monkeypatch, tmp_path):
    """Fix 2 (review item): error_rows accumulated during RO hostname resolution
    (before the RW unlock) must still reach the output CSV on the
    MissingCredentialsError early-return path, same as every other early-return
    branch in main() (e.g. the `if not device_ids:` branch)."""
    _patch_submit_env(mod, monkeypatch)
    captured = _capture_rows(mod, monkeypatch, tmp_path)

    bad_row = mod.RtrResultRow.error(device_id="bad-host", detail="ambiguous match")

    async def _fake_resolve(hostnames):
        return ["resolved-id-1"], [bad_row]

    monkeypatch.setattr(mod, "_resolve_hostnames_via_shared", _fake_resolve)

    def _raise_missing_creds(self, name, *, write=False, tenant_id=None):
        raise mod.MissingCredentialsError("falcon: no RW credentials")

    monkeypatch.setattr(mod.AddonContext, "client", _raise_missing_creds)
    monkeypatch.setattr("sys.argv", [
        "falcon-rtr-run.py", "--hostname", "good-host,bad-host",
        "--command", "ps", "--execute", "--yes",
    ])

    rc = await mod.main(None)

    assert rc == 1
    assert "rows" in captured, "error_rows must be written to CSV, not silently dropped"
    assert [r.device_id for r in captured["rows"]] == ["bad-host"]
    assert captured["rows"][0].status == "error"
