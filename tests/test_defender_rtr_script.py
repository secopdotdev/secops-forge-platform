"""Tests for incident-response/defender-rtr-script.py.

Hermetic — shared.http.make_client is patched to a fake async client; auth/unlock_rw mocked.
Coverage: dry-run default (zero HTTP calls), --admin gate, a full live single-device
end-to-end run through the PutFile/RunScript/GetFile chain (library upload, submit, poll,
result fetch, transcript file, index CSV, one progress JSON line); D-08/D-10's
--match-mode resolution disclosure; D-13/D-14's shared governor/regulator wiring;
D-01/D-02/D-03's version-managed hybrid check-then-upload delivery and D-06's opt-in
post-run deletion.

``RateGovernor``/``ConcurrencyRegulator`` are ALWAYS faked via ``_patch_auth`` (never
constructed for real) -- the real ``ConcurrencyRegulator`` persists a sidecar under
``%USERPROFILE%/.secops-forge/``. Since the script wires ``shared.script_library.LocalScriptIndex``
into ``main()`` (which resolves its own default path from ``USERPROFILE`` the same way), an
autouse fixture below monkeypatches ``USERPROFILE`` to each test's own ``tmp_path`` -- letting
either real class construct/resolve against the developer's actual home directory would
silently write there on every test run (the exact bug 14-02-SUMMARY.md documented for
ConcurrencyRegulator).
"""
from __future__ import annotations

import asyncio
import csv
import importlib.util
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from shared.api_throttle import DEFAULT_BUDGETS, EndpointClass, ThrottleOutcome
from shared.device_identity import IdentityCandidate, TargetResolution
from shared.script_library import LocalScriptIndex, ScriptVersion, sanitize_base_name, version_file_name


def _import_module():
    script = (
        Path(__file__).resolve().parent.parent / "incident-response" / "defender-rtr-script.py"
    )
    spec = importlib.util.spec_from_file_location("defender_rtr_script", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_module()


@pytest.fixture(autouse=True)
def _isolate_script_library_state(tmp_path, monkeypatch):
    """Every test resolves shared.script_library.LocalScriptIndex's default path,
    and D-04's mirror settings, against this test's own tmp_path/ambient-clear env
    -- never the developer's real home directory or a leaked group id."""
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("RO_SCRIPT_LIBRARY_GROUP_ID", raising=False)
    monkeypatch.delenv("RO_SCRIPT_LIBRARY_SITE", raising=False)
    monkeypatch.delenv("RW_GROUP_TEAM_ID", raising=False)


_DEV1 = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
_TENANT1 = "11111111-1111-1111-1111-111111111111"


class _FakeResp:
    def __init__(self, status_code: int, js: object = None, text: str = "") -> None:
        self.status_code = status_code
        self._js = js
        self.text = text if text else str(js if js is not None else "")
        self.headers: dict[str, str] = {}

    def json(self) -> object:
        return self._js


class _FakeAsyncClient:
    """Routes get/post calls by URL substring — models the Defender Live Response
    call sequence: list library -> upload -> submit -> poll -> fetch result -> download."""

    def __init__(self, script_output: str = "hello from the device", script_errors: str = "") -> None:
        self.calls: list[dict] = []
        self._script_output = script_output
        self._script_errors = script_errors

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def get(self, url, headers=None, **kwargs):
        self.calls.append({"method": "get", "url": url, "kwargs": kwargs})
        if url.endswith("/api/libraryfiles"):
            return _FakeResp(200, {"value": []})
        if "GetLiveResponseResultDownloadLink" in url:
            return _FakeResp(200, {"value": "https://blob.example/download"})
        if url == "https://blob.example/download":
            payload = json.dumps({
                "script_name": "remediate.ps1", "exit_code": 0,
                "script_output": self._script_output, "script_errors": self._script_errors,
            })
            return _FakeResp(200, None, payload)
        if "/machineactions/" in url:
            return _FakeResp(200, {"status": "Succeeded"})
        raise AssertionError(f"unexpected GET {url}")

    async def post(self, url, headers=None, **kwargs):
        self.calls.append({"method": "post", "url": url, "kwargs": kwargs})
        if url.endswith("/api/libraryfiles"):
            return _FakeResp(201, {"fileName": "remediate-v1.ps1"})
        if url.endswith("/runliveresponse"):
            return _FakeResp(201, {"id": "ma-1"})
        raise AssertionError(f"unexpected POST {url}")


class _FakeGovernor:
    """Records every acquire()/record() call -- never paces or sleeps."""

    def __init__(self, *args, **kwargs) -> None:
        self.acquired: list[EndpointClass] = []
        self.recorded: list[tuple[EndpointClass, ThrottleOutcome]] = []

    async def acquire(self, endpoint_class: EndpointClass, tenant_id: str = "") -> None:
        self.acquired.append(endpoint_class)

    def record(self, endpoint_class: EndpointClass, outcome: ThrottleOutcome, tenant_id: str = "") -> None:
        self.recorded.append((endpoint_class, outcome))


class _FakeRegulator:
    """Records success/rejection calls; ``semaphore()`` returns a real, generously
    sized ``asyncio.Semaphore`` (no sidecar I/O -- never touches the filesystem).
    ``budget``/``current()`` mirror enough of the real ConcurrencyRegulator's shape
    (fix-293) for a caller's ``ramping`` computation -- a fresh fake, like a fresh
    real regulator with no prior sidecar state, always reports the floor, i.e.
    still ramping."""

    def __init__(self, *args, **kwargs) -> None:
        self.successes: list[str] = []
        self.rejections: list[tuple[str, ThrottleOutcome]] = []
        self.budget = DEFAULT_BUDGETS[EndpointClass.RUN_LIVE_RESPONSE]

    def current(self, tenant_id: str) -> int:
        return self.budget.min_concurrency

    def semaphore(self, tenant_id: str) -> asyncio.Semaphore:
        return asyncio.Semaphore(5)

    def record_success(self, tenant_id: str) -> None:
        self.successes.append(tenant_id)

    def record_rejection(self, tenant_id: str, outcome: ThrottleOutcome) -> None:
        self.rejections.append((tenant_id, outcome))


def _patch_auth(mod, monkeypatch, client: _FakeAsyncClient | None = None):
    monkeypatch.setenv("DEFENDER_RW_CLIENT_ID", "c")
    monkeypatch.setenv("DEFENDER_RW_CLIENT_SECRET", "s")
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "get_confidential_app", MagicMock())
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(return_value="tok"))
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())
    fake = client if client is not None else _FakeAsyncClient()
    monkeypatch.setattr(mod, "make_client", lambda cfg: fake)
    # D-13/D-14: never construct the REAL RateGovernor/ConcurrencyRegulator here --
    # the real regulator persists a sidecar under %USERPROFILE%/.secops-forge/, and
    # this module never monkeypatches USERPROFILE.
    fake.governor = _FakeGovernor()
    fake.regulator = _FakeRegulator()
    monkeypatch.setattr(mod, "RateGovernor", lambda *a, **kw: fake.governor)
    monkeypatch.setattr(mod, "ConcurrencyRegulator", lambda *a, **kw: fake.regulator)
    return fake


def _write_script(tmp_path: Path, body: str = "Write-Host 'hi'") -> Path:
    p = tmp_path / "remediate.ps1"
    p.write_text(body, encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# --admin gate
# ---------------------------------------------------------------------------

async def test_admin_flag_required_before_any_plan_execution(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    script_path = _write_script(tmp_path)
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path),
    ])
    rc = await mod.main(None)
    assert rc == 2


# ---------------------------------------------------------------------------
# D-23: --args validation refuses before any credential/network call
# ---------------------------------------------------------------------------

async def test_forbidden_arg_character_refused_before_any_request(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    fake = _FakeAsyncClient()
    monkeypatch.setattr(mod, "make_client", lambda cfg: fake)
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("must not auth")))
    script_path = _write_script(tmp_path)
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--args", "-Path C:\\temp; rm -rf /",
    ])
    rc = await mod.main(None)
    assert rc == 3
    assert fake.calls == []


# ---------------------------------------------------------------------------
# Dry-run default
# ---------------------------------------------------------------------------

async def test_dry_run_is_default_zero_api_calls(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    fake = _FakeAsyncClient()
    monkeypatch.setattr(mod, "make_client", lambda cfg: fake)
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("no auth in dry-run")))
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    assert fake.calls == []
    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    assert len(csvs) == 1
    text = csvs[0].read_text(encoding="utf-8")
    assert "dry-run" in text


async def test_tenant_ids_accepts_semicolon_and_whitespace_separators(mod, monkeypatch, tmp_path, capsys):
    """--tenant-ids now resolves through shared.config.tenant_ids
    (scope-only: list_key=None, single_keys=()), which splits on commas,
    semicolons AND whitespace and dedupes -- a widening the plan's amendments
    ledger calls out as previously uncovered. A plain-comma value alone would
    pass under both the old _split_csv and the new resolver; semicolon/
    whitespace separators distinguish them."""
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    fake = _FakeAsyncClient()
    monkeypatch.setattr(mod, "make_client", lambda cfg: fake)
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("no auth in dry-run")))
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", f"{_TENANT1} ;  {_TENANT1}\t{_TENANT2}",
        "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    assert fake.calls == []
    out = capsys.readouterr().out
    # Deduped to 2 distinct tenant ids (the repeated _TENANT1 token collapses).
    assert "DEFENDER LIVE RESPONSE PLAN: tenants=2 devices=1 targets=2" in out
    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    assert len(csvs) == 1
    with csvs[0].open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert {r["tenant_id"] for r in rows} == {_TENANT1, _TENANT2}
    assert all(r["status"] == "dry-run" for r in rows)


# ---------------------------------------------------------------------------
# Live single-device end-to-end (the tracer's own must_have)
# ---------------------------------------------------------------------------

async def test_live_single_device_end_to_end(mod, monkeypatch, tmp_path, capsys):
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient(script_output="THE-MOCKED-OUTPUT"))
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0

    # Exactly one transcript file, containing the full mocked script_output.
    txts = list(report_dir.glob("*.txt"))
    assert len(txts) == 1
    assert "THE-MOCKED-OUTPUT" in txts[0].read_text(encoding="utf-8")

    # Exactly one index CSV.
    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    assert len(csvs) == 1

    # Exactly one progress JSON line, keyed on the tenant:device composite.
    out_lines = [ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("{")]
    assert len(out_lines) == 1
    payload = json.loads(out_lines[0])
    assert payload["target_id"] == f"{_TENANT1}:{_DEV1}"
    assert payload["status"] == "ok"

    # Library upload happened exactly once (not once per device -- only one device here,
    # but the call must have been POST /api/libraryfiles).
    upload_calls = [c for c in fake.calls if c["method"] == "post" and c["url"].endswith("/api/libraryfiles")]
    assert len(upload_calls) == 1


async def test_live_run_skips_upload_when_library_file_already_present(mod, monkeypatch, tmp_path):
    class _ExistingLibraryClient(_FakeAsyncClient):
        async def get(self, url, headers=None, **kwargs):
            if url.endswith("/api/libraryfiles"):
                self.calls.append({"method": "get", "url": url, "kwargs": kwargs})
                return _FakeResp(200, {"value": [{"fileName": "remediate-v1.ps1"}]})
            return await super().get(url, headers=headers, **kwargs)

    fake = _patch_auth(mod, monkeypatch, _ExistingLibraryClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    upload_calls = [c for c in fake.calls if c["method"] == "post" and c["url"].endswith("/api/libraryfiles")]
    assert upload_calls == []   # never uploaded -- already present by name (D-01)


# ---------------------------------------------------------------------------
# D-13/D-14: shared governor/regulator wiring
# ---------------------------------------------------------------------------

async def test_governor_acquires_run_live_response_and_results_as_distinct_classes(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0

    acquired = fake.governor.acquired
    assert EndpointClass.RUN_LIVE_RESPONSE in acquired
    assert EndpointClass.RESULTS in acquired
    assert EndpointClass.LIBRARY in acquired
    # Never conflated -- the run-live-response and results acquisitions are
    # distinct EndpointClass members from the library acquisition.
    assert EndpointClass.RUN_LIVE_RESPONSE != EndpointClass.LIBRARY
    assert EndpointClass.RESULTS != EndpointClass.LIBRARY


async def test_device_busy_submission_records_device_busy_not_generic_error(mod, monkeypatch, tmp_path):
    """D-17 (14-04): a busy device is queued and retried, never an inline
    generic error -- and NEITHER record_success NOR record_rejection fires for
    a DEVICE_BUSY outcome (a busy device says nothing about tenant-wide
    concurrency headroom). --busy-retry-attempts 0 makes this a one-shot
    check: the device is still busy after zero retries, so it becomes an
    error row naming the conflict, with zero regulator rejections recorded."""
    class _DeviceBusyClient(_FakeAsyncClient):
        async def post(self, url, headers=None, **kwargs):
            if url.endswith("/runliveresponse"):
                self.calls.append({"method": "post", "url": url, "kwargs": kwargs})
                return _FakeResp(
                    400, {"error": {"code": "ActiveRequestAlreadyExists"}},
                    text='{"error":{"code":"ActiveRequestAlreadyExists"}}',
                )
            return await super().post(url, headers=headers, **kwargs)

    fake = _patch_auth(mod, monkeypatch, _DeviceBusyClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
        "--busy-retry-attempts", "0",
    ])
    rc = await mod.main(None)
    assert rc == 1  # the run has one error row

    assert fake.regulator.rejections == []  # D-17: DEVICE_BUSY never calls record_rejection
    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    text = csvs[0].read_text(encoding="utf-8")
    assert "device busy" in text and "1 attempt" in text


# ---------------------------------------------------------------------------
# D-12/D-16/D-17: fleet fan-out, per-device timeout, busy-device retry lane
# ---------------------------------------------------------------------------

_T2DEV1 = "c1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
_T2DEV2 = "d1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
_T2DEV3 = "e1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"


async def test_tenant_level_failure_isolates_devices_to_that_tenant_only(mod, monkeypatch, tmp_path):
    """T-14-04-04: a tenant-level exception (here: token acquisition) turns
    every device in THAT tenant into an error row, and never touches the
    other tenant running concurrently in the same asyncio.gather."""
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient())

    def _get_app(tenant_id, client_id, client_secret, cfg):
        m = MagicMock()
        m.tenant_id = tenant_id
        return m

    async def _acquire_token(app, scopes):
        if getattr(app, "tenant_id", None) == _TENANT1:
            raise RuntimeError("token acquisition failed for tenant A")
        return "tok"

    monkeypatch.setattr(mod, "get_confidential_app", _get_app)
    monkeypatch.setattr(mod, "acquire_token_async", _acquire_token)

    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", f"{_TENANT1},{_TENANT2}",
        "--device-ids", f"{_DEV1},{_T2DEV1},{_T2DEV2}",
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 1

    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    with csvs[0].open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 6  # 2 tenants x 3 devices
    tenant_a_rows = [r for r in rows if r["tenant_id"] == _TENANT1]
    tenant_b_rows = [r for r in rows if r["tenant_id"] == _TENANT2]
    assert len(tenant_a_rows) == 3 and all(r["status"] == "error" for r in tenant_a_rows)
    assert len(tenant_b_rows) == 3 and all(r["status"] == "ok" for r in tenant_b_rows)


class _TimeoutOneDeviceClient(_FakeAsyncClient):
    """Distinguishes machine-action ids by device id (embedded in the
    ``runliveresponse`` submit URL) so ONE device's poll can be made to never
    reach a terminal status while its siblings succeed normally."""

    def __init__(self, timeout_device: str) -> None:
        super().__init__()
        self._timeout_device = timeout_device

    async def post(self, url, headers=None, **kwargs):
        self.calls.append({"method": "post", "url": url, "kwargs": kwargs})
        if url.endswith("/api/libraryfiles"):
            return _FakeResp(201, {"fileName": "remediate-v1.ps1"})
        if url.endswith("/runliveresponse"):
            device_id = url.rsplit("/machines/", 1)[1].split("/runliveresponse")[0]
            return _FakeResp(201, {"id": f"ma-{device_id}"})
        raise AssertionError(f"unexpected POST {url}")

    async def get(self, url, headers=None, **kwargs):
        self.calls.append({"method": "get", "url": url, "kwargs": kwargs})
        if url.endswith("/api/libraryfiles"):
            return _FakeResp(200, {"value": []})
        if "GetLiveResponseResultDownloadLink" in url:
            return _FakeResp(200, {"value": "https://blob.example/download"})
        if url == "https://blob.example/download":
            payload = json.dumps({
                "script_name": "remediate.ps1", "exit_code": 0,
                "script_output": "hello", "script_errors": "",
            })
            return _FakeResp(200, None, payload)
        if "/machineactions/" in url:
            ma_id = url.rsplit("/machineactions/", 1)[1]
            if ma_id == f"ma-{self._timeout_device}":
                return _FakeResp(200, {"status": "InProgress"})
            return _FakeResp(200, {"status": "Succeeded"})
        raise AssertionError(f"unexpected GET {url}")


async def test_per_device_timeout_is_isolated_error_row(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _TimeoutOneDeviceClient(timeout_device=_DEV1))
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1,
        "--device-ids", f"{_DEV1},{_T2DEV1}",
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
        "--match-timeout-per-device", "0",
    ])
    rc = await mod.main(None)
    assert rc == 1  # one error row (timeout)

    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    with csvs[0].open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 2
    by_device = {r["device_id"]: r for r in rows}
    assert by_device[_DEV1]["status"] == "error"
    assert by_device[_DEV1]["action_status"] == "TimeOut"
    assert by_device[_T2DEV1]["status"] == "ok"


async def test_match_timeout_per_device_refused_above_600_at_parse_time(mod, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    script_path = _write_script(tmp_path)
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--match-timeout-per-device", "900",
    ])
    with pytest.raises(SystemExit) as excinfo:
        await mod.main(None)
    assert excinfo.value.code != 0
    err = capsys.readouterr().err
    assert "10" in err


class _BusyThenOkClient(_FakeAsyncClient):
    """First ``runliveresponse`` submission for the device is rejected as
    busy (D-17); the second succeeds."""

    def __init__(self) -> None:
        super().__init__()
        self._submit_count = 0

    async def post(self, url, headers=None, **kwargs):
        if url.endswith("/runliveresponse"):
            self.calls.append({"method": "post", "url": url, "kwargs": kwargs})
            self._submit_count += 1
            if self._submit_count == 1:
                return _FakeResp(
                    400, {"error": {"code": "ActiveRequestAlreadyExists"}},
                    text='{"error":{"code":"ActiveRequestAlreadyExists"}}',
                )
            return _FakeResp(201, {"id": "ma-1"})
        return await super().post(url, headers=headers, **kwargs)


async def test_busy_device_retried_succeeds_on_second_attempt(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _BusyThenOkClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
        "--busy-retry-delay", "0",
    ])
    rc = await mod.main(None)
    assert rc == 0

    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    with csvs[0].open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 1
    assert rows[0]["status"] == "ok"
    assert rows[0]["attempt"] == "2"


class _AlwaysBusyClient(_FakeAsyncClient):
    async def post(self, url, headers=None, **kwargs):
        if url.endswith("/runliveresponse"):
            self.calls.append({"method": "post", "url": url, "kwargs": kwargs})
            return _FakeResp(
                400, {"error": {"code": "ActiveRequestAlreadyExists"}},
                text='{"error":{"code":"ActiveRequestAlreadyExists"}}',
            )
        return await super().post(url, headers=headers, **kwargs)


async def test_busy_device_exhausts_retries_produces_error_with_attempt_count(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _AlwaysBusyClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
        "--busy-retry-attempts", "2", "--busy-retry-delay", "0",
    ])
    rc = await mod.main(None)
    assert rc == 1

    submit_calls = [c for c in fake.calls if c["method"] == "post" and c["url"].endswith("/runliveresponse")]
    assert len(submit_calls) == 3  # one first pass + two retries

    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    with csvs[0].open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 1
    assert rows[0]["status"] == "error"
    assert "3" in rows[0]["detail"]  # the attempt count


async def test_regulator_records_zero_rejections_for_device_busy_only_run(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _AlwaysBusyClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
        "--busy-retry-attempts", "1", "--busy-retry-delay", "0",
    ])
    rc = await mod.main(None)
    assert rc == 1
    assert fake.regulator.rejections == []


class _RateLimitedClient(_FakeAsyncClient):
    async def post(self, url, headers=None, **kwargs):
        if url.endswith("/runliveresponse"):
            self.calls.append({"method": "post", "url": url, "kwargs": kwargs})
            return _FakeResp(429, {"error": "TooManyRequests"}, text="TooManyRequests")
        return await super().post(url, headers=headers, **kwargs)


async def test_regulator_records_rejection_for_rate_limited(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _RateLimitedClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 1
    assert len(fake.regulator.rejections) >= 1
    assert fake.regulator.rejections[0][1] == ThrottleOutcome.RATE_LIMITED


async def test_exactly_one_progress_line_per_device_including_retried(mod, monkeypatch, tmp_path, capsys):
    fake = _patch_auth(mod, monkeypatch, _BusyThenOkClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
        "--busy-retry-delay", "0",
    ])
    rc = await mod.main(None)
    assert rc == 0
    out_lines = [ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("{")]
    assert len(out_lines) == 1
    payload = json.loads(out_lines[0])
    assert payload["target_id"] == f"{_TENANT1}:{_DEV1}"
    assert payload["status"] == "ok"


# ---------------------------------------------------------------------------
# D-11/D-15: degraded-tenant and soft-cap signals in the STAGE output
# ---------------------------------------------------------------------------

async def test_degraded_tenant_dry_run_produces_nonempty_column_and_warning(mod, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("no auth in dry-run")))

    picked = IdentityCandidate(
        platform="defender", tenant_id=_TENANT1, tenant_name="TenantOne",
        native_id=_DEV1, label="wkstn-1", last_seen="2026-02-01T00:00:00Z",
    )
    resolution = TargetResolution(
        raw_token="wkstn-1", kind="fqdn", chosen=(picked,), rejected=(),
        errors=(), degraded_sources=("defender/TenantTwo",),
    )
    monkeypatch.setattr(mod, "resolve_targets", AsyncMock(return_value=(resolution,)))

    targets_file = _write_targets_file(tmp_path)
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", f"{_TENANT1},{_TENANT2}",
        "--targets-file", str(targets_file), "--script-file", str(script_path),
        "--admin", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0

    out = capsys.readouterr().out
    assert "defender/TenantTwo" in out
    assert "WARNING" in out

    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    with csvs[0].open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert rows and all(r["degraded_tenants"] == "defender/TenantTwo" for r in rows)


async def test_degraded_tenants_column_empty_when_all_providers_healthy(mod, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("no auth in dry-run")))

    picked = IdentityCandidate(
        platform="defender", tenant_id=_TENANT1, tenant_name="TenantOne",
        native_id=_DEV1, label="wkstn-1", last_seen="2026-02-01T00:00:00Z",
    )
    resolution = TargetResolution(
        raw_token="wkstn-1", kind="fqdn", chosen=(picked,), rejected=(),
        errors=(), degraded_sources=(),
    )
    monkeypatch.setattr(mod, "resolve_targets", AsyncMock(return_value=(resolution,)))

    targets_file = _write_targets_file(tmp_path)
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1,
        "--targets-file", str(targets_file), "--script-file", str(script_path),
        "--admin", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0

    out = capsys.readouterr().out
    assert "WARNING" not in out

    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    with csvs[0].open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert rows and all(r["degraded_tenants"] == "" for r in rows)


async def test_soft_cap_exceeded_dry_run_proceeds_with_warning(mod, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    fake = _FakeAsyncClient()
    monkeypatch.setattr(mod, "make_client", lambda cfg: fake)
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("no auth in dry-run")))
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1,
        "--device-ids", f"{_DEV1},{_T2DEV1},{_T2DEV2}",
        "--script-file", str(script_path), "--admin", "--report-dir", str(report_dir),
        "--soft-cap", "2",
    ])
    rc = await mod.main(None)
    assert rc == 0
    out = capsys.readouterr().out
    assert "3" in out and "2" in out

    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    with csvs[0].open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 3
    assert all(r["soft_cap_exceeded"] == "2" for r in rows)


async def test_stage_fan_out_resolved_target_count_reflects_expansion(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("no auth in dry-run")))

    cand_a = IdentityCandidate(
        platform="defender", tenant_id=_TENANT1, tenant_name="TenantOne",
        native_id=_DEV1, label="wkstn-1", last_seen="2026-02-01T00:00:00Z",
    )
    cand_b = IdentityCandidate(
        platform="defender", tenant_id=_TENANT2, tenant_name="TenantTwo",
        native_id=_DEV2, label="wkstn-1", last_seen="2026-01-01T00:00:00Z",
    )
    resolution = TargetResolution(
        raw_token="wkstn-1", kind="fqdn", chosen=(cand_a, cand_b), rejected=(),
        errors=(), degraded_sources=(),
    )
    monkeypatch.setattr(mod, "resolve_targets", AsyncMock(return_value=(resolution,)))

    targets_file = _write_targets_file(tmp_path)
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", f"{_TENANT1},{_TENANT2}",
        "--targets-file", str(targets_file), "--script-file", str(script_path),
        "--admin", "--match-mode", "fan-out", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0

    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    with csvs[0].open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 2
    assert all(r["resolved_target_count"] == "2" for r in rows)


async def test_stage_live_run_csv_includes_run_fact_columns(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    header = csvs[0].read_text(encoding="utf-8").splitlines()[0]
    assert "degraded_tenants" in header
    assert "resolved_target_count" in header
    assert "soft_cap_exceeded" in header


# ---------------------------------------------------------------------------
# D-08/D-10: --match-mode resolution disclosure (--targets-file)
# ---------------------------------------------------------------------------

_TENANT2 = "22222222-2222-2222-2222-222222222222"
_DEV2 = "b1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"


def _write_targets_file(tmp_path: Path, body: str = "wkstn-1\n") -> Path:
    p = tmp_path / "targets.txt"
    p.write_text(body, encoding="utf-8")
    return p


async def test_targets_file_dry_run_most_recent_discloses_rejected_candidate(mod, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("no auth in dry-run")))

    picked = IdentityCandidate(
        platform="defender", tenant_id=_TENANT1, tenant_name="TenantOne",
        native_id=_DEV1, label="wkstn-1", last_seen="2026-02-01T00:00:00Z",
    )
    rejected = IdentityCandidate(
        platform="defender", tenant_id=_TENANT2, tenant_name="TenantTwo",
        native_id=_DEV2, label="wkstn-1", last_seen="2026-01-01T00:00:00Z",
    )
    resolution = TargetResolution(
        raw_token="wkstn-1", kind="fqdn", chosen=(picked,), rejected=(rejected,),
        errors=(), degraded_sources=(),
    )
    monkeypatch.setattr(mod, "resolve_targets", AsyncMock(return_value=(resolution,)))

    targets_file = _write_targets_file(tmp_path)
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", f"{_TENANT1},{_TENANT2}",
        "--targets-file", str(targets_file), "--script-file", str(script_path),
        "--admin", "--match-mode", "most-recent", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0

    out = capsys.readouterr().out
    assert "TenantTwo" in out and _TENANT2 not in out and _TENANT2[:8] not in out      # named, never by id
    assert "2026-01-01T00:00:00Z" in out

    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    text = csvs[0].read_text(encoding="utf-8")
    assert "TenantTwo" in text
    assert "2026-01-01T00:00:00Z" in text


async def test_targets_file_dry_run_fan_out_yields_two_rows(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("no auth in dry-run")))

    cand_a = IdentityCandidate(
        platform="defender", tenant_id=_TENANT1, tenant_name="TenantOne",
        native_id=_DEV1, label="wkstn-1", last_seen="2026-02-01T00:00:00Z",
    )
    cand_b = IdentityCandidate(
        platform="defender", tenant_id=_TENANT2, tenant_name="TenantTwo",
        native_id=_DEV2, label="wkstn-1", last_seen="2026-01-01T00:00:00Z",
    )
    resolution = TargetResolution(
        raw_token="wkstn-1", kind="fqdn", chosen=(cand_a, cand_b), rejected=(),
        errors=(), degraded_sources=(),
    )
    monkeypatch.setattr(mod, "resolve_targets", AsyncMock(return_value=(resolution,)))

    targets_file = _write_targets_file(tmp_path)
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", f"{_TENANT1},{_TENANT2}",
        "--targets-file", str(targets_file), "--script-file", str(script_path),
        "--admin", "--match-mode", "fan-out", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0

    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    lines = [ln for ln in csvs[0].read_text(encoding="utf-8").splitlines() if ln.strip()]
    data_rows = lines[1:]  # drop the header row
    assert len(data_rows) == 2


async def test_match_mode_defaults_from_env_var(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("no auth in dry-run")))
    monkeypatch.setenv("DEFENDER_RTR_MATCH_MODE", "fan-out")

    captured_mode: dict[str, str] = {}

    async def _fake_resolve_targets(tokens, *, mode="most-recent", **kwargs):
        captured_mode["mode"] = mode
        return ()

    monkeypatch.setattr(mod, "resolve_targets", _fake_resolve_targets)

    targets_file = _write_targets_file(tmp_path)
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1,
        "--targets-file", str(targets_file), "--script-file", str(script_path),
        "--admin", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    assert captured_mode["mode"] == "fan-out"


async def test_execute_requires_i_understand_admin(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock(side_effect=AssertionError("must not unlock")))
    script_path = _write_script(tmp_path)
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--execute", "--yes", "--comment", "x",
    ])
    rc = await mod.main(None)
    assert rc == 2


async def test_execute_requires_comment(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock(side_effect=AssertionError("must not unlock")))
    script_path = _write_script(tmp_path)
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin", "--execute", "--yes",
    ])
    rc = await mod.main(None)
    assert rc == 2


# ---------------------------------------------------------------------------
# D-01/D-02/D-03: version-managed hybrid check-then-upload delivery
# ---------------------------------------------------------------------------

async def test_dry_run_with_populated_index_discloses_decided_file_name_zero_requests(
    mod, monkeypatch, tmp_path, capsys,
):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    fake = _FakeAsyncClient()
    monkeypatch.setattr(mod, "make_client", lambda cfg: fake)
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("no auth in dry-run")))

    script_path = _write_script(tmp_path, body="Write-Host 'a different body'")
    base_name = sanitize_base_name(script_path.stem)
    index = LocalScriptIndex.load()
    index.record(ScriptVersion(
        base_name=base_name, version=1, file_name=version_file_name(base_name, 1),
        sha256="0" * 64, uploaded_at="2026-01-01T00:00:00Z", tenant_ids=(),
    ))
    index.save()

    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    assert fake.calls == []

    expected_name = version_file_name(base_name, 2)  # differing hash -> version bump
    out = capsys.readouterr().out
    assert expected_name in out

    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    text = csvs[0].read_text(encoding="utf-8")
    assert expected_name in text


async def test_live_run_three_devices_one_tenant_issues_exactly_one_library_post(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    dev2 = "c1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
    dev3 = "d1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1,
        "--device-ids", f"{_DEV1},{dev2},{dev3}",
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    upload_calls = [c for c in fake.calls if c["method"] == "post" and c["url"].endswith("/api/libraryfiles")]
    assert len(upload_calls) == 1  # never once per device


async def test_live_run_two_tenants_issues_one_library_post_per_tenant_lacking_file(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", f"{_TENANT1},{_TENANT2}",
        "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    upload_calls = [c for c in fake.calls if c["method"] == "post" and c["url"].endswith("/api/libraryfiles")]
    assert len(upload_calls) == 2


async def test_index_records_tenant_id_after_successful_live_run(mod, monkeypatch, tmp_path):
    _patch_auth(mod, monkeypatch, _FakeAsyncClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0

    base_name = sanitize_base_name(script_path.stem)
    reloaded = LocalScriptIndex.load()
    latest = reloaded.latest(base_name)
    assert latest is not None
    assert _TENANT1 in latest.tenant_ids


async def test_library_check_failure_in_one_tenant_does_not_block_other_tenant(mod, monkeypatch, tmp_path):
    _patch_auth(mod, monkeypatch, _FakeAsyncClient())
    call_count = {"n": 0}

    async def _flaky_list(client, token, governor=None, tenant_id=""):
        call_count["n"] += 1
        if call_count["n"] == 1:
            raise mod.LiveResponseError("boom", status_code=500, body_excerpt="boom")
        return []

    monkeypatch.setattr(mod, "list_library_files", _flaky_list)

    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", f"{_TENANT1},{_TENANT2}",
        "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 1  # tenant A has an error row

    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    text = csvs[0].read_text(encoding="utf-8")
    assert _TENANT1 in text and "library list failed" in text
    assert _TENANT2 in text


# ---------------------------------------------------------------------------
# D-06: opt-in post-run deletion
# ---------------------------------------------------------------------------

async def test_zero_delete_requests_default_live_run(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    assert not any(c["method"] == "delete" for c in fake.calls)


async def test_zero_delete_requests_with_only_delete_flag_no_ack(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
        "--delete-library-file-after-run",
    ])
    rc = await mod.main(None)
    assert rc == 0
    assert not any(c["method"] == "delete" for c in fake.calls)


async def test_zero_delete_requests_dry_run_with_both_delete_flags(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    fake = _FakeAsyncClient()
    monkeypatch.setattr(mod, "make_client", lambda cfg: fake)
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("no auth in dry-run")))
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--report-dir", str(report_dir),
        "--delete-library-file-after-run", "--i-understand-library-deletion",
    ])
    rc = await mod.main(None)
    assert rc == 0
    assert fake.calls == []


async def test_both_delete_flags_zero_errors_issues_one_delete_per_tenant_never_mirror_path(
    mod, monkeypatch, tmp_path,
):
    class _DeletableClient(_FakeAsyncClient):
        async def delete(self, url, headers=None, **kwargs):
            self.calls.append({"method": "delete", "url": url, "kwargs": kwargs})
            return _FakeResp(200, {})

    fake = _patch_auth(mod, monkeypatch, _DeletableClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", f"{_TENANT1},{_TENANT2}", "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-999", "--report-dir", str(report_dir),
        "--delete-library-file-after-run", "--i-understand-library-deletion",
    ])
    rc = await mod.main(None)
    assert rc == 0

    delete_calls = [c for c in fake.calls if c["method"] == "delete"]
    assert len(delete_calls) == 2  # one per clean tenant
    assert not any("graph.microsoft.com" in c["url"] for c in delete_calls)  # never the SharePoint mirror path


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------

def test_sanitize_library_name_keeps_only_documented_charset(mod):
    assert mod._sanitize_library_name("Remediate!@# .ps1") == "remediate.ps1"


def test_library_file_name_is_version_1_suffixed(mod):
    assert f"{mod._sanitize_library_name('Remediate')}-v1.ps1" == "remediate-v1.ps1"


# ---------------------------------------------------------------------------
# Per-device transcripts, index CSV, manifest, report-dir hazard
# ---------------------------------------------------------------------------

async def test_live_run_three_devices_writes_three_transcripts_and_one_index_csv(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1,
        "--device-ids", f"{_DEV1},{_T2DEV1},{_T2DEV2}",
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-1", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    assert len(list(report_dir.glob("*.txt"))) == 3
    assert len(list(report_dir.glob("defender-rtr-script-results-*.csv"))) == 1


async def test_transcript_contains_full_untruncated_script_output(mod, monkeypatch, tmp_path):
    long_output = ("X" * 5000) + "-END-OF-OUTPUT"
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient(script_output=long_output))
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-1", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    txts = list(report_dir.glob("*.txt"))
    assert long_output in txts[0].read_text(encoding="utf-8")


async def test_transcript_contains_full_script_errors(mod, monkeypatch, tmp_path):
    long_errors = ("E" * 3000) + "-END-OF-ERRORS"
    fake = _patch_auth(
        mod, monkeypatch, _FakeAsyncClient(script_output="ok", script_errors=long_errors),
    )
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-1", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    txts = list(report_dir.glob("*.txt"))
    assert long_errors in txts[0].read_text(encoding="utf-8")


async def test_empty_output_device_still_produces_transcript_with_both_delimiters(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient(script_output="", script_errors=""))
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-1", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    txts = list(report_dir.glob("*.txt"))
    text = txts[0].read_text(encoding="utf-8")
    assert "script_output" in text
    assert "script_errors" in text


async def test_transcript_path_in_csv_is_relative_and_resolves(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-1", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    with csvs[0].open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    ok_rows = [r for r in rows if r["status"] == "ok"]
    assert ok_rows
    for row in ok_rows:
        tp = row["transcript_path"]
        assert tp and not Path(tp).is_absolute()
        assert (report_dir / tp).exists()


async def test_output_head_equals_first_line_capped_200(mod, monkeypatch, tmp_path):
    output = "FIRST-LINE-HERE\nsecond line irrelevant"
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient(script_output=output))
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-1", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    csvs = list(report_dir.glob("defender-rtr-script-results-*.csv"))
    with csvs[0].open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert rows[0]["output_head"] == "FIRST-LINE-HERE"


async def test_report_never_leaves_local_disk_no_graph_calls(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-1", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    assert not any("graph.microsoft.com" in c["url"] for c in fake.calls)


async def test_default_report_dir_under_userprofile_not_tempdir(mod, monkeypatch, tmp_path):
    # USERPROFILE is already monkeypatched to tmp_path by the autouse
    # _isolate_script_library_state fixture -- confirm the default report
    # directory lands there, never under tempfile.gettempdir().
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient())
    script_path = _write_script(tmp_path)
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-1",
    ])
    rc = await mod.main(None)
    assert rc == 0
    txts = list((tmp_path / ".secops-forge" / "reports").rglob("*.txt"))
    assert len(txts) == 1
    # The default report directory is nested several levels under USERPROFILE
    # (.secops-forge/reports/<run-id>/...), never a bare direct child of the OS
    # temp root the way api/actions.py's own forge-action-* mkdtemp is.
    import tempfile as _tempfile
    tmp_root = Path(_tempfile.gettempdir()).resolve()
    resolved = txts[0].resolve()
    assert resolved != tmp_root and resolved.parent != tmp_root


async def test_explicit_report_dir_inside_tempdir_refused_before_any_request(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    fake = _FakeAsyncClient()
    monkeypatch.setattr(mod, "make_client", lambda cfg: fake)
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("must not auth")))
    script_path = _write_script(tmp_path)
    import tempfile as _tempfile
    hazard_dir = Path(_tempfile.gettempdir()) / "defender-rtr-hazard-test"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--report-dir", str(hazard_dir),
    ])
    rc = await mod.main(None)
    assert rc != 0
    assert fake.calls == []


async def test_manifest_json_written_with_expected_keys(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-1", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    manifest_path = report_dir / "manifest.json"
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["report_dir"] == str(report_dir.resolve())
    assert manifest["action_id"] == "defender-rtr-script"
    assert "timestamp_utc" in manifest and manifest["timestamp_utc"]
    assert "job_id" in manifest


# ---------------------------------------------------------------------------
# Raw-token progress reconciliation, --job-id
# ---------------------------------------------------------------------------

async def test_raw_token_progress_line_emitted_for_each_input_token(mod, monkeypatch, tmp_path, capsys):
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient())

    cand1 = IdentityCandidate(
        platform="defender", tenant_id=_TENANT1, tenant_name="TenantOne",
        native_id=_DEV1, label="wkstn-1", last_seen="2026-02-01T00:00:00Z",
    )
    cand2 = IdentityCandidate(
        platform="defender", tenant_id=_TENANT1, tenant_name="TenantOne",
        native_id=_T2DEV1, label="wkstn-2", last_seen="2026-02-01T00:00:00Z",
    )
    res1 = TargetResolution(raw_token="wkstn-1", kind="fqdn", chosen=(cand1,), rejected=(), errors=(), degraded_sources=())
    res2 = TargetResolution(raw_token="wkstn-2", kind="fqdn", chosen=(cand2,), rejected=(), errors=(), degraded_sources=())
    monkeypatch.setattr(mod, "resolve_targets", AsyncMock(return_value=(res1, res2)))

    targets_file = _write_targets_file(tmp_path, body="wkstn-1\nwkstn-2\n")
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1,
        "--targets-file", str(targets_file), "--script-file", str(script_path),
        "--admin", "--i-understand-admin", "--execute", "--yes", "--comment", "IR-1",
        "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0

    out_lines = [ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("{")]
    payloads = [json.loads(ln) for ln in out_lines]
    target_ids = {p["target_id"] for p in payloads}
    assert "wkstn-1" in target_ids
    assert "wkstn-2" in target_ids
    # And the per-composite-device lines are still emitted IN ADDITION.
    assert f"{_TENANT1}:{_DEV1}" in target_ids
    assert f"{_TENANT1}:{_T2DEV1}" in target_ids


async def test_job_id_cli_flag_stamps_manifest(mod, monkeypatch, tmp_path):
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient())
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--device-ids", _DEV1,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-1", "--report-dir", str(report_dir),
        "--job-id", "job-abc-123",
    ])
    rc = await mod.main(None)
    assert rc == 0
    manifest = json.loads((report_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["job_id"] == "job-abc-123"


# ---------------------------------------------------------------------------
# Resume against only non-terminal devices, full gate
# ---------------------------------------------------------------------------

import uuid as _uuid  # noqa: E402 -- local import, test-file convenience


def _write_resume_job_file(
    tmp_path: Path, job_id: str, *,
    action_id: str = "defender-rtr-script", targets: list[dict] | None = None,
) -> Path:
    jobs_dir = tmp_path / ".secops-forge" / "jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)
    path = jobs_dir / f"{job_id}.json"
    path.write_text(json.dumps({
        "job_id": job_id, "action_id": action_id, "state": "done",
        "targets": targets or [],
    }), encoding="utf-8")
    return path


def test_read_job_targets_for_resume_returns_only_non_terminal(mod, tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    job_id = str(_uuid.uuid4())
    _write_resume_job_file(tmp_path, job_id, targets=[
        {"target_id": "a", "status": "ok"},
        {"target_id": "b", "status": "pending"},
        {"target_id": "c", "status": "running"},
    ])
    result = mod.read_job_targets_for_resume(job_id, expected_action_id="defender-rtr-script")
    assert set(result) == {"b", "c"}


async def test_resume_executes_only_non_terminal_devices(mod, monkeypatch, tmp_path):
    job_id = str(_uuid.uuid4())
    _write_resume_job_file(tmp_path, job_id, targets=[
        {"target_id": "wkstn-ok", "status": "ok"},
        {"target_id": "wkstn-err", "status": "error"},
        {"target_id": "wkstn-p1", "status": "pending"},
        {"target_id": "wkstn-p2", "status": "pending"},
        {"target_id": "wkstn-p3", "status": "running"},
    ])
    cand = lambda token, dev: IdentityCandidate(  # noqa: E731
        platform="defender", tenant_id=_TENANT1, tenant_name="TenantOne",
        native_id=dev, label=token, last_seen="2026-02-01T00:00:00Z",
    )
    resolutions = tuple(
        TargetResolution(raw_token=t, kind="fqdn", chosen=(cand(t, d),), rejected=(), errors=(), degraded_sources=())
        for t, d in [("wkstn-p1", _DEV1), ("wkstn-p2", _T2DEV1), ("wkstn-p3", _T2DEV2)]
    )
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient())
    monkeypatch.setattr(mod, "resolve_targets", AsyncMock(return_value=resolutions))
    script_path = _write_script(tmp_path)
    report_dir = tmp_path / "report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--resume-job", job_id,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-1", "--report-dir", str(report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    submit_calls = [c for c in fake.calls if c["method"] == "post" and c["url"].endswith("/runliveresponse")]
    assert len(submit_calls) == 3


async def test_resume_all_terminal_exits_nonzero_zero_requests(mod, monkeypatch, tmp_path):
    job_id = str(_uuid.uuid4())
    _write_resume_job_file(tmp_path, job_id, targets=[
        {"target_id": "wkstn-ok", "status": "ok"},
        {"target_id": "wkstn-err", "status": "error"},
    ])
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    fake = _FakeAsyncClient()
    monkeypatch.setattr(mod, "make_client", lambda cfg: fake)
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("must not auth")))
    script_path = _write_script(tmp_path)
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--resume-job", job_id,
        "--script-file", str(script_path), "--admin",
    ])
    rc = await mod.main(None)
    assert rc != 0
    assert fake.calls == []


async def test_resume_non_uuid_exits_nonzero_no_traversal(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    fake = _FakeAsyncClient()
    monkeypatch.setattr(mod, "make_client", lambda cfg: fake)
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("must not auth")))
    script_path = _write_script(tmp_path)
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1,
        "--resume-job", "../../../../etc/passwd",
        "--script-file", str(script_path), "--admin",
    ])
    rc = await mod.main(None)
    assert rc != 0
    assert fake.calls == []


async def test_resume_wrong_action_id_exits_nonzero(mod, monkeypatch, tmp_path):
    job_id = str(_uuid.uuid4())
    _write_resume_job_file(
        tmp_path, job_id, action_id="close-incidents",
        targets=[{"target_id": "t1:1", "status": "pending"}],
    )
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    fake = _FakeAsyncClient()
    monkeypatch.setattr(mod, "make_client", lambda cfg: fake)
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("must not auth")))
    script_path = _write_script(tmp_path)
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--resume-job", job_id,
        "--script-file", str(script_path), "--admin",
    ])
    rc = await mod.main(None)
    assert rc != 0
    assert fake.calls == []


async def test_resume_writes_own_report_dir_original_untouched(mod, monkeypatch, tmp_path):
    original_dir = tmp_path / "original-report"
    original_dir.mkdir()
    original_txt = original_dir / f"{_TENANT1}_{_DEV1}.txt"
    original_txt.write_text("ORIGINAL TRANSCRIPT -- MUST SURVIVE UNTOUCHED", encoding="utf-8")
    original_bytes_before = original_txt.read_bytes()

    job_id = str(_uuid.uuid4())
    _write_resume_job_file(tmp_path, job_id, targets=[{"target_id": "wkstn-1", "status": "pending"}])
    cand = IdentityCandidate(
        platform="defender", tenant_id=_TENANT1, tenant_name="TenantOne",
        native_id=_T2DEV1, label="wkstn-1", last_seen="2026-02-01T00:00:00Z",
    )
    resolution = TargetResolution(raw_token="wkstn-1", kind="fqdn", chosen=(cand,), rejected=(), errors=(), degraded_sources=())
    fake = _patch_auth(mod, monkeypatch, _FakeAsyncClient())
    monkeypatch.setattr(mod, "resolve_targets", AsyncMock(return_value=(resolution,)))
    script_path = _write_script(tmp_path)
    resume_report_dir = tmp_path / "resume-report"
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--resume-job", job_id,
        "--script-file", str(script_path), "--admin", "--i-understand-admin",
        "--execute", "--yes", "--comment", "IR-1", "--report-dir", str(resume_report_dir),
    ])
    rc = await mod.main(None)
    assert rc == 0
    assert original_txt.read_bytes() == original_bytes_before
    assert list(resume_report_dir.glob("*.txt"))


async def test_resume_stage_output_names_job_id_and_count(mod, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(side_effect=AssertionError("no auth in dry-run")))
    job_id = str(_uuid.uuid4())
    _write_resume_job_file(tmp_path, job_id, targets=[
        {"target_id": "wkstn-ok", "status": "ok"},
        {"target_id": "wkstn-1", "status": "pending"},
    ])
    cand = IdentityCandidate(
        platform="defender", tenant_id=_TENANT1, tenant_name="TenantOne",
        native_id=_DEV1, label="wkstn-1", last_seen="2026-02-01T00:00:00Z",
    )
    resolution = TargetResolution(raw_token="wkstn-1", kind="fqdn", chosen=(cand,), rejected=(), errors=(), degraded_sources=())
    monkeypatch.setattr(mod, "resolve_targets", AsyncMock(return_value=(resolution,)))
    script_path = _write_script(tmp_path)
    monkeypatch.setattr("sys.argv", [
        "defender-rtr-script.py", "--tenant-ids", _TENANT1, "--resume-job", job_id,
        "--script-file", str(script_path), "--admin",
    ])
    rc = await mod.main(None)
    assert rc == 0  # dry-run (no --execute)
    out = capsys.readouterr().out
    assert job_id in out
    assert "resuming_devices=1" in out
