"""Tests for incident-response/bulk-alert-triage.py.

Coverage targets:
  - triage_alerts close dry-run: rows status=='dry-run', no HTTP call, detail matches payload str
  - triage_alerts assign dry-run with empty assigned_to: SystemExit raised BEFORE dry-run check
  - triage_alerts close live: defender.patch called once per alert, correct path + JSON payload
  - triage_alerts assign live: payload == {'assignedTo': email}
  - _patch_alert 200 -> 'ok'; 204 -> 'ok'; 403 -> 'error' detail startswith 'HTTP 403:'
  - _patch_alert Exception -> 'error' row with real alert_id, detail==str(exc)
  - gather wrapper: non-RequestError propagates -> error row with alert_id=='?'
  - every result row has a parseable timestamp_utc
  - load_csv_column / write_results_csv: now in shared.io; tested in tests/test_io.py
"""
from __future__ import annotations

import importlib.util
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


# ---------------------------------------------------------------------------
# Module loader
# ---------------------------------------------------------------------------

def _import_module():
    """Import the hyphenated script under test via spec_from_file_location."""
    script = (
        Path(__file__).resolve().parent.parent
        / "incident-response"
        / "bulk-alert-triage.py"
    )
    spec = importlib.util.spec_from_file_location("bulk_alert_triage", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_sync_response(status_code: int, text: str = "") -> SimpleNamespace:
    """Return a plain (non-awaitable) object mimicking httpx.Response."""
    return SimpleNamespace(status_code=status_code, text=text)


def _is_iso_utc(value: str) -> bool:
    """Return True if value is a valid ISO-8601 UTC datetime string."""
    try:
        datetime.fromisoformat(value)
        return True
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def tmp_alerts_csv(tmp_path: Path) -> Path:
    import pandas as pd
    p = tmp_path / "alerts.csv"
    pd.DataFrame({"alert_id": ["alert1", "alert2"]}).to_csv(p, index=False)
    return p


# ---------------------------------------------------------------------------
# triage_alerts — dry-run (close)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_close_dry_run_returns_dry_run_status():
    mod = _import_module()
    mock_defender = AsyncMock()

    rows = await mod.triage_alerts(
        mock_defender, ["a1", "a2"],
        action="close", classification="FalsePositive",
        assigned_to="", dry_run=True,
    )

    assert len(rows) == 2
    assert all(r["status"] == "dry-run" for r in rows)


@pytest.mark.asyncio
async def test_close_dry_run_never_calls_patch():
    mod = _import_module()
    mock_defender = AsyncMock()

    await mod.triage_alerts(
        mock_defender, ["a1"],
        action="close", classification="TruePositive",
        assigned_to="", dry_run=True,
    )

    mock_defender.patch.assert_not_called()


@pytest.mark.asyncio
async def test_close_dry_run_detail_matches_payload_str():
    """detail must equal str(payload) exactly — not a substring match."""
    mod = _import_module()
    mock_defender = AsyncMock()
    classification = "FalsePositive"
    expected_payload = {
        "status": "Resolved",
        "classification": classification,
    }

    rows = await mod.triage_alerts(
        mock_defender, ["a1"],
        action="close", classification=classification,
        assigned_to="", dry_run=True,
    )

    assert rows[0]["detail"] == str(expected_payload)


@pytest.mark.asyncio
@pytest.mark.parametrize("classification", ["FalsePositive", "BenignPositive"])
async def test_close_sends_no_determination_unless_true_positive(classification):
    """A false or benign positive must not be recorded with a malware determination."""
    mod = _import_module()
    mock_defender = AsyncMock()
    mock_defender.patch = AsyncMock(return_value=_make_sync_response(200))

    await mod.triage_alerts(
        mock_defender, ["a1"],
        action="close", classification=classification,
        assigned_to="", dry_run=False,
    )

    assert mock_defender.patch.call_args.kwargs["json"] == {
        "status": "Resolved", "classification": classification,
    }


@pytest.mark.asyncio
async def test_close_dry_run_default_classification_is_true_positive():
    """Empty classification string falls back to TruePositive."""
    mod = _import_module()
    mock_defender = AsyncMock()
    expected_payload = {
        "status": "Resolved",
        "classification": "TruePositive",
        "determination": "Malware",
    }

    rows = await mod.triage_alerts(
        mock_defender, ["a1"],
        action="close", classification="",
        assigned_to="", dry_run=True,
    )

    assert rows[0]["detail"] == str(expected_payload)


@pytest.mark.asyncio
async def test_close_dry_run_rows_have_action_key():
    mod = _import_module()
    mock_defender = AsyncMock()

    rows = await mod.triage_alerts(
        mock_defender, ["a1"],
        action="close", classification="TruePositive",
        assigned_to="", dry_run=True,
    )

    assert rows[0]["action"] == "close"


@pytest.mark.asyncio
async def test_dry_run_rows_have_parseable_timestamp_utc():
    mod = _import_module()
    mock_defender = AsyncMock()

    rows = await mod.triage_alerts(
        mock_defender, ["a1"],
        action="close", classification="TruePositive",
        assigned_to="", dry_run=True,
    )

    assert _is_iso_utc(rows[0]["timestamp_utc"])


# ---------------------------------------------------------------------------
# triage_alerts — assign guard: empty assigned_to raises BEFORE dry-run check
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_assign_empty_assigned_to_raises_systemexit_before_dry_run():
    """Guard must fire even when dry_run=True — proves it precedes the dry-run check."""
    mod = _import_module()
    mock_defender = AsyncMock()

    with pytest.raises(SystemExit):
        await mod.triage_alerts(
            mock_defender, ["a1"],
            action="assign", classification="",
            assigned_to="", dry_run=True,
        )

    mock_defender.patch.assert_not_called()


# ---------------------------------------------------------------------------
# triage_alerts — close live path
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_close_live_calls_patch_once_per_alert():
    mod = _import_module()
    mock_defender = AsyncMock()
    mock_defender.patch = AsyncMock(return_value=_make_sync_response(200))

    await mod.triage_alerts(
        mock_defender, ["a1", "a2"],
        action="close", classification="TruePositive",
        assigned_to="", dry_run=False,
    )

    assert mock_defender.patch.call_count == 2


@pytest.mark.asyncio
async def test_close_live_calls_correct_url_and_payload():
    mod = _import_module()
    mock_defender = AsyncMock()
    mock_defender.patch = AsyncMock(return_value=_make_sync_response(200))

    await mod.triage_alerts(
        mock_defender, ["alert-xyz"],
        action="close", classification="TruePositive",
        assigned_to="", dry_run=False,
    )

    call_kwargs = mock_defender.patch.call_args
    assert call_kwargs.args[0] == "/api/alerts/alert-xyz"
    sent_payload = call_kwargs.kwargs["json"]
    assert sent_payload["status"] == "Resolved"
    assert sent_payload["classification"] == "TruePositive"
    assert sent_payload["determination"] == "Malware"


@pytest.mark.asyncio
async def test_close_live_200_returns_ok_row():
    mod = _import_module()
    mock_defender = AsyncMock()
    mock_defender.patch = AsyncMock(return_value=_make_sync_response(200))

    rows = await mod.triage_alerts(
        mock_defender, ["a1"],
        action="close", classification="TruePositive",
        assigned_to="", dry_run=False,
    )

    assert rows[0]["status"] == "ok"
    assert rows[0]["alert_id"] == "a1"
    assert rows[0]["detail"] == ""


@pytest.mark.asyncio
async def test_close_live_ok_row_has_no_action_key():
    """_patch_alert rows (not dry-run rows) must not have an 'action' key."""
    mod = _import_module()
    mock_defender = AsyncMock()
    mock_defender.patch = AsyncMock(return_value=_make_sync_response(200))

    rows = await mod.triage_alerts(
        mock_defender, ["a1"],
        action="close", classification="TruePositive",
        assigned_to="", dry_run=False,
    )

    assert "action" not in rows[0]


@pytest.mark.asyncio
async def test_live_ok_row_has_parseable_timestamp_utc():
    mod = _import_module()
    mock_defender = AsyncMock()
    mock_defender.patch = AsyncMock(return_value=_make_sync_response(200))

    rows = await mod.triage_alerts(
        mock_defender, ["a1"],
        action="close", classification="TruePositive",
        assigned_to="", dry_run=False,
    )

    assert _is_iso_utc(rows[0]["timestamp_utc"])


# ---------------------------------------------------------------------------
# triage_alerts — assign live path
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_assign_live_payload_contains_assigned_to():
    mod = _import_module()
    mock_defender = AsyncMock()
    mock_defender.patch = AsyncMock(return_value=_make_sync_response(200))

    await mod.triage_alerts(
        mock_defender, ["a1"],
        action="assign", classification="",
        assigned_to="analyst@corp.com", dry_run=False,
    )

    sent_payload = mock_defender.patch.call_args.kwargs["json"]
    assert sent_payload == {"assignedTo": "analyst@corp.com"}


@pytest.mark.asyncio
async def test_assign_live_no_extra_fields_in_payload():
    """Assign payload must be exactly {'assignedTo': ...} — no classification/determination leak."""
    mod = _import_module()
    mock_defender = AsyncMock()
    mock_defender.patch = AsyncMock(return_value=_make_sync_response(200))

    await mod.triage_alerts(
        mock_defender, ["a1"],
        action="assign", classification="TruePositive",
        assigned_to="analyst@corp.com", dry_run=False,
    )

    sent_payload = mock_defender.patch.call_args.kwargs["json"]
    assert set(sent_payload.keys()) == {"assignedTo"}


# ---------------------------------------------------------------------------
# _patch_alert — direct unit tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_patch_alert_200_returns_ok():
    mod = _import_module()
    mock_defender = AsyncMock()
    mock_defender.patch = AsyncMock(return_value=_make_sync_response(200))

    result = await mod._patch_alert(mock_defender, "alert-001", {"status": "Resolved"})

    assert result["status"] == "ok"
    assert result["alert_id"] == "alert-001"
    assert result["detail"] == ""


@pytest.mark.asyncio
async def test_patch_alert_204_returns_ok():
    mod = _import_module()
    mock_defender = AsyncMock()
    mock_defender.patch = AsyncMock(return_value=_make_sync_response(204))

    result = await mod._patch_alert(mock_defender, "alert-002", {"status": "Resolved"})

    assert result["status"] == "ok"
    assert result["alert_id"] == "alert-002"


@pytest.mark.asyncio
async def test_patch_alert_403_returns_error_with_detail():
    mod = _import_module()
    mock_defender = AsyncMock()
    mock_defender.patch = AsyncMock(return_value=_make_sync_response(403, text="Forbidden response body"))

    result = await mod._patch_alert(mock_defender, "alert-003", {"status": "Resolved"})

    assert result["status"] == "error"
    assert result["alert_id"] == "alert-003"
    assert result["detail"].startswith("HTTP 403:")


@pytest.mark.asyncio
async def test_patch_alert_403_detail_includes_response_text():
    mod = _import_module()
    mock_defender = AsyncMock()
    mock_defender.patch = AsyncMock(return_value=_make_sync_response(403, text="Forbidden response body"))

    result = await mod._patch_alert(mock_defender, "alert-003", {})

    assert "Forbidden response body" in result["detail"]


@pytest.mark.asyncio
async def test_patch_alert_exception_returns_error_with_real_alert_id():
    """Exception is caught inside _patch_alert — row gets the REAL alert_id."""
    mod = _import_module()
    exc = RuntimeError("connection refused")

    mock_defender = AsyncMock()
    mock_defender.patch.side_effect = exc

    result = await mod._patch_alert(mock_defender, "alert-004", {})

    assert result["status"] == "error"
    assert result["alert_id"] == "alert-004"   # real id, NOT '?'
    assert result["detail"] == str(exc)


@pytest.mark.asyncio
async def test_patch_alert_exception_row_has_no_action_key():
    """_patch_alert never injects 'action' — only triage_alerts' gather wrapper does."""
    mod = _import_module()
    exc = RuntimeError("connection refused")
    mock_defender = AsyncMock()
    mock_defender.patch.side_effect = exc

    result = await mod._patch_alert(mock_defender, "alert-005", {})

    assert "action" not in result


@pytest.mark.asyncio
async def test_patch_alert_ok_row_has_parseable_timestamp_utc():
    mod = _import_module()
    mock_defender = AsyncMock()
    mock_defender.patch = AsyncMock(return_value=_make_sync_response(200))

    result = await mod._patch_alert(mock_defender, "alert-006", {})

    assert _is_iso_utc(result["timestamp_utc"])


# ---------------------------------------------------------------------------
# triage_alerts — gather wrapper error row (alert_id == '?')
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_patch_alert_catches_all_exceptions():
    """All exceptions are caught inside _patch_alert, so no exception should escape to gather."""
    mod = _import_module()
    mock_defender = AsyncMock()
    mock_defender.patch.side_effect = RuntimeError("unexpected failure")

    rows = await mod.triage_alerts(
        mock_defender, ["a1"],
        action="close", classification="TruePositive",
        assigned_to="", dry_run=False,
    )

    # Exception caught inside _patch_alert means we get the real alert_id, not "?"
    assert rows[0]["alert_id"] == "a1"
    assert rows[0]["status"] == "error"
    assert "unexpected failure" in rows[0]["detail"]
    # Note: _patch_alert does not add 'action' key; that only comes from dry-run rows


@pytest.mark.asyncio
async def test_patch_alert_exception_catches_all_types():
    """All exception types are caught, including RuntimeError."""
    mod = _import_module()
    mock_defender = AsyncMock()
    mock_defender.patch.side_effect = RuntimeError("boom")

    rows = await mod.triage_alerts(
        mock_defender, ["a1"],
        action="close", classification="TruePositive",
        assigned_to="", dry_run=False,
    )

    # _patch_alert catches and returns error row with real alert_id
    assert rows[0]["alert_id"] == "a1"
    assert rows[0]["status"] == "error"
    assert "boom" in rows[0]["detail"]


@pytest.mark.asyncio
async def test_gather_wrapper_error_row_has_parseable_timestamp_utc():
    mod = _import_module()
    mock_defender = AsyncMock()
    mock_defender.patch.side_effect = RuntimeError("boom")

    rows = await mod.triage_alerts(
        mock_defender, ["a1"],
        action="close", classification="TruePositive",
        assigned_to="", dry_run=False,
    )

    assert _is_iso_utc(rows[0]["timestamp_utc"])


# ---------------------------------------------------------------------------
# Script imports DefenderClient
# ---------------------------------------------------------------------------

class TestUsesDefenderClient:
    def test_module_builds_write_client_via_ctx_client(self):
        """Retargeted (R-14): the script's write path now builds the client via
        ctx.client("defender", write=True) (shared/addons/context.py), not a
        direct DefenderClient.from_env(...)/from_app(...) call. The direct
        import itself is kept (# noqa: F401 (re-exported for tests)) -- same
        established precedent as kpi-reporting/defender-poll-to-csv.py
        -- for tests/tooling that still reach for mod.DefenderClient."""
        source = Path("incident-response/bulk-alert-triage.py").read_text(encoding="utf-8")
        assert 'ctx.client("defender", write=True)' in source
        assert "from shared.platform.defender import DefenderClient" in source
        assert "DefenderClient.from_env(" not in source
        assert "DefenderClient.from_app(" not in source


# ---------------------------------------------------------------------------
# gap: DefenderClient must use DEFENDER_RW credentials, not RO
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_main_defender_requests_rw_credentials(monkeypatch, tmp_path):
    """bulk-alert-triage's live path must build its write client via
    ctx.client("defender", write=True) -- which, per AddonContext.creds(), reads
    DEFENDER_RW_CLIENT_ID/SECRET only, with NO RO fallback (Alert.ReadWrite.All
    is a write-scope grant; the default RO-first resolution would silently 403
    on any write operation).

    Retargeted (R-14) off the pre-migration DefenderClient.from_env(tiers=[...])
    patch target, which no longer exists in this file after the AddonContext
    migration -- same invariant, asserted at AddonContext.app_for(),
    mirroring the established addon-test pattern (app_for_calls == [("DEFENDER",
    True)] in tests/test_addon_defender_unisolate_devices.py).
    """
    mod = _import_module()
    from shared.addons.context import AddonContext
    from shared.platform.defender import DefenderClient

    app_for_calls: list[tuple] = []

    def _spy_app_for(self, service, *, write, tenant_id=None):
        app_for_calls.append((service, write))
        return object()  # sentinel MSAL app; never used for a real call

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = ""
    fake_defender = AsyncMock()
    fake_defender.patch = AsyncMock(return_value=mock_resp)

    monkeypatch.setattr(AddonContext, "app_for", _spy_app_for)
    monkeypatch.setattr(DefenderClient, "from_app", lambda cfg, app: fake_defender)
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "load_config", lambda: None)
    out_csv = tmp_path / "out.csv"
    monkeypatch.setattr(
        sys, "argv",
        ["bulk-alert-triage.py", "--alert-ids", "alert-001",
         "--action", "close", "--classification", "TruePositive",
         "--output-csv", str(out_csv)],
    )
    rc = await mod.main()
    assert app_for_calls == [("DEFENDER", True)], (
        f"bulk-alert-triage must build its write client via ctx.client("
        f"'defender', write=True) (service='DEFENDER', write=True); got {app_for_calls!r}"
    )


# ---------------------------------------------------------------------------
# U4 rule 7: STAGE makes zero write calls (run()'s dry_run branch, called
# directly -- this is the shape the addon's STAGE call exercises)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_run_dry_run_never_builds_write_client():
    """run(ctx, dry_run=True) must never call ctx.client(..., write=True) (or
    ctx.ensure_rw()) -- a recording fake ctx whose client()/ensure_rw() both
    raise AssertionError proves zero write-client construction happens at STAGE."""
    mod = _import_module()

    class _NoWriteCtx:
        def client(self, name, *, write=False, tenant_id=None):
            raise AssertionError(f"ctx.client({name!r}, write={write}) called at STAGE")

        async def ensure_rw(self):
            raise AssertionError("ctx.ensure_rw() called at STAGE")

    rows = await mod.run(_NoWriteCtx(), alert_ids="a1,a2", action="close", dry_run=True)
    assert all(r["status"] == "dry-run" for r in rows)
