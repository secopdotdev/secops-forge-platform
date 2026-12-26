"""Tests for incident-response/close-incidents.py.

Coverage targets (tracer):
  - _close_payload: sets status=resolved; omits empty resolvingComment
  - STAGE never calls unlock_rw; resolves creds via resolve_app_credentials
  - SUBMIT calls unlock_rw before reading DEFENDER_RW_* creds
  - STAGE issues zero PATCH calls; every STAGE row status == 'dry-run'
  - SUBMIT PATCHes exactly the frozen (tenant_id, incident_id) pairs
  - PATCH URL is the unified Graph v1.0 security/incidents endpoint
  - _patch_incident: 200 -> 'ok'; 403 -> 'error' with 'HTTP 403:' detail
  - Re-PATCHing an already-resolved incident (200) still yields 'ok' (idempotency)
  - One incident's failure produces an isolated error row without aborting the sweep
  - Every result row has a parseable timestamp_utc
  - _CLASSIFICATION_DETERMINATIONS pairing table matches the authoritative enum
  - A mismatched classification/determination pairing exits non-zero at parse time
  - _list_incidents sends Prefer: include-unknown-enum-members on every GET
  - The frozen identity is the (tenant_id, incident_id) pair, never incident_id alone
  - A frozen CSV with a header and zero data rows is a hard error
"""
from __future__ import annotations

import importlib.util
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


# ---------------------------------------------------------------------------
# Network guard -- every test in this file must be fully offline. A code path
# that reaches real httpx transport (an unpatched make_client/GraphClient seam)
# fails loudly here instead of silently hitting graph.microsoft.com. Proven
# against the pre-fix HEAD: test_stage_never_calls_unlock_rw and siblings were
# observed making REAL GET https://graph.microsoft.com/v1.0/organization and
# /security/incidents calls (logged 401 responses) before the _graph_for_tenant
# seam / _set_make_client transport patch existed -- this fixture turns that
# into a hard, immediate AssertionError instead of a silent/slow real call.
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch):
    async def _blocked_send(self, request, *args, **kwargs):
        raise AssertionError(
            f"close-incidents tests must never send a real HTTP request "
            f"(attempted {request.method} {request.url})"
        )
    monkeypatch.setattr(httpx.AsyncClient, "send", _blocked_send)


# ---------------------------------------------------------------------------
# Module loader
# ---------------------------------------------------------------------------

def _import_module():
    """Load the hyphenated script under test via spec_from_file_location."""
    script = (
        Path(__file__).resolve().parent.parent
        / "incident-response"
        / "close-incidents.py"
    )
    spec = importlib.util.spec_from_file_location("close_incidents", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_mock_response(status_code: int, text: str = "", json_body: dict | None = None) -> MagicMock:
    """Return a MagicMock that looks like an httpx.Response (sync attrs)."""
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    resp.json.return_value = json_body if json_body is not None else {}
    return resp


def _make_mock_graph_client(http_client: MagicMock | None = None, token: str = "tok") -> MagicMock:
    """Return a MagicMock that looks like a GraphClient (with async methods)."""
    if http_client is None:
        http_client = MagicMock()

    client = MagicMock()
    client._http.return_value = http_client
    client._token = AsyncMock(return_value=token)
    # For get/patch/post, delegate to http_client's async methods by calling them directly
    # These will already be AsyncMocks set up by tests, so we just pass through
    client.get = http_client.get if isinstance(http_client.get, AsyncMock) else AsyncMock()
    client.patch = http_client.patch if isinstance(http_client.patch, AsyncMock) else AsyncMock()
    client.post = http_client.post if isinstance(http_client.post, AsyncMock) else AsyncMock()
    client.__aenter__ = AsyncMock(return_value=client)
    client.__aexit__ = AsyncMock(return_value=None)
    return client


def _is_iso_utc(value: str) -> bool:
    try:
        datetime.fromisoformat(value)
        return True
    except (ValueError, TypeError):
        return False


def _patch_common_stage(mod, monkeypatch, tmp_path):
    """Wire STAGE-path env/mocks: resolve_app_credentials, get_confidential_app,
    acquire_token_async, make_client. Fails loudly (AssertionError) if unlock_rw is
    ever awaited on this path."""
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock(side_effect=AssertionError("STAGE must never unlock_rw")))
    monkeypatch.setattr(mod, "resolve_app_credentials", MagicMock(return_value=("ro-id", "ro-secret")))
    monkeypatch.setattr(mod, "get_confidential_app", MagicMock(return_value=MagicMock()))
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(return_value="tok"))
    monkeypatch.setattr(
        mod, "write_results_csv",
        MagicMock(side_effect=lambda rows, stem, **kw: tmp_path / f"{stem}-results.csv"),
    )


def _patch_common_submit(mod, monkeypatch, tmp_path):
    """Wire SUBMIT-path env/mocks: unlock_rw, DEFENDER_RW_* creds, get_confidential_app,
    acquire_token_async, make_client."""
    monkeypatch.setenv("DEFENDER_RW_CLIENT_ID", "rw-id")
    monkeypatch.setenv("DEFENDER_RW_CLIENT_SECRET", "rw-secret")
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())
    monkeypatch.setattr(mod, "get_confidential_app", MagicMock(return_value=MagicMock()))
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(return_value="tok"))
    monkeypatch.setattr(
        mod, "write_results_csv",
        MagicMock(side_effect=lambda rows, stem, **kw: tmp_path / f"{stem}-results.csv"),
    )


class _AsyncClientCM:
    """Async context manager wrapping a pre-built mock client (mirrors make_client())."""

    def __init__(self, client):
        self._client = client

    async def __aenter__(self):
        return self._client

    async def __aexit__(self, *exc):
        return False


def _set_make_client(mod, monkeypatch, mock_client):
    """Patch the REAL transport seam a live GraphClient's ``_http()`` calls
    (``shared.platform.base.make_client``) to return this mock's underlying
    http transport -- ``mod.make_client`` is close-incidents.py's own (unused
    by GraphClient) import and patching it alone leaves every GraphClient
    built via ``_graph_for_tenant`` reaching a REAL httpx.AsyncClient."""
    import shared.platform.base as _platform_base

    def _get_transport(cfg, timeout=None):
        transport = mock_client._http()
        if not isinstance(getattr(transport, "aclose", None), AsyncMock):
            transport.aclose = AsyncMock(return_value=None)
        return transport

    monkeypatch.setattr(_platform_base, "make_client", _get_transport)


def _set_argv(monkeypatch, *args: str) -> None:
    monkeypatch.setattr(sys, "argv", ["close-incidents.py", *args])


# ---------------------------------------------------------------------------
# _close_payload
# ---------------------------------------------------------------------------

def test_close_payload_sets_status_resolved():
    mod = _import_module()
    payload = mod._close_payload("truePositive", "multiStagedAttack", "")
    assert payload["status"] == "resolved"
    assert payload["classification"] == "truePositive"
    assert payload["determination"] == "multiStagedAttack"


def test_close_payload_omits_empty_resolving_comment():
    mod = _import_module()
    payload = mod._close_payload("truePositive", "multiStagedAttack", "")
    assert "resolvingComment" not in payload

    payload_with_comment = mod._close_payload("truePositive", "multiStagedAttack", "reviewed")
    assert payload_with_comment["resolvingComment"] == "reviewed"


# ---------------------------------------------------------------------------
# Determination pairing table
# ---------------------------------------------------------------------------

def test_determination_choices_match_the_pairing_table():
    mod = _import_module()
    fp = mod._CLASSIFICATION_DETERMINATIONS["falsePositive"]
    assert set(fp) == {"notMalicious", "notEnoughDataToValidate", "other"}

    informational = mod._CLASSIFICATION_DETERMINATIONS["informationalExpectedActivity"]
    assert "confirmedActivity" in informational

    for determinations in mod._CLASSIFICATION_DETERMINATIONS.values():
        assert "confirmedUserActivity" not in determinations
        assert "apt" not in determinations
        assert "securityPersonnel" not in determinations


def test_mismatched_classification_determination_rejected(monkeypatch):
    mod = _import_module()
    _set_argv(
        monkeypatch,
        "--dry-run", "--tenant-ids", "11111111-1111-1111-1111-111111111111",
        "--classification", "falsePositive", "--determination", "multiStagedAttack",
    )
    with pytest.raises(SystemExit):
        mod._parse_args()


# ---------------------------------------------------------------------------
# _list_incidents
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_list_request_sends_prefer_include_unknown_enum_members():
    mod = _import_module()
    resp = _make_mock_response(200, json_body={"value": []})
    http_client = MagicMock()
    http_client.get = AsyncMock(return_value=resp)
    mock_client = _make_mock_graph_client(http_client)

    await mod._list_incidents(
        mock_client, "tenant-a", odata_filter="status eq 'active'",
    )

    _, kwargs = http_client.get.call_args
    assert "include-unknown-enum-members" in kwargs["headers"]["Prefer"]


@pytest.mark.asyncio
async def test_list_incidents_paginates_next_link():
    """Fixture note (R-14/R-SEAM(a)): the nextLink is same-origin with the real
    Graph v1.0 base -- a real Graph response's nextLink is always same-origin;
    the pre-migration fixture used a toy cross-origin-looking value
    ("https://graph/next") that no real API response could ever produce. Once
    _list_incidents is migrated onto shared.pagination.paginate_graph, that toy
    value is correctly rejected by paginate_graph's own same-origin guard (new,
    desired safety -- see test_foreign_nextlink_raises_pagination_error below)
    -- this is a fixture-data correction, not a behavior-assertion change; the
    assertions below (item ids, call count) are unchanged."""
    mod = _import_module()
    page1 = _make_mock_response(200, json_body={
        "value": [{"id": "1"}],
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/security/incidents?$skiptoken=p2",
    })
    page2 = _make_mock_response(200, json_body={"value": [{"id": "2"}]})
    http_client = MagicMock()
    http_client.get = AsyncMock(side_effect=[page1, page2])
    mock_client = _make_mock_graph_client(http_client)

    incidents = await mod._list_incidents(
        mock_client, "tenant-a", odata_filter="status eq 'active'",
    )
    assert [i["id"] for i in incidents] == ["1", "2"]
    assert mock_client.get.call_count == 2


@pytest.mark.asyncio
async def test_list_incidents_sends_prefer_header_on_every_page():
    """New: the Prefer header must be present on page 2 as well as
    page 1 -- test_list_request_sends_prefer_include_unknown_enum_members only
    ever exercises a single page."""
    mod = _import_module()
    page1 = _make_mock_response(200, json_body={
        "value": [{"id": "1"}],
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/security/incidents?$skiptoken=p2",
    })
    page2 = _make_mock_response(200, json_body={"value": [{"id": "2"}]})
    http_client = MagicMock()
    http_client.get = AsyncMock(side_effect=[page1, page2])
    mock_client = _make_mock_graph_client(http_client)

    await mod._list_incidents(mock_client, "tenant-a", odata_filter="status eq 'active'")

    assert http_client.get.call_count == 2
    for call in http_client.get.call_args_list:
        assert "include-unknown-enum-members" in call.kwargs["headers"]["Prefer"]


@pytest.mark.asyncio
async def test_list_incidents_row_limit_stops_early():
    """New: row_limit must stop consumption before a second page is
    ever fetched once enough rows have accumulated on page 1 alone."""
    mod = _import_module()
    page1 = _make_mock_response(200, json_body={
        "value": [{"id": "1"}, {"id": "2"}],
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/security/incidents?$skiptoken=p2",
    })
    http_client = MagicMock()
    http_client.get = AsyncMock(return_value=page1)
    mock_client = _make_mock_graph_client(http_client)

    incidents = await mod._list_incidents(
        mock_client, "tenant-a", odata_filter="status eq 'active'", row_limit=1,
    )
    assert [i["id"] for i in incidents] == ["1"]
    assert http_client.get.call_count == 1, "row_limit=1 must never fetch a second page"


@pytest.mark.asyncio
async def test_list_incidents_429_then_200_on_page_two_returns_all_rows(monkeypatch):
    """New: a 429-then-200 sequence on the SECOND page (not the
    first) still returns every row across both pages -- exercises
    paginate_graph's own retry_send backoff for a page beyond the first."""
    import asyncio

    mod = _import_module()
    sleep_calls: list[float] = []

    async def _fake_sleep(seconds: float) -> None:
        sleep_calls.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", _fake_sleep)

    page1 = _make_mock_response(200, json_body={
        "value": [{"id": "1"}],
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/security/incidents?$skiptoken=p2",
    })
    throttled = _make_mock_response(429, text="Too Many Requests")
    throttled.headers = httpx.Headers({"Retry-After-Ms": "50"})
    page2 = _make_mock_response(200, json_body={"value": [{"id": "2"}]})
    page2.headers = httpx.Headers({})

    http_client = MagicMock()
    http_client.get = AsyncMock(side_effect=[page1, throttled, page2])
    mock_client = _make_mock_graph_client(http_client)

    incidents = await mod._list_incidents(
        mock_client, "tenant-a", odata_filter="status eq 'active'",
    )

    assert [i["id"] for i in incidents] == ["1", "2"]
    assert http_client.get.call_count == 3
    assert sleep_calls, "retry_send must back off between the 429 and the retry"


# ---------------------------------------------------------------------------
# _patch_incident
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_dry_run_never_calls_patch():
    mod = _import_module()
    mock_client = MagicMock()
    mock_client.patch = AsyncMock(side_effect=AssertionError("must not PATCH in dry-run"))

    row = await mod._patch_incident(mock_client, "tok", "tenant-a", "29", {"status": "resolved"}, dry_run=True)

    mock_client.patch.assert_not_called()
    assert row["status"] == "dry-run"


@pytest.mark.asyncio
async def test_dry_run_row_status_is_dry_run():
    mod = _import_module()
    mock_client = MagicMock()
    row = await mod._patch_incident(mock_client, "tok", "tenant-a", "29", {}, dry_run=True)
    assert row["status"] == "dry-run"
    assert row["tenant_id"] == "tenant-a"
    assert row["incident_id"] == "29"


@pytest.mark.asyncio
async def test_submit_patch_url_is_graph_v1_security_incidents():
    mod = _import_module()
    resp = _make_mock_response(200)
    mock_client = MagicMock()
    mock_client.patch = AsyncMock(return_value=resp)

    await mod._patch_incident(mock_client, "tok", "tenant-a", "29", {"status": "resolved"}, dry_run=False)

    args, kwargs = mock_client.patch.call_args
    assert args[0] == "https://graph.microsoft.com/v1.0/security/incidents/29"


@pytest.mark.asyncio
async def test_patch_200_returns_ok_row():
    mod = _import_module()
    resp = _make_mock_response(200)
    mock_client = MagicMock()
    mock_client.patch = AsyncMock(return_value=resp)

    row = await mod._patch_incident(mock_client, "tok", "tenant-a", "29", {}, dry_run=False)
    assert row["status"] == "ok"


@pytest.mark.asyncio
async def test_patch_403_returns_error_row_with_detail():
    mod = _import_module()
    resp = _make_mock_response(403, text="Forbidden")
    mock_client = MagicMock()
    mock_client.patch = AsyncMock(return_value=resp)

    row = await mod._patch_incident(mock_client, "tok", "tenant-a", "29", {}, dry_run=False)
    assert row["status"] == "error"
    assert row["detail"].startswith("HTTP 403:")


@pytest.mark.asyncio
async def test_second_patch_on_resolved_incident_is_ok():
    """Idempotency edge (CLOSE-01): a 200 for an already-resolved incident is still ok."""
    mod = _import_module()
    resp = _make_mock_response(200, json_body={"status": "resolved"})
    mock_client = MagicMock()
    mock_client.patch = AsyncMock(return_value=resp)

    row = await mod._patch_incident(mock_client, "tok", "tenant-a", "29", {}, dry_run=False)
    assert row["status"] == "ok"


@pytest.mark.asyncio
async def test_interrupted_run_keeps_rows_for_attempted_only():
    """Concurrency edge (CLOSE-01): each incident is isolated -- no cross-incident
    transaction and no implicit retry. One incident's failure produces exactly one
    error row and never blocks the incidents processed before or after it."""
    mod = _import_module()
    ok_resp = _make_mock_response(200)
    mock_client = MagicMock()
    mock_client.patch = AsyncMock(side_effect=[ok_resp, ok_resp, httpx.RequestError("network down")])

    rows = []
    for incident_id in ("1", "2", "3"):
        row = await mod._patch_incident(mock_client, "tok", "tenant-a", incident_id, {}, dry_run=False)
        rows.append(row)

    assert len(rows) == 3
    assert [r["status"] for r in rows] == ["ok", "ok", "error"]


@pytest.mark.asyncio
async def test_every_row_has_parseable_timestamp_utc():
    mod = _import_module()
    resp = _make_mock_response(200)
    mock_client = MagicMock()
    mock_client.patch = AsyncMock(return_value=resp)
    row = await mod._patch_incident(mock_client, "tok", "tenant-a", "29", {}, dry_run=False)
    assert _is_iso_utc(row["timestamp_utc"])


@pytest.mark.asyncio
async def test_patch_and_retry_honors_429_backoff_then_ok(monkeypatch):
    """13-VALIDATION.md map row 'patch_and_retry' (CLOSE-01): a mocked 429-then-200
    sequence exercises retry_send's OWN backoff loop (not a client-level retry
    wrapper) -- exactly two HTTP calls, a real sleep between them, and a final 'ok'
    row. asyncio.sleep is stubbed so the real (>=1s, per shared/http.py's floor)
    backoff wait doesn't slow the suite -- the same pattern tests/test_pim_request_delay.py
    already uses for retry_send-adjacent code."""
    import asyncio

    mod = _import_module()

    sleep_calls: list[float] = []

    async def _fake_sleep(seconds: float) -> None:
        sleep_calls.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", _fake_sleep)

    throttled = _make_mock_response(429, text="Too Many Requests")
    throttled.headers = httpx.Headers({"Retry-After-Ms": "50"})
    ok_resp = _make_mock_response(200)
    ok_resp.headers = httpx.Headers({})

    mock_client = MagicMock()
    mock_client.patch = AsyncMock(side_effect=[throttled, ok_resp])

    row = await mod._patch_incident(mock_client, "tok", "tenant-a", "29", {}, dry_run=False)

    assert mock_client.patch.call_count == 2, "retry_send must retry once after a 429 with a parseable throttle header"
    assert sleep_calls, "retry_send must actually back off (sleep) between the 429 and the retry"
    assert row["status"] == "ok"


# ---------------------------------------------------------------------------
# _load_frozen_targets — the (tenant_id, incident_id) identity
# ---------------------------------------------------------------------------

def test_frozen_identity_is_tenant_and_incident_pair(tmp_path):
    mod = _import_module()
    csv_path = tmp_path / "frozen.csv"
    csv_path.write_text(
        "tenant_id,incident_id\n"
        "tenant-a,29\n"
        "tenant-b,29\n",
        encoding="utf-8",
    )
    targets = mod._load_frozen_targets(csv_path)
    assert targets == [("tenant-a", "29"), ("tenant-b", "29")]


def test_empty_frozen_csv_is_hard_error(tmp_path):
    mod = _import_module()
    csv_path = tmp_path / "frozen.csv"
    csv_path.write_text("tenant_id,incident_id\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        mod._load_frozen_targets(csv_path)


# ---------------------------------------------------------------------------
# STAGE / SUBMIT credential-path split (main())
# ---------------------------------------------------------------------------

_STATUS_FILTER_JSON = (
    '{"op":"and","children":[{"field":"status","operator":"in",'
    '"value":["active","inProgress","awaitingAction"]}]}'
)


@pytest.mark.asyncio
async def test_stage_never_calls_unlock_rw(monkeypatch, tmp_path):
    mod = _import_module()
    _patch_common_stage(mod, monkeypatch, tmp_path)
    resp = _make_mock_response(200, json_body={"value": []})
    http_client = MagicMock()
    http_client.get = AsyncMock(return_value=resp)
    mock_client = _make_mock_graph_client(http_client)
    _set_make_client(mod, monkeypatch, mock_client)

    _set_argv(
        monkeypatch,
        "--dry-run", "--tenant-ids", "11111111-1111-1111-1111-111111111111",
        "--filter-json", _STATUS_FILTER_JSON,
        "--classification", "truePositive", "--determination", "multiStagedAttack",
    )

    rc = await mod.main()
    assert rc == 0
    mod.resolve_app_credentials.assert_called_once_with(["DEFENDER_RO", "DEFENDER_RW"])


@pytest.mark.asyncio
async def test_submit_calls_unlock_rw_before_reading_rw_creds(monkeypatch, tmp_path):
    mod = _import_module()
    monkeypatch.delenv("DEFENDER_RW_CLIENT_ID", raising=False)
    monkeypatch.delenv("DEFENDER_RW_CLIENT_SECRET", raising=False)
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())

    async def _unlock_and_set_env():
        monkeypatch.setenv("DEFENDER_RW_CLIENT_ID", "rw-id")
        monkeypatch.setenv("DEFENDER_RW_CLIENT_SECRET", "rw-secret")

    monkeypatch.setattr(mod, "unlock_rw", AsyncMock(side_effect=_unlock_and_set_env))
    monkeypatch.setattr(mod, "get_confidential_app", MagicMock(return_value=MagicMock()))
    monkeypatch.setattr(mod, "acquire_token_async", AsyncMock(return_value="tok"))
    monkeypatch.setattr(
        mod, "_resolve_tenant_name",
        AsyncMock(side_effect=lambda client, token, tenant_id: tenant_id),
    )
    monkeypatch.setattr(
        mod, "write_results_csv",
        MagicMock(side_effect=lambda rows, stem, **kw: tmp_path / f"{stem}-results.csv"),
    )
    resp = _make_mock_response(200)
    http_client = MagicMock()
    http_client.patch = AsyncMock(return_value=resp)
    mock_client = _make_mock_graph_client(http_client)
    _set_make_client(mod, monkeypatch, mock_client)

    csv_path = tmp_path / "frozen.csv"
    csv_path.write_text("tenant_id,incident_id\ntenant-a,29\n", encoding="utf-8")

    _set_argv(
        monkeypatch,
        "--execute", "--yes", "--incident-ids-csv", str(csv_path),
        "--classification", "truePositive", "--determination", "multiStagedAttack",
    )

    # If main() read the creds before unlock_rw(), getenv_required would sys.exit
    # (the env vars are unset until unlock_rw's side_effect sets them) -- reaching a
    # normal return therefore proves unlock_rw ran first.
    rc = await mod.main()
    assert rc == 0
    mod.unlock_rw.assert_awaited_once()


@pytest.mark.asyncio
async def test_submit_patches_exactly_the_frozen_ids(monkeypatch, tmp_path):
    mod = _import_module()
    _patch_common_submit(mod, monkeypatch, tmp_path)
    monkeypatch.setattr(
        mod, "_resolve_tenant_name",
        AsyncMock(side_effect=lambda client, token, tenant_id: tenant_id),
    )
    resp = _make_mock_response(200)
    http_client = MagicMock()
    http_client.patch = AsyncMock(return_value=resp)
    mock_client = _make_mock_graph_client(http_client)
    _set_make_client(mod, monkeypatch, mock_client)

    csv_path = tmp_path / "frozen.csv"
    csv_path.write_text(
        "tenant_id,incident_id\n"
        "tenant-a,29\n"
        "tenant-a,30\n",
        encoding="utf-8",
    )

    _set_argv(
        monkeypatch,
        "--execute", "--yes", "--incident-ids-csv", str(csv_path),
        "--classification", "truePositive", "--determination", "multiStagedAttack",
    )

    rc = await mod.main()
    assert rc == 0
    assert mock_client.patch.call_count == 2
    patched_urls = [c.args[0] for c in mock_client.patch.call_args_list]
    assert patched_urls == [
        "https://graph.microsoft.com/v1.0/security/incidents/29",
        "https://graph.microsoft.com/v1.0/security/incidents/30",
    ]


@pytest.mark.asyncio
async def test_exact_id_set_submit_never_requeries_graph(monkeypatch, tmp_path):
    """13-VALIDATION.md map row 'exact_id_set' (CLOSE-07): SUBMIT operates on
    EXACTLY the frozen (tenant_id, incident_id) set -- combines the exact-PATCH-set
    guarantee (test_submit_patches_exactly_the_frozen_ids) with the no-re-query
    guarantee (test_submit_path_never_calls_evaluate_tree) into one assertion: the
    patched ID set equals the frozen set exactly, and SUBMIT never issues a single
    GET against Graph (no re-query means literally zero GET calls, not just 'the
    filter tree is skipped')."""
    mod = _import_module()
    _patch_common_submit(mod, monkeypatch, tmp_path)
    monkeypatch.setattr(
        mod, "_resolve_tenant_name",
        AsyncMock(side_effect=lambda client, token, tenant_id: tenant_id),
    )
    resp = _make_mock_response(200)
    http_client = MagicMock()
    http_client.patch = AsyncMock(return_value=resp)
    mock_client = _make_mock_graph_client(http_client)
    mock_client.get = AsyncMock(side_effect=AssertionError("SUBMIT must never GET/re-query Graph"))
    _set_make_client(mod, monkeypatch, mock_client)

    csv_path = tmp_path / "frozen.csv"
    csv_path.write_text(
        "tenant_id,incident_id\n"
        "tenant-a,29\n"
        "tenant-a,30\n",
        encoding="utf-8",
    )

    _set_argv(
        monkeypatch,
        "--execute", "--yes", "--incident-ids-csv", str(csv_path),
        "--classification", "truePositive", "--determination", "multiStagedAttack",
    )

    rc = await mod.main()
    assert rc == 0
    mock_client.get.assert_not_called()
    patched_ids = {c.args[0].rsplit("/", 1)[-1] for c in mock_client.patch.call_args_list}
    assert patched_ids == {"29", "30"}


# ---------------------------------------------------------------------------
# Tenant candidate resolution
# ---------------------------------------------------------------------------

def test_split_tenant_values_dedupes_and_preserves_order():
    mod = _import_module()
    result = mod._split_tenant_values(["a,b; c", "b"])
    assert result == ["a", "b", "c"]


def test_validate_tenant_ids_rejects_non_guid():
    mod = _import_module()
    with pytest.raises(SystemExit):
        mod._validate_tenant_ids(["not-a-guid"])


def test_resolve_tenant_ids_prefers_explicit_flag(monkeypatch):
    mod = _import_module()
    monkeypatch.setenv("AZURE_TENANT_IDS", "22222222-2222-2222-2222-222222222222")
    args = SimpleNamespace(tenant_ids="11111111-1111-1111-1111-111111111111")
    tenants = mod._resolve_tenant_ids(args)
    assert tenants == ["11111111-1111-1111-1111-111111111111"]


def test_resolve_tenant_ids_falls_back_to_singular(monkeypatch):
    mod = _import_module()
    monkeypatch.delenv("AZURE_TENANT_IDS", raising=False)
    monkeypatch.setenv("DEFENDER_TENANT_ID", "33333333-3333-3333-3333-333333333333")
    args = SimpleNamespace(tenant_ids=None)
    tenants = mod._resolve_tenant_ids(args)
    assert tenants == ["33333333-3333-3333-3333-333333333333"]


# ---------------------------------------------------------------------------
# Live tenant display-name resolution
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_resolve_tenant_name_returns_display_name():
    mod = _import_module()
    resp = _make_mock_response(200, json_body={"value": [{"displayName": "Contoso"}]})
    http_client = MagicMock()
    http_client.get = AsyncMock(return_value=resp)
    mock_client = _make_mock_graph_client(http_client)

    name = await mod._resolve_tenant_name(mock_client, "tok", "tenant-a")
    assert name == "Contoso"


@pytest.mark.asyncio
async def test_resolve_tenant_name_degrades_to_no_name_never_the_tenant_id():
    mod = _import_module()

    resp_403 = MagicMock()
    resp_403.raise_for_status.side_effect = httpx.HTTPStatusError(
        "403", request=MagicMock(), response=MagicMock(),
    )
    http_client = MagicMock()
    http_client.get = AsyncMock(return_value=resp_403)
    mock_client = _make_mock_graph_client(http_client)
    name = await mod._resolve_tenant_name(mock_client, "tok", "tenant-a")
    assert name == ""        # no name: the tenant id is never used as a name

    resp_empty = _make_mock_response(200, json_body={"value": []})
    mock_client2 = MagicMock()
    mock_client2.get = AsyncMock(return_value=resp_empty)
    name2 = await mod._resolve_tenant_name(mock_client2, "tok", "tenant-b")
    assert name2 == ""


@pytest.mark.asyncio
async def test_submit_resolves_tenant_name_without_a_second_token_acquisition(monkeypatch, tmp_path):
    """T-13-03 refinement: submit_incidents's per-tenant token (acquired once, reused
    for every _patch_incident call) must also be the token _resolve_tenant_name's GET
    /organization uses -- not a second, redundant _token() acquisition. Exercises the
    REAL _resolve_tenant_name (never monkeypatched here) against a
    create_autospec(GraphClient, instance=True) whose ._token()/._http() are faked."""
    from unittest.mock import create_autospec

    mod = _import_module()
    _patch_common_submit(mod, monkeypatch, tmp_path)

    from shared.platform.graph import GraphClient
    mock_graph = create_autospec(GraphClient, instance=True)
    mock_graph.__aenter__ = AsyncMock(return_value=mock_graph)
    mock_graph.__aexit__ = AsyncMock(return_value=None)

    token_calls: list = []

    async def _token():
        token_calls.append(1)
        return "tok-a"
    mock_graph._token = _token

    org_resp = _make_mock_response(200, json_body={"value": [{"displayName": "Contoso"}]})
    patch_resp = _make_mock_response(200)
    http_client = MagicMock()
    http_client.get = AsyncMock(return_value=org_resp)
    http_client.patch = AsyncMock(return_value=patch_resp)
    http_client.aclose = AsyncMock(return_value=None)
    mock_graph._http = MagicMock(return_value=http_client)
    # Override the get method to use retry_send with our mocked http_client
    # This simulates the real GraphClient.get() which calls _token() then retry_send()
    async def mock_get(path, **kwargs):
        token = await mock_graph._token()
        http = mock_graph._http()
        return await mod.retry_send(http, "get", f"https://graph.microsoft.com/v1.0{path}",
                                     headers=mod.bearer_headers(token), **kwargs)
    mock_graph.get = mock_get

    monkeypatch.setattr(mod, "_graph_for_tenant", lambda *a, **k: mock_graph)

    csv_path = tmp_path / "frozen.csv"
    csv_path.write_text("tenant_id,incident_id\ntenant-a,1\n", encoding="utf-8")
    _set_argv(
        monkeypatch,
        "--execute", "--yes", "--incident-ids-csv", str(csv_path),
        "--classification", "truePositive", "--determination", "multiStagedAttack",
    )

    rc = await mod.main()

    assert rc == 0
    assert len(token_calls) == 1, (
        f"expected exactly 1 _token() acquisition (reused for both the /organization "
        f"GET and the PATCH), got {len(token_calls)}"
    )


# ---------------------------------------------------------------------------
# Multi-tenant SUBMIT isolation
# ---------------------------------------------------------------------------

def _get_app_marking_tenant(tenant_id, client_id, client_secret, cfg):
    m = MagicMock()
    m._tenant_marker = tenant_id
    return m


def _patch_graph_auth(mod, monkeypatch, *, get_confidential_app=None, acquire_token_async=None):
    """Patch app/token acquisition for BOTH names that matter: close-incidents.py's
    own module attribute (read by ``_graph_for_tenant``) AND shared.platform.graph's
    own imported copy (read internally by a real ``GraphClient._token()`` -- a
    separate name binding close-incidents.py's own monkeypatch never reaches)."""
    import shared.platform.graph as _graph_module
    if get_confidential_app is not None:
        monkeypatch.setattr(mod, "get_confidential_app", get_confidential_app)
        monkeypatch.setattr(_graph_module, "get_confidential_app", get_confidential_app)
    if acquire_token_async is not None:
        monkeypatch.setattr(mod, "acquire_token_async", acquire_token_async)
        monkeypatch.setattr(_graph_module, "acquire_token_async", acquire_token_async)


@pytest.mark.asyncio
async def test_one_app_and_token_per_tenant(monkeypatch, tmp_path):
    mod = _import_module()
    _patch_common_submit(mod, monkeypatch, tmp_path)
    _patch_graph_auth(
        mod, monkeypatch,
        get_confidential_app=mod.get_confidential_app,
        acquire_token_async=mod.acquire_token_async,
    )
    resp = _make_mock_response(200)
    http_client = MagicMock()
    http_client.patch = AsyncMock(return_value=resp)
    mock_client = _make_mock_graph_client(http_client)
    _set_make_client(mod, monkeypatch, mock_client)
    monkeypatch.setattr(
        mod, "_resolve_tenant_name",
        AsyncMock(side_effect=lambda client, token, tenant_id: tenant_id),
    )

    csv_path = tmp_path / "frozen.csv"
    csv_path.write_text(
        "tenant_id,incident_id\n"
        "tenant-a,1\n"
        "tenant-a,2\n"
        "tenant-b,3\n",
        encoding="utf-8",
    )
    _set_argv(
        monkeypatch,
        "--execute", "--yes", "--incident-ids-csv", str(csv_path),
        "--classification", "truePositive", "--determination", "multiStagedAttack",
    )

    rc = await mod.main()
    assert rc == 0
    assert mod.get_confidential_app.call_count == 2
    assert mod.acquire_token_async.call_count == 2


@pytest.mark.asyncio
async def test_patch_uses_the_row_own_tenant_token(monkeypatch, tmp_path):
    mod = _import_module()
    _patch_common_submit(mod, monkeypatch, tmp_path)

    async def _acquire(app, scopes):
        return f"tok-for-{app._tenant_marker}"

    _patch_graph_auth(
        mod, monkeypatch,
        get_confidential_app=_get_app_marking_tenant,
        acquire_token_async=_acquire,
    )
    monkeypatch.setattr(
        mod, "_resolve_tenant_name",
        AsyncMock(side_effect=lambda client, token, tenant_id: tenant_id),
    )

    resp = _make_mock_response(200)
    http_client = MagicMock()
    http_client.patch = AsyncMock(return_value=resp)
    mock_client = _make_mock_graph_client(http_client)
    _set_make_client(mod, monkeypatch, mock_client)

    csv_path = tmp_path / "frozen.csv"
    csv_path.write_text(
        "tenant_id,incident_id\n"
        "tenant-a,1\n"
        "tenant-b,2\n",
        encoding="utf-8",
    )
    _set_argv(
        monkeypatch,
        "--execute", "--yes", "--incident-ids-csv", str(csv_path),
        "--classification", "truePositive", "--determination", "multiStagedAttack",
    )

    rc = await mod.main()
    assert rc == 0
    calls = mock_client.patch.call_args_list
    assert calls[0].kwargs["headers"]["Authorization"] == "Bearer tok-for-tenant-a"
    assert calls[1].kwargs["headers"]["Authorization"] == "Bearer tok-for-tenant-b"


@pytest.mark.asyncio
async def test_failing_tenant_does_not_abort_other_tenants(monkeypatch, tmp_path):
    mod = _import_module()
    _patch_common_submit(mod, monkeypatch, tmp_path)

    async def _acquire(app, scopes):
        if app._tenant_marker == "tenant-a":
            raise mod.AuthError("boom")
        return "tok-b"

    _patch_graph_auth(
        mod, monkeypatch,
        get_confidential_app=_get_app_marking_tenant,
        acquire_token_async=_acquire,
    )
    monkeypatch.setattr(
        mod, "_resolve_tenant_name",
        AsyncMock(side_effect=lambda client, token, tenant_id: tenant_id),
    )

    resp = _make_mock_response(200)
    http_client = MagicMock()
    http_client.patch = AsyncMock(return_value=resp)
    mock_client = _make_mock_graph_client(http_client)
    _set_make_client(mod, monkeypatch, mock_client)

    captured = {}

    def _capture(rows, stem, **kw):
        captured["rows"] = rows
        return tmp_path / f"{stem}-results.csv"

    monkeypatch.setattr(mod, "write_results_csv", MagicMock(side_effect=_capture))

    csv_path = tmp_path / "frozen.csv"
    csv_path.write_text(
        "tenant_id,incident_id\n"
        "tenant-a,1\n"
        "tenant-a,2\n"
        "tenant-b,3\n",
        encoding="utf-8",
    )
    _set_argv(
        monkeypatch,
        "--execute", "--yes", "--incident-ids-csv", str(csv_path),
        "--classification", "truePositive", "--determination", "multiStagedAttack",
    )

    rc = await mod.main()
    assert rc == 1
    rows = captured["rows"]
    a_rows = [r for r in rows if r["tenant_id"] == "tenant-a"]
    b_rows = [r for r in rows if r["tenant_id"] == "tenant-b"]
    assert len(a_rows) == 2
    assert len(b_rows) == 1
    assert all(r["status"] == "error" for r in a_rows)
    assert all(r["status"] == "ok" for r in b_rows)


@pytest.mark.asyncio
async def test_submit_groups_interleaved_tenants_preserving_first_appearance_order(monkeypatch, tmp_path):
    """A frozen CSV that interleaves two tenants' rows still PATCHes every incident
    of a tenant contiguously (tenant-a's rows, then tenant-b's), not round-robin in
    raw file order -- token/app acquisition happens once per tenant, not per row."""
    mod = _import_module()
    _patch_common_submit(mod, monkeypatch, tmp_path)
    monkeypatch.setattr(
        mod, "_resolve_tenant_name",
        AsyncMock(side_effect=lambda client, token, tenant_id: tenant_id),
    )
    resp = _make_mock_response(200)
    http_client = MagicMock()
    http_client.patch = AsyncMock(return_value=resp)
    mock_client = _make_mock_graph_client(http_client)
    _set_make_client(mod, monkeypatch, mock_client)

    csv_path = tmp_path / "frozen.csv"
    csv_path.write_text(
        "tenant_id,incident_id\n"
        "tenant-a,1\n"
        "tenant-b,2\n"
        "tenant-a,3\n",
        encoding="utf-8",
    )
    _set_argv(
        monkeypatch,
        "--execute", "--yes", "--incident-ids-csv", str(csv_path),
        "--classification", "truePositive", "--determination", "multiStagedAttack",
    )

    rc = await mod.main()
    assert rc == 0
    patched_urls = [c.args[0] for c in mock_client.patch.call_args_list]
    assert patched_urls == [
        "https://graph.microsoft.com/v1.0/security/incidents/1",
        "https://graph.microsoft.com/v1.0/security/incidents/3",
        "https://graph.microsoft.com/v1.0/security/incidents/2",
    ]
    # get_confidential_app is called once per tenant, not once per row.
    assert mod.get_confidential_app.call_count == 2


@pytest.mark.asyncio
async def test_stage_preview_rows_carry_tenant_name(monkeypatch, tmp_path):
    mod = _import_module()
    _patch_common_stage(mod, monkeypatch, tmp_path)
    monkeypatch.setattr(
        mod, "_resolve_tenant_name",
        AsyncMock(side_effect=lambda client, token, tenant_id: "Contoso"),
    )
    resp = _make_mock_response(200, json_body={"value": [{"id": "29", "displayName": "x"}]})
    http_client = MagicMock()
    http_client.get = AsyncMock(return_value=resp)
    mock_client = _make_mock_graph_client(http_client)
    _set_make_client(mod, monkeypatch, mock_client)

    captured = {}

    def _capture(rows, stem, **kw):
        captured["rows"] = rows
        return tmp_path / f"{stem}-results.csv"

    monkeypatch.setattr(mod, "write_results_csv", MagicMock(side_effect=_capture))

    _set_argv(
        monkeypatch,
        "--dry-run", "--tenant-ids", "11111111-1111-1111-1111-111111111111",
        "--filter-json", _STATUS_FILTER_JSON,
        "--classification", "truePositive", "--determination", "multiStagedAttack",
    )

    rc = await mod.main()
    assert rc == 0
    assert captured["rows"][0]["tenant_name"] == "Contoso"


# ---------------------------------------------------------------------------
# Filter-tree schema, evaluator core, server/client split, logging
# ---------------------------------------------------------------------------

def test_empty_tree_rejected():
    mod = _import_module()
    with pytest.raises(ValueError):
        mod.validate_tree(None)
    with pytest.raises(ValueError):
        mod.validate_tree({})
    with pytest.raises(ValueError):
        mod.validate_tree({"op": "and", "children": []})


def test_nested_zero_leaf_tree_rejected():
    mod = _import_module()
    with pytest.raises(ValueError):
        mod.validate_tree({
            "op": "and",
            "children": [
                {"op": "or", "children": [{"op": "and", "children": []}]},
            ],
        })


def test_not_requires_exactly_one_child():
    mod = _import_module()
    leaf = {"field": "status", "operator": "eq", "value": "active"}
    with pytest.raises(ValueError):
        mod.validate_tree({"op": "not", "children": []})
    with pytest.raises(ValueError):
        mod.validate_tree({"op": "not", "children": [leaf, leaf]})
    # Exactly one child is fine.
    mod.validate_tree({"op": "not", "children": [leaf]})


def test_unknown_field_rejected():
    mod = _import_module()
    with pytest.raises(ValueError):
        mod.validate_tree({
            "op": "and",
            "children": [{"field": "nope", "operator": "eq", "value": "x"}],
        })


def test_unknown_operator_rejected():
    mod = _import_module()
    with pytest.raises(ValueError):
        mod.validate_tree({
            "op": "and",
            "children": [{"field": "status", "operator": "ne", "value": "active"}],
        })


def test_and_or_not_semantics(monkeypatch):
    mod = _import_module()
    # Stub leaf evaluator: matches when incident["flag"] == value.
    monkeypatch.setattr(
        mod, "_LEAF_EVALUATORS",
        {"flag": lambda incident, op, value, ctx: incident.get("flag") == value},
    )
    incident = {"flag": "yes"}

    and_tree = {"op": "and", "children": [
        {"field": "flag", "operator": "eq", "value": "yes"},
        {"field": "flag", "operator": "eq", "value": "yes"},
    ]}
    assert mod.evaluate_tree(and_tree, incident, {}) is True

    and_false_tree = {"op": "and", "children": [
        {"field": "flag", "operator": "eq", "value": "yes"},
        {"field": "flag", "operator": "eq", "value": "no"},
    ]}
    assert mod.evaluate_tree(and_false_tree, incident, {}) is False

    or_tree = {"op": "or", "children": [
        {"field": "flag", "operator": "eq", "value": "no"},
        {"field": "flag", "operator": "eq", "value": "yes"},
    ]}
    assert mod.evaluate_tree(or_tree, incident, {}) is True

    not_tree = {"op": "not", "children": [
        {"field": "flag", "operator": "eq", "value": "no"},
    ]}
    assert mod.evaluate_tree(not_tree, incident, {}) is True

    # Three-level nesting: (flag==yes AND NOT(flag==no)) OR flag==no
    nested = {"op": "or", "children": [
        {"op": "and", "children": [
            {"field": "flag", "operator": "eq", "value": "yes"},
            {"op": "not", "children": [{"field": "flag", "operator": "eq", "value": "no"}]},
        ]},
        {"field": "flag", "operator": "eq", "value": "no"},
    ]}
    assert mod.evaluate_tree(nested, incident, {}) is True


def test_server_filter_pushdown_extracts_top_level_and_legs():
    mod = _import_module()
    tree = {
        "op": "and",
        "children": [
            {"field": "status", "operator": "in", "value": ["active", "inProgress"]},
            {"field": "title", "operator": "contains", "value": "phish"},
        ],
    }
    odata_filter, residual = mod._split_server_filter(tree)
    assert odata_filter is not None
    assert "status eq 'active'" in odata_filter
    assert "status eq 'inProgress'" in odata_filter
    assert mod._collect_leaf_fields(residual) == {"title"}


@pytest.mark.parametrize("tree", [
    {"op": "and", "children": [{"field": "status", "operator": "eq", "value": "active"}]},
    {"op": "and", "children": [{"field": "severity", "operator": "in", "value": ["high", "medium"]}]},
    {"op": "and", "children": [
        {"field": "status", "operator": "eq", "value": "active"},
        {"field": "severity", "operator": "eq", "value": "high"},
    ]},
    {"op": "or", "children": [
        {"field": "status", "operator": "eq", "value": "active"},
        {"field": "severity", "operator": "eq", "value": "high"},
    ]},
])
def test_server_filter_never_emits_ne_operator(tree):
    mod = _import_module()
    odata_filter, _residual = mod._split_server_filter(tree)
    assert odata_filter is None or " ne " not in odata_filter


def test_or_at_top_level_pushes_nothing():
    mod = _import_module()
    tree = {
        "op": "or",
        "children": [
            {"field": "status", "operator": "eq", "value": "active"},
            {"field": "severity", "operator": "eq", "value": "high"},
        ],
    }
    odata_filter, residual = mod._split_server_filter(tree)
    assert odata_filter is None
    assert residual == tree


def test_every_client_side_dimension_logs_once(caplog):
    mod = _import_module()
    tree = {
        "op": "and",
        "children": [
            {"field": "title", "operator": "contains", "value": "a"},
            {"field": "title", "operator": "contains", "value": "b"},
            {"field": "alert_count", "operator": "gte", "value": 3},
        ],
    }
    _odata_filter, residual = mod._split_server_filter(tree)
    with caplog.at_level("INFO"):
        mod._log_residual_dimensions(residual)
    logged_fields = {
        dim for dim in ("title", "alert_count")
        if any(dim in r.message for r in caplog.records)
    }
    assert logged_fields == {"title", "alert_count"}
    title_records = [r for r in caplog.records if "'title'" in r.message]
    assert len(title_records) == 1


def test_client_side_fallback_log_names_the_dimension(caplog):
    mod = _import_module()
    residual = {"op": "and", "children": [
        {"field": "alert_count", "operator": "gt", "value": 1},
    ]}
    with caplog.at_level("INFO"):
        mod._log_residual_dimensions(residual)
    assert any("alert_count" in r.message for r in caplog.records)


@pytest.mark.asyncio
async def test_submit_path_never_calls_evaluate_tree(monkeypatch, tmp_path):
    """SUBMIT reads the frozen CSV, never the filter tree -- evaluate_tree() must be
    structurally unreachable from the --execute code path (CLOSE-07)."""
    mod = _import_module()
    _patch_common_submit(mod, monkeypatch, tmp_path)
    monkeypatch.setattr(
        mod, "_resolve_tenant_name",
        AsyncMock(side_effect=lambda client, token, tenant_id: tenant_id),
    )
    monkeypatch.setattr(
        mod, "evaluate_tree",
        MagicMock(side_effect=AssertionError("SUBMIT must never call evaluate_tree")),
    )
    resp = _make_mock_response(200)
    http_client = MagicMock()
    http_client.patch = AsyncMock(return_value=resp)
    mock_client = _make_mock_graph_client(http_client)
    _set_make_client(mod, monkeypatch, mock_client)

    csv_path = tmp_path / "frozen.csv"
    csv_path.write_text("tenant_id,incident_id\ntenant-a,29\n", encoding="utf-8")

    # A deliberately match-nothing filter tree, present but ignored on SUBMIT.
    match_nothing = '{"op":"and","children":[{"field":"status","operator":"eq","value":"resolved"}]}'
    _set_argv(
        monkeypatch,
        "--execute", "--yes", "--incident-ids-csv", str(csv_path),
        "--filter-json", match_nothing,
        "--classification", "truePositive", "--determination", "multiStagedAttack",
    )

    rc = await mod.main()
    assert rc == 0
    mock_client.patch.assert_awaited_once()


def test_help_output_contains_filter_json():
    import subprocess
    script = Path(__file__).resolve().parent.parent / "incident-response" / "close-incidents.py"
    result = subprocess.run(
        [sys.executable, str(script), "--help"], capture_output=True, text=True, timeout=30,
    )
    assert "--filter-json" in result.stdout


# ---------------------------------------------------------------------------
# Age, title, severity/status-floor leaf predicates
# ---------------------------------------------------------------------------

def test_timespec_relative_and_absolute_agree():
    mod = _import_module()
    now = datetime(2026, 8, 25, 12, 0, 0, tzinfo=timezone.utc)
    rel = mod.resolve_timespec({"mode": "relative", "amount": 30, "unit": "d"}, now)
    abs_iso = (now - timedelta(days=30)).isoformat()
    absolute = mod.resolve_timespec({"mode": "absolute", "iso": abs_iso}, now)
    assert rel == absolute


def test_age_boundary_is_strict():
    mod = _import_module()
    now = datetime(2026, 8, 25, 12, 0, 0, tzinfo=timezone.utc)
    cutoff = mod.resolve_timespec({"mode": "relative", "amount": 30, "unit": "d"}, now)

    on_cutoff = {"createdDateTime": cutoff.isoformat()}
    just_before = {"createdDateTime": (cutoff - timedelta(microseconds=1)).isoformat()}

    ctx = {"now": now}
    assert mod._leaf_age(on_cutoff, "older_than", {"mode": "relative", "amount": 30, "unit": "d"}, ctx) is False
    assert mod._leaf_age(just_before, "older_than", {"mode": "relative", "amount": 30, "unit": "d"}, ctx) is True


def test_timespec_rejects_unknown_mode_and_unit():
    mod = _import_module()
    with pytest.raises(ValueError):
        mod.parse_timespec({"mode": "fortnight"})
    with pytest.raises(ValueError):
        mod.parse_timespec({"mode": "relative", "amount": 1, "unit": "y"})


def test_naive_datetime_treated_as_utc():
    mod = _import_module()
    parsed = mod._parse_iso_utc("2026-08-25T12:00:00")
    assert parsed.tzinfo is not None
    assert parsed.utcoffset() == timedelta(0)


def test_age_filter_matches_expected_incidents():
    """13-VALIDATION.md map row 'age_filter' (CLOSE-03): a relative AND an absolute
    age leaf, evaluated end-to-end via evaluate_tree() against a fixed 'now', each
    match an incident older than the cutoff and each correctly reject one that
    isn't -- the full leaf-through-evaluate_tree path, not just resolve_timespec's
    own cutoff-equality math (already covered by test_timespec_relative_and_absolute_agree)."""
    mod = _import_module()
    now = datetime(2026, 8, 25, 12, 0, 0, tzinfo=timezone.utc)
    old_incident = {"createdDateTime": "2026-07-01T00:00:00Z"}   # ~55 days old
    new_incident = {"createdDateTime": "2026-08-25T06:00:00Z"}   # 6 hours old
    ctx = {"now": now}

    relative_tree = {
        "field": "age", "operator": "older_than",
        "value": {"mode": "relative", "amount": 30, "unit": "d"},
    }
    assert mod.evaluate_tree(relative_tree, old_incident, ctx) is True
    assert mod.evaluate_tree(relative_tree, new_incident, ctx) is False

    absolute_tree = {
        "field": "age", "operator": "older_than",
        "value": {"mode": "absolute", "iso": "2026-07-26T12:00:00Z"},
    }
    assert mod.evaluate_tree(absolute_tree, old_incident, ctx) is True
    assert mod.evaluate_tree(absolute_tree, new_incident, ctx) is False


def test_title_empty_pattern_rejected():
    mod = _import_module()
    with pytest.raises(ValueError):
        mod.validate_tree({
            "op": "and",
            "children": [{"field": "title", "operator": "contains", "value": ""}],
        })
    with pytest.raises(ValueError):
        mod._compile_title_pattern("", False)


def test_title_missing_display_name_is_non_match():
    mod = _import_module()
    assert mod._leaf_title({}, "contains", "phish", {}) is False
    assert mod._leaf_title({"displayName": None}, "contains", "phish", {}) is False


def test_title_contains_is_case_insensitive():
    mod = _import_module()
    incident = {"displayName": "Suspicious PHISHing attempt"}
    assert mod._leaf_title(incident, "contains", "phishing", {}) is True


def test_title_filter_matches_expected_incidents():
    """13-VALIDATION.md map row 'title_filter' (CLOSE-04): a title 'contains' leaf,
    evaluated end-to-end via evaluate_tree(), matches an incident whose displayName
    contains the pattern and excludes one that doesn't -- the full leaf-through-
    evaluate_tree path, not just _leaf_title() called in isolation (already covered
    by test_title_contains_is_case_insensitive et al.)."""
    mod = _import_module()
    tree = {"field": "title", "operator": "contains", "value": "ransomware"}
    matching = {"displayName": "Possible RANSOMWARE activity on HOST-01"}
    non_matching = {"displayName": "Suspicious sign-in from unfamiliar location"}
    assert mod.evaluate_tree(tree, matching, {}) is True
    assert mod.evaluate_tree(tree, non_matching, {}) is False


def test_title_nfc_nfd_do_not_cross_match():
    import unicodedata
    mod = _import_module()
    nfc_form = unicodedata.normalize("NFC", "Cafe\u0301")
    nfd_form = unicodedata.normalize("NFD", "Cafe\u0301")
    assert nfc_form != nfd_form  # sanity: the two byte sequences genuinely differ

    incident = {"displayName": nfd_form}
    assert mod._leaf_title(incident, "contains", nfc_form, {}) is False
    incident_same_form = {"displayName": nfd_form}
    assert mod._leaf_title(incident_same_form, "contains", nfd_form, {}) is True


def test_title_regex_pattern_over_length_limit_rejected():
    mod = _import_module()
    long_pattern = "a" * (mod._TITLE_PATTERN_MAX_LEN + 1)
    with pytest.raises(ValueError):
        mod._compile_title_pattern(long_pattern, True)


def test_title_regex_timeout_is_non_match_and_warns(caplog):
    """A pathological pattern/subject pair must not hang the run -- _match_bounded()
    times out and returns False rather than blocking on a wedged regex engine."""
    mod = _import_module()

    class _SlowPattern:
        def search(self, text):
            import time
            time.sleep(1)
            return None

    with caplog.at_level("WARNING"):
        start = __import__("time").time()
        result = mod._match_bounded(_SlowPattern(), "x", timeout_s=0.05)
        elapsed = __import__("time").time() - start
    assert result is False
    assert elapsed < 3
    assert any("timed out" in r.message for r in caplog.records)


def test_title_nested_quantifier_rejected():
    mod = _import_module()
    with pytest.raises(ValueError):
        mod._compile_title_pattern(r"(a+)+$", True)


def test_severity_eq_and_in():
    mod = _import_module()
    incident = {"severity": "high"}
    assert mod._leaf_severity(incident, "eq", "high", {}) is True
    assert mod._leaf_severity(incident, "eq", "low", {}) is False
    assert mod._leaf_severity(incident, "in", ["low", "high"], {}) is True
    assert mod._leaf_severity(incident, "in", ["low", "medium"], {}) is False


def test_status_floor_survives_a_not_wrapper():
    mod = _import_module()
    incidents = [
        {"id": "1", "status": "active"},
        {"id": "2", "status": "resolved"},
    ]
    tree = {"op": "not", "children": [{"field": "status", "operator": "eq", "value": "active"}]}
    matched = [i for i in incidents if mod.evaluate_tree(tree, i, {})]
    kept = mod._apply_status_floor(matched)
    assert all(i["status"] != "resolved" for i in kept)


def test_status_floor_survives_an_or_branch():
    mod = _import_module()
    incidents = [
        {"id": "1", "status": "resolved", "severity": "low"},
        {"id": "2", "status": "active", "severity": "high"},
    ]
    tree = {"op": "or", "children": [
        {"field": "status", "operator": "eq", "value": "resolved"},
        {"field": "severity", "operator": "eq", "value": "high"},
    ]}
    matched = [i for i in incidents if mod.evaluate_tree(tree, i, {})]
    kept = mod._apply_status_floor(matched)
    assert [i["id"] for i in kept] == ["2"]


def test_status_floor_applied_even_with_no_status_leaf():
    mod = _import_module()
    incidents = [
        {"id": "1", "status": "resolved", "severity": "high"},
        {"id": "2", "status": "active", "severity": "high"},
    ]
    tree = {"op": "and", "children": [{"field": "severity", "operator": "eq", "value": "high"}]}
    matched = [i for i in incidents if mod.evaluate_tree(tree, i, {})]
    kept = mod._apply_status_floor(matched)
    assert [i["id"] for i in kept] == ["2"]


def test_status_floor_preserves_unknown_status_value():
    mod = _import_module()
    incidents = [{"id": "1", "status": "someFutureState"}]
    kept = mod._apply_status_floor(incidents)
    assert [i["id"] for i in kept] == ["1"]


def test_redirected_incident_dropped_with_log(caplog):
    mod = _import_module()
    incidents = [
        {"id": "1", "status": "redirected", "redirectIncidentId": "99"},
        {"id": "2", "status": "active"},
    ]
    with caplog.at_level("INFO"):
        kept = mod._apply_status_floor(incidents)
    assert [i["id"] for i in kept] == ["2"]
    assert any("redirected" in r.message and "1" in r.message for r in caplog.records)


def test_no_threadpoolexecutor_used():
    text = Path("incident-response/close-incidents.py").read_text(encoding="utf-8")
    forbidden = "ThreadPool" + "Executor"
    assert forbidden not in text


def test_no_unicodedata_used():
    text = Path("incident-response/close-incidents.py").read_text(encoding="utf-8")
    forbidden = "unicode" + "data"
    assert forbidden not in text


# ---------------------------------------------------------------------------
# Alert-count / product / analytic-rule via $expand=alerts
# ---------------------------------------------------------------------------

def _incident_with_alerts(n: int, **extra) -> dict:
    incident = {"id": "1", "alerts": [{"id": str(i)} for i in range(n)]}
    incident.update(extra)
    return incident


def test_alert_count_gte_boundary():
    mod = _import_module()
    assert mod._leaf_alert_count(_incident_with_alerts(3), "gte", 3, {}) is True
    assert mod._leaf_alert_count(_incident_with_alerts(2), "gte", 3, {}) is False


def test_alert_count_gt_boundary():
    mod = _import_module()
    assert mod._leaf_alert_count(_incident_with_alerts(3), "gt", 3, {}) is False
    assert mod._leaf_alert_count(_incident_with_alerts(4), "gt", 3, {}) is True


def test_alert_count_lte_and_lt_boundaries():
    mod = _import_module()
    assert mod._leaf_alert_count(_incident_with_alerts(3), "lte", 3, {}) is True
    assert mod._leaf_alert_count(_incident_with_alerts(4), "lte", 3, {}) is False
    assert mod._leaf_alert_count(_incident_with_alerts(3), "lt", 3, {}) is False
    assert mod._leaf_alert_count(_incident_with_alerts(2), "lt", 3, {}) is True


def test_alert_count_zero_for_absent_alerts():
    mod = _import_module()
    no_key = {"id": "1"}
    empty = {"id": "2", "alerts": []}
    assert mod._leaf_alert_count(no_key, "lte", 0, {}) is True
    assert mod._leaf_alert_count(empty, "lte", 0, {}) is True


def test_alert_count_is_exact_integer():
    mod = _import_module()
    incident = _incident_with_alerts(7)
    count = len(incident["alerts"])
    assert isinstance(count, int)
    assert mod._leaf_alert_count(incident, "eq", 7, {}) is True


@pytest.mark.asyncio
async def test_truncated_expansion_triggers_refetch_and_warns(caplog):
    mod = _import_module()
    incident = {
        "id": "1",
        "alerts": [{"id": "a"}],
        "alerts@odata.nextLink": "https://graph/next-alerts",
    }
    resp = _make_mock_response(200, json_body={
        "alerts": [{"id": "a"}, {"id": "b"}, {"id": "c"}],
    })
    http_client = MagicMock()
    http_client.get = AsyncMock(return_value=resp)
    mock_client = _make_mock_graph_client(http_client)

    with caplog.at_level("WARNING"):
        alerts = await mod._expand_alerts(mock_client, incident)

    assert len(alerts) == 3
    assert "alerts@odata.nextLink" not in incident
    assert any("truncated" in r.message for r in caplog.records)
    mock_client.get.assert_awaited_once()


@pytest.mark.asyncio
async def test_expand_alerts_foreign_nextlink_raises_pagination_error():
    """New: a foreign (cross-origin) alerts@odata.nextLink -- on the
    single-incident refetch's OWN body, the one actually followed as a URL --
    must raise PaginationError rather than be silently followed."""
    mod = _import_module()
    incident = {
        "id": "1",
        "alerts": [{"id": "a"}],
        "alerts@odata.nextLink": "https://graph.microsoft.com/v1.0/security/incidents/1/alerts?$skiptoken=p1",
    }
    resp = _make_mock_response(200, json_body={
        "alerts": [{"id": "a"}],
        "alerts@odata.nextLink": "https://evil.example.com/alerts?next=1",
    })
    http_client = MagicMock()
    http_client.get = AsyncMock(return_value=resp)
    mock_client = _make_mock_graph_client(http_client)

    with pytest.raises(mod.PaginationError):
        await mod._expand_alerts(mock_client, incident)

    # Exactly the single-incident refetch GET (via client.get()) -- the foreign
    # nested link itself must never be followed via a second (retry_send) call.
    assert http_client.get.call_count == 1


def test_product_matches_product_name_or_service_source():
    mod = _import_module()
    incident = {"alerts": [{"productName": "Microsoft Defender for Endpoint"}]}
    assert mod._leaf_product(incident, "eq", "microsoft defender for endpoint", {}) is True

    incident2 = {"alerts": [{"serviceSource": "microsoftDefenderForCloudApps"}]}
    assert mod._leaf_product(incident2, "eq", "microsoftDefenderForCloudApps", {}) is True


def test_analytic_rule_matches_detector_or_policy_id():
    mod = _import_module()
    incident = {"alerts": [{"detectorId": "rule-123"}]}
    assert mod._leaf_analytic_rule(incident, "eq", "rule-123", {}) is True

    incident2 = {"alerts": [{"alertPolicyId": "policy-456"}]}
    assert mod._leaf_analytic_rule(incident2, "eq", "policy-456", {}) is True


def test_product_and_rule_are_any_semantics():
    mod = _import_module()
    incident = {"alerts": [
        {"productName": "Other Product"},
        {"productName": "Target Product"},
    ]}
    assert mod._leaf_product(incident, "eq", "target product", {}) is True
    assert mod._leaf_product(incident, "eq", "nonexistent", {}) is False


def test_alert_count_product_rule_matches_expected_incidents():
    """13-VALIDATION.md map row 'alert_count_product_rule' (CLOSE-06): an AND tree
    combining alert_count/product/analytic_rule, evaluated end-to-end via
    evaluate_tree(), matches an incident whose expanded alerts satisfy all three
    dimensions and excludes one that doesn't -- the full leaf-through-evaluate_tree
    path, not just the three leaf predicates called in isolation (already covered by
    test_alert_count_gte_boundary / test_product_matches_product_name_or_service_source /
    test_analytic_rule_matches_detector_or_policy_id)."""
    mod = _import_module()
    tree = {
        "op": "and",
        "children": [
            {"field": "alert_count", "operator": "gte", "value": 2},
            {"field": "product", "operator": "eq", "value": "Microsoft Defender for Endpoint"},
            {"field": "analytic_rule", "operator": "eq", "value": "rule-123"},
        ],
    }
    matching = {"alerts": [
        {"productName": "Microsoft Defender for Endpoint", "detectorId": "rule-123"},
        {"productName": "Other Product"},
    ]}
    non_matching = {"alerts": [
        {"productName": "Other Product", "detectorId": "other-rule"},
    ]}
    assert mod.evaluate_tree(tree, matching, {}) is True
    assert mod.evaluate_tree(tree, non_matching, {}) is False


def test_alerts_v2_endpoint_is_never_called():
    text = Path("incident-response/close-incidents.py").read_text(encoding="utf-8")
    forbidden = "alerts" + "_v2"
    assert forbidden not in text


def test_no_alertcounts_resource_referenced():
    text = Path("incident-response/close-incidents.py").read_text(encoding="utf-8")
    forbidden = "alert" + "Counts"
    assert forbidden not in text
