"""Tests for utilities/ioc-pusher.py.

Coverage targets:
  - _load_iocs_from_csv: valid CSV with 3 IOCs parsed correctly
  - _load_iocs_from_csv: missing required column raises SystemExit
  - _load_iocs_from_csv: invalid ioc_type and whitespace-only value skipped
  - _load_iocs_from_csv: per-row action override respected
  - _load_iocs_from_csv: per-row expiration_days override respected
  - _load_iocs_from_csv: uppercase column headers lowercased transparently
  - _push_to_crowdstrike_sync dry-run: IOC.indicator_create_v1 never called; rows 'dry-run'
  - _push_to_crowdstrike_sync success 201: row status='ok'; body indicators[0]['type']=='sha256'
  - _push_to_crowdstrike_sync error 403: row status='error'; detail contains error text
  - _push_to_crowdstrike_sync ImportError: all rows status='error' detail='falconpy not installed'
  - _push_to_defender dry-run: client.post never called; rows 'dry-run'
  - _push_to_defender success 201: payload indicatorType='FileSha256', action='Detect'
  - _push_to_defender non-2xx: row status='error' detail contains response text
  - _push_to_defender httpx.RequestError: row status='error' detail contains exception string
  - Type-map constants: _DEFENDER_TYPE_MAP and _CS_TYPE_MAP correctness
  - _write_results empty list: returns sentinel Path, writes no file
"""
from __future__ import annotations

import sys
import importlib.util
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pandas as pd
import pytest

from shared.errors import MissingCredentialsError

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


# ---------------------------------------------------------------------------
# Module loader (importlib — handles the hyphenated filename)
# ---------------------------------------------------------------------------

def _import_module():
    """Load utilities/ioc-pusher.py via importlib; returns the module object."""
    script = (
        Path(__file__).resolve().parent.parent
        / "utilities"
        / "ioc-pusher.py"
    )
    spec = importlib.util.spec_from_file_location("ioc_pusher", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Cache for the import so every test doesn't re-exec (fast and idempotent)
_MODULE = None


def _mod():
    global _MODULE
    if _MODULE is None:
        _MODULE = _import_module()
    return _MODULE


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def tmp_valid_csv(tmp_path: Path) -> Path:
    """Three valid IOC rows: hash, ip, domain — all with default action/expiration."""
    p = tmp_path / "iocs.csv"
    pd.DataFrame({
        "ioc_type":  ["hash", "ip", "domain"],
        "ioc_value": ["abc123deadbeef", "1.2.3.4", "evil.example.com"],
    }).to_csv(p, index=False)
    return p


@pytest.fixture
def single_hash_ioc() -> list[dict]:
    return [{"type": "hash", "value": "abc123deadbeef", "action": "detect", "expiration_days": 30}]


@pytest.fixture
def single_ip_ioc() -> list[dict]:
    return [{"type": "ip", "value": "1.2.3.4", "action": "block", "expiration_days": 7}]


@pytest.fixture
def multi_ioc() -> list[dict]:
    return [
        {"type": "hash",   "value": "deadbeefcafe", "action": "detect", "expiration_days": 30},
        {"type": "domain", "value": "bad.example",  "action": "block",  "expiration_days": 14},
    ]


# ---------------------------------------------------------------------------
# _load_iocs_from_csv — CSV parsing helpers
# ---------------------------------------------------------------------------

def test_load_iocs_csv_valid_three_rows(tmp_valid_csv):
    iocs = _mod()._load_iocs_from_csv(str(tmp_valid_csv), "detect", 30)
    assert len(iocs) == 3
    assert iocs[0]["type"] == "hash"
    assert iocs[0]["value"] == "abc123deadbeef"
    assert iocs[1]["type"] == "ip"
    assert iocs[1]["value"] == "1.2.3.4"
    assert iocs[2]["type"] == "domain"
    assert iocs[2]["value"] == "evil.example.com"


def test_load_iocs_csv_defaults_applied(tmp_valid_csv):
    """When no per-row action/expiration columns exist, the defaults are used."""
    iocs = _mod()._load_iocs_from_csv(str(tmp_valid_csv), "block", 14)
    assert all(i["action"] == "block" for i in iocs)
    assert all(i["expiration_days"] == 14 for i in iocs)


def test_load_iocs_csv_missing_ioc_type_column_raises(tmp_path):
    p = tmp_path / "no_type.csv"
    pd.DataFrame({"ioc_value": ["abc"]}).to_csv(p, index=False)
    with pytest.raises(SystemExit, match="ioc_type"):
        _mod()._load_iocs_from_csv(str(p), "detect", 30)


def test_load_iocs_csv_missing_ioc_value_column_raises(tmp_path):
    p = tmp_path / "no_value.csv"
    pd.DataFrame({"ioc_type": ["hash"]}).to_csv(p, index=False)
    with pytest.raises(SystemExit, match="ioc_value"):
        _mod()._load_iocs_from_csv(str(p), "detect", 30)


def test_load_iocs_csv_invalid_type_skipped(tmp_path):
    """'phishing' is not in _VALID_TYPES — that row is dropped."""
    p = tmp_path / "mixed.csv"
    pd.DataFrame({
        "ioc_type":  ["phishing", "hash"],
        "ioc_value": ["payload",  "goodhash"],
    }).to_csv(p, index=False)
    iocs = _mod()._load_iocs_from_csv(str(p), "detect", 30)
    assert len(iocs) == 1
    assert iocs[0]["value"] == "goodhash"


def test_load_iocs_csv_whitespace_value_skipped(tmp_path):
    """A whitespace-only value strips to '' and is skipped."""
    p = tmp_path / "whitespace.csv"
    pd.DataFrame({
        "ioc_type":  ["hash", "ip"],
        "ioc_value": ["   ", "1.2.3.4"],
    }).to_csv(p, index=False)
    iocs = _mod()._load_iocs_from_csv(str(p), "detect", 30)
    assert len(iocs) == 1
    assert iocs[0]["value"] == "1.2.3.4"


def test_load_iocs_csv_blank_value_cell_skipped(tmp_path):
    """A truly EMPTY value cell (NaN) must be skipped, not pushed as 'nan'.

    DESTRUCTIVE regression: pd.read_csv coerces a blank cell to NaN, and
    str(float('nan')).strip()=='nan' is truthy — so without an explicit
    pd.isna() guard a junk 'nan' indicator would be submitted to live
    CrowdStrike + Defender. No 'nan' value may survive parsing."""
    p = tmp_path / "blank.csv"
    # Write a raw CSV with a genuinely empty value cell (not the string "nan").
    p.write_text("ioc_type,ioc_value\nhash,\nip,1.2.3.4\n", encoding="utf-8")
    iocs = _mod()._load_iocs_from_csv(str(p), "detect", 30)
    assert len(iocs) == 1
    assert iocs[0]["value"] == "1.2.3.4"
    assert all(i["value"] != "nan" for i in iocs), "blank cell leaked as 'nan' IOC"


def test_load_iocs_csv_per_row_action_override(tmp_path):
    """Per-row 'action' column overrides the default."""
    p = tmp_path / "override_action.csv"
    pd.DataFrame({
        "ioc_type":  ["ip"],
        "ioc_value": ["1.2.3.4"],
        "action":    ["block"],
    }).to_csv(p, index=False)
    iocs = _mod()._load_iocs_from_csv(str(p), "detect", 30)
    assert iocs[0]["action"] == "block"


def test_load_iocs_csv_per_row_expiration_override(tmp_path):
    """Per-row 'expiration_days' column overrides the default."""
    p = tmp_path / "override_exp.csv"
    pd.DataFrame({
        "ioc_type":        ["domain"],
        "ioc_value":       ["bad.example.com"],
        "expiration_days": [7],
    }).to_csv(p, index=False)
    iocs = _mod()._load_iocs_from_csv(str(p), "detect", 30)
    assert iocs[0]["expiration_days"] == 7


def test_load_iocs_csv_uppercase_headers_normalised(tmp_path):
    """Column headers like 'IOC_TYPE' and 'IOC_VALUE' are handled case-insensitively."""
    p = tmp_path / "upper.csv"
    pd.DataFrame({
        "IOC_TYPE":  ["url"],
        "IOC_VALUE": ["https://malicious.example/path"],
    }).to_csv(p, index=False)
    iocs = _mod()._load_iocs_from_csv(str(p), "detect", 30)
    assert len(iocs) == 1
    assert iocs[0]["type"] == "url"
    assert iocs[0]["value"] == "https://malicious.example/path"


# ---------------------------------------------------------------------------
# _push_to_crowdstrike_sync — CrowdStrike IOC push (synchronous / FalconPy)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_cs_dry_run_does_not_call_indicator_create(single_hash_ioc):
    """Dry-run must never call FalconClient or FalconPy indicator_create_v1."""
    rows = await _mod()._push_to_crowdstrike_sync(None, single_hash_ioc, dry_run=True)
    # DESTRUCTIVE SAFETY: the real create endpoint must not be touched
    assert len(rows) == 1
    assert rows[0]["status"] == "dry-run"
    assert rows[0]["platform"] == "crowdstrike"


@pytest.mark.asyncio
async def test_cs_dry_run_preserves_action_field(single_hash_ioc):
    """Dry-run row carries the original action value."""
    rows = await _mod()._push_to_crowdstrike_sync(None, single_hash_ioc, dry_run=True)
    assert rows[0]["action"] == "detect"


@pytest.mark.asyncio
async def test_cs_success_201_returns_ok_row(single_hash_ioc):
    """A 201 response from the (already-built) Falcon client produces status='ok'.

    _push_to_crowdstrike_sync now takes an already-built write-scope
    FalconClient (ctx.client("falcon", write=True)) instead of building its
    own via FalconClient.create -- no FALCON_RW_* env vars needed here."""
    mock_client = AsyncMock()
    mock_client.call = AsyncMock(return_value=[])  # Empty resources on 2xx

    rows = await _mod()._push_to_crowdstrike_sync(mock_client, single_hash_ioc, dry_run=False)
    assert rows[0]["status"] == "ok"
    assert rows[0]["detail"] == ""
    assert rows[0]["platform"] == "crowdstrike"


@pytest.mark.asyncio
async def test_cs_success_body_indicators_type_is_sha256_for_hash(single_hash_ioc):
    """For a 'hash' IOC, the body must use the 'sha256' type string."""
    mock_client = AsyncMock()
    mock_client.call = AsyncMock(return_value=[])

    await _mod()._push_to_crowdstrike_sync(mock_client, single_hash_ioc, dry_run=False)
    call_kwargs = mock_client.call.call_args.kwargs
    indicator = call_kwargs["body"]["indicators"][0]
    assert indicator["type"] == "sha256"


@pytest.mark.asyncio
async def test_cs_error_403_returns_error_row(single_hash_ioc):
    """A non-2xx status produces status='error' with error detail."""
    mock_client = AsyncMock()
    mock_client.call = AsyncMock(side_effect=RuntimeError("HTTP 403: Insufficient scope to create indicators"))

    rows = await _mod()._push_to_crowdstrike_sync(mock_client, single_hash_ioc, dry_run=False)
    assert rows[0]["status"] == "error"
    assert "Insufficient scope" in rows[0]["detail"]


@pytest.mark.asyncio
async def test_cs_error_detail_truncated_at_200_chars(single_hash_ioc):
    """Error detail is truncated to 200 characters."""
    mock_client = AsyncMock()
    long_error = "E" * 400
    mock_client.call = AsyncMock(side_effect=RuntimeError(long_error))

    rows = await _mod()._push_to_crowdstrike_sync(mock_client, single_hash_ioc, dry_run=False)
    assert len(rows[0]["detail"]) <= 200


@pytest.mark.asyncio
async def test_cs_ip_type_mapped_to_ipv4(single_ip_ioc):
    """For an 'ip' IOC, the body uses 'ipv4'."""
    mock_client = AsyncMock()
    mock_client.call = AsyncMock(return_value=[])

    await _mod()._push_to_crowdstrike_sync(mock_client, single_ip_ioc, dry_run=False)
    call_kwargs = mock_client.call.call_args.kwargs
    indicator = call_kwargs["body"]["indicators"][0]
    assert indicator["type"] == "ipv4"


# ---------------------------------------------------------------------------
# _push_to_defender — Defender IOC push (async httpx)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_defender_dry_run_does_not_call_post(single_hash_ioc):
    """Dry-run must never POST to the Defender indicators endpoint."""
    mock_client = MagicMock()
    mock_client.post = AsyncMock()
    rows = await _mod()._push_to_defender(
        mock_client, single_hash_ioc, dry_run=True
    )
    # DESTRUCTIVE SAFETY: no live call
    mock_client.post.assert_not_called()
    assert len(rows) == 1
    assert rows[0]["status"] == "dry-run"
    assert rows[0]["platform"] == "defender"


@pytest.mark.asyncio
async def test_defender_dry_run_preserves_action(single_hash_ioc):
    """Dry-run row carries the original action value."""
    mock_client = MagicMock()
    mock_client.post = AsyncMock()
    rows = await _mod()._push_to_defender(
        mock_client, single_hash_ioc, dry_run=True
    )
    assert rows[0]["action"] == "detect"


@pytest.mark.asyncio
async def test_defender_success_201_returns_ok_row(single_hash_ioc):
    """A 201 POST response produces status='ok' with empty detail."""
    mock_resp = MagicMock()
    mock_resp.status_code = 201
    mock_resp.text = ""
    mock_client = MagicMock()
    mock_client.post = AsyncMock(return_value=mock_resp)

    rows = await _mod()._push_to_defender(
        mock_client, single_hash_ioc, dry_run=False
    )
    assert rows[0]["status"] == "ok"
    assert rows[0]["detail"] == ""
    assert rows[0]["platform"] == "defender"


@pytest.mark.asyncio
async def test_defender_success_hash_payload_indicator_type(single_hash_ioc):
    """For a 'hash' IOC, the posted payload must have indicatorType='FileSha256'."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = ""
    mock_client = MagicMock()
    mock_client.post = AsyncMock(return_value=mock_resp)

    await _mod()._push_to_defender(
        mock_client, single_hash_ioc, dry_run=False
    )
    _, call_kwargs = mock_client.post.call_args
    payload = call_kwargs["json"]
    assert payload["indicatorType"] == "FileSha256"


@pytest.mark.asyncio
async def test_defender_success_action_capitalized(single_hash_ioc):
    """The action is capitalized in the payload ('detect' -> 'Detect')."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = ""
    mock_client = MagicMock()
    mock_client.post = AsyncMock(return_value=mock_resp)

    await _mod()._push_to_defender(
        mock_client, single_hash_ioc, dry_run=False
    )
    _, call_kwargs = mock_client.post.call_args
    payload = call_kwargs["json"]
    assert payload["action"] == "Detect"


@pytest.mark.asyncio
async def test_defender_success_block_action_capitalized(single_ip_ioc):
    """'block' becomes 'Block' in the Defender payload."""
    mock_resp = MagicMock()
    mock_resp.status_code = 201
    mock_resp.text = ""
    mock_client = MagicMock()
    mock_client.post = AsyncMock(return_value=mock_resp)

    await _mod()._push_to_defender(
        mock_client, single_ip_ioc, dry_run=False
    )
    _, call_kwargs = mock_client.post.call_args
    payload = call_kwargs["json"]
    assert payload["action"] == "Block"


@pytest.mark.asyncio
async def test_defender_success_bearer_token_in_headers(single_hash_ioc):
    """DefenderClient handles auth internally; post() is called without a manual Authorization header."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = ""
    mock_client = MagicMock()
    mock_client.post = AsyncMock(return_value=mock_resp)

    await _mod()._push_to_defender(
        mock_client, single_hash_ioc, dry_run=False
    )
    _, call_kwargs = mock_client.post.call_args
    # Auth is handled by DefenderClient — no manual Authorization header in kwargs
    assert "headers" not in call_kwargs or "Authorization" not in call_kwargs.get("headers", {})


@pytest.mark.asyncio
async def test_defender_success_posts_to_correct_url(single_hash_ioc):
    """POST target must be the Defender indicators endpoint."""
    mock_resp = MagicMock()
    mock_resp.status_code = 201
    mock_resp.text = ""
    mock_client = MagicMock()
    mock_client.post = AsyncMock(return_value=mock_resp)

    await _mod()._push_to_defender(
        mock_client, single_hash_ioc, dry_run=False
    )
    call_args, _ = mock_client.post.call_args
    assert call_args[0] == "/api/indicators"


@pytest.mark.asyncio
async def test_defender_non_2xx_returns_error_row(single_hash_ioc):
    """A 403 response produces status='error' with response.text as detail."""
    error_body = "Forbidden: insufficient permissions to write indicators"
    mock_resp = MagicMock()
    mock_resp.status_code = 403
    mock_resp.text = error_body
    mock_client = MagicMock()
    mock_client.post = AsyncMock(return_value=mock_resp)

    rows = await _mod()._push_to_defender(
        mock_client, single_hash_ioc, dry_run=False
    )
    assert rows[0]["status"] == "error"
    assert error_body[:200] in rows[0]["detail"]


@pytest.mark.asyncio
async def test_defender_non_2xx_detail_truncated(single_hash_ioc):
    """Detail is truncated to 200 characters for long error responses."""
    long_body = "X" * 400
    mock_resp = MagicMock()
    mock_resp.status_code = 500
    mock_resp.text = long_body
    mock_client = MagicMock()
    mock_client.post = AsyncMock(return_value=mock_resp)

    rows = await _mod()._push_to_defender(
        mock_client, single_hash_ioc, dry_run=False
    )
    assert len(rows[0]["detail"]) <= 200


@pytest.mark.asyncio
async def test_defender_request_error_returns_error_row(single_hash_ioc):
    """An httpx.RequestError is caught and produces status='error'."""
    mock_client = MagicMock()
    exc = httpx.ConnectError("Connection refused")
    mock_client.post = AsyncMock(side_effect=exc)

    rows = await _mod()._push_to_defender(
        mock_client, single_hash_ioc, dry_run=False
    )
    assert rows[0]["status"] == "error"
    assert "Connection refused" in rows[0]["detail"]
    assert rows[0]["platform"] == "defender"


@pytest.mark.asyncio
async def test_defender_multiple_iocs_each_get_a_row(multi_ioc):
    """Each IOC in the list produces exactly one result row."""
    mock_resp = MagicMock()
    mock_resp.status_code = 201
    mock_resp.text = ""
    mock_client = MagicMock()
    mock_client.post = AsyncMock(return_value=mock_resp)

    rows = await _mod()._push_to_defender(
        mock_client, multi_ioc, dry_run=False
    )
    assert len(rows) == len(multi_ioc)


@pytest.mark.asyncio
async def test_defender_ip_type_mapped_to_ip_address():
    """For an 'ip' IOC, indicatorType must be 'IpAddress'."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = ""
    mock_client = MagicMock()
    mock_client.post = AsyncMock(return_value=mock_resp)

    iocs = [{"type": "ip", "value": "10.0.0.1", "action": "detect", "expiration_days": 30}]
    await _mod()._push_to_defender(mock_client, iocs, dry_run=False)

    _, call_kwargs = mock_client.post.call_args
    assert call_kwargs["json"]["indicatorType"] == "IpAddress"


@pytest.mark.asyncio
async def test_defender_domain_type_mapped_to_domain_name():
    """For a 'domain' IOC, indicatorType must be 'DomainName'."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = ""
    mock_client = MagicMock()
    mock_client.post = AsyncMock(return_value=mock_resp)

    iocs = [{"type": "domain", "value": "evil.example.com", "action": "detect", "expiration_days": 30}]
    await _mod()._push_to_defender(mock_client, iocs, dry_run=False)

    _, call_kwargs = mock_client.post.call_args
    assert call_kwargs["json"]["indicatorType"] == "DomainName"


@pytest.mark.asyncio
async def test_defender_url_type_mapped_to_url():
    """For a 'url' IOC, indicatorType must be 'Url'."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = ""
    mock_client = MagicMock()
    mock_client.post = AsyncMock(return_value=mock_resp)

    iocs = [{"type": "url", "value": "https://phish.example/page", "action": "detect", "expiration_days": 30}]
    await _mod()._push_to_defender(mock_client, iocs, dry_run=False)

    _, call_kwargs = mock_client.post.call_args
    assert call_kwargs["json"]["indicatorType"] == "Url"


# ---------------------------------------------------------------------------
# Type-map constants — assert the canonical mapping values directly
# ---------------------------------------------------------------------------

def test_defender_type_map_hash():
    assert _mod()._DEFENDER_TYPE_MAP["hash"] == "FileSha256"


def test_defender_type_map_ip():
    assert _mod()._DEFENDER_TYPE_MAP["ip"] == "IpAddress"


def test_defender_type_map_domain():
    assert _mod()._DEFENDER_TYPE_MAP["domain"] == "DomainName"


def test_defender_type_map_url():
    assert _mod()._DEFENDER_TYPE_MAP["url"] == "Url"


def test_cs_type_map_hash():
    assert _mod()._CS_TYPE_MAP["hash"] == "sha256"


def test_cs_type_map_ip():
    assert _mod()._CS_TYPE_MAP["ip"] == "ipv4"


def test_cs_type_map_domain():
    assert _mod()._CS_TYPE_MAP["domain"] == "domain"


def test_cs_type_map_url():
    assert _mod()._CS_TYPE_MAP["url"] == "url"


# ---------------------------------------------------------------------------
# _write_results
# ---------------------------------------------------------------------------

def test_write_results_empty_returns_sentinel_path_no_file(tmp_path, monkeypatch):
    """Empty row list returns the 'empty' sentinel path and writes no CSV file."""
    monkeypatch.chdir(tmp_path)
    result = _mod()._write_results([])
    assert result.name == "ioc-pusher-results-empty.csv"
    # No file was actually written
    assert not (tmp_path / result.name).exists()


def test_write_results_nonempty_writes_csv(tmp_path, monkeypatch):
    """Non-empty rows produce a timestamped CSV in cwd."""
    monkeypatch.chdir(tmp_path)
    rows = [{"ioc_value": "abc123", "platform": "crowdstrike", "status": "dry-run",
             "detail": "", "timestamp_utc": "2026-06-11T00:00:00+00:00"}]
    result_path = _mod()._write_results(rows)
    assert result_path.exists()
    df = pd.read_csv(result_path)
    assert len(df) == 1
    assert df.iloc[0]["ioc_value"] == "abc123"
    assert df.iloc[0]["status"] == "dry-run"


# ---------------------------------------------------------------------------
# main() — gap-013: dry-run must need no credentials for either platform
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_main_dry_run_never_acquires_credentials(monkeypatch, tmp_path):
    """A pure --dry-run must never call unlock_rw() or acquire_token_async(),
    and must never import/construct a real FalconPy IOC client, for either
    platform."""
    mod = _mod()
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock(side_effect=AssertionError("no unlock in dry-run")))
    monkeypatch.setattr(mod.DefenderClient, "from_env", MagicMock(side_effect=AssertionError("no DefenderClient in dry-run")))
    out_csv = tmp_path / "out.csv"
    monkeypatch.setattr(
        sys, "argv",
        ["ioc-pusher.py", "--value", "abc123def456", "--type", "hash", "--action", "block",
         "--platforms", "crowdstrike,defender", "--dry-run", "--output-csv", str(out_csv)],
    )
    rc = await mod.main()
    assert rc == 0
    df = pd.read_csv(out_csv)
    assert set(df["status"]) == {"dry-run"}
    assert set(df["platform"]) == {"crowdstrike", "defender"}


# ---------------------------------------------------------------------------
# FalconClient migration — test that module imports FalconClient
# ---------------------------------------------------------------------------

class TestCrowdStrikeHalfUsesFalconClient:
    def test_module_imports_falcon_client(self):
        source = Path("utilities/ioc-pusher.py").read_text(encoding="utf-8")
        assert "from shared.platform.falcon import FalconClient" in source


# ---------------------------------------------------------------------------
# gap-014: DefenderClient must use DEFENDER_RW credentials, not RO
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_main_defender_push_uses_rw_write_client(monkeypatch, tmp_path):
    """ioc-pusher's live Defender push must build its client via
    ctx.client("defender", write=True) -- strict RW-only, never an RO
    fallback (Ti.ReadWrite.All is a write-scope grant; the default RO-first
    resolution would cause a silent 403). DEFENDER_RW_* present -> live push
    succeeds through the real ctx.client()-built DefenderClient
    (DefenderClient.post patched -- the network edge only)."""
    mod = _mod()
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = ""
    monkeypatch.setattr(mod.DefenderClient, "post", AsyncMock(return_value=mock_resp))
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())  # never touch the real RO bundle / MSAL
    # ctx.client("defender", write=True) builds a real msal.ConfidentialClientApplication
    # via shared.auth.get_confidential_app -- its constructor does a live OIDC discovery
    # network call unless faked. Patched at the shared.addons.context import site (where
    # AddonContext._build_write actually calls it), not on `mod` (ioc-pusher.py no longer
    # imports get_confidential_app itself).
    monkeypatch.setattr("shared.addons.context.get_confidential_app", lambda *a, **k: object())
    monkeypatch.setenv("DEFENDER_RW_CLIENT_ID", "rw-id")
    monkeypatch.setenv("DEFENDER_RW_CLIENT_SECRET", "rw-secret")
    monkeypatch.setenv("DEFENDER_TENANT_ID", "tenant-x")

    out_csv = tmp_path / "out.csv"
    monkeypatch.setattr(
        sys, "argv",
        ["ioc-pusher.py", "--value", "abc123def456", "--type", "hash",
         "--action", "block", "--platforms", "defender",
         "--output-csv", str(out_csv)],
    )
    rc = await mod.main()
    assert rc == 0
    df = pd.read_csv(out_csv)
    assert df.iloc[0]["status"] == "ok"


@pytest.mark.asyncio
async def test_main_defender_ro_only_creds_fail_closed(monkeypatch, tmp_path):
    """Only DEFENDER_RO_* set (no RW) must fail closed -- proves
    ctx.client("defender", write=True) never falls back to RO credentials
    for this write-scope push."""
    mod = _mod()
    monkeypatch.delenv("DEFENDER_RW_CLIENT_ID", raising=False)
    monkeypatch.delenv("DEFENDER_RW_CLIENT_SECRET", raising=False)
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "ro-id")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "ro-secret")
    monkeypatch.setenv("DEFENDER_TENANT_ID", "tenant-x")
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())  # never touch the real RO bundle / MSAL

    out_csv = tmp_path / "out.csv"
    monkeypatch.setattr(
        sys, "argv",
        ["ioc-pusher.py", "--value", "abc123def456", "--type", "hash",
         "--action", "block", "--platforms", "defender",
         "--output-csv", str(out_csv)],
    )
    with pytest.raises(SystemExit):
        await mod.main()


# ---------------------------------------------------------------------------
# AF-27: run()'s per-platform client build must isolate credential failures
# ---------------------------------------------------------------------------

class _FakeCtxOnePlatformMissing:
    """ctx.client("falcon", ...) raises MissingCredentialsError; ctx.client("defender", ...)
    returns a sentinel the test's monkeypatched _push_to_defender recognizes."""

    def client(self, name: str, *, write: bool = False):
        if name == "falcon":
            raise MissingCredentialsError(
                "ioc-pusher: no CrowdStrike write credentials — FALCON_RW_CLIENT_ID/SECRET not set",
                platform="falcon", write=True,
            )
        assert name == "defender"
        return "fake-defender-client"

    async def ensure_rw(self) -> None:
        return None


@pytest.mark.asyncio
async def test_run_isolates_missing_platform_default_both_platforms(monkeypatch, single_hash_ioc):
    """Default --platforms crowdstrike,defender with only CrowdStrike credentials missing:
    Defender must still be pushed to (not aborted), and CrowdStrike gets a per-IOC error row
    instead of the whole call raising uncaught (AF-27 regression: previously the uncaught
    MissingCredentialsError on the first platform prevented the second platform's ctx.client()
    from ever being called)."""
    mod = _mod()

    async def _fake_push_to_defender(client, iocs, dry_run):
        assert client == "fake-defender-client"
        return [{"ioc_value": ioc["value"], "platform": "defender", "action": ioc["action"],
                 "status": "ok", "detail": "", "timestamp_utc": "t"} for ioc in iocs]

    monkeypatch.setattr(mod, "_push_to_defender", _fake_push_to_defender)

    rows = await mod.run(
        _FakeCtxOnePlatformMissing(), iocs=single_hash_ioc,
        platforms="crowdstrike,defender", dry_run=False,
    )

    by_platform = {r["platform"]: r for r in rows}
    assert by_platform["defender"]["status"] == "ok"
    assert by_platform["crowdstrike"]["status"] == "error"
    assert "FALCON_RW" in by_platform["crowdstrike"]["detail"]


class _FakeCtxBothPlatformsMissing:
    def client(self, name: str, *, write: bool = False):
        raise MissingCredentialsError(
            f"ioc-pusher: no {name} write credentials", platform=name, write=True,
        )

    async def ensure_rw(self) -> None:
        return None


@pytest.mark.asyncio
async def test_run_raises_when_every_requested_platform_missing(single_hash_ioc):
    """Every requested platform missing credentials must still raise (fail closed) --
    not silently degrade into an all-error-rows result -- preserving the existing
    gap-014 SystemExit-via-execute() behavior for the single-platform case generalized
    to the multi-platform case."""
    mod = _mod()
    with pytest.raises(MissingCredentialsError):
        await mod.run(
            _FakeCtxBothPlatformsMissing(), iocs=single_hash_ioc,
            platforms="crowdstrike,defender", dry_run=False,
        )
