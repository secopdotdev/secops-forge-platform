"""Tests for kpi-reporting/netbox-ipam-export.py.

Coverage targets:
  - clean_base_url: appends /api, strips trailing slash, idempotent
  - build_headers: Token auth header shape
  - fetch_all: follows `next`, accumulates all pages, no trimming
  - to_dataframe + stringify_complex_columns: nested objects survive as columns
  - build_unified: outer-join concat with netbox_object_type discriminator
  - write_csv: timestamped per-type filename, round-trips through pandas
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
import pandas as pd

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def _import_module():
    """Import the hyphenated script under test via importlib."""
    script = Path(__file__).resolve().parent.parent / "kpi-reporting" / "netbox-ipam-export.py"
    spec = importlib.util.spec_from_file_location("netbox_ipam_export", script)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# clean_base_url
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("https://netbox.lan",        "https://netbox.lan/api"),
    ("https://netbox.lan/",       "https://netbox.lan/api"),
    ("https://netbox.lan/api",    "https://netbox.lan/api"),
    ("https://netbox.lan/api/",   "https://netbox.lan/api"),
    ("  https://netbox.lan/  ",   "https://netbox.lan/api"),
])
def test_clean_base_url(raw, expected):
    mod = _import_module()
    assert mod.clean_base_url(raw) == expected


# ---------------------------------------------------------------------------
# build_headers
# ---------------------------------------------------------------------------

def test_build_headers_token_auth():
    mod = _import_module()
    h = mod.build_headers("abc123")
    assert h["Authorization"] == "Token abc123"
    assert h["Accept"] == "application/json"


# ---------------------------------------------------------------------------
# fetch_all — pagination, no trimming
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_fetch_all_follows_next_and_accumulates():
    mod = _import_module()
    page1 = {
        "count": 3,
        "next": "https://netbox.lan/api/ipam/prefixes/?limit=2&offset=2",
        "previous": None,
        "results": [{"id": 1, "prefix": "10.0.0.0/24"}, {"id": 2, "prefix": "10.0.1.0/24"}],
    }
    page2 = {"count": 3, "next": None, "previous": "x",
             "results": [{"id": 3, "prefix": "10.0.2.0/24"}]}

    responses = [MagicMock(), MagicMock()]
    responses[0].json.return_value = page1
    responses[1].json.return_value = page2
    for r in responses:
        r.raise_for_status = MagicMock()

    client = MagicMock()
    client.get = AsyncMock(side_effect=responses)

    rows = await mod.fetch_all(client, "https://netbox.lan/api", "ipam/prefixes", {}, 2)
    assert len(rows) == 3                      # nothing trimmed
    assert [r["id"] for r in rows] == [1, 2, 3]
    assert client.get.await_count == 2         # followed `next` exactly once


@pytest.mark.asyncio
async def test_fetch_all_empty_results():
    mod = _import_module()
    resp = MagicMock()
    resp.json.return_value = {"count": 0, "next": None, "previous": None, "results": []}
    resp.raise_for_status = MagicMock()
    client = MagicMock()
    client.get = AsyncMock(return_value=resp)
    rows = await mod.fetch_all(client, "https://netbox.lan/api", "ipam/vlans", {}, 100)
    assert rows == []


# ---------------------------------------------------------------------------
# to_dataframe / stringify_complex_columns — no field loss
# ---------------------------------------------------------------------------

def test_to_dataframe_flattens_nested_objects():
    mod = _import_module()
    rows = [{
        "id": 1, "address": "10.0.0.5/24",
        "status": {"value": "active", "label": "Active"},
        "assigned_object": {"device": {"name": "router1"}},
        "tags": [{"name": "prod"}],
    }]
    df = mod.to_dataframe(rows)
    assert "status.label" in df.columns                 # nested flattened
    assert "assigned_object.device.name" in df.columns
    assert df["assigned_object.device.name"].iloc[0] == "router1"


def test_to_dataframe_empty_rows():
    mod = _import_module()
    assert mod.to_dataframe([]).empty


def test_stringify_complex_columns_preserves_lists():
    mod = _import_module()
    df = pd.DataFrame([{"id": 1, "tags": [{"name": "prod"}]}])
    out = mod.stringify_complex_columns(df)
    assert out["tags"].iloc[0] == '[{"name": "prod"}]'   # survives as JSON text


# ---------------------------------------------------------------------------
# build_unified — outer join, discriminator, no dropped columns
# ---------------------------------------------------------------------------

def test_build_unified_outer_join_with_discriminator():
    mod = _import_module()
    frames = {
        "ip-addresses": pd.DataFrame([{"id": 1, "address": "10.0.0.5/24"}]),
        "prefixes":     pd.DataFrame([{"id": 9, "prefix": "10.0.0.0/24"}]),
    }
    u = mod.build_unified(frames)
    assert set(u["netbox_object_type"]) == {"ip-addresses", "prefixes"}
    assert {"address", "prefix"}.issubset(u.columns)     # outer join, no column dropped
    assert len(u) == 2


def test_build_unified_skips_empty_frames():
    mod = _import_module()
    frames = {
        "ip-addresses": pd.DataFrame([{"id": 1, "address": "10.0.0.5/24"}]),
        "vrfs":         pd.DataFrame(),                  # empty -> skipped
    }
    u = mod.build_unified(frames)
    assert set(u["netbox_object_type"]) == {"ip-addresses"}
    assert len(u) == 1


def test_build_unified_all_empty_returns_empty():
    mod = _import_module()
    assert mod.build_unified({"a": pd.DataFrame(), "b": pd.DataFrame()}).empty


# ---------------------------------------------------------------------------
# write_csv
# ---------------------------------------------------------------------------

def test_write_csv_creates_timestamped_file(tmp_path):
    mod = _import_module()
    df = pd.DataFrame([{"id": 1, "address": "10.0.0.5/24"}])
    path = mod.write_csv(df, "ip-addresses", tmp_path, "20260604T120015Z")
    assert path.exists()
    assert path.name == "netbox-ip-addresses-20260604T120015Z.csv"
    reloaded = pd.read_csv(path)
    assert reloaded["address"].iloc[0] == "10.0.0.5/24"
