import json
import math
from datetime import datetime, timezone

import numpy as np
import pandas as pd
import pytest
from pydantic import BaseModel

from shared.addons.serialize import result_rows, to_action_payload


def test_dataframe_becomes_csv_envelope():
    df = pd.DataFrame([{"upn": "a@x.com", "risk": "high"}, {"upn": "b@x.com", "risk": "medium"}])
    payload = to_action_payload(df)
    assert payload["status"] == "ok"
    assert payload["output"] == "csv"
    assert payload["columns"] == ["upn", "risk"]
    assert payload["row_count"] == 2
    assert payload["rows"][0] == {"upn": "a@x.com", "risk": "high"}
    assert "a@x.com" in payload["csv_text"]


def test_empty_dataframe_becomes_empty_envelope():
    payload = to_action_payload(pd.DataFrame())
    assert payload["columns"] == []
    assert payload["rows"] == []
    assert payload["row_count"] == 0


def test_list_of_dicts_becomes_csv_envelope():
    payload = to_action_payload([{"device_id": "abc", "status": "contained"}])
    assert payload["output"] == "csv"
    assert payload["columns"] == ["device_id", "status"]
    assert payload["row_count"] == 1


def test_empty_list_becomes_empty_envelope():
    payload = to_action_payload([])
    assert payload["columns"] == []
    assert payload["rows"] == []
    assert payload["row_count"] == 0


def test_truncates_at_1000_rows_matching_csv_payload():
    rows = [{"i": i} for i in range(1500)]
    payload = to_action_payload(rows)
    assert payload["row_count"] == 1500
    assert len(payload["rows"]) == 1000
    assert payload["truncated"] is True


def test_dict_passthrough_for_non_tabular_addon_result():
    # an addon that returns a plain status dict (e.g. falcon-contain-device's per-device
    # rows already ARE list[dict] — this covers a hypothetical scalar-result addon)
    payload = to_action_payload({"status": "ok", "output": "text", "text": "done"})
    assert payload == {"status": "ok", "output": "text", "text": "done"}


def test_none_result_is_empty_payload():
    p = to_action_payload(None)
    assert p["rows"] == [] and p["row_count"] == 0 and p["columns"] == []


def test_dataframe_with_timestamp_nan_nat_is_json_safe():
    df = pd.DataFrame({
        "ts": [pd.Timestamp("2026-01-01T00:00:00Z"), pd.NaT],
        "n": [1.5, float("nan")],
        "i": np.array([1, 2], dtype=np.int64),
    })
    p = to_action_payload(df)
    json.dumps(p, allow_nan=False)  # raises on NaN/Timestamp
    assert p["rows"][0]["ts"].startswith("2026-01-01")
    assert p["rows"][1]["ts"] is None and p["rows"][1]["n"] is None
    assert p["rows"][0]["i"] == 1 and type(p["rows"][0]["i"]) is int


def test_heterogeneous_rows_use_column_union():
    p = to_action_payload([{"a": 1}, {"b": 2}])
    assert p["columns"] == ["a", "b"]
    assert "a,b" in p["csv_text"].splitlines()[0]


def test_pydantic_rows_and_datetime_and_bytes():
    class Row(BaseModel):
        device_id: str
        status: str

    rows = result_rows([Row(device_id="d1", status="ok"),
                        {"when": datetime(2026, 1, 1, tzinfo=timezone.utc), "raw": b"\xffab"}])
    assert rows[0] == {"device_id": "d1", "status": "ok"}
    assert rows[1]["when"] == "2026-01-01T00:00:00+00:00"
    assert isinstance(rows[1]["raw"], str)
    json.dumps(rows, allow_nan=False)


def test_envelope_passthrough_is_sanitized():
    env = {"status": "ok", "output": "csv", "rows": [{"x": math.inf}], "columns": ["x"]}
    out = to_action_payload(env)
    assert out["rows"][0]["x"] is None


def test_unsupported_type_still_raises():
    with pytest.raises(TypeError):
        to_action_payload(42)
