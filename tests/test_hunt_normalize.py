import pandas as pd
from shared.hunt.normalize import annotate_alerts, correlate_by_identity, normalize_results, NORM_COLS


def test_empty_input_returns_empty():
    assert normalize_results({}).empty


def test_defender_process_row_normalizes():
    df = pd.DataFrame([{
        "Platform": "Defender", "HuntSource": "DeviceProcessEvents",
        "Timestamp": "2024-11-01T00:00:00Z", "DeviceName": "WS-1",
        "FileName": "C:\\Windows\\powershell.exe", "AccountUpn": "U@X.com",
    }])
    out = normalize_results({"Host": df})
    assert set(NORM_COLS).issubset(out.columns)
    r = out.iloc[0]
    assert r["event-type"] == "process"
    assert r["hostname"] == "ws-1"            # lowercased
    assert r["process-name"] == "powershell.exe"  # basename
    assert r["upn"] == "u@x.com"


def test_unknown_table_uses_fallback():
    df = pd.DataFrame([{"Platform": "Sentinel", "HuntSource": "WeirdTable",
                        "TimeGenerated": "2024-11-01T00:00:00Z", "Computer": "ws-9"}])
    out = normalize_results({"X": df})
    assert out.iloc[0]["event-type"] == "unknown"
    assert out.iloc[0]["hostname"] == "ws-9"


def test_sentinel_signin_devicedetail_json_string():
    df = pd.DataFrame([{"Platform": "Sentinel", "HuntSource": "SigninLogs",
                        "TimeGenerated": "2024-11-01T00:00:00Z",
                        "UserPrincipalName": "u@x.com",
                        "DeviceDetail": '{"displayName": "WS-7"}'}])
    out = normalize_results({"Id": df})
    assert out.iloc[0]["hostname"] == "ws-7"


# ── annotate_alerts tests ─────────────────────────────────────────────────────

def test_annotate_alerts_preserves_all_rows():
    """Non-destructive: all 4 input rows must appear in the output."""
    ts = "2024-11-01T10:00:00Z"
    df = pd.DataFrame([
        {"ts": ts, "platform": "sentinel",    "hostname": "ws-1", "description": "Suspicious login"},
        {"ts": ts, "platform": "sentinel",    "hostname": "ws-1", "description": "Suspicious login"},
        {"ts": ts, "platform": "defender",    "hostname": "ws-1", "description": "Suspicious login"},
        {"ts": ts, "platform": "defender",    "hostname": "ws-1", "description": "Suspicious login"},
    ])
    out = annotate_alerts(df)
    assert len(out) == 4, "annotate_alerts must not collapse rows"
    for col in ("_dup_group", "_alert_count", "_platforms"):
        assert col in out.columns, f"missing annotation column: {col}"


def test_annotate_alerts_empty():
    """Empty DataFrame → empty result with the three annotation columns."""
    df = pd.DataFrame(columns=["ts", "platform", "hostname", "description"])
    out = annotate_alerts(df)
    assert out.empty
    for col in ("_dup_group", "_alert_count", "_platforms"):
        assert col in out.columns, f"missing annotation column on empty result: {col}"


def test_annotate_alerts_cross_platform_annotation():
    """Two rows same host/desc/ts-bucket but different platforms → both see count=2 and both platform names."""
    ts = "2024-11-01T10:30:00Z"
    df = pd.DataFrame([
        {"ts": ts, "platform": "sentinel", "hostname": "srv-2", "description": "Brute force"},
        {"ts": ts, "platform": "defender", "hostname": "srv-2", "description": "Brute force"},
    ])
    out = annotate_alerts(df)
    assert list(out["_alert_count"]) == [2, 2]
    for plat_str in out["_platforms"]:
        assert "sentinel" in plat_str
        assert "defender" in plat_str


def test_annotate_alerts_independent_groups():
    """Two rows with different descriptions must land in different _dup_group buckets."""
    ts = "2024-11-01T10:00:00Z"
    df = pd.DataFrame([
        {"ts": ts, "platform": "crowdstrike", "hostname": "host-a", "description": "Ransomware detected"},
        {"ts": ts, "platform": "crowdstrike", "hostname": "host-a", "description": "Lateral movement"},
    ])
    out = annotate_alerts(df)
    assert out.iloc[0]["_dup_group"] != out.iloc[1]["_dup_group"], (
        "rows with different descriptions must have different _dup_group values"
    )


# ── correlate_by_identity tests (HUNT-03) ──────────────────────────────────────

def _norm_row(**overrides) -> dict:
    row = dict.fromkeys(NORM_COLS, "")
    row["_hunt"] = "unknown"
    row.update(overrides)
    return row


def test_correlate_by_identity_email_to_device():
    """A phishing hunt row (upn) correlates to an identity/host hunt row (same upn) on a device."""
    df = pd.DataFrame([
        _norm_row(_hunt="Phishing", upn="alice@corp.com", ts="2024-11-01T10:00:00Z",
                  event_type="email", **{"event-type": "email"}),
        _norm_row(_hunt="Identity / UPN", upn="alice@corp.com", hostname="ws-7",
                  ts="2024-11-01T10:30:00Z", **{"event-type": "logon"}),
        _norm_row(_hunt="Identity / UPN", upn="bob@corp.com", hostname="ws-9",
                  ts="2024-11-01T10:30:00Z", **{"event-type": "logon"}),
    ])
    out = correlate_by_identity(df, source_hunt="Phishing", target_hunt="Identity / UPN")
    assert len(out) == 1
    assert out.iloc[0]["hostname_target"] == "ws-7"
    assert out.iloc[0]["upn"] == "alice@corp.com"


def test_correlate_by_identity_drops_self_pairs():
    """A single hunt correlated against itself must never match a row to itself."""
    df = pd.DataFrame([
        _norm_row(_hunt="Identity / UPN", upn="alice@corp.com", hostname="ws-7",
                  ts="2024-11-01T10:00:00Z"),
    ])
    out = correlate_by_identity(df)
    assert out.empty


def test_correlate_by_identity_blank_keys_excluded():
    """Rows with a blank identity key must never participate in the join (no cartesian blank-match)."""
    df = pd.DataFrame([
        _norm_row(_hunt="Phishing", upn="", ts="2024-11-01T10:00:00Z"),
        _norm_row(_hunt="Identity / UPN", upn="", hostname="ws-7", ts="2024-11-01T10:05:00Z"),
    ])
    out = correlate_by_identity(df, source_hunt="Phishing", target_hunt="Identity / UPN")
    assert out.empty


def test_correlate_by_identity_window_filters_distant_pairs():
    """A window excludes matches whose timestamps are farther apart than the window allows."""
    df = pd.DataFrame([
        _norm_row(_hunt="Phishing", upn="alice@corp.com", ts="2024-11-01T10:00:00Z"),
        _norm_row(_hunt="Identity / UPN", upn="alice@corp.com", hostname="ws-7",
                  ts="2024-11-05T10:00:00Z"),  # 4 days later — outside a 24h window
    ])
    out = correlate_by_identity(df, source_hunt="Phishing", target_hunt="Identity / UPN", window="24h")
    assert out.empty


def test_correlate_by_identity_missing_key_column_returns_empty():
    df = pd.DataFrame([{"ts": "2024-11-01T10:00:00Z", "_hunt": "X"}])
    out = correlate_by_identity(df, key="upn")
    assert out.empty


def test_correlate_by_identity_empty_input():
    assert correlate_by_identity(pd.DataFrame()).empty
