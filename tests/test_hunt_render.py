import importlib
import pandas as pd


def test_render_imports_headless():
    importlib.import_module("shared.hunt.render")


def test_render_empty_does_not_raise():
    from shared.hunt.render import render_artifact_tables
    render_artifact_tables({})           # displays "No results", returns None


def test_render_with_rows_does_not_raise():
    from shared.hunt.render import render_artifact_tables
    df = pd.DataFrame([{"Platform": "Defender", "HuntSource": "DeviceProcessEvents",
                        "Timestamp": "2024-11-01T00:00:00Z", "DeviceName": "ws-1",
                        "FileName": "powershell.exe", "AccountUpn": "u@x.com"}])
    render_artifact_tables({"Host": df})  # exercises _endpoint_row path, no raise
