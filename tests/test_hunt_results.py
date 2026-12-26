import pandas as pd
from shared.hunt.results import tag_frame, tag_and_concat, defender_to_df


def test_tag_and_concat_adds_platform_columns():
    df = pd.DataFrame({"a": [1]})
    out = tag_and_concat([("Defender", "DeviceInfo", df)])
    assert list(out.columns[:2]) == ["Platform", "HuntSource"]
    assert out.iloc[0]["Platform"] == "Defender"
    assert tag_and_concat([]).empty


def test_defender_to_df_uses_schema_when_empty():
    js = {"Results": [], "Schema": [{"Name": "Timestamp"}, {"Name": "DeviceName"}]}
    assert list(defender_to_df(js).columns) == ["Timestamp", "DeviceName"]
