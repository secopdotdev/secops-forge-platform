"""Result tagging and Defender response helpers shared by the hunts."""
from __future__ import annotations

import pandas as pd


def tag_frame(df: pd.DataFrame, platform: str, source: str) -> pd.DataFrame:
    df = df.copy()
    df.insert(0, "HuntSource", source)
    df.insert(0, "Platform", platform)
    return df


def tag_and_concat(frames) -> pd.DataFrame:
    tagged = [tag_frame(df, plat, src)
              for plat, src, df in frames
              if df is not None and not df.empty]
    if not tagged:
        return pd.DataFrame()
    return pd.concat(tagged, ignore_index=True, sort=False)


def defender_to_df(response_json: dict) -> pd.DataFrame:
    results = response_json.get("Results", [])
    if not results:
        schema = response_json.get("Schema", [])
        return pd.DataFrame(columns=[c["Name"] for c in schema])
    if isinstance(results[0], dict):
        return pd.DataFrame(results)
    cols = [c["Name"] for c in response_json.get("Schema", [])]
    return pd.DataFrame(results, columns=cols)
