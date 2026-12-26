import importlib
import pandas as pd
from shared.hunt.context import HuntContext


def test_module_imports_without_ipython_side_effects():
    importlib.import_module("shared.hunt.analysis")  # must not require a display backend


def test_first_last_seen_returns_none_on_empty(capsys):
    from shared.hunt.analysis import first_last_seen
    assert first_last_seen({}) is None
    assert "No timestamped" in capsys.readouterr().out


def test_first_last_seen_computes_window():
    from shared.hunt.analysis import first_last_seen
    df = pd.DataFrame({"Platform": ["Defender", "Defender"],
                       "Timestamp": ["2024-11-01T00:00:00Z", "2024-11-01T01:00:00Z"]})
    out = first_last_seen({"Host": df})
    assert out is not None and out.iloc[0]["Events"] == 2


def test_render_timeline_returns_html_object():
    from shared.hunt.analysis import render_timeline
    html = render_timeline({})
    assert hasattr(html, "data")  # IPython.display.HTML


def test_expand_uses_ctx_for_exclusions(capsys):
    from shared.hunt.analysis import expand_from_results
    ctx = HuntContext.from_globals(hostname="known")
    df = pd.DataFrame({"Platform": ["Defender"], "HuntSource": ["X"],
                       "DeviceName": ["other-host"]})
    expand_from_results({"Host": df}, ctx)
    out = capsys.readouterr().out
    assert "other-host" in out and "known" not in out.split("PIVOT")[-1]
