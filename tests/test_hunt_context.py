from datetime import datetime, timezone
from shared.hunt.context import HuntContext, parse_dt, clean_ioc


def test_parse_dt_formats():
    assert parse_dt("2024-11-01T00:00:00Z") == datetime(2024, 11, 1, tzinfo=timezone.utc)
    assert parse_dt("2024-11-01") == datetime(2024, 11, 1, tzinfo=timezone.utc)
    assert parse_dt("") is None
    assert parse_dt("garbage") is None


def test_clean_ioc_strips_injection_chars():
    assert clean_ioc('evil";drop') == "evildrop"
    assert clean_ioc("  ok.com\n") == "ok.com"
    assert clean_ioc("") == ""


def test_from_globals_defaults_window_to_lookback():
    ctx = HuntContext.from_globals(upn="A@b.com", lookback_days=7)
    assert ctx.upn == "A@b.com"
    span_days = (ctx.window_end - ctx.window_start).days
    assert span_days == 7
    assert ctx.window_start.tzinfo == timezone.utc


def test_active_pivots_drops_blanks():
    ctx = HuntContext.from_globals(upn="u@x.com", hostname="")
    assert ctx.active_pivots() == [("upn", "u@x.com")]


def test_domain_extraction():
    assert HuntContext(url="https://evil.com/path").domain == "evil.com"
    assert HuntContext(url="bare.com").domain == "bare.com"
    assert HuntContext(url="").domain == ""


def test_kql_filter_and_or():
    ctx = HuntContext(upn="u@x.com", ip_address="10.0.0.1")
    f_and = ctx.kql_filter(upn_cols=["AccountUpn"], ip_cols=["RemoteIP"])
    assert " and " in f_and and 'AccountUpn =~ "u@x.com"' in f_and
    f_or = ctx.kql_filter_or(upn_cols=["AccountUpn"], ip_cols=["RemoteIP"])
    assert " or " in f_or
    assert HuntContext().kql_filter(upn_cols=["X"]) == "true"


def test_fql_filters_use_clean_ioc():
    ctx = HuntContext(hostname="ws-1", ip_address="10.0.0.1",
                      window_start=parse_dt("2024-01-01"), window_end=parse_dt("2024-01-02"))
    dev = ctx.fql_device_filter()
    assert "hostname:'ws-1'" in dev and "last_seen:" in dev
