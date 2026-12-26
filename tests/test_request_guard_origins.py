"""S1-1: constants, extra-origin parser and Referer test of the request guard (shared/request_guard.py)."""
from __future__ import annotations

import re
import time

import pytest

from shared import request_guard as rg

LINE = re.compile(r"^[^\n]+: [^\n]+(\.|…) Fix: [^\n]+$")
A = "http://127.0.0.1:7113"
B = "http://localhost:7113"

EXPECTED_MSG_HEADER = "Request refused: X-Forge-Request header missing or not 1. Fix: send X-Forge-Request: 1 from the FORGE UI or client."
EXPECTED_MSG_ORIGIN = "Request refused: Origin is not this FORGE server. Fix: open the FORGE UI at its own address, not another site or a saved file."
EXPECTED_MSG_NO_ORIGIN = "Request refused: Origin header missing. Fix: send an Origin of the FORGE server address, or use the FORGE UI."


def test_messages_are_pinned_one_line_and_short():
    assert rg.MSG_HEADER == EXPECTED_MSG_HEADER
    assert rg.MSG_ORIGIN == EXPECTED_MSG_ORIGIN
    assert rg.MSG_NO_ORIGIN == EXPECTED_MSG_NO_ORIGIN
    for msg in (rg.MSG_HEADER, rg.MSG_ORIGIN, rg.MSG_NO_ORIGIN):
        assert LINE.match(msg), msg
        assert len(msg) <= 200
    assert (len(rg.MSG_HEADER), len(rg.MSG_ORIGIN), len(rg.MSG_NO_ORIGIN)) == (115, 126, 109)


def test_constants_are_pinned():
    assert rg.HEADER_NAME == "X-Forge-Request"
    assert rg.HEADER_VALUE == "1"
    assert rg.EXTRA_ORIGINS_ENV == "SERVER_EXTRA_ORIGINS"
    assert rg.REFUSAL_CODE == "csrf_guard"
    assert rg.SAFE_METHODS == frozenset({"GET", "HEAD", "OPTIONS"})


@pytest.mark.parametrize(
    "raw, expected",
    [
        (None, ()),
        ("", ()),
        ("  ", ()),
        (" , ,", ()),
        ("http://172.20.0.1:9000", ("http://172.20.0.1:9000",)),
        ("http://localhost", ("http://localhost",)),
        (" http://A.example:1 , HTTPS://b.example ", ("http://a.example:1", "https://b.example")),
        ("http://x.example:9\n", ("http://x.example:9",)),
        ("http://172.20.0.1:9000,http://172.20.0.1:9000", ("http://172.20.0.1:9000",)),
    ],
)
def test_parse_extra_accepts(raw, expected):
    assert rg.parse_extra_origins(raw) == (expected, [])


KELVIN = "http://K.example:9"

BAD_ENTRIES = [
    "*",
    "null",
    "http://*.example",
    "http://x.example/",
    "http://x.example/path",
    "ftp://x.example",
    "x.example:9",
    "http://u@x.example:9",
    "http://x.example:0",
    "http://x.example:65536",
    "http://x.example:123456",
    "http://x.example:abc",
    "http://x.example:00080",
    "http://x.example:09",
    "http://",
    "http://[::1]:9",
    "http://exämple.test:9",
    KELVIN,
    "http://a b",
    "http://x.example\x00",
    "http://a..b",
    "http://-a.example",
    "http://a-.example",
    "http://canary-9f3a.example/x",
]


@pytest.mark.parametrize("entry", BAD_ENTRIES)
def test_parse_extra_rejects_each_bad_entry(entry):
    if entry == KELVIN:
        assert "K".lower() == "k"  # the case is only meaningful if lower() maps it to ASCII
    accepted, problems = rg.parse_extra_origins(entry)
    assert accepted == ()
    assert len(problems) == 1
    assert LINE.match(problems[0]), problems[0]
    assert len(problems[0]) <= 200
    assert entry not in problems[0]
    if "canary" in entry:
        assert "canary" not in problems[0]


def test_origin_regex_is_fullmatch_only():
    assert rg._ORIGIN_RE.fullmatch("http://x.example\n") is None
    assert rg._ORIGIN_RE.fullmatch("http://x.example") is not None


@pytest.mark.parametrize("body", ["a" * 100000, "a-" * 50000, "a." * 50000])
@pytest.mark.parametrize("tail", ["", "!"])
def test_parse_extra_is_fast_on_hostile_input(body, tail):
    raw = "http://" + body + tail
    t0 = time.monotonic()
    accepted, problems = rg.parse_extra_origins(raw)
    assert time.monotonic() - t0 < 2.0
    assert isinstance(accepted, tuple)
    assert isinstance(problems, list)


def test_parse_extra_keeps_good_entries_beside_bad_ones():
    accepted, problems = rg.parse_extra_origins("*,http://ok.example:9,null")
    assert accepted == ("http://ok.example:9",)
    assert len(problems) == 2
    assert "entry 1 " in problems[0]
    assert "entry 3 " in problems[1]


def test_build_allowed_origins_default_and_extra():
    assert rg.build_allowed_origins("127.0.0.1", 7113) == ((A, B), [])
    assert rg.build_allowed_origins("127.0.0.1", 7113, "http://172.20.0.1:9000") == (
        (A, B, "http://172.20.0.1:9000"),
        [],
    )
    dup, problems = rg.build_allowed_origins("127.0.0.1", 7113, A)
    assert dup == (A, B)
    assert problems == []
    bad, problems = rg.build_allowed_origins("127.0.0.1", 7113, "*,null")
    assert bad == (A, B)
    assert len(problems) == 2


@pytest.mark.parametrize(
    "referer, expected",
    [
        (A, True),
        (A + "/", True),
        (A + "/ui/index.html?x=1", True),
        (B + "/p", True),
        ("", False),
        ("http://127.0.0.1:7113.evil.com/x", False),
        ("http://127.0.0.1:71130/", False),
        ("http://127.0.0.1:7113@evil.com/", False),
        ("http://evil.com\\@127.0.0.1:7113/x", False),
        ("https://127.0.0.1:7113/", False),
        (A + "#x", False),
        (A + "?x", False),
        (A + "/\x00", False),
        (A + "/\x7f", False),
        (A + "/a\\b", False),
        ("http://localhost:7113x/", False),
        ("HTTP://127.0.0.1:7113/", False),
    ],
)
def test_referer_allowed_table(referer, expected):
    assert rg.referer_allowed(referer, (A, B)) is expected


@pytest.mark.parametrize(
    "referer",
    ["http://localhost:7113.evil.com/x", "\udc80", "x" * 70000, "\r\n"],
)
def test_referer_allowed_never_raises(referer):
    result = rg.referer_allowed(referer, (A, B))
    assert isinstance(result, bool)
    assert result is False
