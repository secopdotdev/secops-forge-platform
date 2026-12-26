"""S1-5: the pure-ASGI request guard middleware and its rate-limited refusal log (shared/request_guard.py)."""
from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import NamedTuple

import pytest

from shared import request_guard
from shared.request_guard import RequestGuardMiddleware, MSG_HEADER, MSG_ORIGIN, MSG_NO_ORIGIN

LINE = re.compile(r"^[^\n]+: [^\n]+(\.|…) Fix: [^\n]+$")
A = "http://127.0.0.1:7113"
B = "http://localhost:7113"
ALLOWED = (A, B)
EVIL = "http://evil.example"
H = (b"x-forge-request", b"1")
ORIG = (b"origin", A.encode())
LOGGER = "shared.request_guard"


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class Result(NamedTuple):
    messages: list
    inner_called: bool
    status: int | None
    body: bytes


async def INNER(scope, receive, send):
    scope.setdefault("_inner_types", []).append(scope.get("type"))
    if scope.get("type") == "http":
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})


def fresh(clock=None, inner=None):
    return RequestGuardMiddleware(inner or INNER, ALLOWED, clock=clock or FakeClock())


async def drive(guard, method="POST", headers=(), path="/x", scope_type="http", drop=(), receive=None) -> Result:
    scope = {"type": scope_type, "path": path, "headers": list(headers)}
    if scope_type != "websocket":
        scope["method"] = method
    for key in drop:
        scope.pop(key, None)
    messages: list = []

    async def default_receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    await guard(scope, receive or default_receive, send)
    status = None
    body = b""
    for m in messages:
        if m.get("type") == "http.response.start":
            status = m["status"]
        elif m.get("type") == "http.response.body":
            body += m.get("body", b"")
    return Result(messages, "_inner_types" in scope, status, body)


def refusal_json(res: Result) -> dict:
    return json.loads(res.body)


def hdrs(*pairs):
    return [(k, v if isinstance(v, bytes) else v.encode("latin-1")) for k, v in pairs]


# ---------------------------------------------------------------- decision logic


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH"])
@pytest.mark.parametrize(
    "extra",
    [
        [(b"origin", A.encode())],
        [(b"origin", B.encode())],
        [(b"referer", (A + "/ui").encode())],
        [(b"referer", A.encode())],
        [(b"referer", (B + "/x?y=1").encode())],
    ],
    ids=["origin-A", "origin-B", "referer-A-ui", "referer-A", "referer-B-query"],
)
async def test_valid_requests_pass(method, extra, caplog):
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        res = await drive(fresh(), method=method, headers=[H, *extra])
    assert res.inner_called is True
    assert res.status == 204
    assert caplog.records == []


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
async def test_safe_methods_pass_untouched(method, caplog):
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        res = await drive(fresh(), method=method, headers=[])
    assert res.inner_called is True
    assert res.status == 204
    assert caplog.records == []


@pytest.mark.parametrize(
    "header_pairs",
    [
        [],
        [(b"x-forge-request", b"0")],
        [(b"x-forge-request", b"")],
        [(b"x-forge-request", b"1 ")],
        [(b"x-forge-request", b"true")],
        [(b"x-forge-request", b"01")],
        [(b"x-forge-request", b"1"), (b"x-forge-request", b"1")],
    ],
    ids=["absent", "zero", "empty", "trailing-space", "true", "leading-zero", "duplicated"],
)
async def test_missing_or_wrong_header_is_refused_with_msg_header(header_pairs):
    res = await drive(fresh(), headers=[ORIG, *header_pairs])
    assert res.status == 403
    assert refusal_json(res) == {"detail": MSG_HEADER, "code": "csrf_guard"}
    assert res.inner_called is False
    start = next(m for m in res.messages if m["type"] == "http.response.start")
    ctype = dict(start["headers"])[b"content-type"].decode()
    assert ctype.startswith("application/json")


FOREIGN_ORIGIN_CASES = {
    "evil": [(b"origin", EVIL.encode())],
    "null": [(b"origin", b"null")],
    "empty": [(b"origin", b"")],
    "suffix-lookalike": [(b"origin", b"http://127.0.0.1:7113.evil.com")],
    "port-prefix": [(b"origin", b"http://127.0.0.1:71130")],
    "https": [(b"origin", b"https://127.0.0.1:7113")],
    "uppercase-scheme": [(b"origin", b"HTTP://127.0.0.1:7113")],
    "trailing-slash": [(b"origin", (A + "/").encode())],
    "duplicated": [(b"origin", A.encode()), (b"origin", EVIL.encode())],
    "foreign-with-valid-referer": [(b"origin", EVIL.encode()), (b"referer", (A + "/").encode())],
}


@pytest.mark.parametrize("extra", list(FOREIGN_ORIGIN_CASES.values()), ids=list(FOREIGN_ORIGIN_CASES))
async def test_foreign_origin_is_refused_with_msg_origin(extra):
    res = await drive(fresh(), headers=[H, *extra])
    assert res.status == 403
    assert refusal_json(res) == {"detail": MSG_ORIGIN, "code": "csrf_guard"}
    assert res.inner_called is False


async def test_origin_absent_no_referer_is_msg_no_origin():
    res = await drive(fresh(), headers=[H])
    assert res.status == 403
    assert refusal_json(res) == {"detail": MSG_NO_ORIGIN, "code": "csrf_guard"}
    assert res.inner_called is False


@pytest.mark.parametrize(
    "referers",
    [
        [b"http://127.0.0.1:7113.evil.com/x"],
        [b"http://127.0.0.1:7113@evil.com/"],
        ["http://evil.com\\@127.0.0.1:7113/x".encode()],
        [(A + "/\x00").encode()],
        [b"\xff\xfe"],
        [b""],
        [(A + "/").encode(), (A + "/").encode()],
    ],
    ids=["suffix-host", "userinfo", "backslash", "nul", "non-latin1", "empty", "twice"],
)
async def test_origin_absent_with_bad_referer_is_msg_origin(referers):
    res = await drive(fresh(), headers=[H, *[(b"referer", r) for r in referers]])
    assert res.status == 403
    assert refusal_json(res) == {"detail": MSG_ORIGIN, "code": "csrf_guard"}
    assert res.inner_called is False


async def test_header_is_checked_before_origin():
    res = await drive(fresh(), headers=[(b"origin", EVIL.encode())])
    assert refusal_json(res)["detail"] == MSG_HEADER


@pytest.mark.parametrize("method", ["post", "options", "PROPFIND", "TRACE", "CONNECT"])
async def test_unusual_methods_are_guarded(method):
    refused = await drive(fresh(), method=method, headers=[])
    assert refused.status == 403
    assert refused.inner_called is False
    allowed = await drive(fresh(), method=method, headers=[H, ORIG])
    assert allowed.inner_called is True


async def test_refusal_does_not_echo_request_values():
    canary = "canary-evil-9f3a"
    res = await drive(fresh(), headers=[H, (b"origin", f"http://{canary}.example".encode()), (b"referer", f"http://{canary}.example/".encode())])
    assert res.status == 403
    assert canary.encode() not in res.body
    res = await drive(fresh(), headers=[H, (b"referer", f"http://{canary}.example/".encode())])
    assert res.status == 403
    assert canary.encode() not in res.body


# ---------------------------------------------------------------- fail closed and ASGI mechanics


async def test_never_raises_on_hostile_headers():
    values = [b"\xff\xfe", b"\x00", b"x" * 70000, b"http://localhost:7113.evil.com/x", b"\r\n"]
    names = [b"origin", b"referer", b"x-forge-request"]
    for name in names:
        for value in values:
            for with_h in (False, True):
                headers = ([H] if with_h else []) + [(name, value)]
                res = await drive(fresh(), headers=headers)
                assert res.status in (403, 204), (name, value[:20], with_h, res.status)


async def test_decision_failure_fails_closed(monkeypatch, caplog):
    def boom(*_a, **_k):
        raise RuntimeError("boom")

    monkeypatch.setattr(request_guard, "referer_allowed", boom)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        res = await drive(fresh(), headers=[H, (b"referer", (A + "/ui").encode())])
    assert res.status == 403
    assert refusal_json(res)["detail"] == MSG_ORIGIN
    assert res.inner_called is False
    assert len(caplog.records) == 1
    assert "reason=internal" in caplog.records[0].getMessage()


@pytest.mark.parametrize("drop", [("method",), ("headers",)])
async def test_missing_scope_keys_fail_closed(drop):
    res = await drive(fresh(), headers=[H, ORIG], drop=drop)
    assert res.status == 403
    assert refusal_json(res)["detail"] == MSG_ORIGIN
    assert res.inner_called is False


async def test_downstream_errors_are_not_swallowed():
    async def exploding(scope, receive, send):
        raise ValueError("boom")

    with pytest.raises(ValueError):
        await drive(fresh(inner=exploding), headers=[H, ORIG])


async def test_other_scope_types_pass():
    res = await drive(fresh(), scope_type="lifespan")
    assert res.inner_called is True


@pytest.mark.parametrize(
    "kwargs",
    [{"drop": ("type",)}, {"scope_type": None}, {"scope_type": ["http"]}],
    ids=["missing", "none", "list"],
)
async def test_scope_without_a_valid_type_passes_untouched(kwargs, caplog):
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        res = await drive(fresh(), headers=[], **kwargs)
    assert res.inner_called is True
    assert caplog.records == []


async def test_websocket_rule():
    ok = await drive(fresh(), scope_type="websocket", headers=[ORIG])
    assert ok.inner_called is True
    assert ok.messages == []
    close = [{"type": "websocket.close", "code": 1008}]
    cases = {
        "evil": [(b"origin", EVIL.encode())],
        "null": [(b"origin", b"null")],
        "absent": [],
        "duplicated": [ORIG, ORIG],
    }
    for name, headers in cases.items():
        res = await drive(fresh(), scope_type="websocket", headers=headers)
        assert res.messages == close, name
        assert res.inner_called is False, name


async def test_streaming_body_is_passed_through_unbuffered():
    expected = [
        {"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/event-stream")]},
        {"type": "http.response.body", "body": b"data: 1\n\n", "more_body": True},
        {"type": "http.response.body", "body": b"data: 2\n\n", "more_body": True},
        {"type": "http.response.body", "body": b"", "more_body": False},
    ]

    async def streamer(scope, receive, send):
        for m in expected:
            await send(m)

    res = await drive(fresh(inner=streamer), headers=[H, ORIG])
    assert res.messages == expected


async def test_refusal_does_not_read_the_body():
    async def receive():
        raise AssertionError("receive must not be called on a refusal")

    res = await drive(fresh(), headers=[ORIG], receive=receive)
    assert res.status == 403


def test_constructor_rejects_empty_set():
    with pytest.raises(ValueError) as exc:
        RequestGuardMiddleware(INNER, ())
    text = "RequestGuardMiddleware refused: allowed_origins is empty. Fix: pass the server's own origins."
    assert str(exc.value) == text
    assert LINE.match(str(exc.value))


# ---------------------------------------------------------------- D10 refusal log

REASON_LINES = {
    "header": "request refused: reason=header method=POST. Fix: send X-Forge-Request: 1 from the FORGE UI or client.",
    "origin": "request refused: reason=origin method=POST. Fix: open FORGE at its own address, or list this browser's origin in SERVER_EXTRA_ORIGINS.",
    "no_origin": "request refused: reason=no_origin method=POST. Fix: send an Origin of the FORGE server address, or use the FORGE UI.",
    "ws_origin": "request refused: reason=ws_origin method=websocket. Fix: open FORGE at its own address.",
    "internal": "request refused: reason=internal method=other. Fix: restart FORGE; report it if it repeats.",
}
REASON_DRIVE = {
    "header": dict(headers=[ORIG]),
    "origin": dict(headers=[H, (b"origin", EVIL.encode())]),
    "no_origin": dict(headers=[H]),
    "ws_origin": dict(headers=[(b"origin", EVIL.encode())], scope_type="websocket"),
    "internal": dict(headers=[H, ORIG], drop=("method",)),
}


@pytest.mark.parametrize("reason", list(REASON_LINES))
async def test_each_refusal_reason_logs_one_pinned_line(reason, caplog):
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        await drive(fresh(), **REASON_DRIVE[reason])
    assert len(caplog.records) == 1
    rec = caplog.records[0]
    assert rec.levelno == logging.WARNING
    assert rec.name == "shared.request_guard"
    assert rec.getMessage() == REASON_LINES[reason]
    assert len(rec.getMessage()) <= 200


async def test_log_line_never_carries_request_supplied_values(caplog):
    canary = "canary-9f3a"
    forbidden = ("canary", "FORGED", "PROPFIND", "\r", "\n")
    cases = [
        dict(headers=[H, (b"origin", f"http://{canary}.example".encode())]),
        dict(headers=[H, (b"referer", f"http://{canary}.example/".encode())]),
        dict(headers=[ORIG, (b"x-forge-request", canary.encode())]),
        dict(headers=[ORIG], path="/canary-path"),
        dict(headers=[ORIG], method=f"POST\r\nFORGED {canary}", path="/canary-path"),
        dict(headers=[], method="PROPFIND"),
    ]
    for kw in cases:
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            await drive(fresh(), **kw)
        assert caplog.records, kw
        for rec in caplog.records:
            texts = [rec.getMessage(), *[str(a) for a in (rec.args or ())]]
            for text in texts:
                for bad in forbidden:
                    assert bad not in text, (kw, bad, text)
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        await drive(fresh(), method="PROPFIND", headers=[])
    assert "method=other" in caplog.records[0].getMessage()
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        await drive(fresh(), method="PATCH", headers=[])
    assert "method=PATCH" in caplog.records[0].getMessage()


async def test_rate_limit_one_line_per_reason_per_60s(caplog):
    clock = FakeClock()
    guard = fresh(clock=clock)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        for now in (0.0, 1.0, 30.0, 59.9):
            clock.now = now
            await drive(guard, headers=[ORIG])
        assert len(caplog.records) == 1
        clock.now = 60.0
        await drive(guard, headers=[ORIG])
        assert len(caplog.records) == 2
        clock.now = 61.0
        await drive(guard, headers=[H, (b"origin", EVIL.encode())])
        assert len(caplog.records) == 3
        assert "reason=origin" in caplog.records[2].getMessage()
        clock.now = 62.0
        await drive(guard, headers=[H, (b"origin", EVIL.encode())])
        assert len(caplog.records) == 3


async def test_rate_limit_boundaries_and_backwards_clock(caplog):
    clock = FakeClock()
    guard = fresh(clock=clock)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        clock.now = 0.0
        await drive(guard, headers=[ORIG])
        assert len(caplog.records) == 1
        clock.now = 59.999
        await drive(guard, headers=[ORIG])
        assert len(caplog.records) == 1
        clock.now = 60.0
        await drive(guard, headers=[ORIG])
        assert len(caplog.records) == 2
        clock.now = 5.0
        await drive(guard, headers=[ORIG])
        assert len(caplog.records) == 3


async def test_rate_limit_state_is_bounded(caplog):
    clock = FakeClock()
    guard = fresh(clock=clock)
    clock.now = 100.0
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        for i in range(1000):
            hostile = f"http://evil-{i}.example".encode()
            await drive(guard, method=f"M{i}", headers=[(b"origin", hostile)])
            await drive(guard, method="POST", headers=[H, (b"origin", hostile)])
    assert len(guard._last_logged) <= 5
    assert len(caplog.records) <= 5


async def test_logging_failures_never_break_the_refusal(monkeypatch):
    class BrokenLog:
        def warning(self, *_a, **_k):
            raise RuntimeError("log down")

    monkeypatch.setattr(request_guard, "LOG", BrokenLog())
    res = await drive(fresh(), headers=[ORIG])
    assert res.status == 403
    assert refusal_json(res)["detail"] == MSG_HEADER

    def bad_clock():
        raise RuntimeError("clock down")

    monkeypatch.undo()
    res = await drive(fresh(clock=bad_clock), headers=[ORIG])
    assert res.status == 403
    assert refusal_json(res)["detail"] == MSG_HEADER


async def test_refusal_writes_no_audit_event(monkeypatch):
    from shared import audit

    calls: list = []
    monkeypatch.setattr(audit, "append_audit_event", lambda *a, **k: calls.append(("one", a, k)))
    monkeypatch.setattr(audit, "append_audit_events", lambda *a, **k: calls.append(("many", a, k)))
    for reason in REASON_LINES:
        await drive(fresh(), **REASON_DRIVE[reason])
    assert calls == []
    text = Path(request_guard.__file__).read_text(encoding="utf-8")
    assert re.search(r"^\s*(from|import)\s+.*audit", text, re.M) is None
