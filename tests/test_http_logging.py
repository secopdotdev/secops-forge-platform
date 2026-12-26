"""R6: HTTP transcript logging.

Design: the response hook logs the status line only and never touches the body or the stream.
The failure body is logged by the retrying clients AFTER send() returned, from a body httpx already
read, so hook-vs-no-hook parity holds by construction (no peek, no replay, no extra latency).
"""
import gzip
import logging
import time
import zlib

import httpx
import pytest

from shared.http import (
    _RetryingAsyncClient,
    _RetryingClient,
    _log_request,
    _log_request_async,
    _log_response,
    _log_response_async,
)

NOISY = ("msal", "httpcore", "httpx", "urllib3")
URL = "https://example.com/x"


def _resp(status, **kw):
    req = httpx.Request("GET", "https://graph.example/x")
    _log_request(req)
    return httpx.Response(status, request=req, **kw)


def _client(handler, hooks=True):
    kwargs = {"event_hooks": {"request": [_log_request_async], "response": [_log_response_async]}} if hooks else {}
    return _RetryingAsyncClient(transport=httpx.MockTransport(handler), **kwargs)


def _chunks(*parts):
    async def gen():
        for p in parts:
            yield p
    return gen()


def _bodies(caplog):
    return [m.message for m in caplog.records if "failed body" in m.message]


# -- status line --------------------------------------------------------------------------------

def test_redirect_302_logs_info_without_failure_body(caplog):
    with caplog.at_level(logging.DEBUG, logger="secops_forge.http"):
        _log_response(_resp(302, headers={"location": "https://cdn.example/f"}))
    assert any("302" in r.message for r in caplog.records)
    assert not any(r.levelno >= logging.WARNING for r in caplog.records)
    assert not any("failed body" in r.message for r in caplog.records)


def test_status_hooks_log_failure_line_at_warning_and_never_read_the_body(caplog):
    class Boom(httpx.SyncByteStream):
        def __iter__(self):
            raise AssertionError("hook must not read the body")
            yield b""

    with caplog.at_level(logging.INFO, logger="secops_forge.http"):
        _log_response(_resp(500, stream=Boom()))
    assert any(r.levelno == logging.WARNING and "500" in r.message for r in caplog.records)
    assert not _bodies(caplog)


async def test_async_hook_never_reads_and_survives_logging_failure(monkeypatch):
    import shared.http as h
    r = httpx.Response(500, request=httpx.Request("GET", URL), content=_chunks(b"x"))
    await _log_response_async(r)
    with pytest.raises(httpx.ResponseNotRead):
        r.content

    monkeypatch.setattr(h, "_log_status_line", lambda *_: (_ for _ in ()).throw(RuntimeError("boom")))
    await h._log_response_async(r)  # must not raise


# -- body logging after send() ------------------------------------------------------------------

async def test_chunked_gzip_403_logs_real_redacted_body_via_get(caplog):
    """Graph-like: chunked, gzip, no Content-Length."""
    payload = b'{"error":{"code":"Authorization_RequestDenied","client_secret":"opaque~Sec.123"}}'
    gz = gzip.compress(payload)

    def handler(request):
        return httpx.Response(403, headers={"content-encoding": "gzip"}, content=_chunks(gz[:9], gz[9:]))

    async with _client(handler) as c:
        with caplog.at_level(logging.INFO, logger="secops_forge.http"):
            r = await c.get(URL)
    assert "content-length" not in r.headers and r.content == payload
    lines = _bodies(caplog)
    assert len(lines) == 1
    assert "Authorization_RequestDenied" in lines[0] and "opaque~Sec.123" not in lines[0]
    assert "body unavailable" not in lines[0]


async def test_post_chunked_400_logs_body(caplog):
    def handler(request):
        return httpx.Response(400, content=_chunks(b'{"error":"bad', b' request"}'))

    async with _client(handler) as c:
        with caplog.at_level(logging.INFO, logger="secops_forge.http"):
            r = await c.post(URL, json={})
    assert r.status_code == 400
    assert "bad request" in " ".join(_bodies(caplog))


def test_sync_client_logs_failure_body(caplog):
    def handler(request):
        return httpx.Response(500, content=b'{"error":"sync boom"}')

    with _RetryingClient(transport=httpx.MockTransport(handler)) as c:
        with caplog.at_level(logging.INFO, logger="secops_forge.http"):
            c.get(URL)
    assert "sync boom" in " ".join(_bodies(caplog))


async def test_2xx_and_3xx_bodies_are_never_logged(caplog):
    def handler(request):
        if request.url.path == "/r":
            return httpx.Response(302, headers={"location": "https://example.com/ok"}, content=b"redirect-body")
        return httpx.Response(200, content=b"fine-body")

    async with _client(handler) as c:
        with caplog.at_level(logging.DEBUG, logger="secops_forge.http"):
            await c.get("https://example.com/ok")
            await c.get("https://example.com/r")
    assert not _bodies(caplog)
    assert "fine-body" not in " ".join(m.message for m in caplog.records)


async def test_streamed_5xx_logs_placeholder_and_does_not_read(caplog):
    read = []

    async def body():
        read.append(1)
        yield b"secret-ish"

    def handler(request):
        return httpx.Response(500, content=body())

    async with _client(handler) as c:
        with caplog.at_level(logging.INFO, logger="secops_forge.http"):
            async with c.stream("GET", URL) as r:
                assert r.status_code == 500
                assert read == []  # nothing was read on the caller's behalf
                lines = _bodies(caplog)
                assert len(lines) == 1 and "stream not read" in lines[0]
                assert await r.aread() == b"secret-ish"


async def test_each_retried_attempt_failure_logs_once(caplog):
    calls = []

    async def dying():
        yield b"partial"
        raise httpx.ReadError("dropped")

    def handler(request):
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(500, content=dying())
        return httpx.Response(503, content=b'{"error":"second"}')

    async with _client(handler) as c:
        with caplog.at_level(logging.INFO, logger="secops_forge.http"):
            r = await c.get(URL)
    assert r.status_code == 503 and len(calls) == 2
    lines = _bodies(caplog)
    assert len(lines) == 1 and "second" in lines[0]  # the dead attempt has no response to log


async def test_original_read_error_reraised_and_get_retried_like_head():
    calls = []

    async def dying():
        yield b"partial"
        raise httpx.ReadError("dropped")

    def handler(request):
        calls.append(1)
        return httpx.Response(500, content=dying())

    async with _client(handler) as c:
        with pytest.raises(httpx.ReadError):
            await c.get(URL)
    assert len(calls) == 2  # one retry, then the original error


async def test_jwt_straddling_cap_is_fully_redacted(caplog):
    jwt = ("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJodHRwczovL2dyYXBoIiwiaXNzIjoieCJ9."  # gitleaks:allow (synthetic fixture)
           "c2lnbmF0dXJlc2lnbmF0dXJl")
    body = "f" * 440 + jwt

    def handler(request):
        return httpx.Response(400, content=body.encode())

    async with _client(handler) as c:
        with caplog.at_level(logging.INFO, logger="secops_forge.http"):
            await c.get(URL)
    text = " ".join(_bodies(caplog))
    assert "eyJ" not in text and "[REDACTED]" in text


def test_undecodable_body_reaches_caller_as_decoding_error_with_no_log_line(caplog):
    def handler(request):
        return httpx.Response(500, headers={"content-encoding": "gzip"}, content=b"not gzip")

    with _RetryingClient(transport=httpx.MockTransport(handler)) as c:
        with caplog.at_level(logging.INFO, logger="secops_forge.http"):
            with pytest.raises(httpx.DecodingError):  # the caller's own decode, exactly as without logging
                c.get(URL)
    assert not _bodies(caplog)


def test_close_once_when_logging_body():
    closes = []

    class S(httpx.SyncByteStream):
        def __iter__(self):
            yield b"small"

        def close(self):
            closes.append(1)

    def handler(request):
        return httpx.Response(500, stream=S())

    with _RetryingClient(transport=httpx.MockTransport(handler)) as c:
        c.get(URL)
    assert len(closes) == 1


# -- bounded cost of logging an already-read body ---------------------------------------------

def _timed_log(response):
    import tracemalloc
    from shared.http import _log_failure_body_after_send
    tracemalloc.start()
    t0 = time.perf_counter()
    _log_failure_body_after_send(response)
    elapsed = time.perf_counter() - t0
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return elapsed, peak


def _read_response(content, **kw):
    r = httpx.Response(500, request=httpx.Request("GET", URL), content=content, **kw)
    r.read()
    return r


@pytest.mark.parametrize("size_mib", [20, 64])
def test_logging_a_huge_already_read_body_is_cheap(size_mib):
    r = _read_response(b'{"error":"x"}' + b"A " * (size_mib * 512 * 1024))
    elapsed, peak = _timed_log(r)
    assert elapsed < 0.05, elapsed
    assert peak < 1024 * 1024, peak


def test_logging_a_decoded_gzip_bomb_is_cheap():
    bomb = gzip.compress(b"\0" * (64 * 1024 * 1024), compresslevel=9)

    def handler(request):
        return httpx.Response(500, headers={"content-encoding": "gzip"}, content=bomb)

    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        r = c.get(URL)  # httpx decodes (and holds) the body itself, as it would without logging
    elapsed, peak = _timed_log(r)
    assert elapsed < 0.05 and peak < 1024 * 1024, (elapsed, peak)


def test_non_utf8_binary_body_does_not_raise_and_is_bounded(caplog):
    r = _read_response(bytes(range(256)) * 200_000)
    with caplog.at_level(logging.INFO, logger="secops_forge.http"):
        elapsed, peak = _timed_log(r)
    assert elapsed < 0.05 and peak < 1024 * 1024
    assert len(_bodies(caplog)) == 1


def test_empty_body_logs_an_empty_failure_body(caplog):
    r = _read_response(b"")
    with caplog.at_level(logging.INFO, logger="secops_forge.http"):
        _timed_log(r)
    assert len(_bodies(caplog)) == 1


def test_secret_split_at_500_char_boundary_is_redacted(caplog):
    secret = "opaque~Sec.ABCDEFGHIJKLMNOP"
    body = "x " * 247 + '"client_secret":"' + secret + '"'  # the value straddles char 500
    assert 490 < body.index(secret) < 515
    with caplog.at_level(logging.INFO, logger="secops_forge.http"):
        _timed_log(_read_response(body.encode()))
    text = " ".join(_bodies(caplog))
    assert "opaque~Sec" not in text and "ABCDEFGH" not in text


def test_token_cut_by_window_edge_is_not_logged_half_visible(caplog):
    from shared.http import _BODY_WINDOW_BYTES, _body_window_text
    jwt = ("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9." + "eyJhdWQiOiJodHRwczovL2dyYXBoIiwiaXNzIjoieCJ9." + "c2lnbmF0dXJl" * 8)
    filler = "x " * ((_BODY_WINDOW_BYTES - 60) // 2)
    r = _read_response((filler + jwt + " tail").encode())
    window = _body_window_text(r)
    assert "eyJ" not in window  # the partial token was dropped, not left half visible
    # and a body whose redacted prefix is short enough to be fully shown still never leaks it
    short = "[" + "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJodHRwczovL2dyYXBoIiwiaXNzIjoieCJ9.c2lnbmF0dXJl" + "] "  # gitleaks:allow (synthetic fixture)
    r2 = _read_response((short * 300 + jwt).encode())
    with caplog.at_level(logging.INFO, logger="secops_forge.http"):
        _timed_log(r2)
    assert "eyJ" not in " ".join(_bodies(caplog))


# -- differential: hook-vs-control by construction ---------------------------------------------

def _raw_deflate(data):
    c = zlib.compressobj(wbits=-15)
    return c.compress(data) + c.flush()


_PAYLOAD = b'{"error":{"code":"Forbidden","detail":"x"}}' * 3
_GZ = gzip.compress(_PAYLOAD)


def _dying_gen():
    async def g():
        yield b"part"
        raise httpx.ReadError("connection reset")
    return g()


_BODY_CASES = {
    "chunked": lambda: _chunks(_PAYLOAD[:5], _PAYLOAD[5:]),
    "gzip": lambda: _chunks(_GZ[:9], _GZ[9:]),
    "raw-deflate": lambda: _chunks(_raw_deflate(_PAYLOAD)),
    "corrupt-gzip": lambda: _chunks(_GZ[:12] + b"\xff\xfe\xfd" + _GZ[15:]),
    "reset": _dying_gen,
}
_ENC = {"gzip": "gzip", "raw-deflate": "deflate", "corrupt-gzip": "gzip"}


async def _outcome(name, method, hook):
    count = []

    def handler(request):
        count.append(1)
        headers = {"content-encoding": _ENC[name]} if name in _ENC else {}
        return httpx.Response(500, headers=headers, content=_BODY_CASES[name]())

    status = exc = None
    async with _client(handler, hooks=hook) as c:
        try:
            r = await (c.get(URL) if method == "get" else c.post(URL, json={}))
            status = (r.status_code, r.content)
        except Exception as e:
            exc = type(e).__name__
    return exc, status, len(count)


@pytest.mark.parametrize("method", ["get", "post"])
@pytest.mark.parametrize("name", sorted(_BODY_CASES))
async def test_get_post_parity_hook_vs_control(name, method):
    assert await _outcome(name, method, True) == await _outcome(name, method, False)


@pytest.mark.parametrize("mode", ["never", "one", "all"])
async def test_stream_parity_hook_vs_control(mode):
    async def run(hook):
        count = []

        async def gen():
            for i in range(3):
                await __import__("asyncio").sleep(0.05)
                yield b"p%d" % i

        def handler(request):
            count.append(1)
            return httpx.Response(500, content=gen())

        t0, got, exc = time.monotonic(), [], None
        async with _client(handler, hooks=hook) as c:
            try:
                async with c.stream("GET", URL) as r:
                    status = r.status_code
                    if mode != "never":
                        async for part in r.aiter_raw():
                            got.append(part)
                            if mode == "one":
                                break
            except Exception as e:
                exc, status = type(e).__name__, None
        return status, got, exc, len(count), time.monotonic() - t0

    control, hooked = await run(False), await run(True)
    assert hooked[:4] == control[:4]
    assert hooked[4] <= control[4] + 0.05  # no added latency


# -- third-party logger caps (R6c) --------------------------------------------------------------
@pytest.fixture
def restore_levels():
    saved = {n: logging.getLogger(n).level for n in NOISY}
    yield
    for n, lv in saved.items():
        logging.getLogger(n).setLevel(lv)


def test_cap_third_party_loggers_sets_warning(restore_levels):
    from shared.log_setup import cap_third_party_loggers
    for n in NOISY:
        logging.getLogger(n).setLevel(logging.NOTSET)
    cap_third_party_loggers()
    for n in NOISY:
        assert logging.getLogger(n).level == logging.WARNING
    assert not logging.getLogger("msal.oauth2cli.authcode").isEnabledFor(logging.INFO)


def test_server_import_caps_third_party_loggers(restore_levels):
    import importlib
    import shared.log_setup
    for n in NOISY:
        logging.getLogger(n).setLevel(logging.NOTSET)
    import server
    root = logging.getLogger()
    before = list(root.handlers)
    try:
        importlib.reload(server)
    finally:  # a reload re-runs file-logging setup: drop the handlers it added (other tests count them)
        for h in list(root.handlers):
            if h not in before:
                root.removeHandler(h)
    assert shared.log_setup.__file__.replace("\\", "/").endswith("shared/log_setup.py")
    for n in NOISY:
        assert logging.getLogger(n).level == logging.WARNING


def test_run_py_calls_shared_cap():
    from pathlib import Path
    src = (Path(__file__).resolve().parent.parent / "run.py").read_text(encoding="utf-8")
    assert "cap_third_party_loggers()" in src


# -- fuzzer: no secret byte sequence ever reaches the log, wherever the window edge falls -------

LABELS = ("client_secret", "access_token", "refresh_token", "id_token", "api_key", "secret")
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"
_DELIMS = " ,;/+="


def _value(rnd, delims=_DELIMS):
    n = rnd.randint(24, 40)
    chars = [rnd.choice(_ALPHABET) for _ in range(n)]
    for _ in range(rnd.randint(0, 4)):
        chars[rnd.randrange(1, n - 1)] = rnd.choice(delims)
    return "".join(chars)


def _pad_to(unit, nbytes, enc="utf-8"):
    out = ""
    while len((out + unit).encode(enc)) <= nbytes:
        out += unit
    while len(out.encode(enc)) < nbytes:
        out += "x"
    return out


def _shrunk(unit, nbytes):
    """Padding that redacts down to ~30 chars, so a secret near the window edge lands inside the
    500-char log cap (the reviewer's leaks only showed with a short redacted prefix)."""
    return '"password":"' + _pad_to(unit, max(0, nbytes - 14)) + '" '


def _leaks(secret, logged):
    return [secret[i:i + 8] for i in range(len(secret) - 7) if secret[i:i + 8] in logged]


def _log_body(content, caplog, headers=None):
    caplog.clear()
    r = httpx.Response(500, request=httpx.Request("GET", URL), content=content, headers=headers or {})
    r.read()
    from shared.http import _log_failure_body_after_send
    with caplog.at_level(logging.INFO, logger="secops_forge.http"):
        _log_failure_body_after_send(r)
    return " ".join(m.message for m in caplog.records)


def test_fuzz_json_secret_never_leaks_at_any_window_offset(caplog):
    import random
    rnd = random.Random(20261028)
    cases = 0
    for label in LABELS:
        for close_at in range(8180, 8201):                     # closing quote byte offset
            for unit in ("x ", "é ", "日 "):                    # multibyte: the cut may land mid-char
                value = _value(rnd)
                token = '"%s":"%s"' % (label, value)
                prefix = _shrunk(unit, max(14, close_at - len(token.encode()) + 1))
                body = (prefix + token + " tail " * 40).encode()
                logged = _log_body(body, caplog)
                assert not _leaks(value, logged), (label, close_at, unit, value)
                cases += 1
        for open_at in range(8100, 8261, 8):                   # opening quote byte offset
            value = _value(rnd)
            token = '"%s":"%s"' % (label, value)
            body = (_shrunk("x ", open_at) + token + "y" * 200).encode()
            logged = _log_body(body, caplog)
            assert not _leaks(value, logged), (label, open_at, value)
            cases += 1
    assert cases > 400


def test_fuzz_closing_quote_exactly_at_last_window_byte(caplog):
    """The reviewer's leak: the closing quote sits at body byte 8191."""
    import random
    rnd = random.Random(7)
    for label in LABELS:
        value = _value(rnd)
        token = '"%s":"%s"' % (label, value)
        body = (_shrunk("x ", 8192 - len(token)) + token + " more text after").encode()
        assert body[8191:8192] == b'"'
        assert not _leaks(value, _log_body(body, caplog)), label


def test_fuzz_escaped_json_and_form_and_utf16_never_leak(caplog):
    import random
    rnd = random.Random(99)
    for label in LABELS:
        for off in range(8170, 8206, 5):
            value = _value(rnd)
            esc = '{"detail":"{\\"%s\\":\\"%s\\"}"}' % (label, value)
            body = (_shrunk("x ", off - len(esc)) + esc + " tail" * 50).encode()
            assert not _leaks(value, _log_body(body, caplog)), ("escaped", label, off)

            fvalue = _value(rnd, delims="/+=,;")
            form = "%s=%s" % (label, fvalue)
            if label not in ("access_token", "refresh_token", "id_token"):
                form = "%s=%s" % (label, fvalue)
            body = (_shrunk("x ", off - len(form)) + form + "&next=1" + " tail" * 50).encode()
            assert not _leaks(fvalue, _log_body(body, caplog)), ("form", label, off)

            jvalue = _value(rnd)
            text = _shrunk("x ", off // 2 - 30) + '"%s":"%s"' % (label, jvalue) + " tail" * 80
            for enc, hdr in (("utf-16-le", {"content-type": "text/plain; charset=utf-16-le"}),
                             ("utf-16", {"content-type": "text/plain; charset=utf-16"}),
                             ("utf-16-le", None), ("utf-16-be", None)):
                assert not _leaks(jvalue, _log_body(text.encode(enc), caplog, hdr)), ("utf16", enc, label, off)


def test_logged_body_is_a_single_line(caplog):
    logged = _log_body(b'{"a":"line1\r\nline2\x00\x07tab\there"}', caplog)
    assert "\n" not in logged and "\r" not in logged and "\x00" not in logged
    assert "line1" in logged and "line2" in logged


def test_unterminated_and_escaped_values_are_redacted_directly():
    from shared.log_redact import redact_text
    for text in ('x "client_secret":"abc def', 'x "api_key":"ab\\', r'\"client_secret\":\"abc def\" y',
                 '{"secret":"a \\"quoted\\" b, c;d"} z'):
        out = redact_text(text)
        assert "abc" not in out and "quoted" not in out and "ab" + "\\" != out[-3:], out


# -- escaped-JSON depths, newlines after backslashes, UTF-16 detection, single line -------------

def _layered(label, secret, layers):
    import json
    text = json.dumps({label: secret})
    for _ in range(layers - 1):
        text = json.dumps({"detail": text})
    return text


def _written_forms(secret, layers):
    """The secret as it is written at each layer (what could actually leak)."""
    import json
    forms, enc = [secret], secret
    for _ in range(layers):
        enc = json.dumps(enc)[1:-1]
        forms.append(enc)
    return forms


def _nasty_secret(rnd):
    n = rnd.randint(24, 40)
    chars = [rnd.choice(_ALPHABET) for _ in range(n)]
    specials = ['"', "\\", "\\\\", "/", "é", "日", "\n", "\t", " ", ",", ";", "+", "=", '\\"', " "]
    for _ in range(rnd.randint(1, 5)):
        chars[rnd.randrange(1, n - 1)] = rnd.choice(specials)
    return "".join(chars)


def _any_leak(secret, layers, logged):
    for form in _written_forms(secret, layers):
        for i in range(len(form) - 7):
            piece = form[i:i + 8]
            if sum(ch.isalnum() for ch in piece) >= 4 and piece in logged:
                return piece
    return None


def test_fuzz_nasty_secrets_at_every_json_escape_depth_direct():
    import random
    from shared.log_redact import redact_text
    rnd = random.Random(424242)
    cases = 0
    for label in LABELS:
        for layers in (1, 2, 3):
            for _ in range(110):
                secret = _nasty_secret(rnd)
                text = "pre " + _layered(label, secret, layers) + " post"
                out = redact_text(text)
                assert not _any_leak(secret, layers, out), (label, layers, secret, out)
                cases += 1
    assert cases >= 1900


def test_fuzz_nasty_secrets_at_every_json_escape_depth_real_path(caplog):
    import random
    rnd = random.Random(31337)
    cases = 0
    for label in LABELS:
        for layers in (1, 2, 3):
            for _ in range(30):
                secret = _nasty_secret(rnd)
                layered = _layered(label, secret, layers)
                body = (_shrunk("x ", rnd.randint(8000, 8200)) + layered + " tail" * 60).encode()
                logged = _log_body(body, caplog)
                assert not _any_leak(secret, layers, logged), (label, layers, secret, logged)
                cases += 1
    assert cases >= 500


def test_double_escaped_quote_in_secret_does_not_leak_its_tail():
    from shared.log_redact import redact_text
    out = redact_text('{"detail": "{\\"client_secret\\":\\"abc\\\\\\"wordXYZ123456\\"}"}')
    assert "wordXYZ" not in out and "abc" not in out and out.count("[REDACTED]") == 1


@pytest.mark.parametrize("sep", ["\n", "\r", "\r\n", " ", " "])
def test_newlines_inside_and_after_backslash_in_quoted_values_are_redacted(sep):
    from shared.log_redact import redact_text
    for value in ("ab" + sep + "cdSECRETxyz", "ab\\" + sep + "cdSECRETxyz"):
        out = redact_text('{"client_secret":"%s","k":"v"}' % value)
        assert "SECRETxyz" not in out and "cd" not in out.split("[REDACTED]")[0][-3:], (sep, out)
        assert out.endswith('"k":"v"}')


def test_camel_case_and_colon_space_labels_are_redacted():
    from shared.log_redact import redact_text
    for text, secret in (('{"clientSecret":"opaqueSecretValue1"}', "opaqueSecretValue1"),
                         ('{"accessToken":"opaqueTokenValue22"}', "opaqueTokenValue22"),
                         ("access_token: opaqueColonValue333", "opaqueColonValue333"),
                         ("clientSecret=opaqueEqValue4444", "opaqueEqValue4444")):
        assert secret not in redact_text(text), text


def test_headerless_utf16_bodies_are_decoded_readably_and_redacted(caplog):
    secret = "Zq9XeP4mLk2VbN7sTc1RhJw8"  # gitleaks:allow (synthetic fixture)
    text = 'Forbidden: {"client_secret":"%s","error":"denied"} ' % secret + "padding " * 40
    for enc in ("utf-16-le", "utf-16-be"):
        logged = _log_body(text.encode(enc), caplog)
        assert "Forbidden" in logged and "denied" in logged, (enc, logged)  # readable, not N U L spaced
        assert secret[:8] not in logged and "[REDACTED]" in logged


def test_wrong_declared_charset_on_utf16_bytes_is_still_decoded_readably(caplog):
    text = 'Forbidden {"access_token":"Zq9XeP4mLk2VbN7sTc1RhJw8"} ' + "pad " * 40  # gitleaks:allow (synthetic fixture)
    logged = _log_body(text.encode("utf-16-le"), caplog, {"content-type": "text/plain; charset=utf-8"})
    assert "Forbidden" in logged and "Zq9XeP4m" not in logged and "[REDACTED]" in logged


def test_logged_body_has_no_unicode_line_breaks(caplog):
    logged = _log_body("a b c\x85d\re\nf".encode(), caplog)
    assert len(logged.splitlines()) == 1


def test_redact_text_stays_linear_on_adversarial_input():
    from shared.log_redact import redact_text
    inputs = ['client_secret":"' * 600, '"client_secret":"' + "\\" * 8000, '\\"client_secret\\":\\"' * 400,
              '"password":"' + '\\"' * 4000]
    for s in inputs:
        t0 = time.perf_counter()
        redact_text(s[:8192])
        assert time.perf_counter() - t0 < 0.2
    big = ('"client_secret":"' + "\\" * 50 + '"x ') * 20000
    t0 = time.perf_counter()
    redact_text(big[:1024 * 1024])
    assert time.perf_counter() - t0 < 3.0


# -- timing guards: redaction runs on every log record and must stay linear ---------------------

_ADVERSARIAL = {
    "backslashes": lambda n: "\\" * n,
    "escaped-quotes": lambda n: '\\"' * (n // 2),
    "escaped-openers": lambda n: ('\\"client_secret\\":\\"' * (n // 18 + 1))[:n],
    "plain-openers": lambda n: ('"client_secret":"' * (n // 16 + 1))[:n],
    "adjacent-jwt-starts": lambda n: "eyJ" * (n // 3),
}


def _best_of(fn, arg, runs=3):
    best = None
    for _ in range(runs):
        t0 = time.perf_counter()
        fn(arg)
        dt = time.perf_counter() - t0
        best = dt if best is None else min(best, dt)
    return best


def _log_step(text):
    from shared.http import _log_failure_body_after_send
    r = httpx.Response(500, request=httpx.Request("GET", URL), content=text.encode())
    r.read()
    _log_failure_body_after_send(r)


@pytest.mark.parametrize("name", sorted(_ADVERSARIAL))
def test_redaction_time_limits_and_scaling(name):
    from shared.log_redact import redact_text
    make = _ADVERSARIAL[name]
    assert _best_of(redact_text, make(8192)) < 0.1, name
    assert _best_of(redact_text, make(1024 * 1024), runs=1) < 1.5, name
    small, big = _best_of(redact_text, make(64 * 1024)), _best_of(redact_text, make(128 * 1024))
    # quadratic would be ~4x and seconds at 128 KiB; tiny absolute times are timer noise
    assert big < 0.08 or big / max(small, 1e-4) < 3, (name, small, big)


@pytest.mark.parametrize("name", sorted(_ADVERSARIAL))
def test_log_step_time_limit_on_adversarial_bodies(name):
    assert _best_of(_log_step, _ADVERSARIAL[name](8192)) < 0.1, name


def test_linear_jwt_redaction_matches_the_old_regex_on_random_inputs():
    import random
    import re
    from shared.log_redact import _redact_jwts
    old = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
    rnd = random.Random(5)
    parts = ["eyJ", ".", "-", "_", " ", "x", "eyJ" + "a" * 11, "b" * 12]
    for _ in range(20000):
        t = "".join(rnd.choice(parts + ["a" * rnd.randint(1, 12)]) for _ in range(rnd.randint(1, 14)))
        assert _redact_jwts(t) == old.sub("[REDACTED]", t), t
