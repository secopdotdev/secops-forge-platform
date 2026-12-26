"""Redaction for log sinks — attached to every handler, never relied on per call site.

Keeps secret VALUES (bearer tokens, client secrets, UPNs) out of every transcript
sink (file, UI ring buffer). Tenant/subscription/object GUIDs and
HTTP status/method/URL are NOT secrets and are preserved — they are required to
debug multi-tenant PIM failures.
"""
from __future__ import annotations

import logging
import re

_AUTH_HEADER_NAMES = {"authorization", "cookie", "set-cookie", "proxy-authorization"}
_AUTH_HEADER_PREFIXES = ("x-ms-",)

# A JWT is eyJ<10+>.<10+>.<10+> (base64url segments). It is found as a dotted triple that starts only
# at the beginning of a base64url run (lookbehind), so a long run is scanned once, not from every
# offset (a plain "eyJ..." regex was quadratic on repeated eyJ). ``_redact_jwts`` then checks that
# the first segment contains an eyJ start with 10+ characters after it.
_JWT_TRIPLE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{10,})\.([A-Za-z0-9_-]{10,})"
)


def _redact_jwts(text: str) -> str:
    out: list[str] = []
    pos = emit = 0
    while True:
        m = _JWT_TRIPLE_RE.search(text, pos)
        if m is None:
            break
        first = m.group(1)
        i = first.find("eyJ")
        if i >= 0 and len(first) - i >= 13:
            out.append(text[emit:m.start()] + first[:i] + _REDACTED)
            pos = emit = m.end()
        else:
            pos = m.start(2)  # not a JWT: the next candidate may start at the middle segment
    if not out:
        return text
    out.append(text[emit:])
    return "".join(out)
# The lookbehind makes a long token with no "@" cost one scan, not one per character (it was quadratic).
_UPN_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[^\s\"',;]+")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(client_?secret|password|api_?key|secret)\b\s*[:=]\s*\S+"
)

# Labelled secrets inside JSON, at any escaping depth. The opener is ``<bs>"label<bs>":<bs>"`` where
# ``<bs>`` is a run of T backslashes (T=0 plain JSON, 1 = JSON inside a JSON string, 3 = once more).
# The value is then scanned by ``_scan_value_end`` (a linear scanner, not a regex, because the
# terminator depends on the escape depth) and replaced up to its end. Unterminated or
# unparseable values are redacted to the end of the text (fail closed).
_SECRET_LABELS = r"client_?secret|password|api_?key|secret|access_?token|refresh_?token|id_?token"
# The lookbehind anchors the backslash run to its first backslash, so the engine does not retry the
# same long run from every offset (that was quadratic).
_JSON_OPENER_RE = re.compile(r'(?i)(?<!\\)(\\*)"(' + _SECRET_LABELS + r')\1"\s*:\s*\1"')
# Form / query / "label: value" encoding: access_token=...&next=1, accessToken: abc
_FORM_TOKEN_RE = re.compile(r"(?i)\b(access_?token|refresh_?token|id_?token)\s*[:=]\s*[^\s&\"']+")
_BASIC_AUTH_RE = re.compile(r"(?i)(Authorization[\"']?\s*[:=]\s*[\"']?)Basic\s+[^\s\"',;]+")

_REDACTED = "[REDACTED]"


def _scan_value_end(text: str, i: int, depth_bs: int) -> int:
    """Index just past the closing delimiter of a JSON string value that starts at ``i``.

    ``depth_bs`` (T) is the backslash count of the escaped quote that closes the value at this
    escape depth. A run of k backslashes before a quote is the terminator when ``k % (2T+2) == T``
    and a literal quote inside the secret when ``k % (2T+2) == 2T+1``; any other run is malformed.
    Malformed or unterminated => the end of the text (fail closed). A bare quote at depth > 0 ends
    the value without being consumed.
    """
    period = 2 * depth_bs + 2
    n = len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            j = i
            while j < n and text[j] == "\\":
                j += 1
            if j >= n:
                return n
            if text[j] != '"':
                i = j
                continue
            r = (j - i) % period
            if r == depth_bs:
                return j + 1
            if r != 2 * depth_bs + 1:
                return n
            i = j + 1
        elif c == '"':
            return i + 1 if depth_bs == 0 else i
        else:
            i += 1
    return n


def _redact_json_secrets(text: str) -> str:
    out: list[str] = []
    pos = 0
    while True:
        m = _JSON_OPENER_RE.search(text, pos)
        if m is None:
            break
        bs = m.group(1)
        end = _scan_value_end(text, m.end(), len(bs))
        out.append(text[pos:m.start()])
        out.append(f'{bs}"{m.group(2)}{bs}":{bs}"{_REDACTED}{bs}"')
        pos = end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def redact_text(text: str) -> str:
    """Replace token/secret/UPN-shaped substrings with a placeholder."""
    if not text:
        return text
    # Labelled values first: they own their quotes, so the generic passes cannot disturb them.
    text = _redact_json_secrets(text)
    text = _FORM_TOKEN_RE.sub(lambda m: f"{m.group(1)}={_REDACTED}", text)
    text = _SECRET_KV_RE.sub(lambda m: f"{m.group(1)}={_REDACTED}", text)
    text = _redact_jwts(text)
    text = _BEARER_RE.sub(f"Bearer {_REDACTED}", text)
    text = _BASIC_AUTH_RE.sub(lambda m: f"{m.group(1)}Basic {_REDACTED}", text)
    text = _UPN_RE.sub(_REDACTED, text)
    return text


def redact_headers(headers: dict) -> dict:
    """Return a copy of ``headers`` with auth-bearing values replaced."""
    out = {}
    for k, v in headers.items():
        lk = k.lower()
        if lk in _AUTH_HEADER_NAMES or lk.startswith(_AUTH_HEADER_PREFIXES):
            out[k] = _REDACTED
        else:
            out[k] = v
    return out


class RedactingFilter(logging.Filter):
    """Rewrites ``record.msg``/``record.args``-formatted message in place before emit."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        redacted = redact_text(message)
        if redacted != message:
            record.msg = redacted
            record.args = ()
        return True
