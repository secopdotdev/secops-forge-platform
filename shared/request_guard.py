"""State-changing request guard: header X-Forge-Request plus an allowed Origin.
CORS alone does not block a simple cross-origin POST, so the server refuses it here."""
from __future__ import annotations

import logging
import re
import time
from collections.abc import Callable, Sequence
from typing import NamedTuple

from starlette.responses import JSONResponse

HEADER_NAME = "X-Forge-Request"
HEADER_VALUE = "1"
EXTRA_ORIGINS_ENV = "SERVER_EXTRA_ORIGINS"
REFUSAL_CODE = "csrf_guard"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

MSG_HEADER = "Request refused: X-Forge-Request header missing or not 1. Fix: send X-Forge-Request: 1 from the FORGE UI or client."
MSG_ORIGIN = "Request refused: Origin is not this FORGE server. Fix: open the FORGE UI at its own address, not another site or a saved file."
MSG_NO_ORIGIN = "Request refused: Origin header missing. Fix: send an Origin of the FORGE server address, or use the FORGE UI."

_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_ORIGIN_RE = re.compile(r"(https?)://(" + _LABEL + r"(?:\." + _LABEL + r")*)(?::([1-9][0-9]{0,4}))?")


def _problem(n: int) -> str:
    return f"{EXTRA_ORIGINS_ENV} entry {n} ignored: not http(s)://host[:port] with no path. Fix: correct or remove that entry."


def parse_extra_origins(raw: str | None) -> tuple[tuple[str, ...], list[str]]:
    accepted: list[str] = []
    problems: list[str] = []
    for n, seg in enumerate((raw or "").split(","), start=1):
        seg = seg.strip()
        if not seg:
            continue
        if not seg.isascii():
            problems.append(_problem(n))
            continue
        m = _ORIGIN_RE.fullmatch(seg.lower())
        if m is None:
            problems.append(_problem(n))
            continue
        port = m.group(3)
        if port and not 1 <= int(port) <= 65535:
            problems.append(_problem(n))
            continue
        origin = seg.lower()
        if origin not in accepted:
            accepted.append(origin)
    return tuple(accepted), problems


def build_allowed_origins(host: str, port: int, raw_extra: str | None = None) -> tuple[tuple[str, ...], list[str]]:
    builtin = (f"http://{host}:{port}", f"http://localhost:{port}")
    extras, problems = parse_extra_origins(raw_extra) if raw_extra else ((), [])
    return builtin + tuple(e for e in extras if e not in builtin), problems


def referer_allowed(referer: str, allowed: Sequence[str]) -> bool:
    if not referer or any(ord(c) < 32 or ord(c) == 127 or c == "\\" for c in referer):
        return False
    return any(referer == a or referer.startswith(a + "/") for a in allowed)


LOG = logging.getLogger(__name__)

REASON_HEADER = "header"
REASON_ORIGIN = "origin"
REASON_NO_ORIGIN = "no_origin"
REASON_WS_ORIGIN = "ws_origin"
REASON_INTERNAL = "internal"
REFUSAL_LOG_INTERVAL = 60.0
_GUARDED_TYPES = ("http", "websocket")
_LOG_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})
_FIX = {
    REASON_HEADER: "send X-Forge-Request: 1 from the FORGE UI or client.",
    REASON_ORIGIN: f"open FORGE at its own address, or list this browser's origin in {EXTRA_ORIGINS_ENV}.",
    REASON_NO_ORIGIN: "send an Origin of the FORGE server address, or use the FORGE UI.",
    REASON_WS_ORIGIN: "open FORGE at its own address.",
    REASON_INTERNAL: "restart FORGE; report it if it repeats.",
}


class _Refusal(NamedTuple):
    reason: str
    message: str | None  # None = websocket close


def _values(scope, name: bytes) -> list[str]:
    return [v.decode("latin-1") for k, v in scope["headers"] if k == name]


def _method_for_log(scope) -> str:
    if scope.get("type") == "websocket":
        return "websocket"
    m = scope.get("method")
    return m if isinstance(m, str) and m in _LOG_METHODS else "other"


class RequestGuardMiddleware:
    """Refuse non-safe HTTP requests without the header and an allowed Origin (D4); check Origin on websockets.
    An internal failure while deciding refuses with MSG_ORIGIN to the browser and reason=internal in the log."""

    def __init__(self, app, allowed_origins: Sequence[str], clock: Callable[[], float] = time.monotonic) -> None:
        if not allowed_origins:
            raise ValueError("RequestGuardMiddleware refused: allowed_origins is empty. Fix: pass the server's own origins.")
        self.app = app
        self._allowed = tuple(allowed_origins)
        self._allowed_set = frozenset(allowed_origins)
        self._clock = clock  # affects the refusal log only
        self._last_logged: dict[str, float] = {}  # at most one key per fixed reason code

    def _decide(self, scope) -> _Refusal | None:
        if scope["type"] == "websocket":
            origins = _values(scope, b"origin")
            if len(origins) == 1 and origins[0] in self._allowed_set:
                return None
            return _Refusal(REASON_WS_ORIGIN, None)
        if scope["method"] in SAFE_METHODS:
            return None
        hdr = _values(scope, b"x-forge-request")
        if len(hdr) != 1 or hdr[0] != HEADER_VALUE:
            return _Refusal(REASON_HEADER, MSG_HEADER)
        origins = _values(scope, b"origin")
        if origins:
            if len(origins) != 1 or origins[0] not in self._allowed_set:
                return _Refusal(REASON_ORIGIN, MSG_ORIGIN)
            return None
        referers = _values(scope, b"referer")
        if not referers:
            return _Refusal(REASON_NO_ORIGIN, MSG_NO_ORIGIN)
        if len(referers) != 1 or not referer_allowed(referers[0], self._allowed):
            return _Refusal(REASON_ORIGIN, MSG_ORIGIN)
        return None

    def _log_refusal(self, reason: str, scope) -> None:
        try:
            now = self._clock()
            last = self._last_logged.get(reason)
            if last is not None and 0 <= now - last < REFUSAL_LOG_INTERVAL:
                return
            self._last_logged[reason] = now
            LOG.warning("request refused: reason=%s method=%s. Fix: %s", reason, _method_for_log(scope), _FIX[reason])
        except Exception:  # logging must never break a refusal
            pass

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") not in _GUARDED_TYPES:  # lifespan and unknown scope types carry no request
            await self.app(scope, receive, send)
            return
        try:
            refusal = self._decide(scope)
        except Exception:  # fail closed: any failure refuses
            refusal = _Refusal(REASON_INTERNAL, MSG_ORIGIN)
        if refusal is None:
            await self.app(scope, receive, send)
            return
        self._log_refusal(refusal.reason, scope)
        if scope.get("type") == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        await JSONResponse({"detail": refusal.message, "code": REFUSAL_CODE}, status_code=403)(scope, receive, send)
