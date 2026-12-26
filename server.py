"""server.py -- SECOPS FORGE local API server.

Serves the HTML UI at / and the JSON/SSE API at /api/*.
Binds to 127.0.0.1 only -- local-only, never exposed externally.

Port: 7113 by default, overridable with SERVER_PORT. The port is not assumed -- it is
resolved by an actual bind probe with a fallback chain (shared/forge_port.py), because a
Hyper-V/WSL reserved range refuses the bind (WSAEACCES 10013) while looking perfectly
free to a connect() test. Whichever port wins is published to
%USERPROFILE%\\.secops-forge\\forge-port.json for out-of-process consumers. (fix-100 --
the previous hard-coded 8765 landed inside a reserved block and killed the Start Menu
shortcut with no operator-visible error.)

Start:
    python server.py
"""
from __future__ import annotations

import logging
import os
import platform
import socket
import sys
import urllib.request
from contextlib import asynccontextmanager
from pathlib import Path

# ── Onefile self-re-exec dispatch (SecOps-Forge-Portable.exe) ────────────────────
# A onefile build has no python.exe, so api/actions.py's subprocess model spawns the frozen
# exe itself (sys.executable) with a bundled script path as argv[1]. Intercept that here --
# BEFORE the heavy fastapi/api.* imports below -- and run the requested script in-process via
# runpy so the exe behaves as a multi-tool launcher: no args -> serve the web app; a bundled
# .py path -> run that toolkit script as __main__ (inheriting the full parent env, per CRIT-01).
# A no-op in a normal source checkout (never frozen).
if getattr(sys, "frozen", False) and len(sys.argv) > 1 and sys.argv[1].endswith(".py"):
    import runpy

    _script = sys.argv[1]
    sys.argv = sys.argv[1:]           # the script sees itself as argv[0]
    runpy.run_path(_script, run_name="__main__")
    sys.exit(0)

# Under a PyInstaller onefile build (SecOps-Forge-Portable.exe) sys.frozen is set and
# bundled resources unpack under sys._MEIPASS -- anchor _HERE there so _DOCS_DIR, VERSION,
# build-info.json, and the baked secrets bundles resolve from the extraction root. In a
# normal source checkout this is just the repo root.
if getattr(sys, "frozen", False):
    _HERE = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
else:
    _HERE = Path(__file__).resolve().parent
# Repo root on sys.path so shared.* and api.* resolve.

# Installed-mode self-detection: when launched directly by the bundled runtime
# ({app}\python\python.exe, a sibling of {app}\toolkit\server.py), flag the process so any
# child bootstrap/run.py step skips the offline-incompatible network pip path. This replaces
# the old launch-server.bat `set SECOPS_INSTALLED=1`, letting the Start-Menu shortcut invoke
# python.exe directly -- no .bat, so no Windows "select an app to open this .bat" prompt.
if (_HERE.parent / "python" / "python.exe").is_file():
    os.environ.setdefault("SECOPS_INSTALLED", "1")

# Plaintext config before anything reads it (OD-5): SERVER_PORT is read at import below
# (_configured_port) and _tls_apply() reads REQUESTS_CA_BUNDLE / HTTPS_PROXY. Only when this file
# IS the entry point: `from server import app` (tests, ASGI hosts) stays free of file reads.
# _lifespan calls bootstrap() again; it is idempotent.
if __name__ == "__main__":
    from shared.config import bootstrap as _bootstrap_at_launch
    _bootstrap_at_launch()

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi import HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from shared.forge_port import (
    DEFAULT_PORT as _DEFAULT_PORT,
    PortState as _PortState,
    configured_port as _configured_port,
    describe_port_failure as _describe_port_failure,
    publish_port as _publish_port,
    resolve_port as _resolve_port,
)
from shared.log_queue import install_queued_std_streams
from shared.request_guard import build_allowed_origins, EXTRA_ORIGINS_ENV, RequestGuardMiddleware
from shared.tls_bootstrap import apply as _tls_apply

# Must run before any router/handler module below constructs an MSAL app or FalconPy
# service class -- this process is long-lived (unlike the per-invocation subprocess
# scripts, which get the same bootstrap via shared.config.ensure_secrets_loaded()), so
# the global CA-trust + proxy-env patch must already be in effect before app = FastAPI()
# and its request handlers can possibly run. Local-only, synchronous, no network I/O
# (T-06-05: cannot hang server startup).
_tls_apply()

from api.pim        import router as pim_router
from api.auth_reset import router as auth_reset_router
from api.tools      import router as tools_router
from api.vault      import router as vault_router
from api.bootstrap  import router as bootstrap_router
from api.hunt       import router as hunt_router
from api.server     import router as server_router
from api.actions    import router as actions_router
from api.secrets    import router as secrets_router
from api.resolve    import router as resolve_router
from api.logs       import router as logs_router
from api.results    import router as results_router

_DOCS_DIR = Path(__file__).resolve().parent / "docs"
_HOST = "127.0.0.1"

# Port selection (fix-100). Resolution genuinely BINDS to tell a free port from an
# OS-reserved one (WSAEACCES/10013) -- a connect() probe cannot, which is exactly how a
# Hyper-V-reserved 8765 used to produce a Start Menu shortcut that silently did nothing.
#
# Resolved for real only when this module is the entry point. Imported as a library
# (`from server import app` in the test suite) it must stay side-effect-free and
# deterministic, so that path takes the intended port without touching a socket.
# Doing it HERE, above `app = FastAPI(...)`, matters: the CORS allow_origins list below
# is baked at import time and has to name the port we will actually serve on.
def _health_ok(url: str, timeout: float = 1.0) -> bool:
    """True if a healthy FORGE answers /api/health with HTTP 200 at `url`.

    Defined up here, above the port resolution, because resolution needs it: deciding
    what an OCCUPIED candidate means requires knowing whether the occupant is our own
    already-running FORGE (focus it) or an unrelated process (step to the next port).
    Without this, a second launch would quietly start a SECOND server on the fallback
    port instead of focusing the first.
    """
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 (loopback only)
            return resp.status == 200
    except Exception:
        return False


def _claim_in_use(port: int) -> bool:
    """Stop the candidate walk and hand this occupied port back to the caller?

    Yes when it is an explicit operator SERVER_PORT (never silently relocate a deliberate
    choice -- `_main` then reports it as focus-or-wedged), or when a healthy FORGE is
    already answering there (focus it rather than starting a rival).
    """
    if _EXPLICIT_PORT is not None and port == _EXPLICIT_PORT:
        return True
    return _health_ok(f"http://{_HOST}:{port}/api/health", timeout=0.5)


_EXPLICIT_PORT = _configured_port()
if __name__ == "__main__":
    _PORT, _PORT_STATE, _PORT_TRACE = _resolve_port(_EXPLICIT_PORT, claim_in_use=_claim_in_use)
else:
    _PORT = _EXPLICIT_PORT or _DEFAULT_PORT
    _PORT_STATE, _PORT_TRACE = "unresolved", []

_URL = f"http://{_HOST}:{_PORT}/"
# Force revalidation so a reinstalled build is always picked up on reload (no stale UI JS).
# `no-cache` (not no-store) keeps FileResponse's ETag/Last-Modified conditional GET -> 304s
# when unchanged, but never serves a cached copy without first revalidating against the server.
_NOCACHE_HEADERS = {"Cache-Control": "no-cache"}


def _read_version() -> str:
    """Single source of truth: the repo-root VERSION file (shipped via git archive).

    Wired into the FastAPI app version, /api/health, and -- via installer/package.ps1
    /DAppVersion -- the installer's AppVersion, so a release stamps one number everywhere.
    """
    try:
        return (_HERE / "VERSION").read_text(encoding="utf-8").strip() or "0.0.0"
    except OSError:
        return "0.0.0"


def _build_info() -> dict[str, str]:
    """Build provenance stamped by installer/package.ps1 (git SHA + UTC time).

    Present only in a packaged install ({app}\\toolkit\\build-info.json); absent in dev/
    test, where /api/health simply omits the build keys. Never raises.
    """
    import json

    try:
        data = json.loads((_HERE / "build-info.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: str(data[k]) for k in ("commit", "built_utc") if k in data}


def _configure_file_logging() -> None:
    """Attach a RotatingFileHandler to the root logger -- gap-031.

    The hidden-launch tray mode (``_run_with_tray``) hides the console window
    (``ShowWindow(SW_HIDE)``) and a PyInstaller windowed build has no console at
    all; either way, stdout/stderr are not visible anywhere, so uvicorn's own
    ``log_level="info"`` output and every ``LOG.*``/``print(..., flush=True)``
    call in this module were previously lost with zero diagnostic trail.

    Deliberately does NOT touch ``_run_with_tray``'s ShowWindow/console-visibility
    logic -- a prior fix attempt there caused a QuickEdit-mode console freeze
    (tracker gap-031 history); this fix is purely additive (a second handler on
    the root logger), so console behavior is unchanged either way.

    Attached to the ROOT logger (not just this module's ``LOG``) so uvicorn's own
    named loggers (``uvicorn``, ``uvicorn.error``, ``uvicorn.access``) are captured
    too -- they do not propagate through this module's logger.

    Never raises -- a logging-setup failure must not block server startup; the
    console/stdout path (if any) still works even if the file handler fails.
    """
    try:
        from logging.handlers import RotatingFileHandler

        from shared.log_queue import defer_handler
        from shared.log_redact import RedactingFilter
        from shared.log_ring import get_ring_handler

        base = Path(os.environ.get("USERPROFILE", str(Path.home()))) / ".secops-forge"
        base.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            base / "server.log", maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s %(name)s: %(message)s"
        ))
        handler.setLevel(logging.DEBUG)
        handler.addFilter(RedactingFilter())
        root = logging.getLogger()
        # The file write runs on a listener thread: a slow disk can no longer block the event loop (the
        # 2026-10-25 freeze). The ring handler below stays synchronous (in-memory, never blocks).
        defer_handler(root, handler)

        # Ring handler feeds GET /api/logs (Web UI activity feed). Redaction
        # happens inside RingBufferHandler.emit() itself, not via a filter, since
        # the ring buffer also needs the raw record for structured fields.
        root.addHandler(get_ring_handler())

        if root.level == logging.NOTSET or root.level > logging.DEBUG:
            root.setLevel(logging.DEBUG)
        from shared.log_setup import cap_third_party_loggers
        cap_third_party_loggers()
    except Exception:
        # Best-effort diagnostic aid, never a startup requirement -- swallow and
        # continue with whatever console/stdout logging is (or isn't) visible.
        pass


_configure_file_logging()
_VERSION = _read_version()
_BUILD_INFO = _build_info()        # read once: health() must not touch the disk per request
# Additive /api/health keys (the shell and probes read only status/version): the interpreter version and how the
# runtime was shipped: "portable" (frozen onefile exe), "installed" (installer layout: SECOPS_INSTALLED=1, set above or
# by the launchers) or "dev" (plain checkout).
def _runtime_kind() -> str:
    if getattr(sys, "frozen", False):
        return "portable"
    if os.environ.get("SECOPS_INSTALLED", "").strip().lower() in {"1", "true", "yes"}:
        return "installed"
    return "dev"


_RUNTIME_INFO = {"python": platform.python_version(), "runtime": _runtime_kind()}
LOG = logging.getLogger(__name__)


def _register_session_lock() -> None:
    """Start the ARCH-02 Windows session-lock/sign-out detector, inside the running event loop
    (shared.session_lock's event-pump thread needs a live loop to target via
    loop.call_soon_threadsafe -- see api/secrets.py L179-182 for the same idiom).

    Never raises -- a registration failure is logged and the server continues WITHOUT the
    session-lock compensating control rather than failing to start; the independent 9h idle
    ceiling still applies regardless (startup
    failure must be non-fatal).
    """
    import asyncio

    from api.secrets import lock_both_tiers
    from shared import session_lock

    try:
        loop = asyncio.get_running_loop()
        session_lock.start(loop, lock_both_tiers)
    except Exception:
        LOG.warning(
            "session-lock detector registration failed at startup -- ARCH-02's session-lock "
            "compensating control is NOT active this run (the 9h idle ceiling still applies "
            "independently).",
            exc_info=True,
        )


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    # fix-058 Layer 2: mark this process as the FORGE server BEFORE anything else
    # runs -- an HTTP request handler process has no business ever prompting stdin
    # for a passphrase, independent of what shared.secrets._interactive()'s TTY
    # heuristic reports for the underlying OS process (a hidden/no-window console
    # launched via START-FORGE.vbs still reports isatty() True). Pure
    # in-memory flag set, no I/O, cannot fail or block startup.
    from shared.secrets import mark_headless_server_mode
    mark_headless_server_mode()
    _register_session_lock()
    # Plaintext config (BOOT-01 + tunables): .env tunables and the NON-SECRET Azure app/tenant
    # identity from app-packager.env enter os.environ BEFORE serving, only-if-blank, so every
    # in-process router sees them. Without the identity half a copied dist folder reports
    # client_id_set:false ("Azure app not configured"). A later RO unlock overrides these values
    # with the bundle's values (they should match; a mismatch changes the sign-in client id at
    # unlock). Idempotent and never raises, so it cannot hang or crash startup (T-06-05).
    try:
        from shared.config import bootstrap
        bootstrap()
    except Exception as exc:  # never let the plaintext-config load block server startup
        LOG.warning("bootstrap skipped at startup: %s. Fix: check .env and app-packager.env readability.",
                    type(exc).__name__)
    # FORGE-03: session-scoped ID-resolution cache. Setting this in os.environ (not via an
    # env= override on the action subprocess call) is deliberate -- api/actions.py's runner
    # never overrides env= for the scripts it spawns (CRIT-01: children must inherit the full
    # parent os.environ, including any already-unlocked RO credentials), so this is the only
    # way for a script subprocess to learn where to reach the cache. Only set at real ASGI
    # lifespan startup (uvicorn.run), never merely by `from server import app` in tests -- the
    # hermetic AsyncClient+ASGITransport test fixtures do not trigger lifespan, so this never
    # contaminates a test process's os.environ.
    os.environ.setdefault("FORGE_CACHE_URL", f"http://{_HOST}:{_PORT}")
    # Job-file sweep (D-02, gap-055): delete .secops-forge/jobs/*.json older than 7 days
    # so job-based RW SUBMIT state doesn't grow unbounded. Best-effort + never
    # raises, same "must not block/crash startup" discipline as the bootstrap
    # load above -- a cleanup failure must not take the server down.
    try:
        from api.actions import _sweep_old_job_files
        deleted = _sweep_old_job_files()
        if deleted:
            LOG.info("job sweep: deleted %d job file(s) older than 7 days", deleted)
    except Exception as exc:  # never let the job sweep block or crash server startup
        LOG.warning("job-file sweep skipped at startup: %s", exc)
    # One eager PIM refresh, only if a user token is already cached (never unauthenticated).
    # Fire-and-forget; a failure here must never block or fail startup.
    try:
        from api.pim import schedule_warm
        schedule_warm("server-start")
    except Exception as exc:  # never let the warm block or crash server startup
        LOG.debug("eager PIM refresh skipped at startup: %s", type(exc).__name__)
    import asyncio as _asyncio
    _loop = _asyncio.get_running_loop()
    _prev_handler, _watchdog = _loop.get_exception_handler(), None
    try:
        from shared.loop_watchdog import install_exception_filter, start as _start_watchdog
        _prev_handler = install_exception_filter(_loop)
        _watchdog = _start_watchdog(_loop)
    except Exception as exc:  # an optional diagnostic must never block startup
        LOG.warning("loop watchdog not started: %s. Fix: none needed; the server runs without it", type(exc).__name__)
    try:
        from shared.troubleshooter import HttpTroubleshooter as _HT
        await _asyncio.wait_for(_asyncio.to_thread(_HT.shared), 10)
    except Exception as exc:  # never block startup
        LOG.debug("troubleshooter prime skipped: %s", type(exc).__name__)
    try:
        yield
    finally:
        if _watchdog is not None:
            _watchdog.stop()
        _loop.set_exception_handler(_prev_handler)


app = FastAPI(title="SECOPS FORGE API", version=_VERSION, docs_url="/api/docs", lifespan=_lifespan)

try:
    _ALLOWED_ORIGINS, _ORIGIN_PROBLEMS = build_allowed_origins(_HOST, _PORT, os.environ.get(EXTRA_ORIGINS_ENV))
except Exception as exc:  # a tunable must never stop startup
    _ALLOWED_ORIGINS, _ORIGIN_PROBLEMS = build_allowed_origins(_HOST, _PORT)
    _ORIGIN_PROBLEMS.append(f"{EXTRA_ORIGINS_ENV} ignored: parser failed ({type(exc).__name__}). Fix: clear the setting and report this.")
for _problem in _ORIGIN_PROBLEMS:
    LOG.warning("%s", _problem)

# CORS never blocks a simple POST (it only controls whether a page may READ the response), so this guard is
# what refuses one: every non-safe request needs X-Forge-Request: 1 and an allowed Origin. Registered BEFORE
# the CORS call so it sits inside it (refusals still get CORS headers).
app.add_middleware(RequestGuardMiddleware, allowed_origins=_ALLOWED_ORIGINS)

# Localhost-only origins -- "null" (file:// documents) intentionally excluded: it lets
# any local HTML file (including a booby-trapped one an operator double-clicks) pass
# preflight against destructive endpoints like /api/vault/purge. Loopback binding is
# not sufficient on its own; the vault drag-and-drop archive-upload UI (FORGE-06,
# api/vault.py's /upload-archive) fetches from the served origin, not a standalone
# file:// document, so it is correctly bound by this same-origin policy.
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(_ALLOWED_ORIGINS),
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["*"],
)


# fix-010: prior to this, no clickjacking/embed protection existed anywhere in this
# stack -- the whole app could be iframed by any third-party page. SAMEORIGIN (not
# DENY) is required, not merely permissible: gap-033's kql-editor-frame.html embeds
# same-origin by design, so DENY would break FORGE's own architecture.
@app.middleware("http")
async def _frame_ancestors_header(request, call_next):
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Content-Security-Policy"] = "frame-ancestors 'self'"
    return response

app.include_router(pim_router,       prefix="/api/pim")
app.include_router(auth_reset_router, prefix="/api/auth")
app.include_router(tools_router,     prefix="/api/tools")
app.include_router(vault_router,     prefix="/api/vault")
app.include_router(bootstrap_router, prefix="/api/bootstrap")
app.include_router(hunt_router,      prefix="/api/hunt")
app.include_router(server_router,    prefix="/api/server")
app.include_router(actions_router,   prefix="/api/actions")
app.include_router(secrets_router,   prefix="/api/secrets")
app.include_router(resolve_router,   prefix="/api/resolve-cache")
app.include_router(logs_router,      prefix="/api/logs")
app.include_router(results_router, prefix="/api/results")


@app.get("/api/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "version": _VERSION, **_BUILD_INFO, **_RUNTIME_INFO}


@app.get("/")
async def serve_ui() -> FileResponse:
    return FileResponse(_DOCS_DIR / "app-prototype.html", media_type="text/html",
                        headers=_NOCACHE_HEADERS)


@app.get("/pim-config.js")
async def serve_pim_config() -> FileResponse:
    path = _DOCS_DIR / "pim-config.js"
    if not path.exists():
        raise HTTPException(status_code=404, detail="pim-config.js not generated yet — run docs/gen-pim-config.ps1")
    return FileResponse(path, media_type="application/javascript", headers=_NOCACHE_HEADERS)


@app.get("/favicon.ico")
async def serve_favicon() -> FileResponse:
    path = _DOCS_DIR / "favicon.ico"
    if not path.exists():
        raise HTTPException(status_code=404, detail="no favicon")
    return FileResponse(path, media_type="image/x-icon")


# Brand assets shipped in docs/. One route per file so
# the loopback UI gets a complete favicon/PWA set without a static mount.
_BRAND_ASSETS = {
    "/favicon.svg":         ("favicon.svg",         "image/svg+xml"),
    "/apple-touch-icon.png":("apple-touch-icon.png","image/png"),
    "/icon-192.png":        ("icon-192.png",        "image/png"),
    "/icon-512.png":        ("icon-512.png",        "image/png"),
    "/site.webmanifest":    ("site.webmanifest",    "application/manifest+json"),
}


def _make_asset_route(filename: str, media_type: str):
    async def _serve() -> FileResponse:
        path = _DOCS_DIR / filename
        if not path.exists():
            raise HTTPException(status_code=404, detail=f"{filename} not found in docs/")
        return FileResponse(path, media_type=media_type)
    return _serve


for _route, (_fname, _mtype) in _BRAND_ASSETS.items():
    app.add_api_route(_route, _make_asset_route(_fname, _mtype), methods=["GET"])


# Vendored Monaco Kusto language plugin — its Web Worker can't load
# cross-origin from a CDN, so it's served same-origin here instead of a per-file route.
_MONACO_KUSTO_DIR = _DOCS_DIR / "vendor" / "monaco-kusto"
if _MONACO_KUSTO_DIR.is_dir():
    app.mount("/vendor/monaco-kusto", StaticFiles(directory=str(_MONACO_KUSTO_DIR)), name="monaco-kusto")


# ── Launch helpers (FORGE desktop app) ──────────────────────────────────────────

_HEALTH_URL = f"http://{_HOST}:{_PORT}/api/health"


class _ServerStartError(RuntimeError):
    """uvicorn itself failed to come up.

    Distinct from the generic Exception the tray path also catches: a *tray* failure
    (pystray/Pillow/ctypes missing) is legitimately recoverable by falling back to
    console mode, whereas a *server* failure is not -- the fallback just reproduces it.
    Conflating the two is what turned one bind error into two identical ones in the
    fix-100 log while telling the operator the problem was the tray.
    """


def _port_in_use(host: str = _HOST, port: int = _PORT) -> bool:
    """True if something is already accepting connections on host:port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.3)
        try:
            sock.connect((host, port))
            return True
        except OSError:
            return False


def _forge_health_ok(url: str = _HEALTH_URL, timeout: float = 1.0) -> bool:
    """True if a healthy FORGE answers /api/health with HTTP 200 (distinguishes our own
    server from a foreign/wedged process holding the port).

    Thin wrapper over `_health_ok`, which had to be defined above the port-resolution
    block; kept as a named function because the resolved-port default argument is what
    the rest of this module and its tests call.
    """
    return _health_ok(url, timeout)


def _decide_launch() -> str:
    """Decide how a Start-Menu click should behave, given the current port state:

    - 'serve'   : port free            -> start uvicorn.
    - 'focus'   : port busy + healthy  -> a FORGE is already running; just focus it.
    - 'wedged'  : port busy + unhealthy-> a foreign/half-dead process holds the port.
    - 'blocked' : no candidate port was bindable at all (fix-100).

    Only 'serve' starts a server, which structurally removes the silent daemon-thread
    bind-death that a blind double-launch used to cause under tray mode.

    'blocked' is checked FIRST and comes from the real bind probe in shared.forge_port,
    not from ``_port_in_use()``. That ordering is the fix-100 lesson: an OS-reserved port
    has no listener, so the connect()-based ``_port_in_use()`` calls it free and we would
    march straight into a bind that cannot succeed.
    """
    if _PORT_STATE == _PortState.ERROR:
        return "blocked"
    if not _port_in_use():
        return "serve"
    return "focus" if _forge_health_ok() else "wedged"


def _browser_open_target(url: str, health_url: str, timeout: float, interval: float) -> None:
    """Block until /api/health answers 200, then open the browser (the race fix).

    Gives up after `timeout` and opens anyway so the user lands on an error page with a
    hint rather than nothing. Extracted (sync) from _open_browser_when_ready for testing.
    """
    import time
    import webbrowser

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _forge_health_ok(health_url, timeout=0.5):
            webbrowser.open(url)
            return
        time.sleep(interval)
    print(f"[forge] server not ready after {timeout:.0f}s; opening {url} anyway.", flush=True)
    webbrowser.open(url)


def _open_browser_when_ready(url: str = _URL, timeout: float = 20.0, interval: float = 0.25) -> None:
    """Open the UI only once the server is actually listening, on a daemon thread.

    Replaces the old fixed `Timer(1.5, ...)`: measured cold start exceeds 1.5 s, so the
    fixed timer opened the page before any route was served -> the 'cold/broken' symptom.
    Skipped when SECOPS_NO_BROWSER is set.
    """
    if os.environ.get("SECOPS_NO_BROWSER"):
        return
    import threading

    threading.Thread(
        target=_browser_open_target,
        args=(url, _HEALTH_URL, timeout, interval),
        daemon=True,
        name="forge-browser",
    ).start()


def _run_server_blocking() -> None:
    # Pass the app OBJECT, not the "server:app" import string: under a PyInstaller onefile
    # build the entry module is not importable by that name, and reload is False anyway.
    uvicorn.run(app, host=_HOST, port=_PORT, reload=False, log_level="info")


def _serve_in_background() -> "uvicorn.Server":
    """Run uvicorn on a daemon thread so the system-tray icon can own the main thread."""
    import threading

    # uvicorn's capture_signals() self-guards non-main threads (signals are main-thread only),
    # so Server.run() is safe to drive from this daemon thread without touching signal handlers.
    server = uvicorn.Server(
        uvicorn.Config(app, host=_HOST, port=_PORT, reload=False, log_level="info")
    )
    threading.Thread(target=server.run, daemon=True, name="uvicorn").start()
    return server


def _run_with_tray() -> None:
    """Run FORGE as a Windows tray app: server on a background thread, a tray icon on the
    main thread offering Open / Show-terminal / Quit. The console starts hidden but can be
    brought back from the tray. Raises if pystray/Pillow/ctypes are unavailable so the
    caller can fall back to plain console mode."""
    import ctypes

    import pystray  # pyright: ignore[reportMissingImports]  # optional dep; caller falls back
    from PIL import Image

    user32, kernel32 = ctypes.windll.user32, ctypes.windll.kernel32
    _SW_HIDE, _SW_SHOW = 0, 5
    state = {"console_visible": True}

    def _set_console(visible: bool) -> None:
        hwnd = kernel32.GetConsoleWindow()
        if hwnd:
            user32.ShowWindow(hwnd, _SW_SHOW if visible else _SW_HIDE)
        state["console_visible"] = visible

    server = _serve_in_background()
    # Belt-and-suspenders: confirm the background thread actually bound the port before we
    # tuck the console away. With the serve/focus/wedged guard upstream this should always
    # succeed (we only reach here on a free port), but never show a tray with a dead server.
    import time as _t
    for _ in range(50):
        if server.started:
            break
        _t.sleep(0.1)
    else:
        raise _ServerStartError(
            f"uvicorn did not start within 5s on {_HOST}:{_PORT}. This is a server "
            f"failure, not a tray failure -- check the log above for the bind error."
        )
    _set_console(False)  # start in the tray, console tucked away

    icon_path = _DOCS_DIR / "icon-192.png"
    image = (Image.open(icon_path) if icon_path.exists()
             else Image.new("RGBA", (64, 64), (255, 179, 48, 255)))

    def _on_open(icon, item) -> None:
        import webbrowser
        webbrowser.open(_URL)

    def _on_toggle_console(icon, item) -> None:
        _set_console(not state["console_visible"])

    def _on_quit(icon, item) -> None:
        _set_console(True)  # never leave the terminal hidden after exit
        server.should_exit = True
        icon.stop()

    menu = pystray.Menu(
        pystray.MenuItem("Open SECOPS FORGE", _on_open, default=True),
        pystray.MenuItem("Show terminal", _on_toggle_console,
                         checked=lambda item: state["console_visible"]),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Quit", _on_quit),
    )
    pystray.Icon("secops-forge", image, "SECOPS FORGE", menu).run()


def _main() -> int:
    """Single-click launch: focus an existing FORGE, refuse a wedged port, else serve."""
    decision = _decide_launch()
    if decision == "blocked":
        # Every candidate refused. Print AND log: the Start Menu shortcut runs behind a
        # hidden window (START-FORGE.vbs), so stdout goes nowhere an operator can see --
        # the log file is the only channel that survives, and fix-100 was invisible for
        # three days precisely because nothing actionable was written to it.
        message = _describe_port_failure(_PORT_TRACE)
        print(message, flush=True)
        LOG.error("port resolution failed; FORGE cannot start.\n%s", message)
        return 1
    if decision == "focus":
        print(f"[forge] already running at {_URL}; focusing the existing app.", flush=True)
        if not os.environ.get("SECOPS_NO_BROWSER"):
            import webbrowser
            webbrowser.open(_URL)
        return 0
    if decision == "wedged":
        print(
            f"[forge] port {_PORT} is held by another process that is not responding as "
            f"FORGE.\n        Close whatever is using {_HOST}:{_PORT}, then relaunch.",
            flush=True,
        )
        return 1

    # decision == "serve". Publish the port BEFORE serving so _relaunch.py, the restart
    # endpoint and operator tooling can find us even if the chain fell off the default
    # (fix-100: a relocated port that nothing can discover is its own outage).
    _publish_port(_PORT, os.getpid())
    # Before uvicorn builds its config (it binds its handlers to sys.stdout/sys.stderr then): every stdout/stderr
    # write reaches the launcher's redirected handle from one writer thread, never from the event loop.
    install_queued_std_streams()
    print("[forge] stdout/stderr queued; file log deferred", flush=True)
    LOG.info("log queue: file listener and std writer active")
    if _PORT != (_EXPLICIT_PORT or _DEFAULT_PORT):
        LOG.warning(
            "port %s was unavailable; serving on %s instead. Run RESERVE-FORGE-PORT.ps1 "
            "as Administrator to make port %s permanent. Trace: %s",
            _EXPLICIT_PORT or _DEFAULT_PORT, _PORT, _DEFAULT_PORT, "; ".join(_PORT_TRACE),
        )
    LOG.info("FORGE serving at %s", _URL)

    # open the browser only once the server is listening (no race).
    _open_browser_when_ready()
    # Default to the tray on Windows; SECOPS_NO_TRAY forces plain console mode (headless/CI).
    if sys.platform == "win32" and not os.environ.get("SECOPS_NO_TRAY"):
        try:
            _run_with_tray()
        except _ServerStartError as exc:
            # The server itself never came up -- retrying it in console mode just
            # reproduces the same failure (the fix-100 log showed exactly that: two
            # identical bind errors, the second from this fallback). Report and stop.
            print(f"[forge] {exc}", flush=True)
            LOG.error("server failed to start: %s", exc)
            return 1
        except Exception as exc:  # pystray/Pillow/ctypes missing -> genuine console fallback
            print(f"[forge] tray unavailable ({exc!r}); running in console mode.", flush=True)
            _run_server_blocking()
    else:
        _run_server_blocking()
    return 0


if __name__ == "__main__":
    sys.exit(_main())
