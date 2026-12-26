"""Shared pytest fixtures for azure_pim_troubleshooter tests."""
from __future__ import annotations

import os
from pathlib import Path
import pytest


# The guard and the discovery stubs below patch through their OWN pytest.MonkeyPatch(), never the test's ``monkeypatch``:
# a ``monkeypatch.undo()`` in a test body must not lift them. They must be set up BEFORE the test's ``monkeypatch`` and torn
# down AFTER it, so a test's own patch of the same attribute (or an env var it puts back) is undone first and the stub/restore
# last. Autouse fixtures are set up in ALPHABETICAL order, so definition order proves nothing: the suite's ``monkeypatch``
# fixture below DEPENDS on them instead. tests/test_network_guard.py proves it with an alphabetically-early autouse fixture.


@pytest.fixture(autouse=True)
def _no_tls_bootstrap():
    """shared.tls_bootstrap.apply() (reached through shared.config.ensure_secrets_loaded) injects the OS trust store into ssl
    and sets proxy env for the whole process, once. Marking it applied for every test makes that a no-op, so no test leaks it
    process-wide; the tests of apply() reset ``_applied`` with their own monkeypatch. Restored to its original value after."""
    import shared.tls_bootstrap as tls
    mp = pytest.MonkeyPatch()
    mp.setattr(tls, "_applied", True)
    try:
        yield
    finally:
        mp.undo()


@pytest.fixture
def monkeypatch(_network_guard, _no_pac_discovery, _no_msal_discovery, _no_tls_bootstrap, _restore_global_state):
    """pytest's monkeypatch, set up after (so undone before) the guard, the PAC/MSAL/TLS stubs and the module-state restore."""
    with pytest.MonkeyPatch.context() as mp:
        yield mp


@pytest.fixture(autouse=True)
def _network_guard(request: pytest.FixtureRequest):
    """No test reaches the real network: non-loopback name resolution and connects raise before a packet leaves.

    A call blocked here fails the test at teardown even when the code under test swallowed the error. Loopback and AF_UNIX
    stay allowed. ``@pytest.mark.real_network(reason="...")`` opts a test out; the reason is mandatory (an opt-out
    without one fails the test's setup with one line). See tests/_network_guard.py.
    """
    from tests import _network_guard as guard
    guard.BLOCKED.clear()
    guard.WHERE.clear()
    mp = pytest.MonkeyPatch()
    try:
        marker = request.node.get_closest_marker("real_network")
        if marker is None:
            guard.install(mp)
        else:
            guard.require_reason(marker, request.node.nodeid)
        yield
    finally:
        mp.undo()
    guard.fail_if_blocked()


@pytest.fixture(autouse=True)
def _no_pac_discovery() -> None:
    """shared.proxy.resolve_proxy (reached through make_client) asks pypac to auto-discover a PAC file: a real WPAD DNS
    lookup plus an HTTP GET to ``wpad.<search domain>``. No test may do that; discovery finds nothing. A test of the PAC
    path (tests/test_shared_proxy.py) patches ``pypac`` or ``_resolve_pac_proxy`` itself from the test body."""
    from shared import proxy as proxy_mod
    try:
        import pypac
    except ImportError:
        proxy_mod.reset_pac_cache()
        try:
            yield
        finally:
            proxy_mod.reset_pac_cache()
        return
    mp = pytest.MonkeyPatch()
    mp.setattr(pypac, "get_pac", lambda *args, **kwargs: None)
    proxy_mod.reset_pac_cache()
    try:
        yield
    finally:
        mp.undo()
        proxy_mod.reset_pac_cache()


def _real_msal_discovery():
    import msal
    import msal.authority as authority
    return authority.tenant_discovery, msal.ClientApplication._get_instance_metadata


# MSAL's own discovery functions as shipped, for the tests that route msal's HTTP session to a local fake themselves.
REAL_TENANT_DISCOVERY, REAL_INSTANCE_METADATA = _real_msal_discovery()


@pytest.fixture(autouse=True)
def _no_msal_discovery():
    """Building a real msal app (shared.auth.get_public_app / get_confidential_app) makes MSAL's Authority fetch
    ``<authority>/v2.0/.well-known/openid-configuration`` from login.microsoftonline.com, and ``get_accounts()`` fetches the
    instance metadata: a real GET per test that forgot to patch the app. Serve both locally (the OIDC metadata derived from
    the endpoint, no instance aliases) so the app still builds. A test that wants discovery to fail patches
    ``msal.authority.tenant_discovery`` / ``ClientApplication._get_instance_metadata`` itself from the test body."""
    import msal
    import msal.authority as _authority

    def _local_discovery(endpoint, http_client=None, **kwargs):
        from urllib.parse import urlsplit
        parts = urlsplit(endpoint)
        base = f"{parts.scheme}://{parts.netloc}/{parts.path.strip('/').split('/v2.0')[0].split('/.well-known')[0]}"
        return {"issuer": f"{base}/v2.0", "authorization_endpoint": f"{base}/oauth2/v2.0/authorize",
                "token_endpoint": f"{base}/oauth2/v2.0/token", "device_authorization_endpoint": f"{base}/oauth2/v2.0/devicecode"}

    mp = pytest.MonkeyPatch()
    mp.setattr(_authority, "tenant_discovery", _local_discovery)
    mp.setattr(msal.ClientApplication, "_get_instance_metadata", lambda self, instance: [])
    try:
        yield
    finally:
        mp.undo()


_ABSENT = object()      # "the module has no such attribute" (an annotation-only global before first use)

# Module-level state the autouse fixture below restores, per module: ({rebound global: its import-time value},
# {container mutated IN PLACE: its import-time content}). tests/test_global_state_isolation.py scans EVERY module under api/
# and shared/ and fails when one holds state (a `global`-rebound name, or a top-level list/dict/set/deque/Counter that the
# module mutates in place) that is in neither this table nor STATE_ALLOWLIST (with a reason).
STATE_MODULES: dict = {
    "api.secrets": ({"_unlocked_at": None, "_ro_unlocked_at": None, "_rw_fail_count": 0, "_rw_locked_until": None,
                     "_ro_fail_count": 0, "_ro_locked_until": None}, {"_SPN_TASKS": set()}),
    "api.tools": ({"_AUTO_RUN_FIRED_RO": False, "_AUTO_RUN_FIRED_RW": False, "_LAST_HEALTH_CHECK": None,
                   "_USER_AT": None, "_RUN_TASK": None}, {"_AUTO_TASKS": set()}),
    "api.pim": ({}, {"_ELIGIBLE_CACHE": {}, "_AUTH_LAST": {}, "_ACTIVATE_JOBS": {}, "_REFRESH_IN_PROGRESS": set(),
                     "_RESET_TOMBSTONES": set(), "_WARM_TASKS": set()}),
    "api.actions": ({}, {"_JOBS": {}}),
    "api.hunt": ({"_NB_CACHE": []}, {"_JL": {"proc": None, "token": None, "port": None},
                                                  "_DRAIN_TASKS": set(), "_WARNED_KERNELSPECS": set()}),
    "shared.mail_delegated": ({}, {"_FAILED_SCOPES": set()}),
    "shared.secrets": ({"_RO_LOADED": False, "_RO_INJECTED_KEYS": [], "_RW_LOADED": False, "_RW_INJECTED_KEYS": [],
                        "_HEADLESS_SERVER_MODE": False}, {}),
    "shared.http": ({"_GLOBAL_HTTP_SEM": _ABSENT}, {}),     # annotation-only until first use: restored by deleting it
    "shared.platform.spn_discovery": ({}, {"_LOCKS": {}}),
}
# Singleton objects with a clear() method, emptied before and after every test (module -> names).
STATE_CLEARABLE: dict = {"api.resolve_cache": ("CACHE",)}
# Names whose list entries are environment variable names: one injected during a test is also popped from os.environ.
STATE_ENV_KEYS: dict = {"shared.secrets": ("_RO_INJECTED_KEYS", "_RW_INJECTED_KEYS")}
# State deliberately NOT restored here, each with the reason (module -> name -> reason).
STATE_ALLOWLIST: dict = {
    "shared.auth": {
        "_FORGE_USER": "reset by the _reset_forge_user hook of _reset_quiet_probes_state",
        "_APP_NAMES": "reset by the _reset_app_names hook of _reset_quiet_probes_state",
        "_token_cache": "replaced with an empty in-memory cache per test by _no_real_token_cache_via_sender (monkeypatch)",
        "ON_USER_RECORDED": "callback registry filled at import; tests that change it use monkeypatch",
    },
    "api.pim": {
        "_APP_MEMO": "cleared by the _reset_pim_app_memo hook of _reset_quiet_probes_state",
    },
    "api.actions": {
        "_CLOSE_INCIDENTS_MODULE": "lazy import cache of the close-incidents script module; holds code, no run state",
    },
    "shared.config": {
        "_BOOTSTRAP_INJECTED": "replaced with a fresh set per test by _isolate_dotenv_bootstrap (monkeypatch)",
    },
    "shared.probe_gate": {
        "GATE": "the process-wide ProbeGate; GATE.invalidate() runs in reset_quiet_probes_state before and after every test",
    },
    "shared.log_ring": {
        "_RING": "process-wide ring singleton; its contents are cleared by _clear_ring in reset_quiet_probes_state",
    },
    "shared.log_queue": {
        "_LISTENERS": "process-wide logging plumbing; tests that stop or create listeners monkeypatch it to [] (detach_deferred cleans up the rest)",
        "_STREAM_WRITER": "process-wide std writer; installed only by server._main; tests patch it",
        "_INSTALLED": "set only by install_queued_std_streams; tests patch it",
        "_ATEXIT_REGISTERED": "once-flag for the stop_all atexit hook; tests patch it",
    },
    "shared.troubleshooter": {
        "_TOAST_GUARD": "reset by the _reset_toast_state hook",
        "_WORKER": "reset by the _reset_toast_state hook",
        "_WORKER_ATEXIT": "once-flag for the worker atexit drain; never reset, the drain tolerates a missing worker",
        "_SHARED_TS": "reset by the _reset_toast_state hook",
        "_SHARED_TS_BUILT": "reset by the _reset_toast_state hook",
        "_SHARED_BUILDER": "reset by the _reset_toast_state hook (reset_shared_troubleshooter)",
        "_RECOVERY": "reset by the _reset_toast_state hook",
        "_GLOBAL_FIRES": "reset by the _reset_toast_state hook",
    },
    "shared.platform.spn_discovery": {
        "_attempted_this_session": "cleared by spn_discovery.reset_session_state() in _isolate_spn_state",
        "_OVERLAY": "cleared by spn_discovery.reset_session_state() in _isolate_spn_state",
        "_LAST_GOOD": "cleared by spn_discovery.reset_session_state() in _isolate_spn_state",
    },
    "shared.secrets": {
        "_AUTO_RW_LOADED": "reset (with its lock) by the _reset_auto_rw_state autouse fixture",
    },
    "shared.proxy": {
        "_PAC": "reset by the _no_pac_discovery autouse fixture before and after every test",
    },
    "shared.tls_bootstrap": {
        "_applied": "forced True for every test by _no_tls_bootstrap (apply() then does nothing); the tests of apply() reset it with their own monkeypatch",
    },
    "shared.token_claims": {
        "_OBSERVED": "cleared (with the epoch bump) by token_claims.clear() in restore_global_state",
        "_BY_FLOW": "cleared (with the epoch bump) by token_claims.clear() in restore_global_state",
        "_EPOCH": "bumped by token_claims.clear() in restore_global_state; no test depends on its absolute value",
    },
}


def _copy_mutable(value):
    import copy
    return copy.copy(value) if isinstance(value, (list, dict, set)) else value


def snapshot_global_state():
    """{module: {name: value}} of the restored state of every already-imported STATE_MODULES module (mutables copied)."""
    import sys
    snap: dict = {}
    for modname, (rebound, containers) in STATE_MODULES.items():
        mod = sys.modules.get(modname)
        if mod is not None:
            snap[modname] = {n: _copy_mutable(getattr(mod, n, _ABSENT)) for n in (*rebound, *containers)}
    import os
    snap["__environ__"] = dict(os.environ)      # to give an ambient value back to a variable an unlock overwrote
    return snap


def restore_global_state(snapshot) -> None:
    """Put every STATE_MODULES module back to ``snapshot`` (its import-time values for a module not imported then) and
    clear the shared token_claims observations. Containers are restored IN PLACE: other modules hold the same object.
    Env var names added to a STATE_ENV_KEYS list during the test go back to their value at snapshot time (removed when
    they had none)."""
    import os
    import sys
    ambient = (snapshot or {}).get("__environ__", {})
    for modname, (rebound, containers) in STATE_MODULES.items():
        mod = sys.modules.get(modname)
        if mod is None:
            continue
        saved = snapshot.get(modname) if snapshot else None
        for listname in STATE_ENV_KEYS.get(modname, ()):
            for key in set(getattr(mod, listname)) - set([] if saved is None else saved[listname]):
                if key in ambient:
                    os.environ[key] = ambient[key]
                else:
                    os.environ.pop(key, None)
        for name, blank in rebound.items():
            value = _copy_mutable(blank if saved is None else saved[name])
            if value is _ABSENT:
                if hasattr(mod, name):
                    delattr(mod, name)
            else:
                setattr(mod, name, value)
        for name, blank in containers.items():
            container = getattr(mod, name)
            container.clear()
            container.update(blank if saved is None else saved[name])
    for modname, names in STATE_CLEARABLE.items():
        mod = sys.modules.get(modname)
        for name in names if mod is not None else ():
            getattr(mod, name).clear()
    claims = sys.modules.get("shared.token_claims")
    if claims is not None:
        claims.clear()


@pytest.fixture(autouse=True)
def _restore_global_state():
    """Snapshot the module state in STATE_MODULES (unlock/throttle, health state, caches, job tables, shared.secrets
    RO/RW tracking) and clear token_claims before a test; restore them after it.

    A test that unlocks RW/RO, stamps a health result or fills the eligible-role cache without patching these module
    globals would leave the next test running on that state (seen under a shuffled run). token_claims is cleared on both sides.
    """
    snapshot = snapshot_global_state()
    restore_global_state(snapshot)
    yield
    restore_global_state(snapshot)


@pytest.fixture(autouse=True)
def _isolate_tenant_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the suite hermetic w.r.t. multi-tenant env vars.

    The dev/operator shell exports AZURE_TENANT_IDS (and may export
    AZURE_TENANT_ID) from pim.env.bat. The single-tenant API/engine tests
    assert single-tenant call counts and cache keys, so a populated
    AZURE_TENANT_IDS would fan enumeration out across multiple tenants and
    break those assertions. Tests that exercise multi-tenant behavior set
    these vars explicitly themselves (tests/test_pim_multitenant.py), so
    clearing them here is safe and keeps the suite deterministic regardless
    of the shell it runs in.
    """
    monkeypatch.delenv("AZURE_TENANT_IDS", raising=False)
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)


@pytest.fixture(autouse=True)
def _headless_interactive(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make unit tests headless: importing IPython (hunt tests do) must not make
    shared.secrets._interactive() True and send code into a live device-code poll.
    Tests needing interactive behaviour set their own value."""
    import shared.secrets as _sec
    monkeypatch.setattr(_sec, "_interactive", lambda: False)


@pytest.fixture(autouse=True)
def _strip_ambient_ro_shaped_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Strip any RO-shaped key already present in the ambient environment.

    shared/config.py:_ensure_secrets_loaded_sync()'s CRIT-01 env-inheritance
    short-circuit treats any non-empty ``_RO_``-shaped key in os.environ as "the
    parent already unlocked RO" and skips re-authentication. If this suite ever runs
    as a child of a process that has genuinely unlocked RO (or inherits residue from
    an operator's shell), that ambient key would silently short-circuit every "fresh
    unlock" test path -- breaking any test that expects unlock_ro_via_web() to
    actually run. Individual tests still set their own RO-shaped keys via
    monkeypatch.setenv() from inside the test body (after this fixture has already
    run), so this strip never masks an intentional test setup.
    """
    from shared.config import _is_ro_shaped_key
    for key in list(os.environ):
        if _is_ro_shaped_key(key):
            monkeypatch.delenv(key, raising=False)


@pytest.fixture(autouse=True)
def _isolate_mail_config(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """The emailer guard reads the [mail] table of config.toml + config.local.toml; never the real ones.

    With no explicit root, load_mail_config_from_files reads an empty tmp root, so a [mail] table in the
    operator's config.local.toml cannot change any test. Tests of the real merge pass a root or patch it.
    """
    import shared.config as _cfg
    real, empty = _cfg.load_mail_config_from_files, tmp_path_factory.mktemp("no_mail_cfg")
    monkeypatch.setattr(_cfg, "load_mail_config_from_files", lambda root=None: real(empty if root is None else root))


@pytest.fixture(autouse=True)
def _reset_auto_rw_state() -> None:
    """Reset _AUTO_RW_LOADED and _AUTO_RW_LOCK between tests.

    Mirrors the _token_cache autouse reset in shared/auth.
    Prevents AUTO_RW state leaking across test boundaries.
    """
    import asyncio
    from shared import secrets as S
    S._AUTO_RW_LOADED = False
    S._AUTO_RW_LOCK = asyncio.Lock()


def _reset_pim_app_memo() -> None:
    """Hook: drop the memoised MSAL apps of api.pim (only when that module is already imported)."""
    import sys
    mod = sys.modules.get("api.pim")
    if mod is not None:
        mod._APP_MEMO.clear()


def _reset_forge_user() -> None:
    """Hook: forget the signed-in FORGE user recorded by shared.auth.record_forge_user."""
    import sys
    mod = sys.modules.get("shared.auth")
    if mod is not None:
        mod._FORGE_USER = None


def _reset_app_names() -> None:
    """Hook: forget the app display names recorded by shared.auth.record_app_name."""
    import sys
    mod = sys.modules.get("shared.auth")
    if mod is not None:
        mod._APP_NAMES.clear()


def _reset_mail_issue() -> None:
    """Hook: forget the mail Activity Log issue (shared.mail_delegated) once that module is loaded."""
    import sys
    mod = sys.modules.get("shared.mail_delegated")
    if mod is not None:
        mod.clear_mail_issue()


def _reset_toast_state() -> None:
    """Hook: a fresh in-memory toast schedule (also clears the recovery slots and global fire log), no worker thread
    and no cached shared troubleshooter (once loaded)."""
    import sys
    mod = sys.modules.get("shared.troubleshooter")
    if mod is not None:
        mod.reset_toast_state(None)
        mod.reset_shared_troubleshooter()


def _reset_guest_me_memo() -> None:
    """Hook: forget the memoised "this account is a guest in this tenant" facts of the PIM requestor engine."""
    import sys
    mod = sys.modules.get("_pim_requestor_engine")
    if mod is not None:
        mod._GUEST_ME.clear()


def _register_reset_hooks() -> None:
    from shared import probe_gate
    for hook in (_reset_pim_app_memo, _reset_forge_user, _reset_app_names, _reset_mail_issue, _reset_toast_state,
                 _reset_guest_me_memo):
        if hook not in probe_gate.RESET_HOOKS:
            probe_gate.RESET_HOOKS.append(hook)


_register_reset_hooks()


def reset_quiet_probes_state() -> None:
    """Clear the module-global quiet-probe state NOW (the autouse fixture below calls it before AND after every test).

    Clears shared.probe_gate.GATE (memo, failing sets, in-flight), the log ring's issue table,
    dedup table and buffer, then runs every shared.probe_gate.RESET_HOOKS callable. Each step is
    independent: a raising one warns (never silently) and never aborts the rest. Public so a test can prove
    the reset inside ONE test (a "test A then test B" pair fails when run out of file order).
    """
    import warnings

    def _attempt(what: str, fn) -> None:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - isolation must never abort the test run
            warnings.warn(f"quiet-probes reset: {what} raised {type(exc).__name__}: {exc}", stacklevel=3)

    def _clear_ring() -> None:
        from shared.log_ring import get_ring_handler
        ring = get_ring_handler()
        with ring._lock:
            ring._issues.clear()
            ring._recent_concepts.clear()
            ring._buf.clear()

    from shared import probe_gate
    _attempt("GATE.invalidate", probe_gate.GATE.invalidate)
    _attempt("ring clear", _clear_ring)
    for hook in list(probe_gate.RESET_HOOKS):
        _attempt(f"hook {getattr(hook, '__name__', hook)!r}", hook)


@pytest.fixture(autouse=True)
def _reset_quiet_probes_state():
    """Reset the module-global quiet-probe state before AND after every test (see reset_quiet_probes_state)."""
    reset_quiet_probes_state()
    import sys
    from shared import probe_gate
    pim = sys.modules.get("api.pim")
    assert pim is None or pim.GATE is probe_gate.GATE, (
        "api.pim.GATE is not shared.probe_gate.GATE: a test leaked a replaced gate. "
        "Fix: patch it with monkeypatch/patch.object so it is restored")
    yield
    reset_quiet_probes_state()


@pytest.fixture(autouse=True)
def _no_real_token_cache_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """api.pim.has_cached_account reads the operator's real token cache; tests must never reach it.

    Patched where it is USED (api.pim), so sign-in/lifespan tests that hit schedule_warm see "no
    account" and start no warm. tests/test_pim_eager_start.py overrides it per test."""
    import api.pim as pim
    monkeypatch.setattr(pim, "has_cached_account", lambda: False)


@pytest.fixture(autouse=True)
def _no_real_token_cache_via_sender(monkeypatch: pytest.MonkeyPatch) -> None:
    """The mail sender asks shared.auth about cached users (has_cached_account, cached_usernames, forge_signed_in_username);
    with a leaked AZURE_CLIENT_ID that is a read of the operator's real persisted token cache.

    Every test starts with an EMPTY in-memory cache (the real path is never resolved) and no FORGE sign-in client id.
    A test that needs cached users sets ``auth._token_cache`` or patches the lookups itself, or sets the id itself."""
    import msal
    import shared.auth as _auth
    monkeypatch.delenv("AZURE_CLIENT_ID", raising=False)
    cache = msal.SerializableTokenCache()
    cache.forge_test_isolated = True  # asserted by tests/test_mail_flow.py::test_default_path_never_reaches_the_real_token_cache
    monkeypatch.setattr(_auth, "_token_cache", cache)


@pytest.fixture(autouse=True)
def _isolate_keyring(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never touch the real OS keyring (DPAPI on Windows) from the suite (fix-021).

    Several code paths call ``keyring.get_password``/``set_password`` with no test-side
    patch -- e.g. utilities/rotate-ro-bundle-password.overlay_auto_rw_from_keyring and
    shared.secrets' AUTO_RW load. On Linux/CI that is a quiet no-op (no backend), but on
    a Windows dev box it reads (or writes!) the operator's live DPAPI store and pollutes
    assertions with real AUTO_RW values -- an env-triggered, platform-dependent flake
    (1 fail in an otherwise-green suite). Back the keyring with an in-memory dict for
    every test so the real store is unreachable in BOTH directions. Individual tests that
    need specific keyring contents still monkeypatch.setattr(keyring, "get_password", ...)
    from the test body -- which runs after this autouse fixture and overrides it.
    """
    import keyring
    _store: dict = {}
    monkeypatch.setattr(keyring, "get_password", lambda svc, key: _store.get((svc, key)), raising=False)
    monkeypatch.setattr(keyring, "set_password", lambda svc, key, val: _store.__setitem__((svc, key), val), raising=False)
    monkeypatch.setattr(keyring, "delete_password", lambda svc, key: _store.pop((svc, key), None), raising=False)


_PROXY_ENV_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")


@pytest.fixture(autouse=True)
def _isolate_proxy_env() -> None:
    """Snapshot/restore proxy env vars around every test (fix-018b).

    shared/tls_bootstrap.py's _apply_proxy_env() writes HTTP_PROXY/HTTPS_PROXY
    (and lowercase variants) directly via os.environ.setdefault() -- NOT through
    monkeypatch -- so monkeypatch's own teardown never reverts it. A test that
    exercises _apply_proxy_env() (tests/test_tls_bootstrap.py) can leak a proxy
    var into every later test in the same pytest process. Snapshot the exact
    before-state (present-with-value or absent) and restore it verbatim after
    each test, independent of monkeypatch.
    """
    snapshot = {key: os.environ.get(key) for key in _PROXY_ENV_KEYS}
    try:
        yield
    finally:
        for key, value in snapshot.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


@pytest.fixture
def tmp_env_file(tmp_path: Path) -> Path:
    """A throwaway pim.env.bat with the canonical PIM_POLL_INTERVAL_SECONDS line."""
    p = tmp_path / "pim.env.bat"
    p.write_text(
        "@echo off\n"
        "rem managed\n"
        'set "PIM_POLL_INTERVAL_SECONDS=60"\n'
        'set "PIM_MIN_POLL_INTERVAL_SECONDS=30"\n'
        'set "PIM_MAX_POLL_INTERVAL_SECONDS=600"\n',
        encoding="utf-8",
    )
    return p


@pytest.fixture
def tmp_state_file(tmp_path: Path) -> Path:
    """A throwaway sidecar state path. Initially absent."""
    return tmp_path / "state.json"


@pytest.fixture
def tmp_log_file(tmp_path: Path) -> Path:
    """A throwaway JSONL log path."""
    return tmp_path / "troubleshooter.log"


@pytest.fixture
def tmp_jobs_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Redirect api/actions.py's _jobs_dir() to a throwaway tmp_path by monkeypatching
    USERPROFILE (mirrors _cache_path()/pim_settings_path()'s shared base-dir derivation).

    NOT autouse: also relocates token_cache.bin / pim-settings.json paths (same base
    derivation) for any code that happens to run during a test, so only tests that
    exercise job-file persistence request this fixture by name.
    """
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    return tmp_path / ".secops-forge" / "jobs"


@pytest.fixture
def fake_response_factory():
    """Builds a duck-typed object that looks enough like requests.Response."""
    class _FakeResponse:
        def __init__(self, status_code: int, text: str = "", headers: dict | None = None, url: str = "https://example/test"):
            self.status_code = status_code
            self.text = text
            self.headers = headers or {}
            self.url = url
    return _FakeResponse


@pytest.fixture(scope="session")
def _empty_dotenv_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """An empty directory standing in for the repo root when bootstrap() looks for .env files."""
    return tmp_path_factory.mktemp("no_dotenv")


@pytest.fixture(autouse=True)
def _isolate_dotenv_bootstrap(monkeypatch: pytest.MonkeyPatch, _empty_dotenv_dir: Path) -> None:
    """Keep shared.config.bootstrap() off the operator's live repo-root .env / app-packager.env.

    The working tree holds real, gitignored copies of both. ensure_secrets_loaded() and the server
    lifespan call bootstrap(), so an unpatched test would inject real operator values into the
    pytest process. Tests that exercise the loader pass root=tmp_path or monkeypatch
    shared.config._dotenv_root themselves (the test body runs after this fixture).
    """
    import shared.config as _cfg
    monkeypatch.setattr(_cfg, "_dotenv_root", lambda: _empty_dotenv_dir)
    monkeypatch.setattr(_cfg, "_BOOTSTRAP_INJECTED", set())


@pytest.fixture(autouse=True)
def _isolate_spn_state(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory):
    """The SPN discovery map (~/.secops-forge/spn-tenant-map.json) is per user: no test may read or
    write the operator's real one (client_for and the fan-out consult it), and no test inherits
    another's in-memory session. A test of the real default path captures ``state_path`` at import."""
    from shared.platform import spn_discovery as _sd
    _sd.reset_session_state()
    _dir = tmp_path_factory.mktemp("spn_state")
    monkeypatch.setattr(_sd, "state_path", lambda: _dir / "spn-tenant-map.json")
    yield
    _sd.reset_session_state()
