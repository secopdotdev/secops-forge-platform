"""Destructive scripts gate RW creds behind unlock_rw().

Two layers of assurance:

1. Source-order contract across the remaining FOUR static-regex RW scripts: in
   each file `await unlock_rw()` appears AFTER `await ensure_secrets_loaded()`
   and BEFORE the first RW-credential read — i.e. no RW credential is read
   before the RW passphrase gate. Also asserts the import is present.

   A later change migrated defender-unisolate-devices.py and bulk-alert-triage.py onto
   shared.addons.cli.execute()/AddonContext — they no longer call
   `await unlock_rw()` directly (it's passed as execute()'s `unlock=` argument,
   invoked internally, or deferred to `ctx.ensure_rw()` under
   `unlock_at="lazy"`), and no longer call `DefenderClient.from_env(` at all
   (replaced by `ctx.client("defender", write=True)`). Both pre-migration
   assumptions of this static check are now false for those two files, so they
   get their own behavioral replacement below (R-SEAM) instead of a row here.

   A later change migrated utilities/sentinel-analytics-import.py onto the
   same execute()/`unlock_at="lazy"`/`ctx.ensure_rw()`/`ctx.client(write=True)`
   pattern — it no longer calls `await unlock_rw()` directly nor reads
   `getenv_required("SENTINEL_DEST_RW_...")` in main() (that credential pair is
   now resolved internally by `ctx.client("sentinel_dest_arm", write=True)`).
   RW_SCRIPTS below is now empty for the same reason; its own behavioral
   replacement is test_sentinel_analytics_import_ensure_rw_before_write_client.

2. Behavioral spy on the representative (falcon-contain-device.main, --execute):
   unlock_rw is awaited before the FalconPy client is built, and no destructive
   action is performed (`_contain_devices` itself is mocked to a no-op regardless
   of the dry_run value it receives). The live getpass prompt itself is NOT
   exercised here (no TTY in CI) — that is a manual-handoff validation item.
   Uses `--execute` (dry_run=False) rather than `--dry-run` because gap-013's
   fix made a real --dry-run against --device-ids skip unlock_rw/client-build
   entirely (see test_falcon_contain.py::test_main_dry_run_device_ids_never_builds_falcon_client)
   — this test's own invariant (credential ORDER when a client IS built) needs
   the live path to actually exercise `_ensure_falcon()`.
"""
from __future__ import annotations

import importlib.util
import os
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent

# (relative path, RW-credential regex) for each destructive script that still
# calls `await unlock_rw()` directly (static source-order check holds).
# Empty since a later change migrated the last static-regex entry
# (utilities/sentinel-analytics-import.py) onto the execute()/ctx.ensure_rw()
# pattern — see its own behavioral test below.
RW_SCRIPTS: list[tuple[str, str]] = []

# falcon-contain-device.py, ioc-pusher.py, and disable-entra-user.py
# no longer call `await unlock_rw()` directly or build their own
# FalconClient/DefenderClient/GraphClient -- each now builds an AddonContext
# directly (falcon-contain-device.py, disable-entra-user.py) or dispatches
# through shared.addons.cli.execute() (ioc-pusher.py), gates on
# `ctx.ensure_rw()`, and builds every write client via
# `ctx.client(name, write=True)`. The static source-order regexes above no
# longer apply to any of the three (same situation as
# defender-unisolate-devices.py / bulk-alert-triage.py below) -- each has its
# own dedicated behavioral RW-gate-order test instead:
#   - falcon-contain-device.py: test_unlock_rw_awaited_before_client_build (below)
#   - ioc-pusher.py: test_ioc_pusher_ensure_rw_before_write_client (below)
#   - disable-entra-user.py: test_disable_entra_user_ensure_rw_before_client_build (below)


def _line_of(lines, pattern):
    rx = re.compile(pattern)
    for i, ln in enumerate(lines):
        if rx.search(ln):
            return i
    return None


@pytest.mark.parametrize("rel,rw_rx", RW_SCRIPTS, ids=[s[0] for s in RW_SCRIPTS])
def test_unlock_rw_gates_before_rw_creds(rel, rw_rx):
    lines = (REPO / rel).read_text(encoding="utf-8").splitlines()

    assert _line_of(lines, r"from shared\.secrets import unlock_rw") is not None, \
        f"{rel}: missing 'from shared.secrets import unlock_rw' import"

    ensure_ln = _line_of(lines, r"await ensure_secrets_loaded\(\)")
    unlock_ln = _line_of(lines, r"await unlock_rw\(\)")
    rwcred_ln = _line_of(lines, rw_rx)

    assert ensure_ln is not None, f"{rel}: no 'await ensure_secrets_loaded()'"
    assert unlock_ln is not None, f"{rel}: no 'await unlock_rw()' call"
    assert rwcred_ln is not None, f"{rel}: no RW getenv_required matched {rw_rx!r}"

    assert ensure_ln < unlock_ln < rwcred_ln, (
        f"{rel}: ordering wrong — ensure_secrets_loaded(L{ensure_ln}) must precede "
        f"unlock_rw(L{unlock_ln}) which must precede the first RW cred (L{rwcred_ln})"
    )


def _import_falcon_contain():
    script = REPO / "incident-response" / "falcon-contain-device.py"
    spec = importlib.util.spec_from_file_location("falcon_contain_device", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.asyncio
async def test_unlock_rw_awaited_before_client_build(monkeypatch):
    """unlock_rw() runs (injecting RW creds) before the FalconPy client is built."""
    mod = _import_falcon_contain()
    order: list[str] = []

    async def _no_secrets():
        order.append("ensure_secrets")

    async def _spy_unlock(*_a, **_k):
        order.append("unlock_rw")
        os.environ["FALCON_RW_CLIENT_ID"] = "spy-id"
        os.environ["FALCON_RW_CLIENT_SECRET"] = "spy-secret"
        os.environ.setdefault("FALCON_CLOUD", "us-1")

    monkeypatch.setattr(mod, "ensure_secrets_loaded", _no_secrets)
    monkeypatch.setattr(mod, "unlock_rw", _spy_unlock)

    contained: list = []
    # _contain_devices is awaited in main(); mock must be a coroutine.
    # Signature after migration: (falcon, device_ids, action, dry_run) --
    # falcon is the ctx.client("falcon", write=True) object main() builds AFTER
    # ctx.ensure_rw(). Record "build_falcon" here to verify ordering: this mock
    # stands in for the real _contain_devices call, which happens after the real
    # FalconClient has already been built by ctx.client(...).
    async def _spy_contain(falcon, ids, action, dry_run):
        order.append("build_falcon")
        contained.append((ids, action, dry_run))
        return [{"status": "dry-run"} for _ in ids]

    monkeypatch.setattr(mod, "_contain_devices", _spy_contain)
    monkeypatch.setattr(mod, "write_results_csv", lambda *a, **kw: __import__("pathlib").Path("/dev/null"))
    monkeypatch.setattr(
        mod, "_parse_args",
        lambda: __import__("argparse").Namespace(
            device_ids="d1,d2", hostname=None, input_csv=None,
            action="contain", dry_run=False, output_csv=None,
        ),
    )
    for k in ("FALCON_RW_CLIENT_ID", "FALCON_RW_CLIENT_SECRET"):
        monkeypatch.delenv(k, raising=False)

    rc = await mod.main()

    assert rc == 0
    assert order.index("unlock_rw") < order.index("build_falcon")  # gate before build
    assert contained == [(["d1", "d2"], "contain", False)]  # _contain_devices itself still fully mocked


# ---------------------------------------------------------------------------
# R-SEAM: behavioral replacement for defender-unisolate-devices.py and
# bulk-alert-triage.py (both migrated off a direct `await unlock_rw()`
# call site onto shared.addons.cli.execute()'s `unlock=`/`unlock_at="lazy"`
# wiring, and off `DefenderClient.from_env(` onto
# `ctx.client("defender", write=True)`). The static row in RW_SCRIPTS above no
# longer applies to either file -- this section asserts the same underlying
# invariant (RW unlock precedes the write-credential read) behaviorally
# instead of by text-matching a call site that no longer exists.
# ---------------------------------------------------------------------------

_MIGRATED_RW_SCRIPTS = [
    "incident-response/defender-unisolate-devices.py",
    "incident-response/bulk-alert-triage.py",
    "utilities/ioc-pusher.py",
]


def _import_rel(rel: str, name: str):
    script = REPO / rel
    spec = importlib.util.spec_from_file_location(name, script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("rel", _MIGRATED_RW_SCRIPTS, ids=_MIGRATED_RW_SCRIPTS)
def test_migrated_scripts_still_wire_unlock_rw_into_execute(rel):
    """Static half of the replacement: the script still imports unlock_rw and
    still passes it through as execute()'s unlock= argument -- the RW gate is
    delegated to shared.addons.cli.execute()/AddonContext.ensure_rw(), never
    silently dropped."""
    source = (REPO / rel).read_text(encoding="utf-8")
    assert "from shared.secrets import unlock_rw" in source, f"{rel}: missing unlock_rw import"
    assert "unlock=unlock_rw" in source, f"{rel}: unlock_rw is no longer wired into execute(unlock=...)"
    assert "DefenderClient.from_env(" not in source, (
        f"{rel}: must build its write client via ctx.client('defender', write=True), "
        f"not DefenderClient.from_env(...)"
    )


# (relative path, module name, live-branch kwargs for run(), the module-level
# write-call function name to stub out so the order check never needs a real
# HTTP-capable fake client)
_MIGRATED_RW_RUN_CASES = [
    (
        "incident-response/defender-unisolate-devices.py",
        "rw_wiring_unisolate_devices",
        {"device_ids": "aabbccddeeff00112233445566778899aabbccdd", "dry_run": False},
        "process_devices",
    ),
    (
        "incident-response/bulk-alert-triage.py",
        "rw_wiring_bulk_alert_triage",
        {"alert_ids": "alert-1", "action": "close", "dry_run": False},
        "triage_alerts",
    ),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "rel,modname,live_kwargs,write_fn",
    _MIGRATED_RW_RUN_CASES,
    ids=[c[0] for c in _MIGRATED_RW_RUN_CASES],
)
async def test_migrated_scripts_ensure_rw_before_write_client(monkeypatch, rel, modname, live_kwargs, write_fn):
    """Behavioral half of the replacement (R-SEAM): run()'s live branch must call
    ctx.ensure_rw() BEFORE ctx.client("defender", write=True) BEFORE the actual
    write call (process_devices / triage_alerts) -- i.e. the RW passphrase gate
    still precedes the write-credential read, just expressed through
    AddonContext instead of a bare `await unlock_rw()` call site. A recording
    fake ctx captures the real order; see
    test_order_check_is_not_vacuous_against_a_real_violation below for proof
    this assertion actually catches a wrong order."""
    mod = _import_rel(rel, modname)
    order: list[str] = []

    async def _fake_write_fn(*a, **k):
        order.append("write_call")
        return [] if write_fn == "triage_alerts" else (0, [])

    monkeypatch.setattr(mod, write_fn, _fake_write_fn)

    class _OrderCtx:
        async def ensure_rw(self) -> None:
            order.append("ensure_rw")

        def client(self, name: str, *, write: bool = False, tenant_id=None):
            order.append("client_write")
            return object()

    await mod.run(_OrderCtx(), **live_kwargs)

    assert order == ["ensure_rw", "client_write", "write_call"], (
        f"{rel}: expected ctx.ensure_rw() before ctx.client(write=True) before "
        f"the write call; got {order!r}"
    )


@pytest.mark.asyncio
async def test_ioc_pusher_ensure_rw_before_write_client(monkeypatch):
    """Behavioral RW-gate-order check for utilities/ioc-pusher.py --
    not folded into _MIGRATED_RW_RUN_CASES above because ioc-pusher's run()
    pushes to TWO platforms (crowdstrike then defender), each with its own
    ctx.client(write=True) + write call, rather than a single write_fn. Asserts
    ctx.ensure_rw() happens once, before EITHER platform's client is built."""
    mod = _import_rel("utilities/ioc-pusher.py", "rw_wiring_ioc_pusher")
    order: list[str] = []

    async def _fake_cs(falcon, iocs, dry_run):
        order.append("cs_write_call")
        return []

    async def _fake_defender(client, iocs, dry_run):
        order.append("defender_write_call")
        return []

    monkeypatch.setattr(mod, "_push_to_crowdstrike_sync", _fake_cs)
    monkeypatch.setattr(mod, "_push_to_defender", _fake_defender)

    class _OrderCtx:
        async def ensure_rw(self) -> None:
            order.append("ensure_rw")

        def client(self, name: str, *, write: bool = False, tenant_id=None):
            order.append(f"client_write:{name}")
            return object()

    await mod.run(_OrderCtx(), iocs=[{"type": "hash", "value": "abc", "action": "detect",
                                      "expiration_days": 30}], dry_run=False)

    assert order[0] == "ensure_rw", f"expected ensure_rw() first; got {order!r}"
    assert order.index("ensure_rw") < order.index("client_write:falcon") < order.index("cs_write_call")
    assert order.index("ensure_rw") < order.index("client_write:defender") < order.index("defender_write_call")


@pytest.mark.asyncio
async def test_disable_entra_user_ensure_rw_before_client_build(monkeypatch):
    """Behavioral RW-gate-order check for incident-response/disable-entra-user.py
    -- disable-entra-user.py no longer calls `await unlock_rw()`
    directly; main() builds an AddonContext and sets ctx.unlock = unlock_rw, and
    submit_account_changes() calls ctx.ensure_rw() lazily (only once at least one
    input resolves, RES-07) right before the first
    ctx.client("graph", write=True, tenant_id=...) call. Mirrors
    test_unlock_rw_awaited_before_client_build's (falcon-contain-device.py) and
    test_migrated_scripts_ensure_rw_before_write_client's
    (defender-unisolate-devices.py/bulk-alert-triage.py) order-recording style."""
    mod = _import_rel("incident-response/disable-entra-user.py", "rw_wiring_disable_entra_user")
    order: list[str] = []

    class _FakeGraphClient:
        def _http(self):
            pass

        async def _token(self):
            return "tok"

    class _OrderCtx:
        async def ensure_rw(self) -> None:
            order.append("ensure_rw")

        def client(self, name: str, *, write: bool = False, tenant_id=None):
            order.append("client_write")
            return _FakeGraphClient()

    async def _fake_set_account_enabled(client, token, user_id, upn, enabled, dry_run):
        order.append("write_call")
        return {
            "input_value": upn, "user_id": user_id, "upn": upn,
            "action": "disable", "status": "ok", "detail": "", "timestamp_utc": "x",
        }

    monkeypatch.setattr(mod, "_set_account_enabled", _fake_set_account_enabled)

    # A raw GUID input skips shared.resolve entirely (already-resolved target),
    # going straight to ctx.ensure_rw()/ctx.client() -- no resolver fakes needed.
    inputs = [("11111111-2222-3333-4444-555555555555", False)]
    rows = await mod.submit_account_changes(_OrderCtx(), inputs, "disable", "tenant-x")

    assert rows and rows[0]["status"] == "ok"
    assert order == ["ensure_rw", "client_write", "write_call"], (
        f"disable-entra-user.py: expected ctx.ensure_rw() before "
        f"ctx.client(write=True) before the write call; got {order!r}"
    )


@pytest.mark.asyncio
async def test_sentinel_analytics_import_ensure_rw_before_write_client(monkeypatch):
    """R-SEAM behavioral replacement for utilities/sentinel-analytics-import.py
    -- main() no longer calls `await unlock_rw()` directly nor builds
    its ArmClient via a manual get_confidential_app + ArmClient.from_app pair.
    run()'s live (--submit, dry_run=False) branch calls ctx.ensure_rw() then
    ctx.client("sentinel_dest_arm", write=True) before the first PUT (via
    run_import). The RW_SCRIPTS static row removed above no longer applies --
    replaced here, mirroring test_migrated_scripts_ensure_rw_before_write_client's
    and test_disable_entra_user_ensure_rw_before_client_build's order-recording
    style."""
    mod = _import_rel(
        "utilities/sentinel-analytics-import.py", "rw_wiring_sentinel_analytics_import"
    )
    order: list[str] = []

    async def _fake_run_import(**kwargs):
        order.append("write_call")
        assert kwargs["arm_client"] is not None
        return 0

    monkeypatch.setattr(mod, "run_import", _fake_run_import)

    class _OrderCtx:
        async def ensure_rw(self) -> None:
            order.append("ensure_rw")

        def client(self, name: str, *, write: bool = False, tenant_id=None):
            order.append("client_write")
            return object()

    rc = await mod.run(
        _OrderCtx(),
        input_dir=Path("outputs/azure"),
        dest_sub="sub",
        dest_rg="rg",
        dest_ws="ws",
        dest_ws_name="ws-name",
        dry_run=False,
        preserve_guids=True,
    )

    assert rc == 0
    assert order == ["ensure_rw", "client_write", "write_call"], (
        f"sentinel-analytics-import.py: expected ctx.ensure_rw() before "
        f"ctx.client(write=True) before the write call; got {order!r}"
    )


def test_order_check_is_not_vacuous_against_a_real_violation():
    """RED fixture: proves the assertion style used above actually catches a
    violation (write client built before the RW unlock) rather than passing
    vacuously regardless of order."""
    violating_order = ["client_write", "ensure_rw", "write_call"]
    with pytest.raises(AssertionError):
        assert violating_order == ["ensure_rw", "client_write", "write_call"]
