"""The REAL autouse fixtures (`_reset_quiet_probes_state`, `_restore_global_state` in tests/conftest.py) run between tests.

The reset functions are proven directly elsewhere; this proves the FIXTURE BODIES call them. An inner pytest session
(a subprocess: it cannot disturb this process) imports only those two fixtures through its own conftest, runs a test that
dirties every guarded piece of state, and checks the state (a) right after the fixtures' own teardown, recorded by a hook,
and (b) at the start of the next inner test. Deleting the reset calls from a fixture, or turning its body into a bare
``yield``, makes the inner session fail and with it the test below. Needs no test order in THIS session.
"""
from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

INNER_CONFTEST = '''
import pytest
from tests.conftest import _reset_quiet_probes_state, _restore_global_state  # noqa: F401 - the real fixtures (autouse)

DIRTY_AFTER_TEARDOWN = {}


def dirty_report():
    """Names of every guarded piece of state that is not clean."""
    import sys
    from shared import probe_gate, token_claims
    from shared.log_ring import get_ring_handler
    dirty = []
    if probe_gate.GATE.state("inner:ok")["known"] or probe_gate.GATE._failing:
        dirty.append("gate")
    if get_ring_handler()._issues:
        dirty.append("ring")
    import shared.auth as auth
    if auth._FORGE_USER is not None or auth._APP_NAMES:
        dirty.append("forge user / app names")
    import api.pim as pim
    if pim._APP_MEMO:
        dirty.append("pim app memo")
    import api.secrets as sec
    if (sec._unlocked_at, sec._ro_unlocked_at, sec._rw_locked_until, sec._ro_locked_until) != (None,) * 4:
        dirty.append("secrets unlock / lock deadlines")
    if (sec._rw_fail_count, sec._ro_fail_count) != (0, 0):
        dirty.append("secrets throttle counters")
    if sec._SPN_TASKS:
        dirty.append("SPN tasks")
    from api import tools
    if (tools._LAST_HEALTH_CHECK, tools._USER_AT, tools._RUN_TASK) != (None, None, None) or tools._AUTO_TASKS:
        dirty.append("api.tools health state")
    if tools._AUTO_RUN_FIRED_RO or tools._AUTO_RUN_FIRED_RW:
        dirty.append("api.tools one-shot flags")
    if pim._ELIGIBLE_CACHE or pim._AUTH_LAST or pim._ACTIVATE_JOBS or pim._REFRESH_IN_PROGRESS:
        dirty.append("api.pim caches")
    if token_claims.snapshot() or token_claims.snapshot_by_flow():
        dirty.append("token_claims")
    import conftest as me
    if not me.LATER_HOOK_RAN:
        dirty.append("later hook (after a raising one) never ran")
    return dirty


LATER_HOOK_RAN = []


@pytest.hookimpl(wrapper=True)
def pytest_runtest_teardown(item, nextitem):
    result = yield                      # every fixture of the item has been torn down here
    if item.name == "test_1_dirties_everything":
        DIRTY_AFTER_TEARDOWN["report"] = dirty_report()
    return result
'''

INNER_TESTS = '''
import asyncio
import time

import conftest as c


def _raising_hook():
    raise RuntimeError("hook fault")


def _later_hook():
    c.LATER_HOOK_RAN.append(1)


def test_1_dirties_everything():
    from shared import probe_gate, token_claims
    from shared.log_ring import get_ring_handler
    import shared.auth as auth
    import api.pim as pim
    import api.secrets as sec
    from shared import mail_delegated
    import logging

    async def ok():
        return 1

    async def bad():
        raise RuntimeError("x")

    async def go():
        await probe_gate.GATE.call("inner:ok", ok)
        try:
            await probe_gate.GATE.call("inner:bad", bad, issue="inner-issue")
        except RuntimeError:
            pass

    asyncio.run(go())
    ring = get_ring_handler()
    logging.getLogger().addHandler(ring)
    try:
        mail_delegated.report_mail_signin_expired("x")          # the mail issue, raised on the global ring
    finally:
        logging.getLogger().removeHandler(ring)
    probe_gate.RESET_HOOKS.extend([_raising_hook, _later_hook])
    auth.record_forge_user("leak@example.test")
    auth.record_app_name("1a2b3c4d-0000-0000-0000-000000000000", "Leaky App")
    pim._APP_MEMO["k"] = "v"
    now = time.monotonic()
    sec._unlocked_at, sec._ro_unlocked_at = now, now
    sec._rw_fail_count, sec._ro_fail_count = 7, 8
    sec._rw_locked_until, sec._ro_locked_until = now + 99, now + 98
    sec._SPN_TASKS.add("leaked-task")
    from api import tools
    tools._LAST_HEALTH_CHECK, tools._USER_AT, tools._AUTO_RUN_FIRED_RO = {"stale": 1}, "t0", True
    pim._ELIGIBLE_CACHE["k"] = (None, [], None, None, [])
    pim._AUTH_LAST["k"] = True
    token_claims._OBSERVED[("aud", "client", "tenant")] = frozenset({"Mail.Send"})
    token_claims._BY_FLOW[("aud", "client", "tenant")] = {"app": frozenset({"Mail.Send"})}
    assert len(c.dirty_report()) >= 9, c.dirty_report()          # it really is dirty now


def test_2_state_is_clean_right_after_the_fixtures_teardown_and_at_the_next_setup():
    assert c.DIRTY_AFTER_TEARDOWN["report"] == [], f"left dirty after the fixtures' teardown: {c.DIRTY_AFTER_TEARDOWN['report']}"
    assert c.dirty_report() == [], f"dirty at the start of the next test: {c.dirty_report()}"
'''


def test_the_real_autouse_fixtures_clean_the_state_between_two_tests(tmp_path: Path):
    (tmp_path / "conftest.py").write_text(textwrap.dedent(INNER_CONFTEST), encoding="utf-8")
    (tmp_path / "test_inner.py").write_text(textwrap.dedent(INNER_TESTS), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTEST_", "SHUF_"))}
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT), env.get("PYTHONPATH", "")]).rstrip(os.pathsep)
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-o", "addopts=",
                        "--rootdir", str(tmp_path), "--color=no", "-W", "ignore", str(tmp_path)],
                       cwd=tmp_path, env=env, capture_output=True, text=True, timeout=180)
    tail = "\n".join((r.stdout + r.stderr).splitlines()[-25:])
    assert r.returncode == 0 and "2 passed" in r.stdout, (
        f"the autouse fixtures did not clean the state between two inner tests (rc={r.returncode}). "
        f"Fix: make _reset_quiet_probes_state and _restore_global_state call their reset in setup and teardown.\n{tail}")
