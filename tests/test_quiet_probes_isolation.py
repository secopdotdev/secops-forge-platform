"""Autouse isolation of the module-global quiet-probe state. Each test is self-contained (any order)."""
from __future__ import annotations

import asyncio

import pytest

from shared import probe_gate
from shared.log_ring import get_ring_handler

_KEY = "isolation:probe"
_ISSUE = "isolation-issue"


def _boom() -> None:
    raise RuntimeError("hook fault")


def test_a_dirty_state_is_cleaned_by_the_between_test_reset():
    """One self-contained test: dirty the gate, ring and hook list, run the reset the next test starts with."""
    from tests.conftest import reset_quiet_probes_state
    gate = probe_gate.GATE
    hook_ran: list = []

    def hook() -> None:
        hook_ran.append(1)

    async def ok():
        return 1

    async def bad():
        raise RuntimeError("x")

    async def go():
        await gate.call(_KEY, ok)
        try:
            await gate.call("isolation:bad", bad, issue=_ISSUE)
        except RuntimeError:
            pass

    asyncio.run(go())
    ring = get_ring_handler()
    ring._issues["dirty-ring-issue"] = [0.0, False]
    probe_gate.RESET_HOOKS.append(hook)
    try:
        assert gate.state(_KEY)["known"] is True
        assert _ISSUE in gate._failing
        reset_quiet_probes_state()
        assert gate.state(_KEY)["known"] is False
        assert gate.state("isolation:bad")["known"] is False
        assert gate._failing == {}
        assert ring._issues == {}
        assert hook_ran, "the registered reset hook did not run"
    finally:
        probe_gate.RESET_HOOKS.remove(hook)  # keep the shared list clean for later tests


def test_a_raising_hook_does_not_abort_the_others():
    from tests.conftest import reset_quiet_probes_state
    ran: list = []

    def later() -> None:
        ran.append(1)

    probe_gate.RESET_HOOKS.extend([_boom, later])
    try:
        with pytest.warns(UserWarning, match="hook fault"):
            reset_quiet_probes_state()     # the raising hook warns and the hook after it still runs
        assert ran, "a raising hook aborted the remaining hooks"
    finally:  # a failing assertion must not leave a raising hook registered for later tests
        for h in (_boom, later):
            if h in probe_gate.RESET_HOOKS:
                probe_gate.RESET_HOOKS.remove(h)


def test_fixture_is_autouse_and_registered_in_conftest(request):
    assert "_reset_quiet_probes_state" in request.fixturenames

