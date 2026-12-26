"""SPN discovery core: attempt rules, permanent negatives (700016 / 700011), the transient rules,
the circuit breaker, and the locked, merging, fail-closed state file."""
from __future__ import annotations

import ast
import asyncio
import json
import logging
import os
import stat
import subprocess
import sys
import textwrap
import threading
from pathlib import Path

import pytest

from shared.platform import spn_discovery as sd

ROOT = Path(__file__).resolve().parent.parent
C1, C2 = "11111111-aaaa-4aaa-8aaa-000000000001", "11111111-aaaa-4aaa-8aaa-000000000002"
T1, T2, T3 = ("22222222-bbbb-4bbb-8bbb-000000000001", "22222222-bbbb-4bbb-8bbb-000000000002",
              "22222222-bbbb-4bbb-8bbb-000000000003")
CANARY = "canary-secret-value-not-real"
_REAL_STATE_PATH = sd.state_path          # captured before tests/conftest.py redirects it per test


@pytest.fixture(autouse=True)
def _fast_retries(monkeypatch):
    monkeypatch.setattr(sd, "_LOCK_POLL_S", 0.01)
    monkeypatch.setattr(sd, "_REPLACE_BACKOFF_S", 0.0)


class FakeEntra:
    """attempt(client, tenant) -> (issued, aadsts). Records every call; a table value may be an
    exception instance (raised) or a callable result."""

    def __init__(self, table=None, default=(True, None)):
        self.table, self.default, self.calls = table or {}, default, []

    async def __call__(self, client_id, tenant_id):
        self.calls.append((client_id, tenant_id))
        await asyncio.sleep(0)
        out = self.table.get((client_id, tenant_id), self.default)
        if isinstance(out, BaseException):
            raise out
        return out


def _now():
    return "2026-10-17T00:00:00+00:00"


async def _run(clients, tenants, fake, p, **kw):
    return await sd.discover(clients, tenants, fake, path=p, now=_now, **kw)


# ── every pair once ─────────────────────────────────────────────────

async def test_every_pair_attempted_exactly_once(tmp_path):
    fake = FakeEntra()
    res = await _run([C1, C2], [T1, T2, T3], fake, tmp_path / "m.json")
    assert sorted(fake.calls) == sorted((c, t) for c in (C1, C2) for t in (T1, T2, T3))
    assert all(o.state == "ok" for o in res.values()) and len(res) == 6


async def test_concurrent_discovery_attempts_each_pair_once(tmp_path):
    fake, p = FakeEntra(), tmp_path / "m.json"
    await asyncio.gather(_run([C1, C2], [T1, T2], fake, p), _run([C1, C2], [T1, T2], fake, p))
    assert sorted(fake.calls) == sorted((c, t) for c in (C1, C2) for t in (T1, T2))


async def test_one_tenant_and_n_tenants_build_a_per_spn_map(tmp_path):
    res = await _run([C1, C2], [T1], FakeEntra({(C2, T1): (False, 700016)}), tmp_path / "one.json")
    assert {k: v.state for k, v in res.items()} == {(C1, T1): "ok", (C2, T1): "absent"}
    table = {(C1, T2): (False, 700016), (C2, T1): (False, 700011), (C2, T3): (False, 7000215)}
    res = await _run([C1, C2], [T1, T2, T3], FakeEntra(table), tmp_path / "n.json")
    assert {k: v.state for k, v in res.items()} == {
        (C1, T1): "ok", (C1, T2): "absent", (C1, T3): "ok",
        (C2, T1): "absent", (C2, T2): "ok", (C2, T3): "error"}


@pytest.mark.parametrize("clients,tenants", [([], [T1]), ([C1], []), ([], [])])
async def test_empty_lists_make_no_attempts_and_no_file(tmp_path, clients, tenants):
    fake = FakeEntra()
    assert await _run(clients, tenants, fake, tmp_path / "m.json") == {}
    assert fake.calls == [] and not (tmp_path / "m.json").exists()


async def test_order_and_case_are_not_a_change(tmp_path):     # order and case
    p = tmp_path / "m.json"
    await _run([C1, C2], [T1, T2], FakeEntra(), p)
    fake = FakeEntra()
    await _run([C2.upper(), C1], [T2, T1.upper()], fake, p)
    assert fake.calls == []


# ── permanent negatives, 700016 and 700011 ───────────────────────────────

@pytest.mark.parametrize("code", [700016, 700011])
async def test_permanent_code_is_never_attempted_again_in_any_mode(tmp_path, code):
    p = tmp_path / "m.json"
    await _run([C1], [T1, T2], FakeEntra({(C1, T2): (False, code)}), p)
    assert sd.is_absent(C1, T2, path=p) is True
    for label, kw, reset in [("list changed", {}, False), ("new session", {}, True),
                             ("unlock", {"unlock": True}, True), ("unlock same session", {"unlock": True}, False),
                             ("discover cli", {"unlock": False}, True)]:
        if reset:
            sd.reset_session_state()
        fake = FakeEntra()
        res = await _run([C1], [T1, T2, T3], fake, p, **kw)
        assert (C1, T2) not in fake.calls, label
        assert res[(C1, T2)].state == "absent" and res[(C1, T2)].aadsts == code and not res[(C1, T2)].transient


async def test_a_negative_survives_removing_and_readding_the_tenant(tmp_path):
    p = tmp_path / "m.json"
    await _run([C1], [T1, T2], FakeEntra({(C1, T2): (False, 700016)}), p)
    await _run([C1], [T1], FakeEntra(), p)
    sd.reset_session_state()
    fake = FakeEntra()
    await _run([C1], [T1, T2], fake, p)
    assert fake.calls == [(C1, T1)]                     # T1 again (new session); T2 never


# ── transient vs non-transient ────────────────────────────────

@pytest.mark.parametrize("outcome", [sd.TransientAttempt(), (False, 90006), (False, 90033)])
async def test_transient_outcomes_are_flagged_and_never_permanent(tmp_path, outcome):
    p = tmp_path / "m.json"
    res = await _run([C1], [T1], FakeEntra({(C1, T1): outcome}), p)
    o = res[(C1, T1)]
    assert o.state == "error" and o.transient is True and not sd.is_permanent(o)
    assert sd.is_absent(C1, T1, path=p) is False
    assert sd.load_map(p).pairs[(C1, T1)].transient is True


@pytest.mark.parametrize("code", [7000215, 7000222, 500011, 53003, 90002, 50053, None])
async def test_non_transient_error_is_not_retried_on_unlock_but_on_the_next_session(tmp_path, code):
    p = tmp_path / "m.json"
    res = await _run([C1], [T1], FakeEntra({(C1, T1): (False, code)}), p)
    assert res[(C1, T1)].state == "error" and res[(C1, T1)].aadsts == code and res[(C1, T1)].transient is False
    fake = FakeEntra()
    await _run([C1], [T1], fake, p, unlock=True)         # same session: not retried
    assert fake.calls == []
    sd.reset_session_state()                              # next session start
    await _run([C1], [T1], fake, p)
    assert fake.calls == [(C1, T1)]


async def test_no_code_failure_is_a_non_transient_error_and_keeps_no_message(tmp_path):    # no message kept
    p = tmp_path / "m.json"
    table = {(C1, T1): RuntimeError(f"boom {CANARY}"), (C1, T2): (False, None)}
    res = await _run([C1], [T1, T2, T3], FakeEntra(table), p)
    for t in (T1, T2):
        assert res[(C1, t)].state == "error" and res[(C1, t)].aadsts is None and res[(C1, t)].transient is False
    assert res[(C1, T3)].state == "ok"                    # one failing pair never stops the run
    assert CANARY not in p.read_text(encoding="utf-8")
    fake = FakeEntra()
    await _run([C1], [T1, T2], fake, p, unlock=True)
    assert fake.calls == []


# ── transient pairs are retried once per unlock ─────────────────────────

async def test_transient_pair_is_attempted_exactly_once_per_unlock(tmp_path):
    p = tmp_path / "m.json"
    fake = FakeEntra({(C1, T1): sd.TransientAttempt()})
    await _run([C1], [T1, T2], fake, p, unlock=True)                  # unlock 1: both, first attempt
    assert sorted(fake.calls) == [(C1, T1), (C1, T2)]
    for _ in range(2):                                                # unlocks 2 and 3, back to back
        fake.calls.clear()
        await _run([C1], [T1, T2], fake, p, unlock=True)
        assert fake.calls == [(C1, T1)]
    fake.calls.clear()
    await _run([C1], [T1, T2], fake, p, unlock=False)                 # session-start mode: nothing due
    assert fake.calls == []


async def test_a_successful_retry_clears_the_transient_flag(tmp_path):
    p = tmp_path / "m.json"
    await _run([C1], [T1], FakeEntra({(C1, T1): sd.TransientAttempt()}), p, unlock=True)
    res = await _run([C1], [T1], FakeEntra(), p, unlock=True)
    assert res[(C1, T1)].state == "ok" and res[(C1, T1)].transient is False


# ── concurrency cap ─────────────────────────────────────────────────────

async def test_at_most_four_attempts_run_at_once(tmp_path):
    live = peak = 0

    async def slow(client_id, tenant_id):
        nonlocal live, peak
        live += 1
        peak = max(peak, live)
        await asyncio.sleep(0.01)
        live -= 1
        return True, None

    tenants = [f"22222222-bbbb-4bbb-8bbb-{i:012d}" for i in range(20)]
    res = await _run([C1, C2], tenants, slow, tmp_path / "m.json")
    assert len(res) == 40 and 1 < peak <= 4


# ── circuit breaker ───────────────────────────────────────────────

@pytest.mark.parametrize("trigger", [sd.TransientAttempt(throttled=True), (False, 50196)])
async def test_circuit_breaker_stops_the_run_and_records_the_rest_transient(tmp_path, trigger):
    p = tmp_path / "m.json"
    tenants = [f"22222222-bbbb-4bbb-8bbb-{i:012d}" for i in range(20)]
    fake = FakeEntra({(C1, t): trigger for t in tenants})
    notes: list = []
    res = await _run([C1], tenants, fake, p, notes=notes)
    assert 1 <= len(fake.calls) <= 4 and len(res) == 20
    assert all(o.state == "error" and o.transient and not sd.is_permanent(o) for o in res.values())
    assert any("circuit breaker" in n for n in notes)
    assert len([k for k, o in res.items() if o.checked_at == ""]) == 20 - len(fake.calls)
    # the placeholders are retried at the next unlock, and nothing is recorded permanent
    fake2 = FakeEntra()
    res2 = await _run([C1], tenants, fake2, p, unlock=True)
    assert len(fake2.calls) == 20 and all(o.state == "ok" for o in res2.values())


async def test_breaker_placeholder_never_overwrites_an_ok_or_an_absent_pair(tmp_path, monkeypatch):
    p = tmp_path / "m.json"
    await _run([C1], [T1, T2], FakeEntra({(C1, T2): (False, 700016)}), p)         # T1 ok, T2 absent
    sd.reset_session_state()
    tenants = [T1, T2, T3]
    # a throttled first attempt (T1 sorts first) stops the run: T3 never gets its attempt
    fake = FakeEntra({(C1, T1): sd.TransientAttempt(throttled=True)})
    monkeypatch.setattr(sd, "_CONCURRENCY", 1)
    await _run([C1], tenants, fake, p)
    stored = sd.load_map(p).pairs
    assert stored[(C1, T2)].state == "absent" and sd.is_permanent(stored[(C1, T2)])
    assert stored[(C1, T3)].checked_at == "" and stored[(C1, T3)].transient is True
    # a placeholder merged onto a stored ok pair leaves the ok pair alone
    marker = sd.PairOutcome(C1, T1, "error", None, "", True)
    sd.save_map(p, sd.DiscoveryMap((C1,), (T1,), {(C1, T1): marker}))
    sd.save_map(p, sd.DiscoveryMap((C1,), (T1,), {(C1, T1): sd.PairOutcome(C1, T1, "ok", None, "2026-10-17T00:00:01+00:00")}))
    sd.save_map(p, sd.DiscoveryMap((C1,), (T1,), {(C1, T1): marker}))
    assert sd.load_map(p).pairs[(C1, T1)].state == "ok"


# ── all-tenants hint changes no state ───────────────────────────────────

async def test_client_absent_from_every_tenant_is_recorded_permanent_with_one_hint(tmp_path):
    notes: list = []
    res = await _run([C1, C2], [T1, T2], FakeEntra({(C1, T1): (False, 700016), (C1, T2): (False, 700011)}),
                     tmp_path / "m.json", notes=notes)
    assert all(sd.is_permanent(res[(C1, t)]) for t in (T1, T2))
    assert res[(C2, T1)].state == "ok"
    assert [n for n in notes if "absent from all 2 tenants" in n] == [f"client {C1} absent from all 2 tenants: check its id"]
    # the same outcomes without the hint condition (one tenant) are recorded identically
    res1 = await _run([C1], [T1], FakeEntra({(C1, T1): (False, 700016)}), tmp_path / "one.json", notes=[])
    assert sd.is_permanent(res1[(C1, T1)])


async def test_notes_none_logs_one_info_line(tmp_path, caplog):
    with caplog.at_level(logging.INFO, logger="shared.platform.spn_discovery"):
        await _run([C1], [T1, T2], FakeEntra({(C1, T1): (False, 700016), (C1, T2): (False, 700016)}), tmp_path / "m.json")
    assert caplog.text.count("absent from all 2 tenants") == 1


# ── state file content, path, case ─────────────────────────────────────

async def test_state_file_holds_ids_and_codes_only(tmp_path):
    p = tmp_path / "m.json"
    await _run([C1, C2], [T1, T2], FakeEntra({(C1, T2): (False, 700016), (C2, T1): RuntimeError(CANARY)}), p)
    text = p.read_text(encoding="utf-8")
    data = json.loads(text)
    assert set(data) == {"version", "clients", "tenants", "pairs"}
    assert set(data["pairs"]) == {f"{c}|{t}" for c in (C1, C2) for t in (T1, T2)}
    assert all(set(row) == {"state", "aadsts", "transient", "checked_at"} for row in data["pairs"].values())
    assert CANARY not in text and "eyJ" not in text and "permanent" not in text
    if os.name == "posix":
        assert stat.S_IMODE(p.stat().st_mode) == 0o600


def test_state_path_is_per_user(monkeypatch, tmp_path):
    monkeypatch.setattr(sd, "state_path", _REAL_STATE_PATH)       # conftest redirects it for every test
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    assert sd.state_path() == tmp_path / ".secops-forge" / "spn-tenant-map.json"


@pytest.mark.parametrize("code", [700016, 700011])
async def test_is_absent_is_case_insensitive(tmp_path, code):
    p = tmp_path / "m.json"
    await _run([C1], [T1], FakeEntra({(C1, T1): (False, code)}), p)
    assert sd.is_absent(C1.upper(), T1, path=p) is True
    assert sd.is_absent(C2, T1, path=p) is False


# ── cross-process merge, atomic write ──────────────────────────────

def _pairs_for(prefix: str, n: int) -> dict:
    return {(f"{prefix}-client", f"tenant-{i:03d}"):
            sd.PairOutcome(f"{prefix}-client", f"tenant-{i:03d}", "absent", 700016, "2026-10-17T00:00:00+00:00")
            for i in range(n)}


def test_two_processes_writing_at_once_keep_every_permanent_entry(tmp_path):
    p = tmp_path / "m.json"
    code = textwrap.dedent("""
        import sys
        from pathlib import Path
        from shared.platform import spn_discovery as sd
        prefix, p = sys.argv[1], Path(sys.argv[2])
        for i in range(25):
            o = sd.PairOutcome(f"{prefix}-client", f"tenant-{i:03d}", "absent", 700016, "2026-10-17T00:00:00+00:00")
            assert sd.save_map(p, sd.DiscoveryMap((o.client_id,), (o.tenant_id,), {(o.client_id, o.tenant_id): o}))
    """)
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    procs = [subprocess.Popen([sys.executable, "-c", code, pre, str(p)], env=env, cwd=str(ROOT))
             for pre in ("aaa", "bbb")]
    assert [pr.wait(timeout=120) for pr in procs] == [0, 0]
    stored = sd.load_map(p).pairs
    assert len(stored) == 50 and all(sd.is_permanent(o) for o in stored.values())
    json.loads(p.read_text(encoding="utf-8"))               # not torn


async def test_init_is_idempotent_and_merges_instead_of_overwriting(tmp_path):
    p = tmp_path / "m.json"
    assert sd.save_map(p, sd.DiscoveryMap((C1,), (T1,), _pairs_for("x", 2)))
    assert sd.save_map(p, sd.DiscoveryMap((C2,), (T2,), _pairs_for("y", 2)))
    assert sd.save_map(p, sd.DiscoveryMap((C2,), (T2,), _pairs_for("y", 2)))
    m = sd.load_map(p)
    assert len(m.pairs) == 4 and m.clients == (C1, C2) and m.tenants == (T1, T2)


def test_a_kill_between_temp_write_and_rename_leaves_the_old_file_intact(tmp_path, monkeypatch):
    p = tmp_path / "m.json"
    sd.save_map(p, sd.DiscoveryMap((C1,), (T1,), _pairs_for("x", 1)))
    before = p.read_bytes()

    class Killed(BaseException):
        pass

    def die(src, dst):
        raise Killed()

    monkeypatch.setattr(sd, "_replace", die)
    with pytest.raises(Killed):
        sd.save_map(p, sd.DiscoveryMap((C2,), (T2,), _pairs_for("y", 3)))
    assert p.read_bytes() == before
    assert [f.name for f in tmp_path.iterdir() if f.name.endswith(".tmp")] == []


# ── corrupt, foreign-version and zero-byte files ────────────

def _good_text(extra_row: str = "") -> str:
    return json.dumps({"version": 1, "clients": [C1], "tenants": [T1, T2], "pairs": {
        f"{C1}|{T1}": {"state": "absent", "aadsts": 700016, "transient": False, "checked_at": "t"},
        f"{C1}|{T2}": {"state": "ok", "aadsts": None, "transient": False, "checked_at": "t"}}}, indent=1)


@pytest.mark.parametrize("make", [
    lambda: _good_text()[:-40],                                  # truncated mid-file, one absent row still parseable
    lambda: _good_text().replace('"version": 1', '"version": 99'),   # foreign version
])
def test_corrupt_or_foreign_file_is_quarantined_and_negatives_are_carried(tmp_path, caplog, make):
    p = tmp_path / "m.json"
    p.write_text(make(), encoding="utf-8")
    assert sd.is_absent(C1, T1, path=p) is True                 # readers see the salvaged negative at once
    with caplog.at_level(logging.INFO, logger="shared.platform.spn_discovery"):
        assert sd.save_map(p, sd.DiscoveryMap((C2,), (T3,), _pairs_for("z", 1)))
    bad = [f for f in tmp_path.iterdir() if ".bad." in f.name]
    assert len(bad) == 1 and bad[0].name.startswith("m.json.bad.")
    stored = sd.load_map(p).pairs
    assert sd.is_permanent(stored[(C1, T1)]) and len(stored) == 2
    assert caplog.text.count("copied to m.json.bad.") == 1 and "1 recorded absent pair(s) carried forward" in caplog.text


def test_zero_byte_file_is_logged_and_quarantined_not_ignored(tmp_path, caplog):
    p = tmp_path / "m.json"
    p.write_bytes(b"")
    with caplog.at_level(logging.INFO, logger="shared.platform.spn_discovery"):
        assert sd.save_map(p, sd.DiscoveryMap((C1,), (T1,), _pairs_for("z", 1)))
    assert [f.name for f in tmp_path.iterdir() if ".bad." in f.name] and "none recoverable" in caplog.text
    assert len(sd.load_map(p).pairs) == 1


async def test_discover_quarantines_a_corrupt_file_even_when_nothing_is_due(tmp_path):
    p = tmp_path / "m.json"
    await _run([C1], [T1], FakeEntra(), p)
    p.write_text("{not json", encoding="utf-8")
    await _run([C1], [T1], FakeEntra(), p)                       # attempted this session: nothing due
    assert [f.name for f in tmp_path.iterdir() if ".bad." in f.name] and sd.load_map(p).clients == (C1,)


# ── fail closed, overlay, Windows retry ───────────────────────────

def _lock_boom(monkeypatch):
    import contextlib

    @contextlib.contextmanager
    def boom(*a, **k):
        raise TimeoutError("held elsewhere")
        yield                                                    # pragma: no cover

    monkeypatch.setattr(sd, "_file_lock", boom)


async def test_lock_failure_skips_the_write_keeps_an_overlay_and_flushes_later(tmp_path, monkeypatch, caplog):
    p = tmp_path / "m.json"
    sd.save_map(p, sd.DiscoveryMap((C2,), (T2,), _pairs_for("keep", 1)))
    before = p.read_bytes()
    with monkeypatch.context() as mp:
        _lock_boom(mp)
        with caplog.at_level(logging.INFO, logger="shared.platform.spn_discovery"):
            res = await _run([C1], [T1], FakeEntra({(C1, T1): (False, 700016)}), p)
    assert p.read_bytes() == before                              # never written unlocked
    assert caplog.text.count("state file not written (TimeoutError)") == 1
    assert sd.is_permanent(res[(C1, T1)])
    assert sd.is_absent(C1, T1, path=p) is True                  # answered from the overlay
    fake = FakeEntra()
    await _run([C1], [T1], fake, p)                              # next run: flushes, no new sign-in
    assert fake.calls == [] and sd.is_permanent(sd.load_map(p).pairs[(C1, T1)]) and sd._OVERLAY.get(str(p)) is None


def test_replace_that_keeps_failing_skips_the_write_after_five_tries(tmp_path, monkeypatch, caplog):
    p = tmp_path / "m.json"
    sd.save_map(p, sd.DiscoveryMap((C1,), (T1,), _pairs_for("x", 1)))
    before, calls = p.read_bytes(), []

    def denied(src, dst):
        calls.append(1)
        raise PermissionError(13, "in use")

    monkeypatch.setattr(os, "replace", denied)
    with caplog.at_level(logging.INFO, logger="shared.platform.spn_discovery"):
        assert sd.save_map(p, sd.DiscoveryMap((C2,), (T2,), _pairs_for("y", 1))) is False
    monkeypatch.undo()
    assert len(calls) == 5 and p.read_bytes() == before
    assert caplog.text.count("state file not written (PermissionError)") == 1
    assert [f.name for f in tmp_path.iterdir() if f.name.endswith(".tmp")] == []


def test_replace_retries_a_transient_permission_error(tmp_path, monkeypatch):
    p = tmp_path / "m.json"
    real, state = os.replace, {"n": 0}

    def flaky(src, dst):
        state["n"] += 1
        if state["n"] < 3:
            raise PermissionError(13, "in use")
        return real(src, dst)

    monkeypatch.setattr(os, "replace", flaky)
    assert sd.save_map(p, sd.DiscoveryMap((C1,), (T1,), _pairs_for("x", 1))) is True
    assert state["n"] == 3


def test_unreadable_file_answers_from_the_last_good_copy(tmp_path, monkeypatch):
    p = tmp_path / "m.json"
    sd.save_map(p, sd.DiscoveryMap((C1,), (T1,), {(C1, T1): sd.PairOutcome(C1, T1, "absent", 700016, "t")}))
    assert sd.is_absent(C1, T1, path=p) is True                  # primes the last-good copy
    monkeypatch.setattr(Path, "read_text", lambda self, *a, **k: (_ for _ in ()).throw(PermissionError(13, "x")))
    assert sd.is_absent(C1, T1, path=p) is True                  # unreadable now: last copy
    assert sd.is_absent(C2, T2, path=p) is False                 # never seen: a sign-in may follow


# ── nothing deletes or downgrades a permanent negative ─────────────────

@pytest.mark.parametrize("mine", [
    sd.PairOutcome(C1, T1, "ok", None, "9999-01-01"), sd.PairOutcome(C1, T1, "error", 7000215, "9999-01-01"),
    sd.PairOutcome(C1, T1, "error", None, "", True), sd.PairOutcome(C1, T1, "error", 90006, "9999", True)])
def test_merge_never_downgrades_a_permanent_negative(mine):
    neg = sd.PairOutcome(C1, T1, "absent", 700011, "2026-01-01")
    assert sd._merge_outcome(neg, mine) is neg
    assert sd._merge_outcome(mine, neg) is neg


def test_no_code_path_removes_or_resets_the_state():
    src = (ROOT / "shared" / "platform" / "spn_discovery.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    names = {n.name.lower() for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    assert not [n for n in names if any(w in n for w in ("forget", "reset_map", "clear", "delete", "remove", "downgrade"))
                and n != "reset_session_state"]
    unlinks = [c for c in ast.walk(tree) if isinstance(c, ast.Call) and getattr(c.func, "attr", "") in ("unlink", "remove")]
    assert all(getattr(c.func.value, "id", "") == "os" and "tmp" in ast.unparse(c.args[0]) for c in unlinks)


# ── regression tests named for attack ids (A03-A06, A26, A27) ──

_GRID_TENANTS = [f"22222222-bbbb-4bbb-8bbb-{i:012d}" for i in range(4)]


def _undecodable_variants() -> dict:
    deep_row = ('{"version": 1, "pairs": {"' + f"{C1}|{T1}" + '": {"state": '
                + "[" * 200000 + "]" * 200000 + "}}").encode("utf-8")
    return {
        "invalid_utf8": bytes(range(128, 256)) * 4,                  # I-1: undecodable UTF-8
        "utf16_bom": _good_text().encode("utf-16"),                  # I-1: UTF-16 with BOM
        "deep_nesting": b"[" * 200000,                               # I-1: RecursionError in json
        "deep_row": deep_row,                                        # I-1: RecursionError in salvage
    }


@pytest.mark.parametrize("name", ["invalid_utf8", "utf16_bom", "deep_nesting", "deep_row"])
def test_attack_A03_undecodable_or_deep_state_file_never_raises(tmp_path, name):
    raw = _undecodable_variants()[name]
    for label in ("load_map", "is_absent", "discover", "save_map"):
        sd.reset_session_state()
        p = tmp_path / label / "m.json"
        p.parent.mkdir()
        p.write_bytes(raw)
        if label == "load_map":
            assert isinstance(sd.load_map(p), sd.DiscoveryMap)
        elif label == "is_absent":
            assert sd.is_absent(C1, T1, path=p) in (True, False)
        elif label == "discover":
            asyncio.run(_run([C1], [T1], FakeEntra(), p))
        else:
            assert sd.save_map(p, sd.DiscoveryMap((C2,), (T3,), {(C2, T3): sd.PairOutcome(C2, T3, "absent", 700016, _now())})) is True
            assert (C2, T3) in sd.load_map(p).pairs


def test_attack_A26_undecodable_file_repeated_calls_do_not_raise(tmp_path):
    p = tmp_path / "m.json"
    p.write_bytes(bytes(range(128, 256)) * 4)
    for _ in range(2):
        assert sd.is_absent(C1, T1, path=p) is False
        asyncio.run(_run([C1], [T1], FakeEntra(), p))
    assert sd.is_absent(C1, T1, path=p) is False


def test_attack_A05_failed_replace_after_corrupt_read_keeps_original_and_copy(tmp_path, monkeypatch):
    p = tmp_path / "m.json"
    p.write_text(_good_text()[:-40], encoding="utf-8")
    original = p.read_bytes()

    def denied(src, dst):
        raise PermissionError(13, "in use")

    monkeypatch.setattr(sd, "_replace", denied)
    assert sd.save_map(p, sd.DiscoveryMap((C2,), (T3,), {(C2, T3): sd.PairOutcome(C2, T3, "ok", None, _now())})) is False
    assert p.read_bytes() == original                              # the active file is still there
    copies = [f for f in tmp_path.iterdir() if ".bad." in f.name]
    assert len(copies) == 1 and copies[0].read_bytes() == original
    assert sd.is_absent(C1, T1, path=p) is True                    # the carried negative still protects the session


def test_attack_A04_unreadable_with_no_last_good_copy_attempts_nothing(tmp_path, monkeypatch, caplog):
    p = tmp_path / "m.json"
    assert sd.save_map(p, sd.DiscoveryMap((C1,), (T1,), {(C1, T1): sd.PairOutcome(C1, T1, "absent", 700016, _now())}))
    sd.reset_session_state()                                       # a new process: no last-good copy held

    def denied_read(self, *a, **k):
        raise PermissionError(13, "held by another process")

    monkeypatch.setattr(Path, "read_text", denied_read)
    fake = FakeEntra()
    with caplog.at_level(logging.INFO, logger="shared.platform.spn_discovery"):
        res = asyncio.run(_run([C1], [T1, T2], fake, p))
    assert fake.calls == [] and res == {}
    assert caplog.text.count("unreadable and no earlier copy") == 1
    assert sd.is_absent(C1, T1, path=p) is False                   # unchanged: unreadable with no copy answers False


def test_attack_A06_cancel_after_first_outcome_still_records_it(tmp_path):
    p = tmp_path / "m.json"

    async def attempt(c, t):
        if t == T2:
            await asyncio.sleep(2)
            return True, None
        return False, 700016

    async def scenario():
        task = asyncio.ensure_future(_run([C1], [T1, T2], attempt, p))
        await asyncio.sleep(0.3)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())
    assert sd.is_permanent(sd.load_map(p).pairs[(C1, T1)])
    assert sd.is_absent(C1, T1, path=p) is True


def test_attack_A27_two_loops_in_two_threads_never_double_attempt(tmp_path):
    iterations = 150
    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        for i in range(iterations):
            p = tmp_path / f"it{i}" / "m.json"
            calls: list = []

            async def attempt(c, t):
                calls.append((c, t))
                await asyncio.sleep(0)
                return True, None

            barrier = threading.Barrier(2)

            def worker():
                barrier.wait()
                asyncio.run(sd.discover([C1], _GRID_TENANTS, attempt, path=p, now=_now))

            threads = [threading.Thread(target=worker) for _ in range(2)]
            for th in threads:
                th.start()
            for th in threads:
                th.join()
            assert len(calls) == len(_GRID_TENANTS), f"iteration {i}: {len(calls)} attempts for {len(_GRID_TENANTS)} pairs"
    finally:
        sys.setswitchinterval(old)


# ── N01 (a code bug in the reader is not hidden) and the duplicate-copy skip ──


def test_attack_N01_reader_type_error_is_not_silent(tmp_path, monkeypatch):
    p = tmp_path / "m.json"
    p.write_text(_good_text(), encoding="utf-8")

    def buggy_reader(path):
        raise TypeError("code bug in the reader")

    monkeypatch.setattr(sd, "_read_store", buggy_reader)
    with pytest.raises(TypeError):                   # raised, not reported as an unreadable file
        sd.load_map(p)
    with pytest.raises(TypeError):
        sd.is_absent(C1, T1, path=p)


_BAD_DATA_SHAPES = [
    '{"version": 1, "clients": 5, "pairs": {}}',
    '{"version": 1, "clients": [1, 2], "pairs": {}}',
    '{"version": 1, "tenants": {}, "pairs": {"a|b": 5}}',
    '{"version": 1, "pairs": {"x|y": {"state": ["x"]}}}',
    '{"version": 1, "pairs": {"x|y|z": {"state": "absent", "aadsts": 700016}}}',
    '{"version": 1, "pairs": []}',
    "[1, 2]",
    '"text"',
    "null",
]


@pytest.mark.parametrize("text", _BAD_DATA_SHAPES)
def test_N01_guard_bad_data_shapes_still_never_raise(tmp_path, text):
    p = tmp_path / "m.json"
    p.write_text(text, encoding="utf-8")
    assert isinstance(sd.load_map(p), sd.DiscoveryMap)
    assert sd.is_absent(C1, T1, path=p) in (True, False)
    asyncio.run(_run([C1], [T1], FakeEntra(), p))


def test_quarantine_skips_a_duplicate_of_the_newest_copy_and_deletes_nothing(tmp_path):
    p = tmp_path / "m.json"
    x = _good_text()[:-40]
    y = _good_text()[:-60]

    def bad_copies():
        return sorted(f for f in tmp_path.iterdir() if ".bad." in f.name)

    p.write_text(x, encoding="utf-8")
    assert sd.save_map(p, sd.DiscoveryMap((C2,), (T3,), _pairs_for("z", 1)))
    assert len(bad_copies()) == 1
    p.write_text(x, encoding="utf-8")                # the same corrupt content again
    assert sd.save_map(p, sd.DiscoveryMap((C2,), (T3,), _pairs_for("z", 1)))
    assert len(bad_copies()) == 1                    # identical to the newest copy: no new copy written
    p.write_text(y, encoding="utf-8")                # different corrupt content
    assert sd.save_map(p, sd.DiscoveryMap((C2,), (T3,), _pairs_for("z", 1)))
    copies = bad_copies()
    assert len(copies) == 2                          # a changed file is kept as a new copy
    assert sorted(f.read_text(encoding="utf-8") for f in copies) == sorted([x, y])   # nothing was deleted


# ── R2-05 (unreadable newest copy), R2-07 (outer catch is OSError only), R2-06 (save_map) ──


def test_R2_05_unreadable_newest_copy_does_not_stop_the_save(tmp_path, monkeypatch):
    p = tmp_path / "m.json"
    x = _good_text()[:-40]
    p.write_text(x, encoding="utf-8")
    assert sd.save_map(p, sd.DiscoveryMap((C2,), (T3,), _pairs_for("z", 1)))
    assert len([f for f in tmp_path.iterdir() if ".bad." in f.name]) == 1
    p.write_text(x, encoding="utf-8")                # corrupt again, and the newest copy can no longer be read
    real_read_bytes = Path.read_bytes

    def denied_for_copies(self):
        if ".bad." in self.name:
            raise PermissionError(13, "held by another process")
        return real_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", denied_for_copies)
    assert sd.save_map(p, sd.DiscoveryMap((C2,), (T3,), _pairs_for("z", 1))) is True   # the save still succeeds
    assert len([f for f in tmp_path.iterdir() if ".bad." in f.name]) == 2             # a fresh copy was written
    assert ("z-client", "tenant-000") in sd.load_map(p).pairs                         # the new map was written


@pytest.mark.parametrize("exc", [ValueError("reader bug"), RecursionError("reader bug")])
def test_R2_07_reader_value_error_and_recursion_are_not_silent(tmp_path, monkeypatch, exc):
    p = tmp_path / "m.json"
    p.write_text(_good_text(), encoding="utf-8")

    def buggy_reader(path):
        raise exc

    monkeypatch.setattr(sd, "_read_store", buggy_reader)
    with pytest.raises(type(exc)):                   # propagates: a reader bug is not an unreadable file
        sd.load_map(p)


def test_R2_06_save_map_code_bug_raises_instead_of_a_logged_skip(tmp_path, monkeypatch):
    p = tmp_path / "m.json"

    def buggy_write(path, m):
        raise TypeError("code bug in the write path")

    monkeypatch.setattr(sd, "_write_locked", buggy_write)
    with pytest.raises(TypeError):
        sd.save_map(p, sd.DiscoveryMap((C1,), (T1,), _pairs_for("x", 1)))


def test_R2_06_write_failure_message_never_promises_the_next_run(tmp_path, monkeypatch, caplog):
    p = tmp_path / "m.json"

    def denied(src, dst):
        raise PermissionError(13, "in use")

    monkeypatch.setattr(sd, "_replace", denied)
    with caplog.at_level(logging.INFO, logger="shared.platform.spn_discovery"):
        assert sd.save_map(p, sd.DiscoveryMap((C1,), (T1,), _pairs_for("x", 1))) is False
    lines = [m for m in caplog.messages if "state file not written" in m]
    assert len(lines) == 1 and "PermissionError" in lines[0]
    assert "next run" not in lines[0] and "next successful save" in lines[0]


# ── N-1 (a write-path code bug keeps this call's permanent in process before it raises) ──


def test_N1_write_path_code_bug_raises_and_keeps_the_permanent_in_process(tmp_path, monkeypatch):
    p = tmp_path / "m.json"

    def buggy_write(path, m):
        raise TypeError("code bug in the write path")

    monkeypatch.setattr(sd, "_write_locked", buggy_write)
    with pytest.raises(TypeError):                   # still raised: a code bug is not hidden
        sd.save_map(p, sd.DiscoveryMap((C1,), (T1,), {(C1, T1): sd.PairOutcome(C1, T1, "absent", 700016, _now())}))
    assert sd.is_absent(C1, T1, path=p) is True      # but the permanent is held in the overlay first


# ── ENV-02 M-2: the AADSTS parse is ASCII-only and length-anchored (a spoofed Unicode digit never records 700016) ──


def test_M2_arabic_indic_digits_are_not_an_aadsts_code():
    assert sd.aadsts_from_text("AADSTS٧٠٠٠١٦") is None   # AADSTS٧٠٠٠١٦


def test_M2_unicode_digit_right_after_a_code_is_not_a_code():
    assert sd.aadsts_from_text("AADSTS700016٣") is None                             # AADSTS700016٣


def test_M2_eight_digit_run_is_not_a_code():
    assert sd.aadsts_from_text("AADSTS70001612") is None


def test_M2_plain_codes_still_parse():
    assert sd.aadsts_from_text("AADSTS700016") == 700016
    assert sd.aadsts_from_text("AADSTS50020: user does not exist") == 50020


# ── H2 (ENV-02 M-3): the automatic path validates tenant ids like the CLI does ──
_SKIP_LINE = ("SPN discovery skipped a tenant: value is not a tenant GUID or <name>.onmicrosoft.com. "
              "Fix: correct AZURE_TENANT_IDS in app-packager.env")


async def test_H2_automatic_discovery_skips_invalid_tenants_without_echo_or_persist(monkeypatch, caplog):
    seen = []

    class _App:
        def acquire_token_for_client(self, scopes):
            return {"access_token": "a.b.c"}

    def factory(tenant, cid, secret, cfg, **_kw):
        seen.append(tenant)
        return _App()

    monkeypatch.setattr("shared.auth.get_confidential_app_ephemeral", factory)
    monkeypatch.setattr("shared.config.load", lambda *a, **k: object())
    # "not a tenant" has spaces, which AZURE_TENANT_IDS splits on, so it enters as the single default-tenant value.
    env = {"AZURE_TENANT_IDS": f"{T1},x.onmicrosoft.com,https://evil/", "DEFENDER_TENANT_ID": "not a tenant",
           "DEFENDER_RO_CLIENT_ID": C1, "DEFENDER_RO_CLIENT_SECRET": CANARY}
    with caplog.at_level(logging.INFO):
        await sd.run_after_unlock("ro", env)
    assert sorted(seen) == sorted([T1, "x.onmicrosoft.com"])
    state = sd.state_path().read_text(encoding="utf-8")
    for bad in ("not a tenant", "evil", "https"):
        assert bad not in state and bad not in caplog.text.replace(_SKIP_LINE, "")
    skips = [r.getMessage() for r in caplog.records if "skipped a tenant" in r.getMessage()]
    assert skips == [_SKIP_LINE] * 2          # one line per invalid tenant, no value in it
