"""D-08 coverage restoration (PR #242 follow-up 3): hostname auto-pick resolver tests for
incident-response/falcon-rtr-run.py's --script-file path, deleted by main's FalconClient
migration and never restored. Ported from git show 09280bc0:tests/test_falcon_rtr_run.py
onto the current FalconClient-based script (the D-08 hostname-resolution functions
themselves were never touched by that migration -- they don't call FalconClient at all).
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, create_autospec

import pytest


def _import_module():
    script = (
        Path(__file__).resolve().parent.parent / "incident-response" / "falcon-rtr-run.py"
    )
    spec = importlib.util.spec_from_file_location("falcon_rtr_run_hostname_resolution", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_module()


def _fake_ident(mod, **kw):
    defaults = dict(platform="falcon", tenant_id="cid-1", tenant_name="Falcon", native_id="a" * 32)
    defaults.update(kw)
    return mod.ResolvedIdentity(**defaults)


def _capture_rows(mod, monkeypatch, tmp_path):
    captured: dict = {}
    monkeypatch.setattr(
        mod, "write_results_csv",
        lambda rows, stem: captured.update(rows=list(rows)) or (tmp_path / "x.csv"),
    )
    return captured


def _script_file_stage_argv(script_path, hostname="web-01"):
    return [
        "falcon-rtr-run.py", "--hostname", hostname, "--script-file", str(script_path), "--admin",
        # no --execute => STAGE dry-run
    ]


def _autospec_falcon(mod):
    """Create an autospec'd FalconClient instance for testing."""
    return create_autospec(mod.FalconClient, instance=True)


def _patch_submit_env(mod, monkeypatch):
    """Common SUBMIT-path env/secrets scaffolding."""
    monkeypatch.setenv("FALCON_RW_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RW_CLIENT_SECRET", "secret")
    monkeypatch.setenv("FALCON_CLOUD", "us-1")
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock())


# ---------------------------------------------------------------------------
# D-08: most-recent-wins resolver wrapper for the --script-file path only
# (_resolve_hostnames_for_script). Ambiguous match auto-picks max last_seen and
# discloses the pick in the STAGE dry-run RtrResultRow rows -- NOT SUBMIT-only,
# NOT a stdout-only disclosure. shared/resolve.py's require_unique + the
# --command path (_resolve_hostnames_via_shared) keep the loud refusal.
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_resolve_hostnames_for_script_auto_picks_max_last_seen_and_discloses(mod, monkeypatch):
    """Unit-level: given 2+ candidates with distinct last_seen, the max-last_seen candidate
    is picked and every candidate's confirm_line() appears in the disclosure row's detail."""
    a = _fake_ident(mod, tenant_name="Alpha", native_id="a" * 32, label="web-01",
                    last_seen="2026-07-01T00:00:00Z")
    b = _fake_ident(mod, tenant_name="Bravo", native_id="b" * 32, label="web-01",
                    last_seen="2026-07-10T00:00:00Z")   # most recent -- must be picked

    async def fake_resolve_device(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=[a, b], searched=["falcon/Alpha", "falcon/Bravo"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)
    monkeypatch.setattr(mod, "build_device_providers", lambda: [MagicMock(source_name="falcon/Alpha")])

    device_ids, rows = await mod._resolve_hostnames_for_script(["web-01"])
    assert device_ids == ["b" * 32]
    assert len(rows) == 1
    row = rows[0]
    assert row.device_id == "b" * 32
    assert "auto-selected" in row.detail.lower() or "auto selected" in row.detail.lower()
    assert a.confirm_line() in row.detail
    assert b.confirm_line() in row.detail


@pytest.mark.asyncio
async def test_resolve_hostnames_for_script_stage_visibility_survives_csv_only_output(mod, monkeypatch, tmp_path):
    """Security-critical: a --script-file STAGE run (no --execute) with an ambiguous hostname
    writes the disclosure into the dry-run RtrResultRow rows written for the preview -- NOT
    only stdout. A stdout-only assertion is explicitly insufficient per the plan."""
    a = _fake_ident(mod, tenant_name="Alpha", native_id="a" * 32, label="web-01",
                    last_seen="2026-07-01T00:00:00Z")
    b = _fake_ident(mod, tenant_name="Bravo", native_id="b" * 32, label="web-01",
                    last_seen="2026-07-10T00:00:00Z")

    async def fake_resolve_device(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=[a, b], searched=["falcon/Alpha", "falcon/Bravo"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)
    monkeypatch.setattr(mod, "build_device_providers", lambda: [MagicMock(source_name="falcon/Alpha")])
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock(side_effect=AssertionError("no RW unlock at STAGE")))

    captured = _capture_rows(mod, monkeypatch, tmp_path)
    script_path = tmp_path / "script.ps1"
    script_path.write_text("Write-Host 'hi'", encoding="utf-8")
    monkeypatch.setattr("sys.argv", _script_file_stage_argv(script_path))

    rc = await mod.main(None)
    assert rc == 0
    rows = captured["rows"]
    assert any(r.device_id == "b" * 32 for r in rows), "picked device_id must be in the written rows"
    disclosure_rows = [r for r in rows if r.device_id == "b" * 32]
    assert any(a.confirm_line() in r.detail or b.confirm_line() in r.detail for r in disclosure_rows)


@pytest.mark.asyncio
async def test_resolve_hostnames_for_script_none_safe_tiebreak_excludes_none_last_seen(mod, monkeypatch):
    """A mix of one None + one dated candidate picks the dated one."""
    a = _fake_ident(mod, tenant_name="Alpha", native_id="a" * 32, label="web-01", last_seen=None)
    b = _fake_ident(mod, tenant_name="Bravo", native_id="b" * 32, label="web-01",
                    last_seen="2026-07-10T00:00:00Z")

    async def fake_resolve_device(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=[a, b], searched=["falcon/Alpha", "falcon/Bravo"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)
    monkeypatch.setattr(mod, "build_device_providers", lambda: [MagicMock(source_name="falcon/Alpha")])

    device_ids, rows = await mod._resolve_hostnames_for_script(["web-01"])
    assert device_ids == ["b" * 32]


@pytest.mark.asyncio
async def test_resolve_hostnames_for_script_all_none_last_seen_refuses(mod, monkeypatch):
    """ALL candidates lacking last_seen -> refusal row, no arbitrary pick."""
    a = _fake_ident(mod, tenant_name="Alpha", native_id="a" * 32, label="web-01", last_seen=None)
    b = _fake_ident(mod, tenant_name="Bravo", native_id="b" * 32, label="web-01", last_seen=None)

    async def fake_resolve_device(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=[a, b], searched=["falcon/Alpha", "falcon/Bravo"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)
    monkeypatch.setattr(mod, "build_device_providers", lambda: [MagicMock(source_name="falcon/Alpha")])

    device_ids, rows = await mod._resolve_hostnames_for_script(["web-01"])
    assert device_ids == []
    assert len(rows) == 1
    assert rows[0].status == "error"
    assert "most-recent" in rows[0].detail.lower() or "most recent" in rows[0].detail.lower()


@pytest.mark.asyncio
async def test_resolve_hostnames_for_script_ro_absent_refuses_no_hang_no_submit_deferral(mod, monkeypatch, tmp_path):
    """When build_device_providers() yields no falcon provider (RO absent), a --script-file
    STAGE run emits a refusal row per hostname -- no exception propagates, no SUBMIT deferral."""
    monkeypatch.setattr(mod, "build_device_providers", lambda: [])   # no providers at all -> no falcon provider
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock(side_effect=AssertionError("no RW unlock at STAGE")))
    monkeypatch.setattr(mod, "resolve_device",
                        AsyncMock(side_effect=AssertionError("must not attempt a live resolve with no providers")))

    captured = _capture_rows(mod, monkeypatch, tmp_path)
    script_path = tmp_path / "script.ps1"
    script_path.write_text("Write-Host 'hi'", encoding="utf-8")
    monkeypatch.setattr("sys.argv", _script_file_stage_argv(script_path))

    rc = await mod.main(None)
    assert rc == 0   # STAGE always returns 0 -- the refusal is disclosed in the rows, not a crash
    rows = captured["rows"]
    assert any(r.status == "error" for r in rows)
    assert any("unlock RO" in r.detail or "--device-ids" in r.detail for r in rows)


@pytest.mark.asyncio
async def test_resolve_hostnames_for_script_stage_never_unlocks_rw(mod, monkeypatch, tmp_path):
    """RW boundary unmoved: a --script-file STAGE run performs NO unlock_rw call."""
    a = _fake_ident(mod, native_id="a" * 32, label="web-01", last_seen="2026-07-01T00:00:00Z")

    async def fake_resolve_device(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=[a], searched=["falcon/Alpha"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)
    monkeypatch.setattr(mod, "build_device_providers", lambda: [MagicMock(source_name="falcon/Alpha")])
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock())
    unlock_rw_spy = AsyncMock(side_effect=AssertionError("unlock_rw must not be called at STAGE"))
    monkeypatch.setattr(mod, "unlock_rw", unlock_rw_spy)
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "x.csv")
    script_path = tmp_path / "script.ps1"
    script_path.write_text("Write-Host 'hi'", encoding="utf-8")
    monkeypatch.setattr("sys.argv", _script_file_stage_argv(script_path))

    rc = await mod.main(None)
    assert rc == 0
    unlock_rw_spy.assert_not_called()


@pytest.mark.asyncio
async def test_resolve_hostnames_for_script_single_match_no_ambiguity(mod, monkeypatch):
    """The unambiguous case: exactly one match resolves cleanly to that native_id."""
    a = _fake_ident(mod, native_id="a" * 32, label="web-01", last_seen="2026-07-01T00:00:00Z")

    async def fake_resolve_device(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=[a], searched=["falcon/Alpha"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)
    monkeypatch.setattr(mod, "build_device_providers", lambda: [MagicMock(source_name="falcon/Alpha")])

    device_ids, rows = await mod._resolve_hostnames_for_script(["web-01"])
    assert device_ids == ["a" * 32]


@pytest.mark.asyncio
async def test_resolve_hostnames_for_script_zero_match_refuses(mod, monkeypatch):
    async def fake_resolve_device(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=[], searched=["falcon/Alpha"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)
    monkeypatch.setattr(mod, "build_device_providers", lambda: [MagicMock(source_name="falcon/Alpha")])

    device_ids, rows = await mod._resolve_hostnames_for_script(["web-01"])
    assert device_ids == []
    assert len(rows) == 1
    assert rows[0].status == "error"


@pytest.mark.asyncio
async def test_resolve_hostnames_for_script_errored_source_refuses(mod, monkeypatch):
    """An errored source (incomplete search) is a refusal, same principle require_unique
    enforces -- the D-08 deviation is scoped ONLY to the >1-match case."""
    async def fake_resolve_device(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=[], errored_sources=["falcon/Alpha"],
                                 searched=["falcon/Alpha"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)
    monkeypatch.setattr(mod, "build_device_providers", lambda: [MagicMock(source_name="falcon/Alpha")])

    device_ids, rows = await mod._resolve_hostnames_for_script(["web-01"])
    assert device_ids == []
    assert len(rows) == 1
    assert rows[0].status == "error"


@pytest.mark.asyncio
@pytest.mark.parametrize("n_matched", [1, 2])
async def test_resolve_hostnames_for_script_errored_source_with_matches_refuses(
    mod, monkeypatch, n_matched
):
    """Matches plus an errored source is an incomplete search: refuse, never pick/return a
    device found in only the sources that answered (kills the `if errored_sources` guard)."""
    idents = [
        _fake_ident(mod, tenant_name="Alpha", native_id="a" * 32, label="web-01"),
        _fake_ident(mod, tenant_name="Charlie", native_id="c" * 32, label="web-01"),
    ][:n_matched]

    async def fake_resolve_device(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=idents,
                                 errored_sources=["falcon/Bravo"],
                                 searched=["falcon/Alpha", "falcon/Bravo", "falcon/Charlie"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)
    monkeypatch.setattr(mod, "build_device_providers", lambda: [MagicMock(source_name="falcon/Alpha")])

    device_ids, rows = await mod._resolve_hostnames_for_script(["web-01"])
    assert device_ids == []
    assert len(rows) == 1
    assert rows[0].status == "error"
    assert "falcon/Bravo" in rows[0].detail


@pytest.mark.asyncio
async def test_resolve_hostnames_via_shared_still_refuses_on_ambiguity_regression(mod, monkeypatch):
    """Pins that shared/resolve.py's require_unique(destructive=True) is unchanged for the
    --command path's resolver -- a direct unit-level regression guard for
    _resolve_hostnames_via_shared."""
    a = _fake_ident(mod, tenant_name="Alpha", native_id="a" * 32, label="web-01")
    b = _fake_ident(mod, tenant_name="Bravo", native_id="b" * 32, label="web-01")

    async def fake_resolve_device(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=[a, b], searched=["falcon/Alpha", "falcon/Bravo"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)
    monkeypatch.setattr(mod, "build_device_providers", lambda: [])

    device_ids, rows = await mod._resolve_hostnames_via_shared(["web-01"])
    assert device_ids == []
    assert len(rows) == 1
    assert rows[0].status == "error"
    assert "refus" in rows[0].detail.lower()


# ---------------------------------------------------------------------------
# SUBMIT: --hostname path (RES-01/RES-07) — resolves via shared.resolve,
# refuses on ambiguity, runs on resolved native_id (not raw hostname)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_dry_run_hostname_path_does_not_call_build_rtr(mod, monkeypatch, tmp_path):
    """No write-scope Falcon credential is ever touched when --execute is absent.

    Uses the --hostname path because --device-ids already returns before the credential
    unlock block. RES-01/D1: STAGE (dry-run) must ALSO never unlock RW or call
    shared.resolve -- previously this path unlocked RW and ran a live Hosts lookup
    even under --dry-run.

    Seam rename (ONE FALCON PATH): _build_rtr is dead code and no
    longer exists -- the construction seam this now guards is ctx.ensure_rw()/
    unlock_rw(), the same assertion-raising spy already used below. If dry-run ever
    reached the SUBMIT block, ctx.ensure_rw() would call the patched unlock_rw and
    raise AssertionError long before ctx.client("falcon", write=True) is reached.
    """
    captured = _capture_rows(mod, monkeypatch, tmp_path)
    monkeypatch.setattr(mod, "ensure_secrets_loaded", AsyncMock(side_effect=AssertionError("no secrets load in dry-run")))
    monkeypatch.setattr(mod, "unlock_rw", AsyncMock(side_effect=AssertionError("no unlock in dry-run")))
    monkeypatch.setattr(mod, "resolve_device", AsyncMock(side_effect=AssertionError("no resolve in dry-run")))
    monkeypatch.setattr("sys.argv", [
        "falcon-rtr-run.py", "--hostname", "WIN-01", "--command", "ps",
        # no --execute => dry-run path
    ])

    rc = await mod.main(None)

    assert rc == 0
    assert [r.status for r in captured["rows"]] == ["dry-run"]


@pytest.mark.asyncio
async def test_submit_hostname_resolves_then_runs_on_resolved_native_id(mod, monkeypatch, tmp_path):
    """On SUBMIT with --hostname, resolve the hostname to native_id and run on that,
    not the raw hostname."""
    _patch_submit_env(mod, monkeypatch)
    captured = _capture_rows(mod, monkeypatch, tmp_path)

    ident = _fake_ident(mod, native_id="d" * 32, label="WIN-01")

    async def fake_resolve_device(identifier, *, providers):
        assert identifier == "WIN-01"
        return mod.ResolveResult(identifier=identifier, matched=[ident], searched=["falcon/Falcon"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)
    monkeypatch.setattr(mod, "build_device_providers", lambda: [])

    # Mock FalconClient and batch read to verify the resolved native_id is used.
    # Seam rename (ONE FALCON PATH): main() no longer calls
    # FalconClient.create() directly -- ctx.client("falcon", write=True) resolves
    # through AddonContext._build_write, which calls FalconClient.from_credentials
    # for the "falcon" platform kind. Patching from_credentials on the class (the
    # same object ctx.client's registry lookup resolves to) redirects construction.
    falcon = _autospec_falcon(mod)
    monkeypatch.setattr(mod.FalconClient, "from_credentials", lambda **kw: falcon)

    run_batch_calls: list = []

    async def _spy_run_batch_read(falcon, device_ids, commands, queue_offline, poll_timeout, **kwargs):
        run_batch_calls.append((device_ids, commands))
        return [
            mod.RtrResultRow.ok(device_id="d" * 32, command="ps", session_id="b1", complete=True),
        ]

    monkeypatch.setattr(mod, "_run_batch_read", _spy_run_batch_read)
    monkeypatch.setattr("sys.argv", [
        "falcon-rtr-run.py", "--hostname", "WIN-01", "--command", "ps", "--execute", "--yes",
    ])

    rc = await mod.main(None)

    assert rc == 0
    assert len(run_batch_calls) == 1
    # The critical assertion: the resolved native_id, not the raw hostname
    assert run_batch_calls[0][0] == ["d" * 32], f"Expected resolved native_id but got {run_batch_calls[0][0]}"


@pytest.mark.asyncio
async def test_submit_ambiguous_hostname_aborts_no_rtr_command(mod, monkeypatch, tmp_path):
    """On SUBMIT with ambiguous --hostname, refuse to build/run without destructive command.

    Drives the real SUBMIT --hostname call path end-to-end: main() -> the unstubbed
    _resolve_hostnames_via_shared() -> require_unique(destructive=True). Only the
    FalconClient (the write-scope RTR client) and execute_rtr (the RTR command/session
    boundary) are stubbed via create_autospec/AsyncMock -- the resolver under test is
    never stubbed, or an ambiguity regression there would go undetected.

    (The prior version of this test asserted only rc==1 and that `_build_rtr` was
    never called -- but `_build_rtr` is dead code never invoked by main() on this
    call path, so that assertion always trivially passed. Against a mutant that drops
    require_unique's ambiguity refusal, device_ids became non-empty and rc==1 was
    STILL produced, coincidentally, by a live RTR call against fake credentials
    failing on its own. The test passed on both correct and broken code.)
    """
    _patch_submit_env(mod, monkeypatch)
    monkeypatch.setattr(mod, "build_device_providers", lambda: [])

    a = _fake_ident(mod, tenant_name="Alpha", native_id="a" * 32, label="web-01")
    b = _fake_ident(mod, tenant_name="Bravo", native_id="b" * 32, label="web-01")

    async def fake_resolve_device(identifier, *, providers):
        return mod.ResolveResult(identifier=identifier, matched=[a, b], searched=["falcon/Alpha", "falcon/Bravo"])

    monkeypatch.setattr(mod, "resolve_device", fake_resolve_device)

    # No Falcon client construction stub needed (R-14 seam rename, ONE FALCON PATH):
    # an ambiguous hostname leaves device_ids empty, so main() returns at the
    # "if not device_ids" refusal gate strictly BEFORE ctx.client("falcon",
    # write=True) is ever reached -- never the resolver under test -- so a real
    # ambiguity regression is observable via execute_rtr_spy, not accidentally
    # masked (or accidentally satisfied) by a live network call's own outcome.
    execute_rtr_spy = AsyncMock(side_effect=AssertionError(
        "must not execute any RTR command on an ambiguous hostname match"
    ))
    monkeypatch.setattr(mod, "execute_rtr", execute_rtr_spy)

    captured = _capture_rows(mod, monkeypatch, tmp_path)
    monkeypatch.setattr("sys.argv", [
        "falcon-rtr-run.py", "--hostname", "web-01", "--command", "ps", "--execute", "--yes",
    ])

    rc = await mod.main(None)

    assert rc == 1
    execute_rtr_spy.assert_not_called()
    rows = captured["rows"]
    picked_ids = {a.native_id, b.native_id}
    assert not any(r.device_id in picked_ids for r in rows), \
        "no candidate native_id may be picked/reported on an ambiguous match"
