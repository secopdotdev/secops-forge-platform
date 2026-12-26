"""Tests for shared.addons.cli.execute — the CLI shim every reshaped script calls.

Covers OutputSpec, ExitMap and execute.
asyncio_mode = auto (pytest.ini): plain ``async def`` tests.
"""
from __future__ import annotations

import importlib.util
import inspect
import json
import logging
from pathlib import Path

import pandas as pd
import pytest
from pydantic import BaseModel

import shared.addons.cli as climod
from shared.addons.cli import ExitMap, OutputSpec, execute
from shared.addons.context import AddonContext
from shared.config import AppConfig
from shared.errors import MissingCredentialsError
from shared.io import write_results_csv
from shared.platform import registry
from shared.progress import report

ROOT = Path(__file__).resolve().parent.parent
T = "00000000-0000-0000-0000-000000000001"


# --- helpers -----------------------------------------------------------------

async def _noop_run(ctx, **kw):
    return []


@pytest.fixture
def spy(monkeypatch):
    """Record the kwargs of every AddonContext.from_env call (and what it was passed
    as cfg), then delegate to the real classmethod."""
    calls: list[dict] = []
    real = AddonContext.from_env

    async def _from_env(cfg, **kw):
        calls.append({"cfg": cfg, **kw})
        return await real(cfg, **kw)

    monkeypatch.setattr(AddonContext, "from_env", _from_env)
    return calls


@pytest.fixture
def closed(monkeypatch):
    """Count AddonContext.aclose awaits."""
    n = {"count": 0}
    real = AddonContext.aclose

    async def _aclose(self):
        n["count"] += 1
        await real(self)

    monkeypatch.setattr(AddonContext, "aclose", _aclose)
    return n


@pytest.fixture
def loader(monkeypatch):
    """Patch the shim's secrets loader and config loader; record the order."""
    order: list[str] = []
    cfg = AppConfig()

    async def _ensure():
        order.append("ensure_secrets_loaded")

    def _load():
        order.append("load_config")
        return cfg

    monkeypatch.setattr(climod, "ensure_secrets_loaded", _ensure)
    monkeypatch.setattr(climod, "load_config", _load)
    return {"order": order, "cfg": cfg}


# --- step 1: cfg / secrets ----------------------------------------------------

async def test_cfg_none_env_none_loads_secrets_then_config(loader, spy):
    rc = await execute(_noop_run, tier="ro", params={}, platforms=())
    assert rc == 0
    assert loader["order"] == ["ensure_secrets_loaded", "load_config"]
    assert spy[0]["cfg"] is loader["cfg"]


async def test_cfg_none_env_empty_loads_config_only(loader, spy):
    rc = await execute(_noop_run, tier="ro", params={}, platforms=(), env={})
    assert rc == 0
    assert loader["order"] == ["load_config"]
    assert spy[0]["cfg"] is loader["cfg"]


async def test_given_cfg_never_loads_secrets_or_config(loader, spy):
    cfg = AppConfig()
    await execute(_noop_run, tier="ro", params={}, platforms=(), cfg=cfg)  # env=None
    await execute(_noop_run, tier="ro", params={}, platforms=(), cfg=cfg, env={})
    assert loader["order"] == []
    assert spy[0]["cfg"] is cfg and spy[1]["cfg"] is cfg


# --- step 3: platforms / from_env forwarding ----------------------------------

async def test_platforms_is_a_required_keyword():
    param = inspect.signature(execute).parameters["platforms"]
    assert param.kind is inspect.Parameter.KEYWORD_ONLY
    assert param.default is inspect.Parameter.empty
    with pytest.raises(TypeError):
        await execute(_noop_run, tier="ro", params={}, cfg=AppConfig(), env={})  # type: ignore[call-arg]


async def test_platforms_forwarded_to_from_env(spy):
    await execute(_noop_run, tier="ro", params={}, platforms=("graph", "defender"),
                  cfg=AppConfig(), env={})
    assert list(spy[0]["platforms"]) == ["graph", "defender"]


async def test_tier_env_and_cfg_forwarded_to_from_env(spy):
    cfg = AppConfig()
    env = {"X": "1"}
    await execute(_noop_run, tier="rw", params={}, platforms=(), cfg=cfg, env=env)
    assert spy[0]["tier"] == "rw"
    assert spy[0]["env"] is env
    assert spy[0]["cfg"] is cfg


async def test_params_are_passed_as_keywords_to_run():
    seen = {}

    async def run(ctx, **kw):
        seen["ctx"] = ctx
        seen["kw"] = kw
        return []

    await execute(run, tier="ro", params={"a": 1, "b": "x"}, platforms=(), cfg=AppConfig(), env={})
    assert seen["kw"] == {"a": 1, "b": "x"}
    assert isinstance(seen["ctx"], AddonContext)


async def test_empty_platforms_builds_no_prebuilt_but_on_demand_write_clients_work(
    spy, monkeypatch
):
    import shared.addons.context as ctxmod

    built = []
    monkeypatch.setattr(
        ctxmod, "get_confidential_app",
        lambda tenant, cid, secret, cfg: built.append(cid) or {"app": cid},
    )
    env = {
        "AZURE_TENANT_ID": T, "DEFENDER_TENANT_ID": T,
        "MAIL_CLIENT_ID": "mail-id", "MAIL_CLIENT_SECRET": "mail-secret",
        "DEFENDER_RW_CLIENT_ID": "rw-id", "DEFENDER_RW_CLIENT_SECRET": "rw-secret",
        "DEFENDER_RO_CLIENT_ID": "ro-id", "DEFENDER_RO_CLIENT_SECRET": "ro-secret",
    }
    got = {}

    async def run(ctx, **kw):
        got["graph"], got["defender"] = ctx.graph, ctx.defender
        got["missing"] = dict(ctx.missing)
        got["mail"] = ctx.client("mail", write=True)
        got["rw_defender"] = ctx.client("defender", write=True)
        return []

    rc = await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env=env)
    assert rc == 0
    assert spy[0]["platforms"] is not None and list(spy[0]["platforms"]) == []
    assert got["graph"] is None and got["defender"] is None  # nothing prebuilt
    assert got["missing"] == {}  # and nothing resolved (no missing entries)
    assert got["mail"] is not None and got["rw_defender"] is not None
    assert built == ["mail-id", "rw-id"]  # only the two on-demand write apps


# --- step 2/3: unlock ---------------------------------------------------------

async def test_unlock_at_start_runs_before_context_is_built(monkeypatch):
    order: list[str] = []
    real = AddonContext.from_env

    async def _from_env(cfg, **kw):
        order.append("from_env")
        return await real(cfg, **kw)

    async def unlock():
        order.append("unlock")

    monkeypatch.setattr(AddonContext, "from_env", _from_env)
    # env=None: build from os.environ; platforms=() so no credential is read
    await execute(_noop_run, tier="rw", params={}, platforms=(), cfg=AppConfig(), unlock=unlock)
    assert order == ["unlock", "from_env"]


async def test_unlock_at_start_also_runs_for_auto_rw():
    calls = []

    async def unlock():
        calls.append(1)

    await execute(_noop_run, tier="auto_rw", params={}, platforms=(), cfg=AppConfig(), unlock=unlock)
    assert calls == [1]


async def test_unlock_at_start_skipped_for_ro_tier():
    calls = []

    async def unlock():
        calls.append(1)

    await execute(_noop_run, tier="ro", params={}, platforms=(), cfg=AppConfig(), unlock=unlock)
    assert calls == []


async def test_unlock_never_runs_with_explicit_env():
    calls = []

    async def unlock():
        calls.append(1)

    await execute(_noop_run, tier="rw", params={}, platforms=(), cfg=AppConfig(), env={}, unlock=unlock)
    await execute(_noop_run, tier="rw", params={}, platforms=(), cfg=AppConfig(), env={},
                  unlock=unlock, unlock_at="lazy")
    assert calls == []


async def test_unlock_at_start_leaves_ctx_unlock_unset():
    seen = {}

    async def run(ctx, **kw):
        seen["unlock"] = ctx.unlock
        seen["tier"] = ctx.tier
        return []

    async def unlock():
        return None

    await execute(run, tier="rw", params={}, platforms=(), cfg=AppConfig(), unlock=unlock)
    assert seen == {"unlock": None, "tier": "rw"}


async def test_unlock_lazy_builds_ro_context_then_sets_tier_and_unlock(spy):
    seen = {}
    calls = []

    async def unlock():
        calls.append(1)

    async def run(ctx, **kw):
        seen["tier"], seen["unlock"] = ctx.tier, ctx.unlock
        return []

    await execute(run, tier="rw", params={}, platforms=(), cfg=AppConfig(),
                  env={}, unlock=unlock, unlock_at="lazy")
    assert spy[0]["tier"] == "ro"
    assert seen["tier"] == "rw"
    assert seen["unlock"] is unlock
    assert calls == []  # nothing unlocked until run asks


async def test_unlock_lazy_logs_no_fallback_warning_but_start_does(caplog, monkeypatch):
    import shared.addons.context as ctxmod

    monkeypatch.setattr(ctxmod, "get_confidential_app", lambda tenant, cid, secret, cfg: {"app": cid})
    env = {
        "DEFENDER_TENANT_ID": T,
        "DEFENDER_RO_CLIENT_ID": "ro-id", "DEFENDER_RO_CLIENT_SECRET": "ro-secret",
    }

    async def unlock():
        return None

    with caplog.at_level(logging.WARNING, logger=ctxmod.LOG.name):
        await execute(_noop_run, tier="rw", params={}, platforms=("defender",),
                      cfg=AppConfig(), env=env, unlock=unlock, unlock_at="lazy")
    assert [r for r in caplog.records if "falling back" in r.getMessage()] == []

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger=ctxmod.LOG.name):
        await execute(_noop_run, tier="rw", params={}, platforms=("defender",),
                      cfg=AppConfig(), env=env, unlock=None, unlock_at="start")
    # the contrast: the same environment at tier rw WITHOUT lazy does warn
    assert [r for r in caplog.records if "falling back" in r.getMessage()]


async def test_unlock_lazy_does_not_unlock_at_start_even_with_live_env():
    calls = []

    async def unlock():
        calls.append(1)

    # env=None (live os.environ), tier rw: "start" would unlock here, "lazy" must not
    await execute(_noop_run, tier="rw", params={}, platforms=(), cfg=AppConfig(),
                  unlock=unlock, unlock_at="lazy")
    assert calls == []


async def test_no_unlock_coroutine_is_fine_at_a_write_tier_with_live_env():
    rc = await execute(_noop_run, tier="rw", params={}, platforms=(), cfg=AppConfig(), unlock=None)
    assert rc == 0


async def test_unlock_lazy_ensure_rw_triggers_unlock_exactly_once():
    calls = []

    async def unlock():
        calls.append(1)

    async def run(ctx, **kw):
        await ctx.ensure_rw()
        await ctx.ensure_rw()
        return []

    await execute(run, tier="rw", params={}, platforms=(), cfg=AppConfig(),
                  env={}, unlock=unlock, unlock_at="lazy")
    assert calls == [1]


# --- step 4: progress ---------------------------------------------------------

async def test_ctx_progress_is_shared_progress_report():
    seen = {}

    async def run(ctx, **kw):
        seen["progress"] = ctx.progress
        return []

    await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={})
    assert seen["progress"] is report


async def test_ctx_progress_prints_the_flushed_json_line(capsys):
    async def run(ctx, **kw):
        ctx.progress("t:1", "ok", "d", hostname="h")
        return []

    await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={})
    out = capsys.readouterr().out
    assert out == json.dumps({"target_id": "t:1", "status": "ok", "detail": "d", "hostname": "h"}) + "\n"


async def test_ctx_progress_matches_close_incidents_emit_progress(capsys):
    path = ROOT / "incident-response" / "close-incidents.py"
    spec = importlib.util.spec_from_file_location("close_incidents_for_shim_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod._emit_progress("t:1", "ok", "d")
    legacy = capsys.readouterr().out

    async def run(ctx, **kw):
        ctx.progress("t:1", "ok", "d")
        return []

    await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={})
    assert capsys.readouterr().out == legacy != ""


# --- step 5: close + missing credentials --------------------------------------

async def test_aclose_awaited_on_success(closed):
    await execute(_noop_run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={})
    assert closed["count"] == 1


async def test_aclose_awaited_on_exception(closed):
    async def run(ctx, **kw):
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={})
    assert closed["count"] == 1


async def test_aclose_awaited_when_missing_credentials(closed):
    async def run(ctx, **kw):
        raise MissingCredentialsError("nope")

    rc = await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                       exit_map=ExitMap(missing_creds=3))
    assert rc == 3
    assert closed["count"] == 1


async def test_missing_creds_none_replays_resolve_client_systemexit(monkeypatch):
    calls = []

    def fake_resolve_client(spec, **kw):
        calls.append((spec, kw))
        raise SystemExit("replayed")

    monkeypatch.setattr(climod, "resolve_client", fake_resolve_client)
    cfg = AppConfig()

    async def run(ctx, **kw):
        raise MissingCredentialsError("graph missing", platform="graph")

    with pytest.raises(SystemExit) as ei:
        await execute(run, tier="ro", params={}, platforms=(), cfg=cfg, env={})
    assert ei.value.code == "replayed"
    assert calls == [(registry.get("graph"), {"scope": "ro", "cfg": cfg})]


async def test_missing_creds_replay_uses_the_platform_named_by_the_error(monkeypatch):
    seen = []

    def fake_resolve_client(spec, **kw):
        seen.append(spec.name)
        raise SystemExit("replayed")

    monkeypatch.setattr(climod, "resolve_client", fake_resolve_client)

    async def run(ctx, **kw):
        raise MissingCredentialsError("sentinel missing", platform="sentinel")

    with pytest.raises(SystemExit):
        await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={})
    assert seen == ["sentinel"]


async def test_missing_creds_on_missing_is_called_first_and_replaces_the_replay(monkeypatch):
    order = []
    monkeypatch.setattr(climod, "resolve_client", lambda *a, **k: order.append("resolve_client"))
    seen = []

    def on_missing(exc):
        order.append("on_missing")
        seen.append(exc)
        raise SystemExit("old text")

    err = MissingCredentialsError("graph missing", platform="graph")

    async def run(ctx, **kw):
        raise err

    with pytest.raises(SystemExit) as ei:
        await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                      on_missing=on_missing)
    assert ei.value.code == "old text"
    assert order == ["on_missing"]
    assert seen == [err]


async def test_missing_creds_on_missing_returning_normally_still_exits_with_the_message(monkeypatch):
    monkeypatch.setattr(climod, "resolve_client", lambda *a, **k: pytest.fail("no replay"))

    async def run(ctx, **kw):
        raise MissingCredentialsError("graph missing", platform="graph")

    with pytest.raises(SystemExit) as ei:
        await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                      on_missing=lambda exc: None)
    assert ei.value.code == "graph missing"


async def test_missing_creds_write_error_without_on_missing_is_systemexit_of_message(monkeypatch):
    monkeypatch.setattr(climod, "resolve_client", lambda *a, **k: pytest.fail("write errors do not replay"))

    async def run(ctx, **kw):
        raise MissingCredentialsError("rw missing", platform="defender", write=True)

    with pytest.raises(SystemExit) as ei:
        await execute(run, tier="rw", params={}, platforms=(), cfg=AppConfig(), env={})
    assert ei.value.code == "rw missing"


async def test_missing_creds_without_platform_is_systemexit_of_message(monkeypatch):
    monkeypatch.setattr(climod, "resolve_client", lambda *a, **k: pytest.fail("no platform, no replay"))

    async def run(ctx, **kw):
        raise MissingCredentialsError("tenant missing")

    with pytest.raises(SystemExit) as ei:
        await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={})
    assert ei.value.code == "tenant missing"


async def test_missing_creds_replay_returning_normally_is_systemexit_of_message(monkeypatch):
    monkeypatch.setattr(climod, "resolve_client", lambda *a, **k: None)

    async def run(ctx, **kw):
        raise MissingCredentialsError("graph missing", platform="graph")

    with pytest.raises(SystemExit) as ei:
        await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={})
    assert ei.value.code == "graph missing"


async def test_missing_creds_int_prints_to_stderr_and_returns_it(capsys, monkeypatch):
    monkeypatch.setattr(climod, "resolve_client", lambda *a, **k: pytest.fail("int mode never replays"))

    async def run(ctx, **kw):
        raise MissingCredentialsError("graph missing", platform="graph")

    rc = await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                       exit_map=ExitMap(missing_creds=3),
                       on_missing=lambda exc: pytest.fail("int mode never calls on_missing"))
    cap = capsys.readouterr()
    assert rc == 3
    assert cap.err == "graph missing\n"
    assert cap.out == ""


async def test_missing_creds_int_zero_is_still_an_int(capsys):
    async def run(ctx, **kw):
        raise MissingCredentialsError("x")

    rc = await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                       exit_map=ExitMap(missing_creds=0))
    assert rc == 0
    assert capsys.readouterr().err == "x\n"


async def test_other_exceptions_propagate_unchanged():
    class Boom(Exception):
        pass

    async def run(ctx, **kw):
        raise Boom("x")

    with pytest.raises(Boom):
        await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                      exit_map=ExitMap(missing_creds=3), on_missing=lambda e: None)


async def test_systemexit_from_run_propagates_unchanged():
    async def run(ctx, **kw):
        raise SystemExit(7)

    with pytest.raises(SystemExit) as ei:
        await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                      exit_map=ExitMap(missing_creds=3), on_missing=lambda e: None)
    assert ei.value.code == 7


# --- step 7: output -----------------------------------------------------------

_ROWS = [
    {"timestamp_utc": "2026-01-01T00:00:00+00:00", "status": "ok", "detail": "a", "id": 1},
    {"timestamp_utc": "2026-01-01T00:00:01+00:00", "status": "error", "detail": "b", "id": 2},
]


def _rows_run(rows):
    async def run(ctx, **kw):
        return rows
    return run


async def test_default_writer_writes_stem_results_csv_byte_identical(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ref = write_results_csv(_ROWS, "demo", output_path=tmp_path / "ref" / "ref.csv")
    rc = await execute(_rows_run(_ROWS), tier="ro", params={}, platforms=(), cfg=AppConfig(),
                       env={}, output=OutputSpec(stem="demo"))
    written = list(tmp_path.glob("demo-results-*.csv"))
    assert len(written) == 1
    assert written[0].read_bytes() == ref.read_bytes()
    header = written[0].read_text(encoding="utf-8").splitlines()[0]
    assert header.startswith("timestamp_utc,status,detail")
    assert rc == 1  # one error row


async def test_default_announce_prints_the_written_path(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    await execute(_rows_run(_ROWS), tier="ro", params={}, platforms=(), cfg=AppConfig(),
                  env={}, output=OutputSpec(stem="demo"))
    written = list(tmp_path.glob("demo-results-*.csv"))
    assert capsys.readouterr().out == f"Results written to {written[0]}\n"


async def test_output_csv_is_passed_as_output_path(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "nested" / "chosen.csv"
    await execute(_rows_run(_ROWS), tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                  output=OutputSpec(stem="demo", output_csv=str(target)))
    ref = write_results_csv(_ROWS, "demo", output_path=tmp_path / "ref.csv")
    assert target.read_bytes() == ref.read_bytes()
    assert list(tmp_path.glob("demo-results-*.csv")) == []


async def test_output_csv_reaches_write_results_csv_as_a_path(monkeypatch):
    seen = {}

    def fake_write(rows, stem, **kw):
        seen.update(rows=rows, stem=stem, kw=kw)
        return Path("x.csv")

    monkeypatch.setattr(climod, "write_results_csv", fake_write)
    await execute(_rows_run(_ROWS), tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                  output=OutputSpec(stem="demo", output_csv="out/a.csv", announce=None))
    assert seen["stem"] == "demo"
    assert seen["rows"] == _ROWS
    assert seen["kw"] == {"output_path": Path("out/a.csv")}

    seen.clear()
    await execute(_rows_run(_ROWS), tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                  output=OutputSpec(stem="demo", announce=None))
    assert seen["kw"] == {"output_path": None}


async def test_writer_replaces_the_default_and_gets_result_and_output_csv(monkeypatch, capsys):
    monkeypatch.setattr(climod, "write_results_csv", lambda *a, **k: pytest.fail("default writer used"))
    calls = []

    def writer(result, output_csv):
        calls.append((result, output_csv))
        return Path("custom.csv")

    result = list(_ROWS)
    await execute(_rows_run(result), tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                  output=OutputSpec(stem="demo", output_csv="o.csv", writer=writer))
    assert len(calls) == 1
    assert calls[0][0] is result and calls[0][1] == "o.csv"
    assert capsys.readouterr().out == "Results written to custom.csv\n"


async def test_writer_gets_the_dataframe_itself_not_rows():
    df = pd.DataFrame(_ROWS)
    got = []

    def writer(result, output_csv):
        got.append(result)
        return Path("p.csv")

    async def run(ctx, **kw):
        return df

    await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                  output=OutputSpec(stem="demo", writer=writer, announce=None))
    assert got[0] is df


async def test_announce_renders_path_n_ok_errors(capsys):
    rows = (
        [{"status": "ok"}] * 3 + [{"status": "error"}] * 2
    )
    out = Path("/tmp/x/the.csv")
    await execute(_rows_run(rows), tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                  output=OutputSpec(
                      stem="demo", writer=lambda r, o: out,
                      announce="Wrote {n} row(s) ({ok} ok, {errors} error) -> {path}",
                  ))
    assert capsys.readouterr().out == f"Wrote 5 row(s) (3 ok, 2 error) -> {out}\n"


async def test_announce_counts_ignore_other_statuses(capsys):
    rows = [{"status": "ok"}, {"status": "dry-run"}, {"status": "skipped"}, {"status": "error"}, {}]
    await execute(_rows_run(rows), tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                  output=OutputSpec(stem="d", writer=lambda r, o: Path("p"),
                                    announce="{n}/{ok}/{errors}"))
    assert capsys.readouterr().out == "5/1/1\n"


async def test_announce_none_prints_nothing(capsys):
    await execute(_rows_run(_ROWS), tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                  output=OutputSpec(stem="demo", writer=lambda r, o: Path("p"), announce=None))
    assert capsys.readouterr().out == ""


async def test_announce_is_printed_exactly_once(capsys):
    await execute(_rows_run(_ROWS), tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                  output=OutputSpec(stem="demo", writer=lambda r, o: Path("p"), announce="done"))
    assert capsys.readouterr().out == "done\n"


async def test_no_output_spec_writes_and_prints_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    rc = await execute(_rows_run(_ROWS), tier="ro", params={}, platforms=(), cfg=AppConfig(), env={})
    assert rc == 1  # the exit map still applies
    assert list(tmp_path.iterdir()) == []
    assert capsys.readouterr().out == ""


async def test_dataframe_result_is_written_as_records_and_counted(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    df = pd.DataFrame(_ROWS)

    async def run(ctx, **kw):
        return df

    rc = await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                       output=OutputSpec(stem="df", output_csv=str(tmp_path / "df.csv"), announce=None))
    ref = write_results_csv(_ROWS, "df", output_path=tmp_path / "ref.csv")
    assert (tmp_path / "df.csv").read_bytes() == ref.read_bytes()
    assert rc == 1


async def test_dataframe_without_error_rows_exits_ok():
    df = pd.DataFrame([{"status": "ok"}, {"status": "ok"}])

    async def run(ctx, **kw):
        return df

    assert await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={}) == 0


async def test_none_result_writes_header_only_csv_and_exits_ok(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)

    async def run(ctx, **kw):
        return None

    rc = await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                       output=OutputSpec(stem="none", announce="{n}"))
    written = list(tmp_path.glob("none-results-*.csv"))
    assert rc == 0
    assert written[0].read_text(encoding="utf-8").splitlines() == ["timestamp_utc,status,detail"]
    assert capsys.readouterr().out == "0\n"


async def test_unsupported_result_type_is_a_type_error():
    async def run(ctx, **kw):
        return {"status": "ok"}  # a bare dict is not list / DataFrame / None

    with pytest.raises(TypeError):
        await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={})


# --- step 8: exit map ----------------------------------------------------------

async def test_exit_map_dict_rows_error_and_ok():
    ok = [{"status": "ok"}, {"status": "dry-run"}, {}]
    bad = [{"status": "ok"}, {"status": "error"}]
    kw = dict(tier="ro", params={}, platforms=(), cfg=AppConfig(), env={})
    assert await execute(_rows_run(ok), **kw) == 0
    assert await execute(_rows_run(bad), **kw) == 1
    assert await execute(_rows_run([]), **kw) == 0


async def test_exit_map_custom_values():
    kw = dict(tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
              exit_map=ExitMap(ok=10, error=20))
    assert await execute(_rows_run([{"status": "ok"}]), **kw) == 10
    assert await execute(_rows_run([{"status": "error"}]), **kw) == 20


class _Row(BaseModel):
    status: str
    detail: str = ""


async def test_exit_map_pydantic_rows_use_the_status_attribute(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    kw = dict(tier="ro", params={}, platforms=(), cfg=AppConfig(), env={})
    assert await execute(_rows_run([_Row(status="ok")]), **kw) == 0
    assert await execute(_rows_run([_Row(status="ok"), _Row(status="error")]), **kw) == 1
    # and the default writer + announce counts accept models too
    rc = await execute(_rows_run([_Row(status="ok"), _Row(status="error")]),
                       output=OutputSpec(stem="pyd", announce="{ok}/{errors}"), **kw)
    assert rc == 1
    assert len(list(tmp_path.glob("pyd-results-*.csv"))) == 1


# --- step 6: finish -------------------------------------------------------------

async def test_finish_int_is_returned_and_bypasses_output_and_exit_map(monkeypatch, capsys):
    monkeypatch.setattr(climod, "write_results_csv", lambda *a, **k: pytest.fail("output used"))
    seen = []

    def finish(result):
        seen.append(result)
        return 42

    result = [{"status": "error"}]
    rc = await execute(_rows_run(result), tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                       output=OutputSpec(stem="demo", writer=lambda r, o: pytest.fail("writer used")),
                       exit_map=ExitMap(error=9), finish=finish)
    assert rc == 42
    assert seen == [result]
    assert capsys.readouterr().out == ""


async def test_finish_awaitable_int_is_awaited_and_returned():
    async def finish(result):
        return 5

    rc = await execute(_rows_run([{"status": "error"}]), tier="ro", params={}, platforms=(),
                       cfg=AppConfig(), env={}, finish=finish)
    assert rc == 5


async def test_finish_zero_is_returned_not_the_exit_map():
    rc = await execute(_rows_run([{"status": "error"}]), tier="ro", params={}, platforms=(),
                       cfg=AppConfig(), env={}, finish=lambda r: 0)
    assert rc == 0


async def test_finish_receives_the_raw_result_of_any_type():
    seen = []
    obj = {"anything": object()}

    async def run(ctx, **kw):
        return obj

    rc = await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                       finish=lambda r: seen.append(r) or 0)
    assert rc == 0 and seen == [obj]


async def test_finish_runs_after_the_context_is_closed(closed):
    seen = []

    async def finish(result):
        seen.append(closed["count"])
        return 0

    await execute(_noop_run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={}, finish=finish)
    assert seen == [1]


async def test_missing_creds_skips_finish_and_output(capsys):
    async def run(ctx, **kw):
        raise MissingCredentialsError("x")

    rc = await execute(run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                       exit_map=ExitMap(missing_creds=4), finish=lambda r: pytest.fail("finish ran"),
                       output=OutputSpec(stem="demo"))
    assert rc == 4


# --- further cases ------------------------------------------------------------

async def test_unlock_lazy_without_unlock_still_sets_ctx_tier_and_leaves_unlock_none(spy):
    seen = {}

    async def run(ctx, **kw):
        seen["tier"], seen["unlock"] = ctx.tier, ctx.unlock
        return []

    await execute(run, tier="rw", params={}, platforms=(), cfg=AppConfig(),
                  env={}, unlock=None, unlock_at="lazy")
    assert spy[0]["tier"] == "ro"
    assert seen == {"tier": "rw", "unlock": None}


async def test_finish_returning_a_future_is_awaited_and_its_int_returned():
    import asyncio

    def finish(result):
        fut = asyncio.get_running_loop().create_future()
        fut.set_result(7)
        return fut  # an awaitable that is not a coroutine

    rc = await execute(_noop_run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                       finish=finish)
    assert rc == 7


async def test_finish_returning_a_plain_int_is_returned_unchanged():
    rc = await execute(_noop_run, tier="ro", params={}, platforms=(), cfg=AppConfig(), env={},
                       finish=lambda r: 11)
    assert rc == 11 and type(rc) is int
