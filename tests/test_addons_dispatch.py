import pytest

from shared.addons.context import AddonContext
from shared.addons.dispatch import AddonExecutionError, call_addon
from shared.addons.params import ParamValidationError
from shared.addons.spec import AddonSpec, InputSpec, ParamSpec, ScriptSpec
from shared.progress import report


def _spec(run, **kw):
    return AddonSpec(id="d", title="D", category="response", run=run, summary="s", **kw)


@pytest.mark.asyncio
async def test_injects_reserved_kwargs_and_validated_params():
    seen = {}

    async def run(ctx, *, dry_run, input_text, script_text, n=0):
        seen.update(dry_run=dry_run, input_text=input_text, script_text=script_text, n=n,
                    job_id=ctx.job_id)
        return []

    spec = _spec(run, tier="rw", params=(ParamSpec("n", "int", "N"),),
                 input=InputSpec(kind="tokens", label="t"), script=ScriptSpec(label="s"))
    await call_addon(spec, AddonContext(), params={"n": "3"}, dry_run=False,
                     input_text="h1", script_text="Get-Date", job_id="J")
    assert seen == {"dry_run": False, "input_text": "h1", "script_text": "Get-Date", "n": 3, "job_id": "J"}


@pytest.mark.asyncio
async def test_rw_without_dry_run_value_is_refused():
    async def run(ctx, *, dry_run=False):
        return []
    with pytest.raises(ValueError, match="dry_run"):
        await call_addon(_spec(run, tier="rw"), AddonContext(), params={})


@pytest.mark.asyncio
async def test_bad_params_raise_before_run():
    called = []

    async def run(ctx):
        called.append(1)
    with pytest.raises(ParamValidationError):
        await call_addon(_spec(run), AddonContext(), params={"x": 1})
    assert called == []


@pytest.mark.asyncio
async def test_call_addon_converts_system_exit_and_closes_ctx():
    closed = []

    class Ctx(AddonContext):
        async def aclose(self):
            closed.append(1)

    async def run(ctx):
        raise SystemExit("[close-incidents] Invalid tenant ID(s)")
    with pytest.raises(AddonExecutionError, match="Invalid tenant"):
        await call_addon(_spec(run), Ctx(), params={})
    assert closed == [1]


@pytest.mark.asyncio
async def test_legacy_report_reaches_ctx_progress():
    got = []

    async def run(ctx):
        report("t1", "ok", "done")
        return []
    ctx = AddonContext(progress=lambda tid, st, d="", **ex: got.append((tid, st, d)))
    await call_addon(_spec(run), ctx, params={})
    assert got == [("t1", "ok", "done")]
