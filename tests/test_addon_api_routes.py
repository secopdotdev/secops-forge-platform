# tests/test_addon_api_routes.py
import pytest
from fastapi import HTTPException

import api.actions as act
from shared.addons.spec import AddonSpec, InputSpec, ParamSpec, ScriptSpec


def _register(monkeypatch, spec):
    monkeypatch.setitem(act._ADDONS_BY_ID, spec.id, spec)
    monkeypatch.setitem(act._ALL_SPECS_BY_ID, spec.id, spec)


@pytest.mark.asyncio
async def test_run_rejects_unknown_param_with_422(monkeypatch):
    async def run(ctx):
        return []
    _register(monkeypatch, AddonSpec(id="t-ro", title="T", category="utility", run=run, summary="s"))
    with pytest.raises(HTTPException) as exc:
        await act.run_action("t-ro", act.RunBody(params={"bogus": 1}))
    assert exc.value.status_code == 422


@pytest.mark.asyncio
async def test_run_system_exit_is_422_not_crash(monkeypatch):
    async def run(ctx):
        raise SystemExit("missing FOO")
    _register(monkeypatch, AddonSpec(id="t-exit", title="T", category="utility", run=run, summary="s"))
    with pytest.raises(HTTPException) as exc:
        await act.run_action("t-exit", act.RunBody())
    assert exc.value.status_code == 422 and "missing FOO" in exc.value.detail


@pytest.mark.asyncio
async def test_stage_passes_input_text_and_requires_input(monkeypatch):
    seen = {}

    async def run(ctx, *, dry_run, input_text):
        seen.update(dry_run=dry_run, input_text=input_text)
        return [{"target_id": "h1", "status": "dry-run"}]
    spec = AddonSpec(id="t-rw", title="T", category="response", tier="rw", run=run, summary="s",
                     input=InputSpec(kind="tokens", label="Hosts"))
    _register(monkeypatch, spec)
    with pytest.raises(HTTPException) as exc:
        await act.stage_action("t-rw", act.RunBody(input_text=" "))
    assert exc.value.status_code == 422
    payload = await act.stage_action("t-rw", act.RunBody(input_text="h1"))
    assert seen == {"dry_run": True, "input_text": "h1"} and payload["staged"] is True


def test_action_public_emits_input_and_script_for_addons():
    async def run(ctx, *, dry_run, input_text, script_text):
        return []
    spec = AddonSpec(id="t-pub", title="T", category="response", tier="rw", run=run, summary="s",
                     input=InputSpec(kind="csv", label="Devices", help="h", id_columns=("device_id",),
                                     optional_at_stage=True),
                     script=ScriptSpec(label="Script", help="ps1"))
    out = act._action_public(spec)
    assert out["input"] == {"label": "Devices", "help": "h", "optional_at_stage": True}
    assert out["script"] == {"label": "Script", "help": "ps1"}
