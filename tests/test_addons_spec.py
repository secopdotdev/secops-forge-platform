# tests/test_addons_spec.py
from shared.addons.spec import AddonSpec, ParamSpec


def test_paramspec_defaults():
    p = ParamSpec(name="upns", type="str", label="UPNs")
    assert p.required is False
    assert p.default is None
    assert p.choices == ()
    assert p.help == ""


def test_addonspec_requires_run_callable():
    def fake_run(ctx):
        return None

    spec = AddonSpec(
        id="test-addon",
        title="Test Addon",
        category="investigation",
        run=fake_run,
        summary="A test addon.",
    )
    assert spec.id == "test-addon"
    assert spec.category == "investigation"
    assert spec.tier == "ro"
    assert spec.params == ()
    assert spec.run is fake_run


def test_addonspec_is_frozen():
    def fake_run(ctx):
        return None

    spec = AddonSpec(
        id="x", title="X", category="kpi", run=fake_run, summary="s",
    )
    import dataclasses
    with __import__("pytest").raises(dataclasses.FrozenInstanceError):
        spec.id = "y"


def test_addonspec_stage_run_defaults_true():
    """Positive form: True = STAGE executes the addon (the normal case)."""
    def fake_run(ctx, **_p):
        return None
    spec = AddonSpec(id="x", title="X", category="response", run=fake_run, summary="s", tier="rw")
    assert spec.stage_run is True


def test_addonspec_stage_run_false_skips_stage_execution():
    """stage_run=False is the emailer pattern: STAGE echoes params, runs nothing."""
    def fake_run(ctx, **_p):
        return None
    spec = AddonSpec(
        id="x", title="X", category="response", run=fake_run, summary="s", tier="rw",
        stage_run=False, confirm_phrase="No dry-run — STAGE previews parameters only.",
    )
    assert spec.stage_run is False
    assert spec.confirm_phrase == "No dry-run — STAGE previews parameters only."


from typing import Optional


def test_addonspec_new_fields_default_to_safe_values():
    """All three new fields must exist and default to their off state."""
    def fake_run(ctx, **_p):
        return None
    spec = AddonSpec(id="x", title="X", category="response", run=fake_run, summary="s", tier="rw")
    assert spec.requires_admin_ack is False
    assert spec.emits_per_target_progress is False
    assert spec.job_id_kwarg is None


def test_addonspec_requires_admin_ack_and_emits_per_target_progress_set():
    def fake_run(ctx, *, dry_run: bool = False, **_p):
        return None
    spec = AddonSpec(
        id="rce", title="RCE Action", category="response", run=fake_run, summary="s", tier="rw",
        requires_admin_ack=True, emits_per_target_progress=True,
    )
    assert spec.requires_admin_ack is True
    assert spec.emits_per_target_progress is True


def test_addonspec_job_id_kwarg_holds_kwarg_name():
    def fake_run(ctx, *, dry_run: bool = False, job_id: Optional[str] = None, **_p):
        return None
    spec = AddonSpec(
        id="resumable", title="Resumable", category="response", run=fake_run,
        summary="s", tier="rw", job_id_kwarg="job_id",
    )
    assert spec.job_id_kwarg == "job_id"


# --- InputSpec / ScriptSpec / reserved-param guard ---

import pytest

from shared.addons.spec import AddonSpec, InputSpec, ParamSpec, ScriptSpec


async def _run(ctx, **kw):
    return []


def test_reserved_param_name_rejected():
    with pytest.raises(ValueError, match="reserved"):
        AddonSpec(id="a", title="A", category="utility", run=_run, summary="s",
                  params=(ParamSpec("dry_run", "bool", "x"),))


def test_duplicate_param_name_rejected():
    with pytest.raises(ValueError, match="duplicate"):
        AddonSpec(id="a", title="A", category="utility", run=_run, summary="s",
                  params=(ParamSpec("x", "str", "x"), ParamSpec("x", "int", "y")))


def test_csv_input_requires_id_columns():
    with pytest.raises(ValueError, match="id_columns"):
        AddonSpec(id="a", title="A", category="utility", run=_run, summary="s",
                  input=InputSpec(kind="csv", label="Targets"))


def test_input_and_script_fields_default_none():
    a = AddonSpec(id="a", title="A", category="utility", run=_run, summary="s")
    assert a.input is None and a.script is None
    b = AddonSpec(id="b", title="B", category="utility", run=_run, summary="s",
                  input=InputSpec(kind="tokens", label="Hosts"), script=ScriptSpec(label="PS1"))
    assert b.input.kind == "tokens" and b.script.label == "PS1"


@pytest.mark.parametrize("tier,input_spec", [("ro", InputSpec("tokens", "Targets")), ("rw", None)])
def test_target_resolver_requires_write_tier_and_input(tier, input_spec):
    with pytest.raises(ValueError, match="target_resolver"):
        AddonSpec(id="a", title="A", category="utility", run=_run, summary="s",
                  tier=tier, input=input_spec, target_resolver=lambda params, text: ["id"])


@pytest.mark.parametrize("tier", ["rw", "auto_rw"])
def test_target_resolver_allowed_for_write_addons(tier):
    resolver = lambda params, text: ["id"]
    spec = AddonSpec(id="a", title="A", category="utility", run=_run, summary="s",
                     tier=tier, input=InputSpec("tokens", "Targets"), target_resolver=resolver)
    assert spec.target_resolver is resolver


def test_resolver_and_hidden_defaults():
    assert AddonSpec(id="a", title="A", category="utility", run=_run, summary="s").target_resolver is None
    assert ParamSpec("token", "str", "Token").hidden is False
