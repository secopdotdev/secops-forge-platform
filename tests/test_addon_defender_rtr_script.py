"""Tests for the defender-rtr-script AddonSpec."""
import asyncio


def test_defender_rtr_script_addon_registered():
    from shared.addons.registry import discover_addon_tree
    addons = {a.id: a for a in discover_addon_tree()}
    assert "defender-rtr-script" in addons
    spec = addons["defender-rtr-script"]
    assert spec.tier == "rw"
    assert spec.requires_admin_ack is True
    assert spec.emits_per_target_progress is True
    assert spec.job_id_kwarg == "job_id"


def test_defender_rtr_script_addon_run_no_creds_returns_empty():
    from shared.addons.dispatch import call_addon
    from shared.addons.registry import discover_addon_tree
    from shared.addons.context import AddonContext
    from shared.config import load as load_config
    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    result = asyncio.run(call_addon(
        addons["defender-rtr-script"], ctx,
        params={"tenant_ids": "t1", "comment": "test"},
        dry_run=True,
        input_text="",
        script_text="Write-Host hi",
    ))
    assert result is not None


def test_defender_rtr_script_addon_category():
    from shared.addons.registry import discover_addon_tree
    addons = {a.id: a for a in discover_addon_tree()}
    spec = addons["defender-rtr-script"]
    assert spec.category == "response"


def test_defender_rtr_script_addon_dry_run_returns_preview():
    """dry_run=True with tenant_ids+targets returns one row per (tenant, target)."""
    from shared.addons.dispatch import call_addon
    from shared.addons.registry import discover_addon_tree
    from shared.addons.context import AddonContext
    from shared.config import load as load_config
    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    result = asyncio.run(call_addon(
        addons["defender-rtr-script"], ctx,
        params={"tenant_ids": "tenant-a-guid,tenant-b-guid", "script_name": "test-script", "comment": "unit test"},
        dry_run=True,
        input_text="host1\nhost2",
        script_text="Write-Host test",
    ))
    assert isinstance(result, list)
    assert len(result) == 4  # 2 tenants × 2 targets
    for row in result:
        assert row["status"] == "dry-run"
        assert "tenant_id" in row
        assert "target" in row


def test_defender_rtr_script_addon_offline_guard_live_run():
    """dry_run=False with ctx.defender=None raises MissingCredentialsError immediately."""
    import pytest
    from shared.addons.dispatch import call_addon
    from shared.addons.registry import discover_addon_tree
    from shared.addons.context import AddonContext, MissingCredentialsError
    from shared.config import load as load_config
    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    # ctx.defender is None — offline guard must raise MissingCredentialsError
    with pytest.raises(MissingCredentialsError):
        asyncio.run(call_addon(
            addons["defender-rtr-script"], ctx,
            params={"tenant_ids": "some-tenant", "comment": "test"},
            dry_run=False,
            input_text="some-host",
            script_text="Write-Host hi",
        ))


def test_defender_rtr_script_addon_spec_fields():
    """Verify all Wave 2 AddonSpec fields are set correctly."""
    from shared.addons.registry import discover_addon_tree
    addons = {a.id: a for a in discover_addon_tree()}
    spec = addons["defender-rtr-script"]
    assert spec.requires_admin_ack is True
    assert spec.emits_per_target_progress is True
    assert spec.job_id_kwarg == "job_id"
    assert spec.stage_run is True   # dry_run=True path IS wired


def test_defender_rtr_script_addon_dry_run_no_targets_summary_row():
    """dry_run=True with empty tenant_ids/targets returns a single summary row."""
    from shared.addons.registry import discover_addon_tree
    from shared.addons.context import AddonContext
    from shared.config import load as load_config
    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    result = asyncio.run(addons["defender-rtr-script"].run(
        ctx, dry_run=True, tenant_ids="", input_text="", script_text="Write-Host hi"
    ))
    assert isinstance(result, list)
    assert len(result) == 1
    assert result[0]["status"] == "dry-run"


from shared.addons.registry import discover_addon_tree


def test_targets_and_script_are_framework_fields_not_params():
    a = {x.id: x for x in discover_addon_tree()}["defender-rtr-script"]
    names = {p.name for p in a.params}
    assert "targets" not in names and "script_content" not in names
    assert a.input.kind == "tokens" and a.script is not None and a.job_id_kwarg
