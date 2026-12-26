def test_emailer_addon_registered():
    from shared.addons.registry import discover_addons
    addons = {a.id: a for a in discover_addons("utilities")}
    assert "emailer" in addons
    spec = addons["emailer"]
    assert spec.tier == "rw"
    assert spec.stage_run is False


def test_emailer_addon_run_no_creds_raises():
    import asyncio
    import pytest
    from shared.addons.registry import discover_addons
    from shared.addons.context import AddonContext, MissingCredentialsError
    from shared.config import load as load_config
    addons = {a.id: a for a in discover_addons("utilities")}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    with pytest.raises(MissingCredentialsError):
        asyncio.run(addons["emailer"].run(ctx, dry_run=False, to="x@y.com", csv_content="a,b\n1,2"))
