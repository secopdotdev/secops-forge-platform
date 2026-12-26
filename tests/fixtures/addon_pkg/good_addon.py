from shared.addons.spec import AddonSpec


def _run(ctx, **params):
    return None


ADDON = AddonSpec(
    id="fixture-good", title="Fixture Good", category="utility",
    run=_run, summary="A fixture addon for registry tests.",
)
