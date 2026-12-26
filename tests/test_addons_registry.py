from shared.addons.registry import discover_addons


def test_discovers_only_modules_with_addon_constant():
    addons = discover_addons("tests.fixtures.addon_pkg")
    ids = [a.id for a in addons]
    assert ids == ["fixture-good"]


def test_discover_addons_is_a_tuple():
    addons = discover_addons("tests.fixtures.addon_pkg")
    assert isinstance(addons, tuple)
