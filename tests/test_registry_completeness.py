"""G3 registry completeness.

For every ``PlatformSpec``:

* ``client`` imports and the class exists;
* ``test_file`` is a repo file (tracked or untracked-not-ignored; commit it);
* every ``template_keys`` entry appears as a ``KEY=`` line in ``ro-template.env`` or
  ``rw-template.env``;
* ``name`` is a typed ``AddonContext`` field, and every platform field of
  ``AddonContext`` has a spec.

The checks are plain functions so each one is shown FAILING on bad input (an empty
registry, a wrong spec) before it is trusted on the real ``PLATFORMS``.
"""
from __future__ import annotations

import dataclasses
import importlib
import re
import typing
from pathlib import Path

import pytest
from tests._repo_files import repo_files

pytestmark = pytest.mark.repo_guard

ROOT = Path(__file__).resolve().parent.parent
_TEMPLATES = ("ro-template.env", "rw-template.env")


def _registry():
    return importlib.import_module("shared.platform.registry")


def tracked_files() -> set[str]:
    return set(repo_files(ROOT))


def template_text() -> str:
    return "\n".join((ROOT / name).read_text(encoding="utf-8") for name in _TEMPLATES)


def platform_fields() -> set[str]:
    """The AddonContext fields typed ``Optional[<client class from shared.platform.*>]``
    (the module decides, not the base class)."""
    from shared.addons.context import AddonContext

    hints = typing.get_type_hints(AddonContext)
    names: set[str] = set()
    for f in dataclasses.fields(AddonContext):
        for arg in typing.get_args(hints[f.name]):
            # shared.platform.tenancy holds the workspace model (WorkspaceRef), not a client
            if (isinstance(arg, type) and arg.__module__.startswith("shared.platform.")
                    and arg.__module__ != "shared.platform.tenancy"):
                names.add(f.name)
    return names


def check_spec(spec, *, tracked: set[str], templates: str, fields: set[str]) -> list[str]:
    """Every problem with one spec (empty list = complete)."""
    problems: list[str] = []
    module, _, cls = spec.client.partition(":")
    try:
        klass = getattr(importlib.import_module(module), cls)
        if not isinstance(klass, type):
            problems.append(f"{spec.name}: client {spec.client!r} is not a class")
    except (ImportError, AttributeError) as exc:
        problems.append(f"{spec.name}: client {spec.client!r} does not import ({exc})")
    if spec.test_file not in tracked:
        problems.append(f"{spec.name}: test_file {spec.test_file!r} is not a tracked file")
    for key in spec.template_keys:
        if not re.search(rf"^{re.escape(key)}=", templates, re.MULTILINE):
            problems.append(f"{spec.name}: template key {key!r} has no KEY= line in a bundle template")
    if spec.name not in fields:
        problems.append(f"{spec.name}: not a typed AddonContext field")
    return problems


def check_field_set(spec_names: set[str], fields: set[str]) -> list[str]:
    problems = [f"{n}: AddonContext field has no PlatformSpec" for n in sorted(fields - spec_names)]
    problems += [f"{n}: PlatformSpec has no AddonContext field" for n in sorted(spec_names - fields)]
    if not spec_names:
        problems.append("the registry is empty")
    return problems


# ── the gate on the real registry ────────────────────────────────────────────


@pytest.mark.parametrize("name", [s.name for s in _registry().PLATFORMS])
def test_every_platform_spec_is_complete(name):
    spec = _registry().get(name)
    problems = check_spec(
        spec, tracked=tracked_files(), templates=template_text(), fields=platform_fields()
    )
    assert problems == []


def test_platform_fields_equal_the_spec_names():
    names = {s.name for s in _registry().PLATFORMS}
    assert check_field_set(names, platform_fields()) == []
    assert platform_fields() == names


def test_the_eight_spec_names():
    assert platform_fields() == {
        "graph", "defender", "arm", "sentinel_arm", "sentinel",
        "falcon", "sentinel_dest_arm", "mail",
    }


# ── the gate fails on bad input (shown before it is trusted) ─────────────────


def _good():
    return _registry().get("sentinel")


def _run(spec, **over):
    kw = dict(tracked=tracked_files(), templates=template_text(), fields=platform_fields())
    kw.update(over)
    return check_spec(spec, **kw)


def test_good_spec_passes():
    assert _run(_good()) == []


def test_missing_class_fails():
    bad = dataclasses.replace(_good(), client="shared.platform.sentinel:NoSuchClient")
    assert any("does not import" in p for p in _run(bad))


def test_missing_module_fails():
    bad = dataclasses.replace(_good(), client="shared.platform.no_such_module:SentinelClient")
    assert any("does not import" in p for p in _run(bad))


def test_untracked_test_file_fails():
    bad = dataclasses.replace(_good(), test_file="tests/test_no_such_file.py")
    assert any("not a tracked file" in p for p in _run(bad))


def test_missing_template_key_fails():
    bad = dataclasses.replace(_good(), template_keys=_good().template_keys + ("NOT_A_REAL_KEY_X",))
    assert any("NOT_A_REAL_KEY_X" in p for p in _run(bad))


def test_commented_out_template_key_does_not_count():
    assert any("KEY_IN_COMMENT" in p for p in _run(
        dataclasses.replace(_good(), template_keys=("KEY_IN_COMMENT",)),
        templates="# KEY_IN_COMMENT=1\nOTHER=2\n",
    ))


def test_name_that_is_not_a_field_fails():
    bad = dataclasses.replace(_good(), name="ghost")
    assert any("not a typed AddonContext field" in p for p in _run(bad))


def test_empty_registry_and_field_mismatches_fail():
    assert check_field_set(set(), set()) == ["the registry is empty"]
    assert check_field_set({"graph"}, set()) == ["graph: PlatformSpec has no AddonContext field"]
    assert check_field_set(set(), {"zeta"})[0] == "zeta: AddonContext field has no PlatformSpec"
