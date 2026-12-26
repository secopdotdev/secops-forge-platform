"""Gate: every addon that guards on `ctx.<platform> is None` must declare that platform in
AddonSpec.requires (so a missing credential raises MissingCredentialsError instead of a
silent empty OK)."""
import re
from pathlib import Path

import pytest

from shared.addons.registry import discover_addon_tree
from shared.platform import registry

ADDONS = discover_addon_tree(strict=True)
_REF = re.compile(
    r"ctx\.(graph|falcon|defender|sentinel|sentinel_arm|arm)\s+is\s+(not\s+)?None")
_SCRIPT_NAME = re.compile(r"""["']([\w\-]+\.py)["']""")


# Addons that reference ctx.<platform> is None but deliberately do NOT declare requires=.
EXEMPT = {
    "hunt-alerts-rollup": "multi-plane hunts: partial availability by design",
    "hunt-hash": "multi-plane hunts: partial availability by design",
    "hunt-host": "multi-plane hunts: partial availability by design",
    "hunt-identity": "multi-plane hunts: partial availability by design",
    "hunt-ip": "multi-plane hunts: partial availability by design",
    "hunt-lateral-movement": "multi-plane hunts: partial availability by design",
    "hunt-url": "multi-plane hunts: partial availability by design",
    "falcon-contain-device": "already raises on missing falcon itself (dry-run semantics)",
    "defender-rtr-script": "already raises MissingCredentialsError itself on SUBMIT; STAGE allowed offline",
    "kql-translate": "live compare is optional; offline translation still works",
}

def referenced_platforms(source: str) -> set[str]:
    return {m.group(1) for m in _REF.finditer(source)}


def declared_platforms(requires) -> set[str]:
    return {m for entry in requires for m in entry.split("|")}


def violations(source: str, requires) -> set[str]:
    return referenced_platforms(source) - declared_platforms(requires)


def _sources(spec) -> str:
    path = Path(spec.run.__code__.co_filename)
    text = path.read_text(encoding="utf-8")
    for name in _SCRIPT_NAME.findall(text):
        sibling = path.parent / name
        if sibling.is_file() and sibling != path:
            text += "\n" + sibling.read_text(encoding="utf-8")
    return text


@pytest.mark.parametrize("spec", ADDONS, ids=lambda a: a.id)
def test_none_guarded_platforms_are_declared(spec):
    if spec.id in EXEMPT:
        pytest.skip(EXEMPT[spec.id])
    assert not violations(_sources(spec), spec.requires), (
        f"{spec.id}: guards on ctx.<platform> is None but requires={spec.requires!r} omits it")


@pytest.mark.parametrize("spec", ADDONS, ids=lambda a: a.id)
def test_requires_names_are_registry_platforms(spec):
    for name in declared_platforms(spec.requires):
        registry.get(name)  # ValueError if unknown


def test_gate_flags_synthetic_violation():
    src = "if ctx.graph is None:\n    return []\nif ctx.falcon is not None:\n    pass\n"
    assert violations(src, ()) == {"graph", "falcon"}
    assert violations(src, ("graph",)) == {"falcon"}
    assert violations(src, ("graph|falcon",)) == set()


def test_gate_passes_addon_with_no_references():
    assert violations("async def run(ctx):\n    return []\n", ()) == set()
