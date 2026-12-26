"""Registry gate: every AddonSpec with fan_out set is read-only, not on the multi-plane/write
denylist, and requires a Sentinel platform, ``sentinel`` or ``sentinel_arm`` (so a missing
credential is a clear error, not an empty fan-out). The gate function is itself proven on bad input (synthetic specs)."""
from __future__ import annotations

import pytest

from shared.addons.registry import discover_addon_tree
from shared.addons.spec import AddonSpec

DENYLIST = {"secops-metrics", "netbox-sentinel-push", "kql-translate", "risky-user-check"}
EXPECTED = {
    "azure-sentinel-query", "signin-analytics", "sentinel-alert-export",
    "sentinel-analytics-export", "sentinel-analytics-bridge",
}
FANNED = [a for a in discover_addon_tree(strict=True) if a.fan_out]


def violations(spec: AddonSpec) -> list[str]:
    out = []
    if spec.tier != "ro":
        out.append("tier is not 'ro'")
    if spec.id in DENYLIST:
        out.append("is on the fan-out denylist")
    if not any({"sentinel", "sentinel_arm"} & set(entry.split("|")) for entry in spec.requires):
        out.append("requires has no sentinel or sentinel_arm entry")
    return out


async def _run(ctx):
    return []


def _spec(**kw) -> AddonSpec:
    return AddonSpec(id=kw.pop("id", "x"), title="T", category="kpi", run=_run, summary="s", **kw)


def test_fanned_out_registry_contains_the_expected_addons():
    assert EXPECTED <= {a.id for a in FANNED}


@pytest.mark.parametrize("spec", FANNED, ids=lambda a: a.id)
def test_every_fan_out_addon_is_read_only_allowed_and_requires_sentinel(spec):
    assert spec.fan_out == "workspace"
    assert violations(spec) == [], spec.id


def test_gate_flags_bad_specs():
    no_sentinel = ["requires has no sentinel or sentinel_arm entry"]
    assert violations(_spec(fan_out="workspace")) == no_sentinel
    assert violations(_spec(fan_out="workspace", requires=("graph", "defender|arm"))) == no_sentinel
    assert violations(_spec(fan_out="workspace", requires=("sentinel|defender",))) == []
    assert violations(_spec(fan_out="workspace", requires=("sentinel_arm",))) == []
    assert violations(_spec(fan_out="workspace", requires=("defender|sentinel_arm",))) == []
    assert "is on the fan-out denylist" in violations(_spec(id="secops-metrics", requires=("sentinel",)))
    for dead in DENYLIST:
        assert "is on the fan-out denylist" in violations(_spec(id=dead, requires=("sentinel",)))
    # write tiers cannot even be constructed with fan_out (spec-level backstop)
    with pytest.raises(ValueError):
        _spec(tier="rw", fan_out="workspace", requires=("sentinel",))
