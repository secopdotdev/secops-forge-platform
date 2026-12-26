"""Tests for investigations/mdo_email_hunt_addon.py AddonSpec wrapper.

Covers:
- addon is discovered by discover_addons("investigations")
- addon id, category, and params are correct
- run() with offline context (ctx.defender=None) raises MissingCredentialsError (no silent [])
"""
import asyncio
from unittest.mock import create_autospec

import pytest

from shared.addons.context import AddonContext
from shared.config import load as load_config
from shared.platform.defender import DefenderClient


def test_mdo_email_hunt_addon_registered():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("investigations")}
    assert "mdo-email-hunt" in addons
    spec = addons["mdo-email-hunt"]
    assert spec.category == "investigation"
    param_names = {p.name for p in spec.params}
    assert {"sender", "recipient", "subject", "url", "sha256", "hours", "limit"} <= param_names


def test_mdo_email_hunt_addon_run_no_creds_raises_missing_credentials():
    from shared.addons.registry import discover_addons
    from shared.errors import MissingCredentialsError

    addons = {a.id: a for a in discover_addons("investigations")}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    with pytest.raises(MissingCredentialsError):
        asyncio.run(addons["mdo-email-hunt"].run(ctx, sender="evil@bad.com"))


def test_mdo_email_hunt_addon_run_uses_defender_client():
    """Credentialed-branch regression guard: _hunt(defender: DefenderClient, kql) calls
    defender.run_hunting_query(kql). Builds ctx.defender as a create_autospec(DefenderClient)
    with run_hunting_query faked to return canned AH rows, and asserts the wrapper maps
    them through — never patches _module._hunt itself."""
    from shared.addons.registry import discover_addons

    mock_defender = create_autospec(DefenderClient, instance=True)

    async def _fake_run_hunting_query(kql):
        assert "EmailEvents" in kql
        return [{
            "NetworkMessageId": "nmid-1",
            "Timestamp": "2024-01-01T00:00:00Z",
            "SenderFromAddress": "evil@bad.com",
            "RecipientEmailAddress": "victim@corp.com",
            "Subject": "Urgent invoice",
            "DeliveryAction": "Blocked",
            "ThreatTypes": "Phish",
        }]

    mock_defender.run_hunting_query.side_effect = _fake_run_hunting_query

    class _Ctx:
        defender = mock_defender

        def client(self, name, **kw):
            return self.defender

    addons = {a.id: a for a in discover_addons("investigations")}
    result = asyncio.run(addons["mdo-email-hunt"].run(_Ctx(), sender="evil@bad.com"))

    assert result
    assert result[0]["sender"] == "evil@bad.com"
    assert result[0]["network_message_id"] == "nmid-1"


def _addon_and_module():
    import sys

    from shared.addons.registry import discover_addons

    addon = {a.id: a for a in discover_addons("investigations")}["mdo-email-hunt"]
    return addon, sys.modules[addon.run.__module__]._module


def test_addon_run_defaults_equal_old_addon_defaults(monkeypatch):
    """PRESERVE: omitted params behave as the old addon's run(ctx, *, sender="", ..., hours=24,
    limit=1000); the ParamSpec defaults are the same values."""
    import inspect

    addon, module = _addon_and_module()
    old = {"sender": "", "recipient": "", "subject": "", "url": "", "sha256": "", "hours": 24, "limit": 1000}
    sig = inspect.signature(module.run).parameters
    assert {k: sig[k].default for k in old} == old
    assert {p.name: p.default for p in addon.params} == old
    seen = []
    mock_defender = create_autospec(DefenderClient, instance=True)

    async def fake_hunt(ah, kql):
        seen.append(kql)
        return []

    class _Ctx:
        defender = mock_defender

        def client(self, name, **kw):
            return self.defender

    monkeypatch.setattr(module, "_hunt", fake_hunt)
    asyncio.run(addon.run(_Ctx(), sender="a@b.c"))     # hours/limit omitted
    assert seen == [module._build_kql(_ns(sender="a@b.c", hours=24, limit=1000))]
    assert "ago(24h)" in seen[0] and "limit 1000" in seen[0]


def _ns(**kw):
    import argparse

    base = dict(sender=None, recipient=None, subject=None, url=None, sha256=None, hours=24, limit=1000)
    base.update(kw)
    return argparse.Namespace(**base)


_NO_SELECTOR_MSG = (
    "mdo-email-hunt: no selector given. "
    "Fix: provide at least one of sender, recipient, subject, url or sha256."
)


def test_addon_run_without_selectors_is_refused_without_touching_a_client():
    """An unbounded hunt is an input error (HTTP 422), never an empty 'OK', and no client is
    requested first."""
    from shared.addons.inputs import AddonInputError

    addon, _ = _addon_and_module()

    class _Ctx:
        def client(self, name, **kw):
            raise AssertionError("no client may be requested for an unbounded hunt")

    with pytest.raises(AddonInputError) as exc:
        asyncio.run(addon.run(_Ctx()))
    assert str(exc.value) == _NO_SELECTOR_MSG
    with pytest.raises(AddonInputError) as exc:
        asyncio.run(addon.run(_Ctx(), hours=3, limit=5))
    assert str(exc.value) == _NO_SELECTOR_MSG
    # whitespace-only selectors are blank too
    with pytest.raises(AddonInputError):
        asyncio.run(addon.run(_Ctx(), sender="  ", subject="\t", url="", sha256=" "))


def test_no_selector_message_is_one_line_and_short():
    assert "\n" not in _NO_SELECTOR_MSG and len(_NO_SELECTOR_MSG) <= 200


@pytest.mark.asyncio
async def test_run_route_maps_no_selector_to_422(monkeypatch):
    """Through the real route: no selector -> HTTP 422 with the clear message, not 200 []."""
    from fastapi import HTTPException

    import api.actions as act
    from shared.addons.registry import discover_addons

    spec = {a.id: a for a in discover_addons("investigations")}["mdo-email-hunt"]
    monkeypatch.setitem(act._ADDONS_BY_ID, spec.id, spec)
    monkeypatch.setitem(act._ALL_SPECS_BY_ID, spec.id, spec)
    with pytest.raises(HTTPException) as exc:
        await act.run_action("mdo-email-hunt", act.RunBody(params={}))
    assert exc.value.status_code == 422
    assert exc.value.detail == _NO_SELECTOR_MSG


def test_addon_run_empty_string_selectors_map_to_none_in_the_query(monkeypatch):
    addon, module = _addon_and_module()
    seen = []
    mock_defender = create_autospec(DefenderClient, instance=True)

    async def fake_hunt(ah, kql):
        seen.append(kql)
        return []

    class _Ctx:
        defender = mock_defender

        def client(self, name, **kw):
            return self.defender

    monkeypatch.setattr(module, "_hunt", fake_hunt)
    asyncio.run(addon.run(_Ctx(), sender="", recipient="r@x.y", subject="", hours=5, limit=7))
    assert seen == [module._build_kql(_ns(recipient="r@x.y", hours=5, limit=7))]
