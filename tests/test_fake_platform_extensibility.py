"""Platform extensibility.

A new platform is ONE ``PlatformSpec`` appended to ``registry.PLATFORMS``. Here a fake
spec (client class reached through a ``module:Class`` path registered by the test) is
monkeypatched in, and ``AddonContext`` must construct it in ``from_env``, close it in
``aclose``, list it in ``missing`` when unconfigured and return it from ``ctx.client`` --
with no other file edited.
"""
from __future__ import annotations

import dataclasses
import logging
import sys
import types

import pytest

from shared.addons.context import AddonContext, MissingCredentialsError
from shared.config import AppConfig
from shared.platform import registry

T = "00000000-0000-0000-0000-000000000009"
_MODULE = "fake_platform_for_m2"


class FakeClient:
    def __init__(self, cfg, app):
        self.cfg, self.app, self.closed = cfg, app, 0

    @classmethod
    def from_app(cls, cfg, app):
        return cls(cfg, app)

    async def aclose(self):
        self.closed += 1


@pytest.fixture
def fake_spec(monkeypatch):
    mod = types.ModuleType(_MODULE)
    mod.FakeClient = FakeClient
    monkeypatch.setitem(sys.modules, _MODULE, mod)
    spec = dataclasses.replace(
        registry.get("sentinel_arm"),
        name="fakeplat",
        client=f"{_MODULE}:FakeClient",
        group=None,
        ctx_ro=(("FAKEPLAT_RO",), ("FAKEPLAT_RW",)),
        ctx_rw=(("FAKEPLAT_RW",), ("FAKEPLAT_RO",)),
        ctx_what="Fake client",
        required_keys=(),
    )
    monkeypatch.setattr(registry, "PLATFORMS", registry.PLATFORMS + (spec,))
    return spec


@pytest.fixture
def apps(monkeypatch):
    calls: list[tuple] = []

    def fake(tenant, cid, secret, cfg=None):
        calls.append((tenant, cid, secret))
        return ("app", tenant, cid)

    monkeypatch.setattr("shared.addons.context.get_confidential_app", fake)
    return calls


_ENV = {
    "FAKEPLAT_RO_CLIENT_ID": "fid", "FAKEPLAT_RO_CLIENT_SECRET": "fsec", "DEFENDER_TENANT_ID": T,
}


@pytest.mark.asyncio
async def test_fake_platform_is_constructed_in_from_env(fake_spec, apps):
    ctx = await AddonContext.from_env(AppConfig(), env=_ENV)
    client = ctx.client("fakeplat")
    assert isinstance(client, FakeClient)
    assert client.app == ("app", T, "fid")
    assert (T, "fid", "fsec") in apps
    assert "fakeplat" not in ctx.missing


@pytest.mark.asyncio
async def test_fake_platform_is_closed_in_aclose(fake_spec, apps):
    ctx = await AddonContext.from_env(AppConfig(), env=_ENV)
    client = ctx.client("fakeplat")
    await ctx.aclose()
    assert client.closed == 1


@pytest.mark.asyncio
async def test_unconfigured_fake_platform_is_listed_in_missing(fake_spec, apps):
    ctx = await AddonContext.from_env(AppConfig(), env={})
    assert "fakeplat" in ctx.missing and ctx.missing["fakeplat"]
    with pytest.raises(MissingCredentialsError) as ei:
        ctx.client("fakeplat")
    assert str(ei.value) == ctx.missing["fakeplat"]
    assert ei.value.platform == "fakeplat"


@pytest.mark.asyncio
async def test_fake_platform_respects_the_platforms_restriction(fake_spec, apps, caplog):
    caplog.set_level(logging.WARNING)
    env = {**_ENV, "FAKEPLAT_RW_CLIENT_ID": "x", "FAKEPLAT_RW_CLIENT_SECRET": "y"}
    ctx = await AddonContext.from_env(AppConfig(), env=env, platforms=("graph",))
    assert "fakeplat" not in ctx.missing
    with pytest.raises(MissingCredentialsError, match="fakeplat not declared by this caller"):
        ctx.client("fakeplat")
    declared = await AddonContext.from_env(AppConfig(), env=env, platforms=("fakeplat",))
    assert isinstance(declared.client("fakeplat"), FakeClient)


@pytest.mark.asyncio
async def test_unknown_name_is_still_a_value_error_without_the_fake(apps):
    ctx = await AddonContext.from_env(AppConfig(), env={})
    with pytest.raises(ValueError, match="unknown platform 'fakeplat'"):
        ctx.client("fakeplat")
