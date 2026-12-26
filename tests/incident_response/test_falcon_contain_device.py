"""FQL injection tests for incident-response/falcon-contain-device.py.

Verifies the injection-safety property once enforced by the (now-deleted, replaced by
shared.resolve) inline `_lookup_device_ids`: a hostname carrying
FQL metacharacters must NEVER reach a live Falcon `query_devices_by_filter` call. That
property now lives in `shared.resolve`'s Falcon provider (`is_fql_safe`/
`escape_fql_literal`, see shared/resolve.py::_falcon_lookup_sync) -- these tests prove
it end-to-end through this script's SUBMIT-only resolution wiring
(`_resolve_hostnames_via_shared`), which is what actually sits between operator input
and the Falcon API in this script now.

An unsafe hostname surfaces as a loud, non-destructive refusal (0 matches -> NoMatchError
-> an error row) rather than a raised ValueError -- the property (no injection reaches
the API) is preserved; only the failure shape changed with the new shared resolver.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

# Hyphenated filenames can't be imported directly — use importlib.
_SCRIPT = Path(__file__).resolve().parent.parent.parent / "incident-response" / "falcon-contain-device.py"


def _load():
    spec = importlib.util.spec_from_file_location("falcon_contain_device", _SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _SpyHosts:
    """Fake FalconPy Hosts service class that records every query filter it receives."""

    def __init__(self) -> None:
        self.query_calls: list[str] = []

    def query_devices_by_filter(self, filter: str, limit: int = 50) -> dict:
        self.query_calls.append(filter)
        return {"status_code": 200, "body": {"resources": []}}

    def get_device_details_v2(self, ids: list[str]) -> dict:
        return {"status_code": 200, "body": {"resources": []}}


@pytest.mark.asyncio
@pytest.mark.parametrize("hostname", ["host'evil", "C:\\\\computer", "host\nevil"])
async def test_fql_unsafe_hostname_never_reaches_falcon_query(hostname, monkeypatch):
    """An unsafe hostname must never reach `query_devices_by_filter` -- it is refused
    (0 matches, a loud error row) before any live FQL call is made."""
    mod = _load()
    from shared.resolve import make_falcon_device_provider

    spy = _SpyHosts()
    provider = make_falcon_device_provider(hosts_factory=lambda: spy, tenant_name="Falcon")
    monkeypatch.setattr(mod, "build_device_providers", lambda: [provider])

    resolved, error_rows = await mod._resolve_hostnames_via_shared([hostname], "contain")

    assert resolved == {}
    assert len(error_rows) == 1 and error_rows[0]["status"] == "error"
    assert spy.query_calls == []   # the unsafe hostname never reached the live FQL query


@pytest.mark.asyncio
async def test_fql_safe_hostname_reaches_falcon_query_and_resolves(monkeypatch):
    """Sanity check: a SAFE hostname does reach the live query and resolves normally --
    proves the refusal above is specific to the unsafe input, not a blanket failure."""
    mod = _load()
    from shared.resolve import make_falcon_device_provider

    class _MatchingHosts(_SpyHosts):
        def query_devices_by_filter(self, filter: str, limit: int = 50) -> dict:
            super().query_devices_by_filter(filter, limit)
            return {"status_code": 200, "body": {"resources": ["a" * 32]}}

        def get_device_details_v2(self, ids: list[str]) -> dict:
            return {"status_code": 200, "body": {"resources": [
                {"device_id": "a" * 32, "hostname": "MACHINE01", "cid": "cid-1", "status": "normal"},
            ]}}

    spy = _MatchingHosts()
    provider = make_falcon_device_provider(hosts_factory=lambda: spy, tenant_name="Falcon")
    monkeypatch.setattr(mod, "build_device_providers", lambda: [provider])

    resolved, error_rows = await mod._resolve_hostnames_via_shared(["MACHINE01"], "contain")

    assert resolved == {"MACHINE01": "a" * 32}
    assert error_rows == []
    assert spy.query_calls   # the safe hostname DID reach the live FQL query
