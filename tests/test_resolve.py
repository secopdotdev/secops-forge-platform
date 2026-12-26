"""Adversarial / property tests for shared.resolve — the security-critical core.

These lock the invariants the 3-lens adversarial review flagged as launch-blocking
-- the classifier is priority-ordered with cross-type fallback (RES-05),
dedupe is per-(platform,tenant,native_id) and NEVER hostname (RES-03), an errored
source can never look like "verified unique" (RES-02), zero/ambiguous matches refuse
loudly (RES-06), and require_unique never auto-picks for a destructive action.

All hermetic — no network, no credentials. Providers are async mocks.
"""
from __future__ import annotations

import pytest

from shared.config import AppConfig
from shared.resolve import (
    AmbiguousMatchError,
    Classification,
    IncompleteSearchError,
    NoMatchError,
    Platform,
    ResolvedIdentity,
    ResolveResult,
    SourceOutcome,
    bind_provider,
    build_device_providers,
    build_user_providers,
    classify,
    make_defender_device_provider,
    make_falcon_device_provider,
    make_graph_user_provider,
    require_unique,
    resolve_device,
)


# ── helpers ─────────────────────────────────────────────────────────────────

def _ident(platform: Platform = "defender", tenant_id: str = "t-a", tenant_name: str = "Alpha",
           native_id: str = "A" * 40, **kw: str) -> ResolvedIdentity:
    return ResolvedIdentity(platform=platform, tenant_id=tenant_id, tenant_name=tenant_name,
                            native_id=native_id, **kw)


def _provider(source: str, *, matches: object = None, error: object = None):
    async def fn(_identifier: str, _cls: Classification) -> SourceOutcome:
        if error is not None:
            raise error  # type: ignore[misc]
        st = "matched" if matches else "no_match"
        return SourceOutcome(source=source, status=st, matches=list(matches or []))  # type: ignore[arg-type]
    return bind_provider(fn, source)


def _raising_provider(source: str, exc: Exception):
    async def fn(_identifier: str, _cls: Classification) -> SourceOutcome:
        raise exc
    return bind_provider(fn, source)


# ── classify: priority order + ambiguity + IP + override (RES-05) ────────────

@pytest.mark.parametrize("value,kind", [
    ("jdoe@contoso.com", "user"),
    ("jane.doe@contoso.com", "user"),
    ("10.10.1.5", "ip"),
    ("fe80::1", "ip"),
    ("a" * 40, "defender_id"),
    ("A1B2C3D4" * 5, "defender_id"),      # 40 hex, upper
    ("b" * 32, "falcon_aid"),
    ("host01.ad.contoso.com", "fqdn"),
    ("host01", "ambiguous"),
    ("jane.doe", "fqdn"),                  # dotted → fqdn primary, but carries user alternate
])
def test_classify_primary_kind(value, kind):
    assert classify(value).kind == kind


def test_at_sign_beats_everything():
    # An '@' wins even if the local part looks hostname-ish.
    assert classify("host.name@corp.com").kind == "user"


def test_ip_literal_is_not_an_fqdn():
    # A dotted IP must not be absorbed into the FQDN branch (RES-05 IP branch).
    c = classify("192.168.0.10")
    assert c.kind == "ip"
    assert not c.resolve_device and not c.resolve_user


def test_dotted_username_has_user_alternate():
    # `first.last` classifies fqdn but MUST retry as a user on zero device matches.
    c = classify("jane.doe")
    assert c.kind == "fqdn"
    assert "user" in c.alternates
    assert c.resolve_user  # cross-type fallback available


def test_ambiguous_bare_token_fans_to_both():
    c = classify("host01")
    assert c.resolve_device and c.resolve_user
    assert c.confidence == "low"


def test_fqdn_device_forms_try_fqdn_then_short_then_lower():
    forms = classify("HOST01.ad.contoso.com").device_forms
    assert forms[0] == "HOST01.ad.contoso.com"      # original FQDN first
    assert "HOST01" in forms                           # short label
    assert "host01.ad.contoso.com" in forms          # lowercased (RES-08)


@pytest.mark.parametrize("override,kind", [
    ("defender-id", "defender_id"), ("falcon-aid", "falcon_aid"),
    ("fqdn", "fqdn"), ("host", "ambiguous"), ("user", "user"),
])
def test_type_override_bypasses_guesser(override, kind):
    # A hostname forced to --type user must classify as user, not fqdn.
    assert classify("anything.that.looks.like.fqdn", override=override).kind == kind


def test_empty_identifier_rejected():
    with pytest.raises(ValueError):
        classify("   ")


# ── dedupe: per (platform,tenant,native_id), NEVER hostname (RES-03) ─────────

def test_same_hostname_different_tenants_are_two_matches():
    # THE wrong-tenant-collapse guard: identical hostname/label, different tenants.
    a = _ident(tenant_id="t-a", tenant_name="Alpha", native_id="A" * 40, label="web-01")
    b = _ident(tenant_id="t-b", tenant_name="Bravo", native_id="B" * 40, label="web-01")
    res = ResolveResult.from_outcomes("web-01", [
        SourceOutcome(source="defender/Alpha", status="matched", matches=[a]),
        SourceOutcome(source="defender/Bravo", status="matched", matches=[b]),
    ])
    assert len(res.matched) == 2  # never collapsed on the shared hostname


def test_same_device_two_platforms_are_two_matches():
    # Same physical host on Defender AND Falcon = two native ids, two matches.
    d = _ident(platform="defender", native_id="D" * 40, label="host1")
    f = _ident(platform="falcon", native_id="f" * 32, label="host1")
    res = ResolveResult.from_outcomes("host1", [
        SourceOutcome(source="defender/Alpha", status="matched", matches=[d]),
        SourceOutcome(source="falcon/CID1", status="matched", matches=[f]),
    ])
    keys = {m.dedupe_key for m in res.matched}
    assert keys == {("defender", "t-a", "D" * 40), ("falcon", "t-a", "f" * 32)}


def test_true_duplicate_same_key_is_deduped_once():
    a = _ident(native_id="A" * 40)
    dup = _ident(native_id="A" * 40)
    res = ResolveResult.from_outcomes("x", [
        SourceOutcome(source="s1", status="matched", matches=[a]),
        SourceOutcome(source="s2", status="matched", matches=[dup]),
    ])
    assert len(res.matched) == 1


def test_resolved_identity_is_immutable():
    m = _ident()
    with pytest.raises(Exception):
        m.native_id = "hacked"  # frozen model — RES-04


# ── require_unique: tri-state refusals ───────────────────────────────────────

def test_single_clean_match_returns_identity():
    res = ResolveResult.from_outcomes("x", [
        SourceOutcome(source="s1", status="matched", matches=[_ident()]),
        SourceOutcome(source="s2", status="no_match"),
    ])
    got = require_unique(res, destructive=True)
    assert got.native_id == "A" * 40


def test_errored_source_refuses_even_with_one_match():
    # RES-02: an incomplete search is NOT a verified-unique search.
    res = ResolveResult.from_outcomes("x", [
        SourceOutcome(source="defender/Alpha", status="matched", matches=[_ident()]),
        SourceOutcome(source="defender/Bravo", status="error", error="AADSTS700016"),
    ])
    with pytest.raises(IncompleteSearchError) as ei:
        require_unique(res, destructive=True)
    assert "Bravo" in str(ei.value)


def test_zero_match_refuses_loudly():
    res = ResolveResult.from_outcomes("typo-host", [
        SourceOutcome(source="s1", status="no_match"),
        SourceOutcome(source="s2", status="no_match"),
    ])
    with pytest.raises(NoMatchError) as ei:
        require_unique(res, destructive=True)
    assert "0 targets matched" in str(ei.value)


def test_multi_match_refuses_and_names_tenants():
    a = _ident(tenant_name="Alpha", native_id="A" * 40, label="web-01")
    b = _ident(tenant_name="Bravo", tenant_id="t-b", native_id="B" * 40, label="web-01")
    res = ResolveResult.from_outcomes("web-01", [
        SourceOutcome(source="defender/Alpha", status="matched", matches=[a]),
        SourceOutcome(source="defender/Bravo", status="matched", matches=[b]),
    ])
    with pytest.raises(AmbiguousMatchError) as ei:
        require_unique(res, destructive=True)
    msg = str(ei.value)
    assert "Alpha" in msg and "Bravo" in msg  # confirm prompt names tenants (RES-04)


def test_errored_source_wins_over_multi_match():
    # If any source errored we must refuse for incompleteness first, not report ambiguity
    # from a partial set — the strongest safety signal takes precedence.
    a = _ident(native_id="A" * 40)
    b = _ident(tenant_id="t-b", native_id="B" * 40)
    res = ResolveResult.from_outcomes("x", [
        SourceOutcome(source="s1", status="matched", matches=[a]),
        SourceOutcome(source="s2", status="matched", matches=[b]),
        SourceOutcome(source="s3", status="error", error="boom"),
    ])
    with pytest.raises(IncompleteSearchError):
        require_unique(res, destructive=True)


# ── orchestrator: fan-out is error-aware, never swallows (RES-02) ────────────

@pytest.mark.asyncio
async def test_fan_out_preserves_a_raising_provider_as_error():
    good = _provider("defender/Alpha", matches=[_ident()])
    bad = _raising_provider("defender/Bravo", RuntimeError("token expired"))
    res = await resolve_device("host1", providers=[good, bad])
    assert res.errored_sources == ["defender/Bravo"]      # not silently dropped
    assert len(res.searched) == 2
    with pytest.raises(IncompleteSearchError):
        require_unique(res, destructive=True)


@pytest.mark.asyncio
async def test_fan_out_all_clean_single_match():
    good = _provider("defender/Alpha", matches=[_ident()])
    empty = _provider("defender/Bravo")
    res = await resolve_device("host1", providers=[good, empty])
    assert not res.errored_sources
    assert require_unique(res, destructive=True).tenant_name == "Alpha"


@pytest.mark.asyncio
async def test_fan_out_across_tenants_multi_match_refused():
    p1 = _provider("defender/Alpha", matches=[_ident(tenant_name="Alpha", native_id="A" * 40)])
    p2 = _provider("defender/Bravo", matches=[_ident(tenant_id="t-b", tenant_name="Bravo", native_id="B" * 40)])
    res = await resolve_device("web-01", providers=[p1, p2])
    assert len(res.matched) == 2
    with pytest.raises(AmbiguousMatchError):
        require_unique(res, destructive=True)


# ── live providers (RES-07, D2) — hermetic: httpx/MSAL/FalconPy all mocked ──

class _FakeResp:
    def __init__(self, status_code: int, js: object) -> None:
        self.status_code = status_code
        self._js = js
        self.text = str(js)

    def json(self) -> object:
        return self._js


class _FakeAsyncClient:
    """Fake httpx.AsyncClient — `handler(params) -> (status_code, json_body)`."""

    def __init__(self, handler):
        self._handler = handler
        self.calls: list[dict] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def get(self, url, headers=None, params=None):
        self.calls.append({"url": url, "headers": headers, "params": params})
        status, js = self._handler(params)
        return _FakeResp(status, js)


class _FakeHosts:
    """Fake FalconPy Hosts service class — the only two methods the resolver calls."""

    def __init__(self, ids_by_filter: dict[str, list[str]], details_by_id: dict[str, dict],
                 query_status: int = 200, details_status: int = 200) -> None:
        self._ids = ids_by_filter
        self._details = details_by_id
        self._query_status = query_status
        self._details_status = details_status
        self.query_calls: list[str] = []

    def query_devices_by_filter(self, filter: str, limit: int = 50) -> dict:
        self.query_calls.append(filter)
        if self._query_status != 200:
            return {"status_code": self._query_status, "body": {"errors": [{"message": "boom"}]}}
        return {"status_code": 200, "body": {"resources": self._ids.get(filter, [])}}

    def get_device_details_v2(self, ids: list[str]) -> dict:
        if self._details_status != 200:
            return {"status_code": self._details_status, "body": {"errors": [{"message": "boom"}]}}
        resources = [self._details[i] for i in ids if i in self._details]
        return {"status_code": 200, "body": {"resources": resources}}


async def _fake_token() -> str:
    return "fake-token"


# ── defender provider ────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_defender_provider_maps_200_payload_to_resolved_identity():
    payload = {"value": [{
        "id": "m" * 40, "computerDnsName": "host1.corp.com",
        "lastSeen": "2026-01-01T00:00:00Z", "healthStatus": "Active",
    }]}
    client = _FakeAsyncClient(lambda params: (200, payload))
    provider = make_defender_device_provider(
        tenant_id="t-a", tenant_name="Alpha",
        get_token=_fake_token, client_factory=lambda: client,
    )
    cls = classify("host1.corp.com")
    outcome = await provider("host1.corp.com", cls)

    assert outcome.status == "matched"
    assert len(outcome.matches) == 1
    m = outcome.matches[0]
    assert m.platform == "defender"
    assert m.tenant_id == "t-a" and m.tenant_name == "Alpha"
    assert m.native_id == "m" * 40
    assert m.label == "host1.corp.com"
    assert m.health == "Active"
    # Never log token material into any operator-visible surface -- the actual
    # leak vector is SourceOutcome.error / str(outcome), not the outgoing
    # request params (those were never a plausible leak point).
    assert "fake-token" not in (outcome.error or "")
    assert "fake-token" not in str(outcome)


@pytest.mark.asyncio
async def test_defender_provider_token_acquisition_failure_never_leaks_secret():
    # RES-07 T-02-07-6: a raised MSAL/token exception can embed diagnostic text
    # that itself contains secret material -- the provider must never let that
    # raw exception text reach SourceOutcome.error, only the exception TYPE.
    marker = "SECRET-MARKER-shhh-do-not-leak"

    async def _raising_token() -> str:
        raise RuntimeError(f"MSAL failed, client_secret={marker}")

    client = _FakeAsyncClient(lambda params: (200, {"value": []}))
    provider = make_defender_device_provider(
        tenant_id="t-a", tenant_name="Alpha",
        get_token=_raising_token, client_factory=lambda: client,
    )
    outcome = await provider("host1.corp.com", classify("host1.corp.com"))

    assert outcome.status == "error"          # still tri-state, never no_match
    assert marker not in (outcome.error or "")
    assert marker not in str(outcome)
    assert client.calls == []                 # never even reached the HTTP call


@pytest.mark.asyncio
async def test_defender_provider_non_200_becomes_error_outcome():
    client = _FakeAsyncClient(lambda params: (500, {"error": "boom"}))
    provider = make_defender_device_provider(
        tenant_id="t-a", tenant_name="Alpha",
        get_token=_fake_token, client_factory=lambda: client,
    )
    outcome = await provider("host1.corp.com", classify("host1.corp.com"))
    assert outcome.status == "error"
    assert outcome.error is not None and "500" in outcome.error
    assert not outcome.matches


@pytest.mark.asyncio
async def test_defender_provider_skips_non_device_identifier():
    # A pure user identifier ('@') never triggers a Defender network call.
    client = _FakeAsyncClient(lambda params: (200, {"value": []}))
    provider = make_defender_device_provider(
        tenant_id="t-a", tenant_name="Alpha",
        get_token=_fake_token, client_factory=lambda: client,
    )
    outcome = await provider("jane@corp.com", classify("jane@corp.com"))
    assert outcome.status == "no_match"
    assert client.calls == []


# ── defender_id direct-lookup probe (D-07) ───────────────────────────────

@pytest.mark.asyncio
async def test_defender_id_probe_direct_get_no_filter():
    machine_id = "a" * 40
    payload = {
        "id": machine_id, "computerDnsName": "host1.corp.com",
        "lastSeen": "2026-01-01T00:00:00Z", "healthStatus": "Active",
    }
    client = _FakeAsyncClient(lambda params: (200, payload))
    provider = make_defender_device_provider(
        tenant_id="t-a", tenant_name="Alpha", get_token=_fake_token, client_factory=lambda: client,
    )
    cls = classify(machine_id)
    assert cls.kind == "defender_id"
    outcome = await provider(machine_id, cls)

    assert outcome.status == "matched"
    assert len(outcome.matches) == 1
    m = outcome.matches[0]
    assert m.native_id == machine_id
    assert m.tenant_id == "t-a"
    # A direct resource fetch (path-addressed), NEVER a $filter query for this branch.
    assert client.calls[0]["url"].endswith(f"/machines/{machine_id}")
    assert all(c["params"] is None for c in client.calls)


@pytest.mark.asyncio
async def test_defender_id_probe_404_is_no_match_not_error():
    machine_id = "b" * 40
    client = _FakeAsyncClient(lambda params: (404, {}))
    provider = make_defender_device_provider(
        tenant_id="t-a", tenant_name="Alpha", get_token=_fake_token, client_factory=lambda: client,
    )
    outcome = await provider(machine_id, classify(machine_id))
    # A device simply absent from THIS tenant is expected, not an error -- it must
    # never poison D-11's degraded-tenant signal.
    assert outcome.status == "no_match"


@pytest.mark.asyncio
async def test_defender_id_probe_403_is_error_with_status_in_message():
    machine_id = "c" * 40
    client = _FakeAsyncClient(lambda params: (403, {"error": "forbidden"}))
    provider = make_defender_device_provider(
        tenant_id="t-a", tenant_name="Alpha", get_token=_fake_token, client_factory=lambda: client,
    )
    outcome = await provider(machine_id, classify(machine_id))
    assert outcome.status == "error"
    assert outcome.error is not None and "403" in outcome.error


@pytest.mark.asyncio
async def test_hostname_path_is_byte_for_byte_unchanged_by_the_id_probe_addition():
    payload = {"value": [{"id": "m" * 40, "computerDnsName": "host1.corp.com"}]}
    client = _FakeAsyncClient(lambda params: (200, payload))
    provider = make_defender_device_provider(
        tenant_id="t-a", tenant_name="Alpha", get_token=_fake_token, client_factory=lambda: client,
    )
    outcome = await provider("host1.corp.com", classify("host1.corp.com"))
    assert outcome.status == "matched"
    assert client.calls[0]["params"] is not None
    assert "computerDnsName eq" in client.calls[0]["params"]["$filter"]


# ── falcon provider (sync FalconPy -> executor) ──────────────────────────

@pytest.mark.asyncio
async def test_falcon_provider_maps_200_payload_to_resolved_identity():
    hosts = _FakeHosts(
        ids_by_filter={"hostname:'host1'": ["a" * 32]},
        details_by_id={"a" * 32: {
            "device_id": "a" * 32, "hostname": "host1", "cid": "cid-x", "status": "normal",
        }},
    )
    provider = make_falcon_device_provider(hosts_factory=lambda: hosts, tenant_name="Falcon")
    outcome = await provider("host1", classify("host1"))

    assert outcome.status == "matched"
    m = outcome.matches[0]
    assert m.platform == "falcon"
    assert m.native_id == "a" * 32
    assert m.tenant_id == "cid-x"          # real CID from the payload wins over the label default


@pytest.mark.asyncio
async def test_falcon_provider_non_200_becomes_error_outcome():
    hosts = _FakeHosts(ids_by_filter={}, details_by_id={}, query_status=500)
    provider = make_falcon_device_provider(hosts_factory=lambda: hosts, tenant_name="Falcon")
    outcome = await provider("host1", classify("host1"))
    assert outcome.status == "error"
    assert not outcome.matches


@pytest.mark.asyncio
async def test_falcon_provider_zero_ids_is_no_match_not_error():
    hosts = _FakeHosts(ids_by_filter={}, details_by_id={})
    provider = make_falcon_device_provider(hosts_factory=lambda: hosts, tenant_name="Falcon")
    outcome = await provider("host1", classify("host1"))
    assert outcome.status == "no_match"


# ── graph user provider ──────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_graph_provider_maps_200_payload_to_resolved_identity():
    payload = {"value": [{"id": "u-1", "userPrincipalName": "jane.doe@corp.com"}]}
    client = _FakeAsyncClient(lambda params: (200, payload))
    provider = make_graph_user_provider(
        tenant_id="t-a", tenant_name="Alpha",
        get_token=_fake_token, client_factory=lambda: client,
    )
    outcome = await provider("jane.doe@corp.com", classify("jane.doe@corp.com"))

    assert outcome.status == "matched"
    m = outcome.matches[0]
    assert m.platform == "graph"
    assert m.native_id == "u-1"
    assert m.label == "jane.doe@corp.com"
    # Eventual-consistency headers required for the OR-across-properties filter.
    assert client.calls[0]["headers"]["ConsistencyLevel"] == "eventual"


@pytest.mark.asyncio
async def test_graph_provider_non_200_becomes_error_outcome():
    client = _FakeAsyncClient(lambda params: (403, {"error": "forbidden"}))
    provider = make_graph_user_provider(
        tenant_id="t-a", tenant_name="Alpha",
        get_token=_fake_token, client_factory=lambda: client,
    )
    outcome = await provider("jane.doe@corp.com", classify("jane.doe@corp.com"))
    assert outcome.status == "error"
    assert outcome.error is not None and "403" in outcome.error


@pytest.mark.asyncio
async def test_graph_provider_skips_non_user_identifier():
    # A pure Defender-machine-id identifier never triggers a Graph network call.
    client = _FakeAsyncClient(lambda params: (200, {"value": []}))
    provider = make_graph_user_provider(
        tenant_id="t-a", tenant_name="Alpha",
        get_token=_fake_token, client_factory=lambda: client,
    )
    outcome = await provider("a" * 40, classify("a" * 40))
    assert outcome.status == "no_match"
    assert client.calls == []


# ── builders: env -> fanned-out provider lists (RO-only, D2) ────────────

_FAKE_CFG = AppConfig()


def test_build_device_providers_skips_absent_creds(monkeypatch):
    for k in ("DEFENDER_RO_CLIENT_ID", "DEFENDER_RO_CLIENT_SECRET",
              "FALCON_RO_CLIENT_ID", "FALCON_RO_CLIENT_SECRET"):
        monkeypatch.delenv(k, raising=False)
    assert build_device_providers(cfg=_FAKE_CFG) == []


def test_build_user_providers_skips_absent_creds(monkeypatch):
    for k in ("GRAPH_RO_CLIENT_ID", "GRAPH_RO_CLIENT_SECRET"):
        monkeypatch.delenv(k, raising=False)
    assert build_user_providers(cfg=_FAKE_CFG) == []


def test_build_device_providers_never_reads_rw_creds(monkeypatch):
    # D2 (RO-only): even if RW creds happen to be set, the builder must not use
    # them -- it reads only DEFENDER_RO_*/FALCON_RO_* names.
    monkeypatch.setenv("DEFENDER_RW_CLIENT_ID", "rw-id")
    monkeypatch.setenv("DEFENDER_RW_CLIENT_SECRET", "rw-secret")
    monkeypatch.delenv("DEFENDER_RO_CLIENT_ID", raising=False)
    monkeypatch.delenv("DEFENDER_RO_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("FALCON_RO_CLIENT_ID", raising=False)
    monkeypatch.delenv("FALCON_RO_CLIENT_SECRET", raising=False)
    assert build_device_providers(cfg=_FAKE_CFG) == []


def test_build_device_providers_one_per_tenant_when_configured(monkeypatch):
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "d-id")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "d-secret")
    monkeypatch.setenv("AZURE_TENANT_IDS", "t-a,t-b")
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_1", "t-a")
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_1_NAME", "Alpha")
    monkeypatch.delenv("FALCON_RO_CLIENT_ID", raising=False)
    monkeypatch.delenv("FALCON_RO_CLIENT_SECRET", raising=False)

    providers = build_device_providers(cfg=_FAKE_CFG)

    assert len(providers) == 2
    names = {getattr(p, "source_name") for p in providers}
    assert names == {"defender/Alpha", "defender/tenant name not set"}  # named tenant vs. the neutral label (an id is never shown)


def test_build_user_providers_falls_back_to_single_tenant(monkeypatch):
    monkeypatch.setenv("GRAPH_RO_CLIENT_ID", "g-id")
    monkeypatch.setenv("GRAPH_RO_CLIENT_SECRET", "g-secret")
    monkeypatch.delenv("AZURE_TENANT_IDS", raising=False)
    monkeypatch.setenv("GRAPH_TENANT_ID", "t-graph")

    providers = build_user_providers(cfg=_FAKE_CFG)

    assert len(providers) == 1
    assert getattr(providers[0], "source_name") == "graph/tenant name not set"


# ── end-to-end: resolve_device across a matching tenant + an erroring tenant ─

@pytest.mark.asyncio
async def test_resolve_device_matched_plus_errored_tenant_is_tri_state():
    good = _provider("defender/Alpha", matches=[_ident(tenant_name="Alpha", native_id="A" * 40)])
    bad = _raising_provider("falcon/Bravo", RuntimeError("AADSTS700016"))
    res = await resolve_device("host1", providers=[good, bad])

    assert len(res.matched) == 1
    assert res.errored_sources == ["falcon/Bravo"]
    assert set(res.searched) == {"defender/Alpha", "falcon/Bravo"}
    with pytest.raises(IncompleteSearchError):
        require_unique(res, destructive=True)


@pytest.mark.asyncio
async def test_real_defender_providers_two_tenants_same_hostname_refuses_ambiguous():
    # The tenant-pin invariant (RES-03/T-02-07-1), proven through the REAL
    # provider layer -- not hand-built SourceOutcomes -- with two independent
    # `make_defender_device_provider` instances bound to two different tenants,
    # both matching the SAME computerDnsName. require_unique must refuse and
    # name BOTH tenants in the refusal.
    payload_alpha = {"value": [{
        "id": "a" * 40, "computerDnsName": "web-01", "healthStatus": "Active",
    }]}
    payload_bravo = {"value": [{
        "id": "b" * 40, "computerDnsName": "web-01", "healthStatus": "Active",
    }]}
    client_alpha = _FakeAsyncClient(lambda params: (200, payload_alpha))
    client_bravo = _FakeAsyncClient(lambda params: (200, payload_bravo))

    provider_alpha = make_defender_device_provider(
        tenant_id="t-alpha", tenant_name="Alpha",
        get_token=_fake_token, client_factory=lambda: client_alpha,
    )
    provider_bravo = make_defender_device_provider(
        tenant_id="t-bravo", tenant_name="Bravo",
        get_token=_fake_token, client_factory=lambda: client_bravo,
    )

    res = await resolve_device("web-01", providers=[provider_alpha, provider_bravo])

    assert len(res.matched) == 2  # never collapsed despite the shared hostname
    with pytest.raises(AmbiguousMatchError) as ei:
        require_unique(res, destructive=True)
    msg = str(ei.value)
    assert "Alpha" in msg and "Bravo" in msg
