"""A malformed probe row (shape violation) is skipped and shown as "Could not check" with a FIXED one-line reason;
it never crashes a health refresh, never echoes its content, and the other rows still render. Class-level: every
entry point that reads stored or serialised rows is run against every malformed shape."""
from __future__ import annotations

import asyncio
import copy
import json
import re
from dataclasses import asdict

import pytest

from api import tools
from shared import health_view as hv
from shared.platform import health_probes as hp
from shared.platform import scope_manifest as sm
from shared.platform import user_probes

MARK = "ZZ-ROW-CONTENT-MARKER"
LINE = re.compile(r"^[^\n]+: [^\n]+(\.|…) Fix: [^\n]+$")


def _good(product="graph", credential="DEFENDER_RO", bundle="ro", status="ok") -> dict:
    return asdict(hp.ProbeResult(product, None, None, status, "read succeeded.", 5, (), None, credential, bundle,
                                 "Defender app", "configured label"))


def _user_good() -> dict:
    return asdict(hp.ProbeResult("signed_in_user", None, None, "ok", "Microsoft Graph via signed-in user (App): ok.",
                                 None, (), None, "SIGNED_IN_USER", "user", "App", "configured label"))


def _with(**kw) -> dict:
    return {**_good(), **kw}


def _without(key) -> dict:
    row = _good()
    del row[key]
    return row


MALFORMED = {
    "non-dict": MARK,
    "none-row": None,
    "int-row": 7,
    "list-row": [MARK],
    "unknown-status": _with(status=MARK),
    "int-status": _with(status=3),
    "none-status": _with(status=None),
    "via-none": _with(via=None),
    "via-bad-item": _with(via=[[MARK]]),
    "via-str": _with(via=MARK),
    "required-none": _with(required=None),
    "required-bad-item": _with(required=[[MARK]]),
    "untested-bad-item": _with(untested=[MARK]),
    "missing-product": _without("product"),
    "missing-status": _without("status"),
    "missing-detail": _without("detail"),
    "int-product": _with(product=5),
    "int-detail": _with(detail=5),
    "int-credential": _with(credential=5),
    "int-bundle": _with(bundle=5),
    "required-int-name": _with(required=[[5, "k", True]]),
    "required-unhashable-name": _with(required=[[["x"], "k", True]]),
    "required-bad-kind": _with(required=[["n", 5, True]]),
    "via-unhashable": _with(via=[[["x"], ["x"], ["x"]]]),
    "via-int-item": _with(via=[[1, 2, 3]]),
    "untested-int-item": _with(untested=[[1, 2]]),
    "int-tenant-id": _with(tenant_id=5),
    "list-tenant-id": _with(tenant_id=["x"]),
    "int-tenant-name": _with(tenant_name=5),
    "int-app-name": _with(app_name=5),
    "int-app-name-source": _with(app_name_source=5),
    "unhashable-product": _with(product=[MARK]),
}
ROWS = pytest.mark.parametrize("bad", MALFORMED.values(), ids=MALFORMED.keys())


def _roundtrip(rows):
    return json.loads(json.dumps(rows))


def _no_echo(obj):
    assert MARK not in json.dumps(obj, default=str)


def test_json_round_tripped_good_rows_are_not_malformed():
    good = _roundtrip([_good(), _user_good()])
    assert hv.sanitize_rows(good) == good


@ROWS
def test_credential_summary_skips_the_bad_row(bad):
    out = hp.credential_summary([bad, _good()])
    assert out["DEFENDER_RO"]["status"] == "ok"
    (card,) = [c for k, c in out.items() if k != "DEFENDER_RO"]
    assert card["status"] == "not-checkable" and LINE.match(card["detail"])
    _no_echo(out)


@ROWS
def test_summary_skips_the_bad_row(bad):
    out = tools._summary([bad, _good()])
    assert out["graph"]["status"] == "ok"
    _no_echo(out)


@ROWS
def test_health_view_renders_the_other_rows(bad):
    view = tools._health_view([bad, _good()], "manual-all", "t", up=("ro",))
    assert view["ran"] and "graph" in view["products"] and view["summary"]["graph"]["status"] == "ok"
    assert view["credentials"]["DEFENDER_RO"]["status"] == "ok"
    assert any(c["status"] == "not-checkable" and LINE.match(c["detail"]) for c in view["credentials"].values())
    assert sum(1 for r in view["results"] if r["credential"] == "DEFENDER_RO") == 1
    _no_echo(view)
    json.dumps(view)


@ROWS
def test_kept_rows_does_not_crash_and_keeps_the_good_row(bad):
    kept = tools._kept_rows([bad, _good(), _good(bundle="rw", credential="X_RW")], ("ro",))
    assert [r["credential"] for r in kept if r["credential"] == "DEFENDER_RO"] == ["DEFENDER_RO"]
    assert all(r["credential"] != "X_RW" for r in kept)
    _no_echo(kept)


@ROWS
def test_get_health_check_last_serves_the_other_rows(bad, monkeypatch):
    monkeypatch.setattr(tools, "_unlocked_bundles", lambda: ("ro",))
    monkeypatch.setattr(tools, "_LAST_HEALTH_CHECK", {"results": _roundtrip([bad, _good()]), "trigger": "manual-all",
                                                       "at": "t"})
    view = asyncio.run(tools.health_check_last())
    assert view["ran"] and view["summary"]["graph"]["status"] == "ok"
    assert any(c["status"] == "not-checkable" for c in view["credentials"].values())
    _no_echo(view)


@ROWS
def test_build_view_renders_the_other_rows(bad):
    rows = _roundtrip([bad, _good(), _user_good()])
    run = {"ran": True, "trigger": "manual-all", "at": "t", "results": rows,
           "credentials": hp.credential_summary(rows), "tiers": {"ro": "tested"}}
    view = hv.build_view([], [], run, sm.MANIFEST)
    assert {c["credential"] for c in view["credentials"]} >= {"DEFENDER_RO", "SIGNED_IN_USER"}
    assert any(c["status_label"] == "Could not check" and LINE.match(c["detail"]) for c in view["credentials"])
    assert view["o365"]["delegated"]["state"] == "observed"
    assert set(view) == {"expiry", "platforms", "health_check", "credentials", "tiers", "o365"}
    _no_echo(view)


@ROWS
def test_build_view_without_credentials_still_survives_raw_results(bad):
    """The raw results alone (no precomputed credentials) must not crash the platform section."""
    run = {"ran": True, "trigger": "manual-all", "at": "t", "results": [bad, _good()], "credentials": {}, "tiers": {}}
    view = hv.build_view([], [], run, sm.MANIFEST)
    assert any(p["product"] == "graph" and p["probe"] for p in view["platforms"])
    _no_echo(view)


@ROWS
def test_o365_view_skips_a_malformed_user_row(bad):
    user_bad = bad if not isinstance(bad, dict) else {**bad, "bundle": user_probes.USER_BUNDLE}
    if hv.row_is_valid(user_bad):
        pytest.skip("the malformation was the bundle itself")
    out = hv.o365_view(_roundtrip([user_bad, _user_good()]))
    assert out["delegated"]["state"] == "observed"
    _no_echo(out)


@ROWS
def test_o365_view_with_only_a_bad_user_row_is_not_tested(bad):
    user_bad = bad if not isinstance(bad, dict) else {**bad, "bundle": user_probes.USER_BUNDLE}
    if hv.row_is_valid(user_bad):
        pytest.skip("the malformation was the bundle itself")
    out = hv.o365_view([user_bad])
    assert out["delegated"]["state"] == "not-tested"
    _no_echo(out)


CARD_BAD = {
    "non-mapping": MARK,
    "missing-key": {"bundle": "ro"},
    "int-status": {**hp.credential_summary([_good()])["DEFENDER_RO"], "status": 3},
    "via-none": {**hp.credential_summary([_good()])["DEFENDER_RO"], "via": None},
    "missing-none": {**hp.credential_summary([_good()])["DEFENDER_RO"], "missing": None},
}


@pytest.mark.parametrize("bad", CARD_BAD.values(), ids=CARD_BAD.keys())
def test_credential_cards_skip_a_malformed_entry(bad):
    good = hp.credential_summary([_good()])["DEFENDER_RO"]
    cards = hv.credential_cards({"BAD_ONE": bad, "DEFENDER_RO": good}, [], {})
    assert [c["credential"] for c in cards if c["status"] == "ok"] == ["DEFENDER_RO"]
    (flagged,) = [c for c in cards if c["status"] != "ok"]
    assert flagged["status_label"] == "Could not check" and LINE.match(flagged["detail"])
    _no_echo(cards)


def test_run_health_check_survives_a_malformed_stored_row(monkeypatch, tmp_path):
    """The stored rows are merged into the next run: a bad stored row must not crash that run."""
    import shared.audit as audit
    import api.secrets as s
    monkeypatch.setattr(audit, "_default_log_path", lambda: tmp_path / "audit.jsonl")
    monkeypatch.setattr(s, "ro_is_unlocked", lambda: True)
    monkeypatch.setattr(s, "rw_is_unlocked", lambda: False)
    monkeypatch.setattr(tools, "_HEALTH_CHECK_LOCK", asyncio.Lock())
    monkeypatch.setattr(tools, "_LAST_HEALTH_CHECK", {"results": [MARK, _with(product=None), _good(bundle="ro")],
                                                       "trigger": "manual-all", "at": "t"})

    async def fake_run(env, cfg, products=None, bundles=("ro",)):
        return [hp.ProbeResult("graph", None, None, "ok", "read succeeded.", 1, (), None, "DEFENDER_RO", "ro",
                               "Defender app", "configured label")]

    monkeypatch.setattr(hp, "run_probes", fake_run)
    view = asyncio.run(tools.run_health_check(["graph"], "manual-platform"))
    assert view["ran"] and view["summary"]["graph"]["status"] == "ok"
    _no_echo(view)


def test_a_rerun_clears_the_could_not_check_row(monkeypatch, tmp_path):
    """The placeholder says "run the health check again": a rerun (full or one platform) must drop it."""
    import shared.audit as audit
    import api.secrets as s
    monkeypatch.setattr(audit, "_default_log_path", lambda: tmp_path / "audit.jsonl")
    monkeypatch.setattr(s, "ro_is_unlocked", lambda: True)
    monkeypatch.setattr(s, "rw_is_unlocked", lambda: False)
    monkeypatch.setattr(tools, "_HEALTH_CHECK_LOCK", asyncio.Lock())
    monkeypatch.setattr(tools, "_LAST_HEALTH_CHECK", {"results": ["junk", _good(bundle="ro")], "trigger": "manual-all",
                                                       "at": "t"})

    async def fake_run(env, cfg, products=None, bundles=("ro",)):
        return [hp.ProbeResult("graph", None, None, "ok", "read succeeded.", 1, (), None, "DEFENDER_RO", "ro",
                               "Defender app", "configured label")]

    monkeypatch.setattr(hp, "run_probes", fake_run)
    for products, trigger in ((["graph"], "manual-platform"), (list(hp.platforms()), "manual-all")):
        monkeypatch.setattr(tools, "_LAST_HEALTH_CHECK", {"results": ["junk", _good(bundle="ro")],
                                                           "trigger": "manual-all", "at": "t"})
        view = asyncio.run(tools.run_health_check(products, trigger))
        assert all(r["credential"] != hv.UNREADABLE_CREDENTIAL for r in view["results"]), trigger
        assert hv.UNREADABLE_CREDENTIAL not in view["credentials"]


# ---- every key deleted, one at a time, from an ok row and from a missing-access row (B6 final review F1/F2) ----------
def _missing_access() -> dict:
    return asdict(hp.ProbeResult("graph", "tid-1", None, "missing-access", "Graph permission check failed: x. Fix: y.", 5,
                                 (("User.Read.All", "role", True), ("Foo", "role", False)), None, "DEFENDER_RO", "ro",
                                 "Defender app", "configured label", via=(("A", "B", "https://graph.microsoft.com"),),
                                 untested=(("N", "scp"),)))


_BASES = {"ok": _good, "missing-access": _missing_access}
# product/status/detail are what every consumer reads unconditionally: a row without one is replaced by the placeholder.
_REQUIRED_ROW_KEYS = {"product", "status", "detail"}
# Without a credential the row has no card to key by; without a bundle the route serves the "cleared" view (no row of an
# unlocked bundle). Both are valid rows that simply have no card.
_NO_CARD_KEYS = {"credential", "bundle"}
_ROW_DELETIONS = [(base, key) for base, make in _BASES.items() for key in make()]
_ROW_IDS = [f"{b}-without-{k}" for b, k in _ROW_DELETIONS]


def _row_minus(base, key) -> dict:
    row = _BASES[base]()
    del row[key]
    return row


@pytest.mark.parametrize("base,key", _ROW_DELETIONS, ids=_ROW_IDS)
def test_a_row_missing_any_key_never_raises_in_any_entry_point(base, key, monkeypatch):
    bad = _row_minus(base, key)
    required = key in _REQUIRED_ROW_KEYS
    assert hv.row_is_valid(bad) is not required
    rows = _roundtrip([bad, _user_good()])
    hp.credential_summary(rows)
    tools._summary(rows)
    tools._kept_rows(rows, ("ro",))
    view = tools._health_view(rows, "manual-all", "t", up=("ro",))
    json.dumps(view)
    assert (hv.UNREADABLE_CREDENTIAL in view["credentials"]) is required
    if not required:
        assert len(view["results"]) == 2
    if not required and key not in _NO_CARD_KEYS:
        assert view["credentials"]["DEFENDER_RO"]["status"] == base
    run = {"ran": True, "trigger": "manual-all", "at": "t", "results": rows,
           "credentials": hp.credential_summary(rows), "tiers": {"ro": "tested"}}
    for scopes in ([], sm.scope_status({}, None)):
        json.dumps(hv.build_view([], scopes, run, sm.MANIFEST))
        json.dumps(hv.build_view([], scopes, {**run, "credentials": {}}, sm.MANIFEST))
    hv.o365_view(rows)
    monkeypatch.setattr(tools, "_unlocked_bundles", lambda: ("ro",))
    monkeypatch.setattr(tools, "_LAST_HEALTH_CHECK", {"results": rows, "trigger": "manual-all", "at": "t"})
    json.dumps(asyncio.run(tools.health_check_last()))
    routed = asyncio.run(tools.credential_health())
    json.dumps(routed, default=str)
    cards = {c["credential"]: c for c in routed["credentials"]}
    assert (hv.UNREADABLE_CREDENTIAL in cards) is required
    if not required and key not in _NO_CARD_KEYS:
        assert cards["DEFENDER_RO"]["status"] == base


def test_a_missing_access_row_without_tenant_id_still_lists_the_missing_name():
    """F1: the tenant is only a scope for the fix line; a row without one renders 'in one tenant'-less, not a placeholder."""
    run = {"ran": True, "trigger": "manual-all", "at": "t", "results": [_row_minus("missing-access", "tenant_id")],
           "credentials": {}, "tiers": {}}
    view = hv.build_view([], [], run, sm.MANIFEST)
    (graph,) = [p for p in view["platforms"] if p["product"] == "graph"]
    (miss,) = [m for m in graph["missing"] if m["permission"] == "User.Read.All"]
    assert miss["tenant_id"] is None and " tenant " not in miss["fix"] and LINE.match(miss["fix"])


def _card() -> dict:
    return json.loads(json.dumps(hp.credential_summary([_missing_access()])["DEFENDER_RO"]))


_CARD_DELETIONS = list(_card())


@pytest.mark.parametrize("key", _CARD_DELETIONS)
def test_a_credential_card_missing_any_key_never_raises(key):
    """F2: a key `_card_is_valid` requires makes a placeholder; one it does not require (impact, verified, via, untested)
    leaves the card valid and rendered."""
    card = _card()
    del card[key]
    cards = hv.credential_cards({"DEFENDER_RO": card}, [], {})
    json.dumps(cards)
    if key in hv._CARD_KEYS:
        assert [c["credential"] for c in cards] == [hv.UNREADABLE_CREDENTIAL]
    else:
        assert [c["credential"] for c in cards] == ["DEFENDER_RO"] and cards[0]["status"] == "missing-access"
    if key == "impact":
        assert cards[0]["impact"] == hv.NO_IMPACT


def test_an_empty_card_and_card_keys_cover_every_summary_key():
    assert set(hv._CARD_KEYS) <= set(_card())
    assert hv.credential_cards({"X": {}}, [], {})[0]["credential"] == hv.UNREADABLE_CREDENTIAL
