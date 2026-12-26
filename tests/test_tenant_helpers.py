"""Table tests for shared.config tenant helpers.

Includes equivalence cases against the CURRENT callers the helpers will replace;
documented divergences are pinned as such (not hidden).
"""
from __future__ import annotations

import argparse
import importlib.util
import re
import sys
from pathlib import Path

import pytest

from shared import config as C
from shared.config import (
    PLACEHOLDER_VALUES,
    TENANT_UUID_RE,
    is_placeholder_value,
    tenant_ids,
    tenant_name_map,
)

ROOT = Path(__file__).resolve().parent.parent

G1 = "11111111-1111-1111-1111-111111111111"
G2 = "22222222-2222-2222-2222-222222222222"
G3 = "33333333-3333-3333-3333-333333333333"

_ENV_KEYS = (
    "AZURE_TENANT_IDS", "DEFENDER_TENANT_ID", "AZURE_TENANT_ID", "GRAPH_TENANT_ID",
)


def _load(rel: str, name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _set(monkeypatch, env):
    import os
    for k in list(os.environ):
        if k in _ENV_KEYS or k.startswith("AZURE_TENANT_ID_MATCHER_"):
            monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)


# ---------------------------------------------------------------- constants
def test_placeholder_values_verbatim():
    assert PLACEHOLDER_VALUES == frozenset({
        "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
        "12345678-1234-1234-1234-123456789abc",
        "00000000-0000-0000-0000-000000000000",
        "guid-here", "tenant-a-guid", "tenant-b-guid",
    })


@pytest.mark.parametrize("value,expected", [
    ("guid-here", True), ("  GUID-HERE ", True), ("", False), (None, False),
    (G1, False), ("00000000-0000-0000-0000-000000000000", True),
])
def test_is_placeholder_value(value, expected):
    assert is_placeholder_value(value) is expected


@pytest.mark.parametrize("value,ok", [
    (G1, True), (G1.upper(), True), ("not-a-guid", False), (G1 + "x", False), ("", False),
])
def test_tenant_uuid_re(value, ok):
    assert bool(TENANT_UUID_RE.match(value)) is ok


# ---------------------------------------------------------------- tenant_ids
@pytest.mark.parametrize("raw", ["a,b,c", "a;b;c", "a b c", "a\tb\nc", "a, b;c  ", " ,a,,b;;c; "])
def test_separators(raw):
    assert tenant_ids({"AZURE_TENANT_IDS": raw}) == ["a", "b", "c"]


def test_scope_beats_list_beats_singles():
    env = {"AZURE_TENANT_IDS": "l1,l2", "DEFENDER_TENANT_ID": "d", "AZURE_TENANT_ID": "z"}
    assert tenant_ids(env, "s1;s2") == ["s1", "s2"]
    assert tenant_ids(env) == ["l1", "l2"]
    assert tenant_ids({"DEFENDER_TENANT_ID": "d", "AZURE_TENANT_ID": "z"}) == ["d"]


@pytest.mark.parametrize("scope", [None, "", "   ", [], [None, " "], ("", None)])
def test_blank_scope_falls_through(scope):
    assert tenant_ids({"AZURE_TENANT_IDS": "l1,l2"}, scope) == ["l1", "l2"]


def test_blank_list_falls_to_singles_first_nonblank():
    env = {"AZURE_TENANT_IDS": "  ", "DEFENDER_TENANT_ID": " ", "AZURE_TENANT_ID": "z"}
    assert tenant_ids(env) == ["z"]


def test_list_key_none_ignores_list():
    env = {"AZURE_TENANT_IDS": "l1", "DEFENDER_TENANT_ID": "d"}
    assert tenant_ids(env, list_key=None) == ["d"]


def test_single_keys_empty():
    env = {"DEFENDER_TENANT_ID": "d", "AZURE_TENANT_ID": "z"}
    assert tenant_ids(env, single_keys=()) == []
    assert tenant_ids(env, list_key=None, single_keys=()) == []


def test_custom_single_keys_order():
    env = {"DEFENDER_TENANT_ID": "d", "AZURE_TENANT_ID": "z", "GRAPH_TENANT_ID": "g"}
    assert tenant_ids(env, single_keys=("AZURE_TENANT_ID", "GRAPH_TENANT_ID", "DEFENDER_TENANT_ID")) == ["z"]
    assert tenant_ids(env, single_keys=("GRAPH_TENANT_ID", "AZURE_TENANT_ID")) == ["g"]


def test_single_value_is_also_split_and_only_first_key_used():
    env = {"DEFENDER_TENANT_ID": "d1;d2", "AZURE_TENANT_ID": "z"}
    assert tenant_ids(env) == ["d1", "d2"]


def test_dedupe_exact_keeps_case_variants():
    assert tenant_ids({"AZURE_TENANT_IDS": "A,a,A,b"}) == ["A", "a", "b"]


def test_dedupe_casefold_keeps_first_spelling():
    assert tenant_ids({"AZURE_TENANT_IDS": "Ab,aB,c,AB"}, dedupe="casefold") == ["Ab", "c"]
    assert tenant_ids({"AZURE_TENANT_IDS": "aB,Ab"}, dedupe="casefold") == ["aB"]


def test_order_preserved():
    assert tenant_ids({"AZURE_TENANT_IDS": "z,y,x,y"}) == ["z", "y", "x"]


def test_empty_config():
    assert tenant_ids({}) == []
    assert tenant_ids({}, None) == []


def test_sequence_scope_split_per_element():
    assert tenant_ids({}, ["a,b; c", "b"]) == ["a", "b", "c"]
    assert tenant_ids({"AZURE_TENANT_IDS": "x"}, ["a,b; c", None, "b"]) == ["a", "b", "c"]


def test_no_validation_inside():
    assert tenant_ids({"AZURE_TENANT_IDS": "guid-here,not a guid"}) == ["guid-here", "not", "a", "guid"]


# ------------------------------------------------------------ tenant_name_map
def _m(**kw):
    out = {}
    for k, v in kw.items():
        out[k] = v
    return out


def test_name_map_basic_and_lowercased_keys():
    env = {"AZURE_TENANT_ID_MATCHER_1": G1.upper().replace("1", "A"), "AZURE_TENANT_ID_MATCHER_1_NAME": "One"}
    assert tenant_name_map(env) == {G1.upper().replace("1", "A").lower(): "One"}


def test_name_map_slot_25_after_15_slot_gap():
    env = {"AZURE_TENANT_ID_MATCHER_1": G1, "AZURE_TENANT_ID_MATCHER_1_NAME": "One",
           "AZURE_TENANT_ID_MATCHER_25": G2, "AZURE_TENANT_ID_MATCHER_25_NAME": "TwentyFive"}
    assert tenant_name_map(env) == {G1: "One", G2: "TwentyFive"}


def test_name_map_numeric_not_lexicographic_order():
    env = {"AZURE_TENANT_ID_MATCHER_10": G3, "AZURE_TENANT_ID_MATCHER_10_NAME": "Ten",
           "AZURE_TENANT_ID_MATCHER_9": G2, "AZURE_TENANT_ID_MATCHER_9_NAME": "Nine",
           "AZURE_TENANT_ID_MATCHER_2": G1, "AZURE_TENANT_ID_MATCHER_2_NAME": "Two"}
    assert list(tenant_name_map(env).items()) == [(G1, "Two"), (G2, "Nine"), (G3, "Ten")]


def test_name_map_later_slot_wins_on_duplicate_id():
    env = {"AZURE_TENANT_ID_MATCHER_9": G1, "AZURE_TENANT_ID_MATCHER_9_NAME": "Nine",
           "AZURE_TENANT_ID_MATCHER_10": G1.upper(), "AZURE_TENANT_ID_MATCHER_10_NAME": "Ten"}
    assert tenant_name_map(env) == {G1: "Ten"}


def test_name_map_missing_name_dropped():
    assert tenant_name_map({"AZURE_TENANT_ID_MATCHER_1": G1}) == {}


def test_name_map_placeholder_dropped():
    env = {"AZURE_TENANT_ID_MATCHER_1": "00000000-0000-0000-0000-000000000000",
           "AZURE_TENANT_ID_MATCHER_1_NAME": "Zero"}
    assert tenant_name_map(env) == {}


def test_name_map_non_guid_dropped():
    env = {"AZURE_TENANT_ID_MATCHER_1": "contoso", "AZURE_TENANT_ID_MATCHER_1_NAME": "Contoso"}
    assert tenant_name_map(env) == {}


def test_name_map_blank_name_dropped():
    env = {"AZURE_TENANT_ID_MATCHER_1": G1, "AZURE_TENANT_ID_MATCHER_1_NAME": "   "}
    assert tenant_name_map(env) == {}


def test_name_map_values_stripped():
    env = {"AZURE_TENANT_ID_MATCHER_1": f"  {G1}  ", "AZURE_TENANT_ID_MATCHER_1_NAME": "  One  "}
    assert tenant_name_map(env) == {G1: "One"}


def test_name_map_non_matching_keys_ignored():
    env = {"AZURE_TENANT_ID_MATCHER_x": G1, "AZURE_TENANT_ID_MATCHER_x_NAME": "X",
           "AZURE_TENANT_ID_MATCHER_1_NAME": "Orphan",
           "AZURE_TENANT_ID_MATCHER_": G2, "AZURE_TENANT_ID_MATCHER_2_EXTRA": G3,
           "AZURE_TENANT_ID_2": G3, "AZURE_TENANT_ID_2_NAME": "Wrong family"}
    assert tenant_name_map(env) == {}


def test_name_map_empty():
    assert tenant_name_map({}) == {}


def test_name_map_slot_zero_and_leading_zeros_numeric():
    env = {"AZURE_TENANT_ID_MATCHER_0": G1, "AZURE_TENANT_ID_MATCHER_0_NAME": "Zero",
           "AZURE_TENANT_ID_MATCHER_007": G2, "AZURE_TENANT_ID_MATCHER_007_NAME": "Bond"}
    assert tenant_name_map(env) == {G1: "Zero", G2: "Bond"}


# ----------------------------------------------- equivalence with today's callers
_TOOLS = None


@pytest.fixture(scope="module")
def close_mod():
    return _load("incident-response/close-incidents.py", "ci_t12")


@pytest.fixture(scope="module")
def pim_cli():
    return _load("utilities/azure-pim-requestor.py", "pim_t12")


def _ns(**kw):
    kw.setdefault("tenant_ids", None)
    kw.setdefault("tenant_id", None)
    return argparse.Namespace(**kw)


CI_CASES = [
    ({"AZURE_TENANT_IDS": f"{G1},{G2}"}, None),
    ({"AZURE_TENANT_IDS": f"{G1};{G2} {G1}"}, None),
    ({"AZURE_TENANT_IDS": f"{G1},{G2}"}, f"{G3}"),
    ({"AZURE_TENANT_IDS": f"{G1},{G2}"}, f"{G2}, {G3}"),
    ({"DEFENDER_TENANT_ID": G1, "AZURE_TENANT_ID": G2}, None),
    ({"AZURE_TENANT_ID": G2}, None),
]


@pytest.mark.parametrize("env,scope", CI_CASES)
def test_equiv_close_incidents_resolve(monkeypatch, close_mod, env, scope):
    _set(monkeypatch, env)
    old = close_mod._resolve_tenant_ids(_ns(tenant_ids=scope))
    assert tenant_ids(env, scope or None) == old


def test_equiv_close_incidents_split_helper(close_mod):
    vals = [f"{G1},{G2}", None, f"{G2};{G3}"]
    assert tenant_ids({}, vals) == close_mod._split_tenant_values(vals)


def test_equiv_close_incidents_uuid_re(close_mod):
    assert TENANT_UUID_RE.pattern == close_mod._UUID_RE.pattern
    assert TENANT_UUID_RE.flags == close_mod._UUID_RE.flags


@pytest.mark.parametrize("env", [
    {"AZURE_TENANT_IDS": f"{G1},{G2},not-a-guid"},
    {"AZURE_TENANT_IDS": f"{G1};{G2}"},
    {"DEFENDER_TENANT_ID": G1, "AZURE_TENANT_ID": G2},
    {"AZURE_TENANT_ID": G2},
    {"AZURE_TENANT_IDS": " ", "DEFENDER_TENANT_ID": "bad", "AZURE_TENANT_ID": G2},
    {},
])
def test_equiv_actions_candidate_pool(monkeypatch, close_mod, env):
    _set(monkeypatch, env)
    from api.actions import _tenant_candidate_pool
    old = [t["tenant_id"] for t in _tenant_candidate_pool()["tenants"]]
    new = [t for t in tenant_ids(env) if TENANT_UUID_RE.match(t)]
    assert new == old


@pytest.mark.parametrize("env", [
    {"AZURE_TENANT_IDS": f"{G1},{G2}"},
    {"AZURE_TENANT_IDS": f"{G1},{G1.upper()},{G2}"},
    {"AZURE_TENANT_IDS": " , "},
    {"AZURE_TENANT_ID": G2},
    {"DEFENDER_TENANT_ID": G1, "AZURE_TENANT_ID": G2},
    {},
])
def test_equiv_api_tools_probe_tenant_ids(monkeypatch, env):
    import os
    _set(monkeypatch, env)
    from api.tools import _probe_tenant_ids
    ids = tenant_ids(env, single_keys=(), dedupe="casefold")
    if not ids:
        fb = os.environ.get("AZURE_TENANT_ID", os.environ.get("DEFENDER_TENANT_ID", ""))
        ids = [fb] if fb else []
    assert ids == _probe_tenant_ids()


@pytest.mark.parametrize("env", [
    {"AZURE_TENANT_IDS": f"{G1},{G2}"},
    {"AZURE_TENANT_IDS": f"{G1},{G1.upper()},{G2}"},
    {},
])
def test_equiv_api_pim_env_tenant_ids(monkeypatch, env):
    _set(monkeypatch, env)
    from api.pim import _env_tenant_ids
    assert tenant_ids(env, single_keys=(), dedupe="casefold") == _env_tenant_ids()


@pytest.mark.parametrize("env", [
    {"AZURE_TENANT_IDS": f"{G1},{G2}", "AZURE_TENANT_ID": G3},
    {"AZURE_TENANT_IDS": "", "AZURE_TENANT_ID": G3, "DEFENDER_TENANT_ID": G1},
    {"DEFENDER_TENANT_ID": G1},
    {"AZURE_TENANT_ID": G3},
    {},
])
def test_equiv_resolve_device_providers_chain(monkeypatch, env):
    _set(monkeypatch, env)
    from shared import resolve as R
    old = R._tenant_ids_from_env() or R._fallback_single_tenant("DEFENDER_TENANT_ID", "AZURE_TENANT_ID")
    new = tenant_ids(env, list_key="AZURE_TENANT_IDS", single_keys=("AZURE_TENANT_ID", "DEFENDER_TENANT_ID"))
    # build_device_providers: the AZURE_TENANT_ID single wins inside _tenant_ids_from_env(),
    # so the effective order is AZURE then DEFENDER, which the spec's parameter set encodes.
    assert new == old


@pytest.mark.parametrize("env", [
    {"AZURE_TENANT_IDS": f"{G1},{G2}"},
    {"GRAPH_TENANT_ID": G1, "DEFENDER_TENANT_ID": G2, "AZURE_TENANT_ID": G3},
    {"DEFENDER_TENANT_ID": G2},
    {},
])
def test_equiv_resolve_user_providers_chain(monkeypatch, env):
    _set(monkeypatch, env)
    from shared import resolve as R
    old = R._tenant_ids_from_env() or R._fallback_single_tenant(
        "GRAPH_TENANT_ID", "DEFENDER_TENANT_ID", "AZURE_TENANT_ID")
    new = tenant_ids(env, list_key="AZURE_TENANT_IDS",
                     single_keys=("AZURE_TENANT_ID", "GRAPH_TENANT_ID", "DEFENDER_TENANT_ID"))
    # AZURE_TENANT_ID is consulted first inside _tenant_ids_from_env(); spec 7.1 encodes that.
    assert new == old


def test_divergence_resolve_splits_only_commas(monkeypatch):
    """Recorded divergence: resolve._split_csv splits on ',' only; the helper is the CLI superset."""
    env = {"AZURE_TENANT_IDS": f"{G1};{G2}"}
    _set(monkeypatch, env)
    from shared import resolve as R
    assert R._tenant_ids_from_env() == [f"{G1};{G2}"]
    assert tenant_ids(env) == [G1, G2]


def test_divergence_resolve_does_not_dedupe(monkeypatch):
    env = {"AZURE_TENANT_IDS": f"{G1},{G1}"}
    _set(monkeypatch, env)
    from shared import resolve as R
    assert R._tenant_ids_from_env() == [G1, G1]
    assert tenant_ids(env) == [G1]


@pytest.mark.parametrize("env,tenant_id_arg,tenant_ids_arg", [
    ({"AZURE_TENANT_IDS": f"{G1},{G2}"}, None, None),
    ({"AZURE_TENANT_IDS": f"{G1},{G2}"}, G3, None),
    ({"AZURE_TENANT_IDS": f"{G1},{G2}"}, None, [f"{G3},{G1}", G3]),
    ({}, G3, None),
    ({"DEFENDER_TENANT_ID": G1}, None, None),  # CLI ignores singles -> [None]
])
def test_equiv_pim_cli_resolve(monkeypatch, pim_cli, env, tenant_id_arg, tenant_ids_arg):
    _set(monkeypatch, env)
    old = pim_cli._resolve_tenant_ids(_ns(tenant_ids=tenant_ids_arg, tenant_id=tenant_id_arg))
    new = tenant_ids(env, tenant_ids_arg, single_keys=()) or ([tenant_id_arg] if tenant_id_arg else [None])
    assert new == old


def test_equiv_pim_cli_placeholders(pim_cli):
    assert PLACEHOLDER_VALUES == pim_cli._PLACEHOLDER_VALUES
    assert TENANT_UUID_RE.pattern == pim_cli._UUID_RE.pattern


def test_equiv_pim_cli_name_map_within_old_bounds(monkeypatch, pim_cli):
    env = {"AZURE_TENANT_ID_MATCHER_1": G1, "AZURE_TENANT_ID_MATCHER_1_NAME": "One",
           "AZURE_TENANT_ID_MATCHER_2": "00000000-0000-0000-0000-000000000000",
           "AZURE_TENANT_ID_MATCHER_2_NAME": "Zero",
           "AZURE_TENANT_ID_MATCHER_3": "contoso", "AZURE_TENANT_ID_MATCHER_3_NAME": "C",
           "AZURE_TENANT_ID_MATCHER_4": G2, "AZURE_TENANT_ID_MATCHER_4_NAME": "  Four "}
    _set(monkeypatch, env)
    assert tenant_name_map(env) == pim_cli._load_tenant_name_map()


def test_divergence_pim_cli_name_map_gap_heuristic(monkeypatch, pim_cli):
    """Recorded divergence: old scan stops after a 10-slot gap past slot 3; the helper does not."""
    env = {"AZURE_TENANT_ID_MATCHER_1": G1, "AZURE_TENANT_ID_MATCHER_1_NAME": "One",
           "AZURE_TENANT_ID_MATCHER_25": G2, "AZURE_TENANT_ID_MATCHER_25_NAME": "TwentyFive"}
    _set(monkeypatch, env)
    assert pim_cli._load_tenant_name_map() == {G1: "One"}
    assert tenant_name_map(env) == {G1: "One", G2: "TwentyFive"}


def test_divergence_resolve_name_map_lenient(monkeypatch):
    """Recorded divergence: resolve's map keeps non-GUID ids that carry a name; an id is never used as a name."""
    env = {"AZURE_TENANT_ID_MATCHER_1": "contoso"}
    _set(monkeypatch, env)
    from shared import resolve as R
    assert R._tenant_name_map_from_env() == {}
    assert tenant_name_map(env) == {}
    named = {**env, "AZURE_TENANT_ID_MATCHER_1_NAME": "Contoso Ltd"}
    _set(monkeypatch, named)
    assert R._tenant_name_map_from_env() == {"contoso": "Contoso Ltd"}
    assert tenant_name_map(named) == {}


def test_divergence_close_incidents_whitespace_only_list(monkeypatch, close_mod):
    """Recorded divergence: old code treats a whitespace-only AZURE_TENANT_IDS as set (truthy)
    and returns [] without reaching the single-tenant fallback; the helper (spec 7.1: non-blank
    after strip) falls through to the singles."""
    env = {"AZURE_TENANT_IDS": "   ", "AZURE_TENANT_ID": G2}
    _set(monkeypatch, env)
    assert close_mod._resolve_tenant_ids(_ns()) == []
    assert tenant_ids(env) == [G2]


def test_name_map_gap_after_populated_slots():
    env = {}
    ids = [G1, G2, G3, "44444444-4444-4444-4444-444444444444", "55555555-5555-5555-5555-555555555555"]
    for slot, tid in zip((1, 2, 3, 4, 30), ids):
        env[f"AZURE_TENANT_ID_MATCHER_{slot}"] = tid
        env[f"AZURE_TENANT_ID_MATCHER_{slot}_NAME"] = f"n{slot}"
    assert tenant_name_map(env) == {ids[0]: "n1", ids[1]: "n2", ids[2]: "n3", ids[3]: "n4", ids[4]: "n30"}


def test_name_map_key_pattern_is_anchored_both_ends():
    env = {"AZURE_TENANT_ID_MATCHER_1X": G1, "AZURE_TENANT_ID_MATCHER_1X_NAME": "Suffix",
           "AZURE_TENANT_ID_MATCHER_2_NAME": G2, "AZURE_TENANT_ID_MATCHER_2_NAME_NAME": "NameAsId",
           "PRE_AZURE_TENANT_ID_MATCHER_3": G3, "PRE_AZURE_TENANT_ID_MATCHER_3_NAME": "Prefix"}
    assert tenant_name_map(env) == {}
