# tests/test_addons_params.py
import pytest

from shared.addons.params import ParamValidationError, validate_params
from shared.addons.spec import AddonSpec, ParamSpec


async def _run(ctx, **kw):
    return []


SPEC = AddonSpec(id="p", title="P", category="utility", run=_run, summary="s", params=(
    ParamSpec("name", "str", "Name", required=True),
    ParamSpec("n", "int", "N"),
    ParamSpec("flag", "bool", "Flag"),
    ParamSpec("mode", "enum", "Mode", choices=("a", "b")),
    ParamSpec("tree", "filtertree", "Tree"),
))


def test_unknown_param_rejected():
    with pytest.raises(ParamValidationError, match="unknown"):
        validate_params(SPEC, {"name": "x", "nope": 1})


def test_missing_required_rejected_and_blank_counts_as_missing():
    with pytest.raises(ParamValidationError, match="name"):
        validate_params(SPEC, {"name": "  "})


def test_coercions():
    out = validate_params(SPEC, {"name": "x", "n": "5", "flag": "true", "mode": "b",
                                 "tree": '{"op": "and", "children": []}'})
    assert out == {"name": "x", "n": 5, "flag": True, "mode": "b",
                   "tree": '{"op": "and", "children": []}'}


def test_optional_blank_is_omitted_so_run_default_applies():
    assert validate_params(SPEC, {"name": "x", "n": "", "mode": None}) == {"name": "x"}


@pytest.mark.parametrize("bad", [{"n": "5.5"}, {"n": True}, {"flag": "maybe"},
                                 {"mode": "c"}, {"tree": "{not json"}, {"tree": "3"}])
def test_bad_values_rejected(bad):
    with pytest.raises(ParamValidationError):
        validate_params(SPEC, {"name": "x", **bad})


def test_none_params_ok_when_nothing_required():
    spec = AddonSpec(id="q", title="Q", category="utility", run=_run, summary="s")
    assert validate_params(spec, None) == {}
