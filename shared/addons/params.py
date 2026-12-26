"""validate_params — the one place an HTTP body's params become run() kwargs.

Unknown keys, missing required values, and wrongly-typed values raise ParamValidationError
(the API maps it to 422) instead of surfacing as a TypeError/500 from inside run().
Optional params sent blank/None are OMITTED so run()'s own default applies.
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from .spec import AddonSpec, ParamSpec

_TRUE = {"true", "1", "yes", "on"}
_FALSE = {"false", "0", "no", "off"}


class ParamValidationError(ValueError):
    pass


def _blank(v: Any) -> bool:
    return v is None or (isinstance(v, str) and not v.strip())


def _coerce(p: ParamSpec, v: Any) -> Any:
    if p.type == "str":
        return str(v)
    if p.type == "int":
        if isinstance(v, bool):
            raise ParamValidationError(f"{p.name}: expected an integer, got a boolean")
        if isinstance(v, int):
            return v
        try:
            return int(str(v).strip())
        except ValueError:
            raise ParamValidationError(f"{p.name}: expected an integer, got {v!r}") from None
    if p.type == "bool":
        if isinstance(v, bool):
            return v
        s = str(v).strip().lower()
        if s in _TRUE:
            return True
        if s in _FALSE:
            return False
        raise ParamValidationError(f"{p.name}: expected true/false, got {v!r}")
    if p.type == "enum":
        s = str(v)
        if s not in p.choices:
            raise ParamValidationError(f"{p.name}: {s!r} is not one of {list(p.choices)}")
        return s
    if p.type == "filtertree":
        tree = v
        if isinstance(v, str):
            try:
                tree = json.loads(v)
            except json.JSONDecodeError as exc:
                raise ParamValidationError(f"{p.name}: invalid JSON: {exc}") from None
        if not isinstance(tree, (dict, list)):
            raise ParamValidationError(f"{p.name}: expected a JSON object or array")
        return v if isinstance(v, str) else json.dumps(tree)
    raise ParamValidationError(f"{p.name}: unsupported param type {p.type!r}")


def validate_params(spec: AddonSpec, params: Mapping[str, Any] | None) -> dict[str, Any]:
    params = dict(params or {})
    by_name = {p.name: p for p in spec.params}
    unknown = sorted(set(params) - set(by_name))
    if unknown:
        raise ParamValidationError(f"{spec.id}: unknown param(s) {unknown}")
    out: dict[str, Any] = {}
    for p in spec.params:
        v = params.get(p.name)
        if _blank(v):
            if p.required:
                raise ParamValidationError(f"{spec.id}: {p.name} is required")
            continue
        out[p.name] = _coerce(p, v)
    return out
