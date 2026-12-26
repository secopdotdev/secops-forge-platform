#!/usr/bin/env python3
"""close-incidents — Bulk-close Microsoft Defender XDR incidents, per tenant, via the
unified Microsoft Graph security endpoint.

This is the unified Graph security surface (v1.0), not the legacy Defender-specific
REST API every other Defender RW script in this repo calls — a different base URL, a
different auth scope, and a different application permission. Mixing the two produces
a 401/403 that reads like a generic auth failure rather than a wrong-endpoint failure.

Environment variables:
    DEFENDER_RW_CLIENT_ID       Required for SUBMIT (--execute --yes). Write-scope app
                                registration client ID.
    DEFENDER_RW_CLIENT_SECRET   Required for SUBMIT. Write-scope client secret.
    DEFENDER_RO_CLIENT_ID       Optional for STAGE (--dry-run). Read-scope app
                                registration client ID. When absent, STAGE falls back
                                to the DEFENDER_RW pair with a logged least-privilege
                                warning.
    DEFENDER_RO_CLIENT_SECRET   Optional for STAGE. Read-scope client secret.
    AZURE_TENANT_IDS            Candidate tenant pool (comma/semicolon/whitespace
                                separated) — the same list Azure PIM already sweeps.
    AZURE_TENANT_ID /
    DEFENDER_TENANT_ID          Singular tenant fallback when AZURE_TENANT_IDS is empty.

Permissions needed (Microsoft Graph, application, admin-consented per target tenant):
    DEFENDER_RW app registration:
        SecurityIncident.ReadWrite.All   Required for SUBMIT — closes incidents.
    DEFENDER_RO app registration (or DEFENDER_RW if no RO pair is configured):
        SecurityIncident.Read.All        Required for STAGE — discovers matches.
        Organization.Read.All            Required to resolve live tenant display names.

CSV input columns (--incident-ids-csv — the frozen STAGE-to-SUBMIT target set):
    tenant_id      Azure AD tenant GUID.
    incident_id    Defender incident ID. Defender incident IDs are per-tenant sequence
                   numbers, not globally unique — always paired with tenant_id, never
                   used alone as an identity.

Usage:
    python close-incidents.py --tenant-ids <guid> \\
        --classification truePositive --determination multiStagedAttack --dry-run
    python close-incidents.py --incident-ids-csv frozen-targets.csv \\
        --classification truePositive --determination multiStagedAttack --execute --yes

Note: resolving an incident also resolves every linked active alert beneath it — the
blast radius of a bulk close is larger than the incident count alone suggests.
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import csv
import json
import logging
import os
import re
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Callable
from urllib.parse import urlsplit


from shared.addons.cli import execute
from shared.addons.inputs import AddonInputError
from shared.config import (
    TENANT_NAME_UNSET,
    load as load_config,
    getenv_required,
    ensure_secrets_loaded,
    resolve_app_credentials,
)
from shared.secrets import unlock_rw
from shared.auth import get_confidential_app, acquire_token_async, AuthError
from shared.errors import HTTPStatusError, RequestError, PaginationError
from shared.http import make_client, bearer_headers, retry_send
from shared.io import write_results_csv
from shared.pagination import next_link, paginate_graph
from shared.platform.credentials import require_pair
from shared.platform.graph import GraphClient
from shared.progress import report

LOG = logging.getLogger(__name__)

GRAPH_BASE  = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
_STEM       = "close-incidents"

# incidentStatus values that are NOT closed. `redirected` is service-set by incident
# merge (never a close target) and `unknownFutureValue` is a sentinel, not a real
# state -- both deliberately excluded. `awaitingAction` sits past the
# unknownFutureValue sentinel in the enum's wire order, so a GET only returns it when
# the request carries the `Prefer: include-unknown-enum-members` header (see
# _list_incidents) -- omitting that header silently drops awaitingAction incidents
# from every preview.
_NON_CLOSED_STATUSES = ("active", "inProgress", "awaitingAction")

# Authoritative classification -> determination pairing (verified against the Graph
# v1.0 $metadata CSDL <Member> names, not a rendered Learn properties table -- those
# tables are generated from CSDL Description annotation prose, which drifts from the
# schema. The portal's "Confirmed activity" determination value only exists under this
# exact spelling; a similarly-named member with an extra "User" in it does not exist in
# the schema at all, even though it appears in prose on some Microsoft doc pages.
_CLASSIFICATION_DETERMINATIONS: dict[str, tuple[str, ...]] = {
    "truePositive": (
        "multiStagedAttack", "maliciousUserActivity", "compromisedAccount",
        "malware", "phishing", "unwantedSoftware", "other",
    ),
    "informationalExpectedActivity": (
        "securityTesting", "lineOfBusinessApplication", "confirmedActivity", "other",
    ),
    "falsePositive": (
        "notMalicious", "notEnoughDataToValidate", "other",
    ),
}


# ---------------------------------------------------------------------------
# Tenant candidate resolution (D-01/D-02/D-03) -- mirrors the shape established by
# utilities/azure-pim-requestor.py's multi-tenant sweep.
# ---------------------------------------------------------------------------

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def _split_tenant_values(values: list[str | None]) -> list[str]:
    """Split comma/semicolon/whitespace tenant lists while preserving order."""
    tenants: list[str] = []
    seen: set[str] = set()
    for value in values:
        for tenant in re.split(r"[,;\s]+", value or ""):
            tenant = tenant.strip()
            if tenant and tenant not in seen:
                tenants.append(tenant)
                seen.add(tenant)
    return tenants


def _validate_tenant_ids(tenants: list[str]) -> None:
    """Exit non-zero, naming every bad value, before a single token is minted."""
    bad = [t for t in tenants if not _UUID_RE.match(t)]
    if bad:
        sys.exit(
            "[close-incidents] Invalid tenant ID(s) -- expected UUID format "
            f"(xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx): {', '.join(bad)}"
        )


def _resolve_tenant_ids(args: argparse.Namespace) -> list[str]:
    """Resolve the tenant candidate pool for STAGE.

    Precedence: ``--tenant-ids`` (the UI-selected subset, D-03) first, then
    ``AZURE_TENANT_IDS`` (D-02 -- the same candidate pool PIM already sweeps; this
    action introduces no new dedicated tenant-list env var), then the singular
    ``DEFENDER_TENANT_ID``/``AZURE_TENANT_ID`` fallback (covers the single-tenant-
    today case).
    """
    tenant_values = (
        ([args.tenant_ids] if args.tenant_ids else [])
        or ([os.getenv("AZURE_TENANT_IDS")] if os.getenv("AZURE_TENANT_IDS") else [])
        or [getenv_required("DEFENDER_TENANT_ID", "AZURE_TENANT_ID")]
    )
    tenants = _split_tenant_values(tenant_values)
    _validate_tenant_ids(tenants)
    return tenants


# ---------------------------------------------------------------------------
# Close payload
# ---------------------------------------------------------------------------

def _close_payload(classification: str, determination: str, resolving_comment: str) -> dict:
    """Build the Graph PATCH body that actually closes an incident.

    ``status: resolved`` is the ONLY property Graph requires to close an incident --
    the Learn page's own example response shows an incident PATCHed with only
    classification+determination still carrying ``status: active`` afterward.
    classification/determination are optional to Graph but required by this repo's own
    D-07 decision for portal parity and detection-tuning feedback, so all three are
    sent together whenever classification/determination are supplied. Exactly one
    classification/determination pair applies to the whole run (D-08) -- this function
    is never called with a per-incident or per-filter-branch override.
    """
    payload: dict[str, str] = {
        "status": "resolved",
        "classification": classification,
        "determination": determination,
    }
    if resolving_comment:
        payload["resolvingComment"] = resolving_comment
    return payload


# ---------------------------------------------------------------------------
# Filter-tree engine (D-05 boolean AND/OR/NOT tree; CLOSE-03..06)
#
# Schema (pinned -- 13-03's server-side validator and 13-04's UI builder both encode
# against this exact shape; do not diverge without updating both):
#   Group node: {"op": "and" | "or" | "not", "children": [<node>, ...]} -- "not" takes
#     exactly one child.
#   Leaf node:  {"field": <name>, "operator": <op>, "value": <value>}
# Fields/operators: age (older_than|newer_than, timespec value); title
#   (contains|not_contains|regex, string); severity (eq|in,
#   informational|low|medium|high); status (eq|in); alert_count
#   (eq|gt|gte|lt|lte, integer); product (eq|in); analytic_rule (eq|in).
# ---------------------------------------------------------------------------

_TITLE_PATTERN_MAX_LEN = 200
_TITLE_MATCH_TIMEOUT_S = 1.0

# The seven incident properties GET /security/incidents documents as $filter-able,
# eq only. Only `severity`/`status` overlap this phase's own filter-tree field names
# -- age/title/alert_count/product/analytic_rule are never pushed down to Graph.
_SERVER_FILTERABLE = frozenset({
    "assignedTo", "classification", "createdDateTime", "determination",
    "lastUpdateDateTime", "severity", "status",
})

_LEAF_FIELDS: dict[str, frozenset[str]] = {
    "age":           frozenset({"older_than", "newer_than"}),
    "title":         frozenset({"contains", "not_contains", "regex"}),
    "severity":      frozenset({"eq", "in"}),
    "status":        frozenset({"eq", "in"}),
    "alert_count":   frozenset({"eq", "gt", "gte", "lt", "lte"}),
    "product":       frozenset({"eq", "in"}),
    "analytic_rule": frozenset({"eq", "in"}),
}

# Operator-selectable severity values. `unknown`/`unknownFutureValue` exist in the
# alertSeverity enum but are not offered as filter values.
_SEVERITY_VALUES = frozenset({"informational", "low", "medium", "high"})

# fix-288: incidentStatus's real wire casing (mixed-case members exist -- see
# _NON_CLOSED_STATUSES above) keyed by lowercase for case-insensitive lookup.
_STATUS_CANONICAL_CASING = {
    "active": "active", "inprogress": "inProgress",
    "resolved": "resolved", "awaitingaction": "awaitingAction",
}


def _canonical_filter_value(field: str, value: object) -> str | None:
    """fix-288: Graph's OData ``$filter`` compares these enum strings
    case-sensitively, while the local residual evaluator (``_leaf_severity``/
    ``_leaf_status`` below) matches case-insensitively via ``.lower()``. Without
    normalization, an operator/CSV value cased differently than the enum's wire
    form (e.g. ``'High'``) gets pushed to Graph verbatim and silently zero-matches
    server-side, even though the same value would have matched correctly if left
    for client-side residual evaluation. Returns ``None`` for a value that isn't a
    recognized enum member -- the caller then skips server push-down for this leg
    entirely rather than emit a filter guaranteed to zero-match; the value is still
    evaluated correctly (case-insensitively) once the residual tree runs client-side.
    """
    if field == "severity":
        lowered = str(value).lower()
        return lowered if lowered in _SEVERITY_VALUES else None
    if field == "status":
        return _STATUS_CANONICAL_CASING.get(str(value).lower())
    return str(value)

# Leaf field -> evaluator function, populated incrementally as each leaf predicate is
# defined further down in this module (age/title/severity/status, then
# alert_count/product/analytic_rule).
_LEAF_EVALUATORS: dict[str, Callable] = {}


def validate_tree(node: dict | None) -> None:
    """Validate a filter tree BEFORE any Graph call.

    Raises ``ValueError`` on: a null/empty tree; a group with an empty ``children``
    array; a ``not`` group whose ``children`` length is not exactly 1; an unknown
    ``op``; an unknown leaf ``field``; an operator not in that field's allowed set; a
    value whose type does not match the field; and -- critically -- a tree containing
    zero leaf nodes anywhere beneath it. A tree with no leaves is always a hard error,
    never treated as "match every incident".
    """
    if not node:
        raise ValueError(
            "filter tree is empty -- an empty tree must never mean 'match every incident'"
        )
    leaf_count = _validate_node(node)
    if leaf_count == 0:
        raise ValueError(
            "filter tree contains zero leaf conditions at any depth -- refusing to "
            "treat this as 'match every incident'"
        )


def _validate_node(node: object) -> int:
    if not isinstance(node, dict):
        raise ValueError(f"filter tree node must be an object, got {type(node).__name__}")

    if "op" in node:
        op = node.get("op")
        if op not in ("and", "or", "not"):
            raise ValueError(f"unknown filter-tree operator {op!r}")
        children = node.get("children")
        if not isinstance(children, list) or not children:
            raise ValueError(f"{op!r} group must have a non-empty 'children' list")
        if op == "not" and len(children) != 1:
            raise ValueError("'not' group must have exactly one child")
        return sum(_validate_node(child) for child in children)

    if "field" in node:
        field = node.get("field")
        allowed_operators = _LEAF_FIELDS.get(field)
        if allowed_operators is None:
            raise ValueError(f"unknown filter field {field!r}")
        operator = node.get("operator")
        if operator not in allowed_operators:
            raise ValueError(
                f"operator {operator!r} is not allowed for field {field!r} "
                f"(allowed: {sorted(allowed_operators)})"
            )
        _validate_leaf_value(field, operator, node.get("value"))
        return 1

    raise ValueError(f"filter tree node must have an 'op' or a 'field' key: {node!r}")


def _validate_leaf_value(field: str, operator: str, value: object) -> None:
    """Per-field value validation. age/title route through the full semantic
    validators (``parse_timespec``/``_compile_title_pattern``) defined below."""
    if field == "age":
        parse_timespec(value)
    elif field == "title":
        if not isinstance(value, str):
            raise ValueError("title leaf value must be a string")
        _compile_title_pattern(value, is_regex=(operator == "regex"))
    elif field in ("severity", "status", "product", "analytic_rule"):
        values = value if isinstance(value, list) else [value]
        if not values or any(not isinstance(v, str) or not v for v in values):
            raise ValueError(
                f"{field} leaf value must be a non-empty string or list of strings"
            )
        if field == "severity":
            bad = [v for v in values if v.lower() not in _SEVERITY_VALUES]
            if bad:
                raise ValueError(f"severity value(s) not allowed: {bad}")
    elif field == "alert_count":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("alert_count leaf value must be an integer")
    else:
        raise ValueError(f"no value validator registered for field {field!r}")


def _eval_node(node: dict, incident: dict, ctx: dict) -> bool:
    """Walk an (already-validated) tree node against one incident. An unrecognised
    node here is a programming error, not a silent False -- validate_tree() already
    ran on the original tree before evaluate_tree() is ever called."""
    if "op" in node:
        op = node["op"]
        if op == "and":
            return all(_eval_node(child, incident, ctx) for child in node["children"])
        if op == "or":
            return any(_eval_node(child, incident, ctx) for child in node["children"])
        if op == "not":
            return not _eval_node(node["children"][0], incident, ctx)
        raise ValueError(f"unrecognised filter-tree operator at evaluation time: {op!r}")

    if "field" in node:
        field = node["field"]
        evaluator = _LEAF_EVALUATORS.get(field)
        if evaluator is None:
            raise ValueError(f"unrecognised filter-tree field at evaluation time: {field!r}")
        return evaluator(incident, node["operator"], node["value"], ctx)

    raise ValueError(f"unrecognised filter-tree node at evaluation time: {node!r}")


def evaluate_tree(node: dict, incident: dict, ctx: dict) -> bool:
    """Evaluate a (possibly residual) filter tree against one incident. Only ever
    called against the *residual* tree ``_split_server_filter`` returns -- SUBMIT
    never calls this at all (it reads the frozen CSV, per CLOSE-07)."""
    return _eval_node(node, incident, ctx)


def _odata_escape(value: object) -> str:
    """OData string literals escape an embedded single quote by doubling it."""
    return str(value).replace("'", "''")


def _try_push_leaf(node: dict) -> str | None:
    """Return an OData ``$filter`` leg for a single top-level AND child, or ``None``
    if it cannot be pushed. Only an eq/in leaf on a _SERVER_FILTERABLE property is
    ever pushed, and only the ``eq`` operator is ever emitted -- ``ne`` is
    undocumented on this endpoint and is never assumed to work."""
    if "field" not in node:
        return None
    field = node["field"]
    if field not in _SERVER_FILTERABLE:
        return None
    operator = node["operator"]
    value = node["value"]
    if operator == "eq":
        values = [value]
    elif operator == "in":
        values = value if isinstance(value, list) else [value]
    else:
        return None
    # fix-288: canonicalize every value's casing to Graph's real enum wire form
    # before pushing. If ANY value in an `in` list doesn't map to a recognized
    # enum member, bail on push-down for the WHOLE leg -- a partial push would
    # silently narrow an `in` filter to fewer values than the operator asked for.
    canonical_values = [_canonical_filter_value(field, v) for v in values]
    if any(cv is None for cv in canonical_values):
        return None
    legs = " or ".join(f"{field} eq '{_odata_escape(v)}'" for v in canonical_values)
    return f"({legs})" if len(canonical_values) > 1 else legs


def _split_server_filter(node: dict) -> tuple[str | None, dict]:
    """Split a validated filter tree into a Graph ``$filter`` expression (the
    server-evaluable top-level AND legs) and the residual tree (everything else,
    evaluated client-side after paging).

    Push-down only applies when the tree's root is an ``and`` group -- an ``or`` or
    ``not`` root pushes nothing and returns the whole tree as residual, since a
    partial push-down under a disjunction would narrow the candidate set and
    silently drop real matches.
    """
    if node.get("op") != "and":
        return None, node

    pushable_legs: list[str] = []
    residual_children: list[dict] = []
    for child in node["children"]:
        leg = _try_push_leaf(child)
        if leg is not None:
            pushable_legs.append(leg)
        else:
            residual_children.append(child)

    odata_filter = " and ".join(pushable_legs) if pushable_legs else None

    if not residual_children:
        # Everything was pushed to the server -- the residual is an always-true
        # placeholder so evaluate_tree() has nothing further to apply.
        return odata_filter, {"op": "and", "children": []}
    if len(residual_children) == 1:
        return odata_filter, residual_children[0]
    return odata_filter, {"op": "and", "children": residual_children}


def _collect_leaf_fields(node: dict) -> set[str]:
    """Recursively collect every distinct leaf ``field`` name beneath a node."""
    if "op" in node:
        fields: set[str] = set()
        for child in node.get("children", []):
            fields |= _collect_leaf_fields(child)
        return fields
    if "field" in node:
        return {node["field"]}
    return set()


def _log_residual_dimensions(residual: dict) -> None:
    """Emit exactly one LOG.info per distinct residual filter-tree dimension, naming
    the dimension, before the first page is fetched -- this phase's "every
    client-side fallback must be logged, never silent" cross-cutting constraint.
    Deduplicated by dimension so four leaves on the same field log once, not four
    times."""
    for dimension in sorted(_collect_leaf_fields(residual)):
        LOG.info(
            "Filter dimension %r is not pushed down to Graph's $filter under this "
            "tree shape -- applying it client-side after paging",
            dimension,
        )


# ---------------------------------------------------------------------------
# Age, title, severity/status leaf predicates (CLOSE-03, CLOSE-04, CLOSE-05)
# ---------------------------------------------------------------------------

def _parse_iso_utc(iso: str) -> datetime:
    """Parse an ISO-8601 timestamp to a timezone-aware UTC datetime. A value lacking
    an explicit offset (no trailing Z / +00:00) is treated as UTC, never local time."""
    value = iso.strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_timespec(raw: dict | str) -> dict:
    """Validate and normalise a timespec value -- the tree's own object form or its
    JSON string form. Returns a plain dict with a ``mode`` key plus mode-specific
    fields. Raises ``ValueError`` on an unrecognised mode/unit or malformed structure.
    """
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid timespec JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"timespec must be an object, got {type(raw).__name__}")

    mode = raw.get("mode")
    if mode == "relative":
        amount = raw.get("amount")
        unit = raw.get("unit")
        if isinstance(amount, bool) or not isinstance(amount, int):
            raise ValueError("relative timespec 'amount' must be an integer")
        if unit not in ("m", "h", "d"):
            raise ValueError(f"relative timespec 'unit' must be one of m/h/d, got {unit!r}")
        return {"mode": "relative", "amount": amount, "unit": unit}
    if mode == "absolute":
        iso = raw.get("iso")
        if not isinstance(iso, str) or not iso:
            raise ValueError("absolute timespec 'iso' must be a non-empty string")
        # Fail at validation time, not deep inside a filter pass.
        _parse_iso_utc(iso)
        return {"mode": "absolute", "iso": iso}
    raise ValueError(f"timespec 'mode' must be 'relative' or 'absolute', got {mode!r}")


def resolve_timespec(spec: dict, now: datetime) -> datetime:
    """Resolve a validated timespec dict to a single timezone-aware UTC instant. A
    relative value and an absolute value that land on the same instant MUST produce
    the identical cutoff -- the CLOSE-03 relative/absolute-agreement contract."""
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    now = now.astimezone(timezone.utc)
    if spec["mode"] == "relative":
        amount = spec["amount"]
        unit = spec["unit"]
        if unit == "m":
            delta = timedelta(minutes=amount)
        elif unit == "h":
            delta = timedelta(hours=amount)
        else:  # "d"
            delta = timedelta(days=amount)
        return now - delta
    return _parse_iso_utc(spec["iso"])


def _leaf_age(incident: dict, operator: str, value, ctx: dict) -> bool:
    spec = parse_timespec(value)
    now = (ctx or {}).get("now") or datetime.now(timezone.utc)
    cutoff = resolve_timespec(spec, now)

    created_raw = incident.get("createdDateTime")
    if not created_raw:
        return False
    created = _parse_iso_utc(created_raw)

    if operator == "older_than":
        return created < cutoff
    if operator == "newer_than":
        return created > cutoff
    raise ValueError(f"unrecognised age operator at evaluation time: {operator!r}")


_LEAF_EVALUATORS["age"] = _leaf_age


def _has_nested_quantifier(pattern: str) -> bool:
    """Detect a quantified group that itself contains a quantifier -- the
    catastrophic-backtracking shape (e.g. ``(a+)+``). A conservative structural scan,
    not a full regex-of-regexes parse -- a false positive (rejecting a safe pattern)
    is an acceptable cost for a hard DoS boundary; a false negative is not."""
    depth = 0
    group_has_quantifier: list[bool] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "(":
            group_has_quantifier.append(False)
            depth += 1
        elif ch == ")":
            if depth > 0:
                inner_had_quantifier = group_has_quantifier.pop()
                depth -= 1
                j = i + 1
                if j < n and pattern[j] in "+*" and inner_had_quantifier:
                    return True
                if j < n and pattern[j] == "{" and inner_had_quantifier:
                    return True
        elif ch in "+*":
            if group_has_quantifier:
                group_has_quantifier[-1] = True
        i += 1
    return False


def _compile_title_pattern(pattern: str, is_regex: bool) -> "re.Pattern[str]":
    """Compile a title match pattern -- the CLOSE-04 untrusted-input boundary and the
    T-13-01 mitigation. Rejects an empty pattern and a pattern over
    _TITLE_PATTERN_MAX_LEN characters. A plain substring is escaped so an operator
    typing a literal substring can never accidentally supply a regex. An explicit
    regex operator rejects a nested-quantifier construct before compiling."""
    if not pattern:
        raise ValueError("title pattern must not be empty")
    if len(pattern) > _TITLE_PATTERN_MAX_LEN:
        raise ValueError(f"title pattern exceeds the {_TITLE_PATTERN_MAX_LEN}-character limit")
    if is_regex:
        if _has_nested_quantifier(pattern):
            raise ValueError(
                "title regex contains a nested-quantifier construct -- rejected "
                "before compiling to avoid catastrophic backtracking"
            )
        try:
            return re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"invalid title regex: {exc}") from exc
    return re.compile(re.escape(pattern), re.IGNORECASE)


def _match_bounded(pattern: "re.Pattern[str]", text: str, timeout_s: float = _TITLE_MATCH_TIMEOUT_S) -> bool:
    """Run ``pattern.search(text)`` inside a plain daemon thread joined with a hard
    wall-clock bound. On timeout, returns False and logs a warning -- a pathological
    pattern yields a non-match, never a hang. Deliberately a bare daemon thread, not a
    pooled executor: the interpreter's shutdown machinery joins every pool worker
    unconditionally, so a wedged worker in a pool hangs the whole process; only a bare
    daemon thread sidesteps both that and the pool's own blocking shutdown (fix-058).
    """
    result: dict[str, bool] = {}

    def _run() -> None:
        result["matched"] = pattern.search(text) is not None

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    thread.join(timeout_s)
    if thread.is_alive():
        LOG.warning("Title pattern match timed out after %.1fs -- treating as non-match", timeout_s)
        return False
    return result.get("matched", False)


def _leaf_title(incident: dict, operator: str, value: str, ctx: dict) -> bool:
    """Match against the incident's own displayName. No normalization of Unicode
    composed/decomposed forms is applied -- the contract is Python str code-point
    equality plus case folding, so a decomposed-form title deliberately does not
    match a composed-form pattern for the same visible text. Do not add a
    normalization step to "fix" this -- it is the documented contract, not a bug."""
    title = incident.get("displayName")
    if not title:
        return False
    is_regex = operator == "regex"
    pattern = _compile_title_pattern(value, is_regex=is_regex)
    matched = _match_bounded(pattern, title)
    if operator == "not_contains":
        return not matched
    return matched


_LEAF_EVALUATORS["title"] = _leaf_title


def _leaf_scalar_or_in(actual: object, operator: str, value: object) -> bool:
    if actual is None:
        return False
    actual_l = str(actual).lower()
    if operator == "eq":
        return actual_l == str(value).lower()
    if operator == "in":
        values = value if isinstance(value, list) else [value]
        return actual_l in {str(v).lower() for v in values}
    raise ValueError(f"unrecognised operator at evaluation time: {operator!r}")


def _leaf_severity(incident: dict, operator: str, value, ctx: dict) -> bool:
    return _leaf_scalar_or_in(incident.get("severity"), operator, value)


def _leaf_status(incident: dict, operator: str, value, ctx: dict) -> bool:
    return _leaf_scalar_or_in(incident.get("status"), operator, value)


_LEAF_EVALUATORS["severity"] = _leaf_severity
_LEAF_EVALUATORS["status"] = _leaf_status


def _apply_status_floor(incidents: list[dict]) -> list[dict]:
    """The unconditional CLOSE-05 status floor -- applied AFTER evaluate_tree() has
    run on the whole tree, never as a leaf inside it and never conditional on whether
    the tree contains a status leaf. Drops every incident whose status equals
    'resolved' (case-insensitively) and every incident whose status is 'redirected'
    (service-set by incident merge -- carries a redirectIncidentId, never a real
    close target).

    Defined by EXCLUSION of 'resolved', never by an allow-list of the other states --
    the incidentStatus enum is six-member and evolvable, so a live tenant can return a
    state this code has never seen; exclusion stays correct under enum growth, an
    allow-list would silently drop every unrecognised state from the preview.
    """
    kept: list[dict] = []
    for incident in incidents:
        status = str(incident.get("status") or "").lower()
        if status == "resolved":
            continue
        if status == "redirected":
            LOG.info(
                "Dropping redirected incident %s (redirectIncidentId=%s) -- "
                "service-set by incident merge, never a close target",
                incident.get("id", ""), incident.get("redirectIncidentId", ""),
            )
            continue
        kept.append(incident)
    return kept


# ---------------------------------------------------------------------------
# Alert-count, originating-product, analytic-rule leaf predicates (CLOSE-06)
#
# The incident resource carries no alert-count rollup field -- its only relationship
# is ``alerts``, which supports $expand. per-alert product/analytic-rule fields
# (productName/serviceSource/detectorId/alertPolicyId) live on the expanded alert
# resource, not the incident. Correlate through the incident's own alert expansion,
# never through the standalone alerts-list endpoint -- the incident-id property is
# not documented as filterable there. The similarly-named count resource in the beta
# case-management namespace is a different, unrelated resource family.
# ---------------------------------------------------------------------------

def _same_origin(a: str, b: str) -> bool:
    """scheme+hostname equality -- the same notion of 'origin' shared.pagination's
    own (private) same-origin guard uses, reimplemented here (not imported) because
    that guard is internal to shared.pagination and not part of its public surface.
    """
    pa, pb = urlsplit(a), urlsplit(b)
    return (pa.scheme.lower(), (pa.hostname or "").lower()) == (pb.scheme.lower(), (pb.hostname or "").lower())


async def _expand_alerts(client: GraphClient, incident: dict) -> list[dict]:
    """Return the incident's alert list, re-fetching via a single-incident GET when
    the list-level expansion was truncated (an ``alerts@odata.nextLink`` continuation
    key on the incident dict). Caches the resolved list on the incident dict (key
    ``alerts``) so alert_count/product/analytic_rule all share one expansion.

    The nested ``alerts@odata.nextLink`` relation is a DIFFERENT relation than
    ``_list_incidents``'s own top-level ``@odata.nextLink`` -- read via
    ``shared.pagination.next_link(..., relation="alerts")`` for the first hop (off
    the single-incident refetch's own body), then handed to ``paginate_graph`` (which
    follows the standard top-level ``@odata.nextLink`` relation for any further
    pages, since a followed nested link's own response IS a plain top-level
    collection page). ``paginate_graph`` only guards hops AFTER its own (trusted)
    seed URL, so the first nested link's origin is validated explicitly here before
    it is ever followed -- a foreign link (first hop or any later one) raises
    ``PaginationError``.
    """
    alerts = incident.get("alerts") or []
    if next_link(incident, relation="alerts") is None:
        return alerts

    incident_id = incident.get("id", "")
    LOG.warning(
        "Alert expansion truncated for incident %s -- re-fetching via single-incident GET",
        incident_id,
    )
    resp = await client.get(
        f"/security/incidents/{incident_id}",
        params={"$expand": "alerts"},
    )
    resp.raise_for_status()
    body = resp.json()
    alerts = list(body.get("alerts") or [])
    next_url = next_link(body, relation="alerts")
    if next_url:
        if not _same_origin(GRAPH_BASE, next_url):
            raise PaginationError(
                f"alerts nextLink origin differs from {GRAPH_BASE}: {next_url}"
            )
        token = await client._token()
        http_client = client._http()
        async with contextlib.aclosing(
            paginate_graph(http_client, token, next_url)
        ) as gen:
            async for alert in gen:
                alerts.append(alert)

    incident["alerts"] = alerts
    incident.pop("alerts@odata.nextLink", None)  # platform-boundary: allow removing an already-consumed relation key from the output payload, not following a continuation link by hand
    return alerts


def _leaf_alert_count(incident: dict, operator: str, value: int, ctx: dict) -> bool:
    """The exact Python ``int`` length of the incident's alert list -- never a float,
    never a Graph rollup field (none exists). An absent or empty ``alerts`` array is
    count 0, matched normally by the comparison operators, never skipped."""
    count = len(incident.get("alerts") or [])
    if operator == "eq":
        return count == value
    if operator == "gt":
        return count > value
    if operator == "gte":
        return count >= value
    if operator == "lt":
        return count < value
    if operator == "lte":
        return count <= value
    raise ValueError(f"unrecognised alert_count operator at evaluation time: {operator!r}")


_LEAF_EVALUATORS["alert_count"] = _leaf_alert_count


def _leaf_alert_field_any(incident: dict, value, *field_names: str) -> bool:
    """ANY semantics: the incident matches when at least one expanded alert matches
    on any of the given field names, case-insensitively."""
    values = {str(v).lower() for v in (value if isinstance(value, list) else [value])}
    for alert in incident.get("alerts") or []:
        for field_name in field_names:
            actual = alert.get(field_name)
            if actual is not None and str(actual).lower() in values:
                return True
    return False


def _leaf_product(incident: dict, operator: str, value, ctx: dict) -> bool:
    """Graph has no incident-level "originating product" field -- match against each
    expanded alert's productName OR serviceSource, ANY semantics."""
    return _leaf_alert_field_any(incident, value, "productName", "serviceSource")


def _leaf_analytic_rule(incident: dict, operator: str, value, ctx: dict) -> bool:
    """Graph has no field literally named "analytic rule" -- detectorId and
    alertPolicyId are the closest identifiers; match against either, ANY semantics."""
    return _leaf_alert_field_any(incident, value, "detectorId", "alertPolicyId")


_LEAF_EVALUATORS["product"] = _leaf_product
_LEAF_EVALUATORS["analytic_rule"] = _leaf_analytic_rule


# ---------------------------------------------------------------------------
# Progress signal (job polling)
# ---------------------------------------------------------------------------

def _emit_progress(target_id: str, status: str, detail: str) -> None:
    """One flushed JSON line per completed incident.

    ``target_id`` is the composite ``f"{tenant_id}:{incident_id}"`` -- Defender
    incident IDs are per-tenant sequence numbers, so a bare incident ID collides
    across tenants and would merge two distinct targets into one job row.
    """
    report(target_id, status, detail)


# ---------------------------------------------------------------------------
# Graph operations
# ---------------------------------------------------------------------------

async def _list_incidents(
    client: GraphClient,
    tenant_id: str,
    *,
    odata_filter: str | None = None,
    expand: str | None = None,
    row_limit: int = 500,
) -> list[dict]:
    """List incidents for one tenant, paginating ``@odata.nextLink`` until exhausted
    or ``row_limit`` rows are collected.

    ``odata_filter`` is optional -- a filter tree whose server-evaluable push-down
    yields nothing (e.g. an ``or``-rooted tree) fetches unfiltered and relies
    entirely on client-side evaluation of the residual tree.

    Every request carries ``Prefer: include-unknown-enum-members`` -- ``incidentStatus``
    is an evolvable enum and ``awaitingAction`` sits past the ``unknownFutureValue``
    sentinel in wire order, so a GET without this header silently drops
    ``awaitingAction`` incidents from the result set.
    """
    token = await client._token()
    params: dict[str, str] = {"$top": str(min(row_limit, 50))}
    if odata_filter:
        params["$filter"] = odata_filter
    if expand:
        params["$expand"] = expand

    url = f"{GRAPH_BASE}/security/incidents"
    incidents: list[dict] = []
    http_client = client._http()
    async with contextlib.aclosing(
        paginate_graph(
            http_client, token, url,
            params=params, extra_headers={"Prefer": "include-unknown-enum-members"},
        )
    ) as gen:
        async for incident in gen:
            incidents.append(incident)
            if len(incidents) >= row_limit:
                break
    LOG.debug("Listed %d incident(s) for tenant %s", len(incidents), tenant_id)
    return incidents


async def _resolve_tenant_name(client: GraphClient, token: str, tenant_id: str) -> str:
    """Resolve a tenant's live display name via Graph (D-04).

    When ``token`` is a non-empty string and ``client`` is a GraphClient instance,
    reuses that token directly (avoiding a redundant internal token acquisition)
    instead of letting ``client.get()`` acquire its own via ``client._token()``.
    For backwards compatibility with stage_incidents (which has no cached token at
    its call site), passes empty string to fall through to the unchanged client.get()
    branch.

    This is a DELIBERATE departure from Azure PIM's static per-tenant numbered-slot
    name convention -- do not reuse or extend that pattern here, and do not invent a
    new static per-tenant name config var either. Degrades to returning "" (no name;
    the tenant id is never used as a name) -- never raises -- on a 403, a network
    error, or an empty ``value`` array; a missing display name must never fail a
    close run.
    """
    try:
        if token and isinstance(client, GraphClient):
            # T-13-03 refinement: reuse the already-acquired per-tenant token (submit_
            # incidents caches one for _patch_incident reuse) instead of letting
            # client.get() acquire its own via client._token() -- a redundant
            # acquire_token_async call. stage_incidents has no cached token at its
            # call site and passes "" -- falls through to client.get() below, as before.
            resp = await retry_send(
                client._http(), "get", f"{GRAPH_BASE}/organization",
                headers=bearer_headers(token),
            )
        else:
            resp = await client.get("/organization")
        resp.raise_for_status()
        body = resp.json()
        values = body.get("value") or []
        if not values:
            LOG.warning(
                "Empty /organization response for a tenant -- no display name",
            )
            return ""
        return values[0].get("displayName") or ""
    except (HTTPStatusError, RequestError) as exc:
        LOG.warning(
            "Could not resolve a tenant display name: %s -- no display name",
            type(exc).__name__,
        )
        return ""


async def _patch_incident(
    client: GraphClient,
    token: str,
    tenant_id: str,
    incident_id: str,
    payload: dict,
    dry_run: bool,
) -> dict:
    """PATCH a single incident; return a result row dict.

    On ``dry_run``, makes zero HTTP calls and returns a row with ``status`` set to the
    literal ``dry-run``. HTTPStatusError / RequestError / AuthError all
    become an error row rather than an exception -- one incident's failure never
    aborts the sweep of the remaining incidents.

    Goes through ``retry_send`` directly (mirroring ``_list_incidents``) rather than
    the ``GraphClient.patch()`` wrapper -- this is the seam a mocked test client
    patches to exercise retry_send's own 429 backoff loop against a bare
    ``http_client.patch`` mock. ``client`` accepts either a live ``GraphClient``
    (token acquired internally via ``client._token()``, transport via
    ``client._http()``) or a bare httpx-shaped mock/client paired with an
    already-acquired ``token`` -- unit tests exercise the bare-client path directly
    against ``_patch_incident`` without needing a full GraphClient double.
    """
    timestamp = datetime.now(timezone.utc).isoformat()
    target_id = f"{tenant_id}:{incident_id}"

    if dry_run:
        _emit_progress(target_id, "dry-run", "")
        return {
            "tenant_id": tenant_id, "incident_id": incident_id,
            "status": "dry-run", "detail": "", "timestamp_utc": timestamp,
        }

    try:
        if isinstance(client, GraphClient):
            # Reuse an already-acquired per-tenant token when the caller supplies
            # one (stage_incidents/submit_incidents cache one token per tenant,
            # see "one app and token per tenant", T-13-03) -- only fall back to a
            # fresh client._token() call when no token was passed in.
            active_token = token or await client._token()
            http_client = client._http()
        else:
            active_token = token
            http_client = client
        resp = await retry_send(
            http_client, "patch",
            f"{GRAPH_BASE}/security/incidents/{incident_id}",
            headers=bearer_headers(active_token),
            json=payload,
        )
        if resp.status_code in (200, 204):
            _emit_progress(target_id, "ok", "")
            return {
                "tenant_id": tenant_id, "incident_id": incident_id,
                "status": "ok", "detail": "", "timestamp_utc": timestamp,
            }
        detail = f"HTTP {resp.status_code}: {resp.text[:200]}"
        _emit_progress(target_id, "error", detail)
        return {
            "tenant_id": tenant_id, "incident_id": incident_id,
            "status": "error", "detail": detail, "timestamp_utc": timestamp,
        }
    except (HTTPStatusError, RequestError, AuthError) as exc:
        detail = str(exc)
        _emit_progress(target_id, "error", detail)
        return {
            "tenant_id": tenant_id, "incident_id": incident_id,
            "status": "error", "detail": detail, "timestamp_utc": timestamp,
        }


def _load_frozen_targets(path: str | Path) -> list[tuple[str, str]]:
    """Read the frozen STAGE-to-SUBMIT CSV; return order-preserving (tenant_id,
    incident_id) tuples.

    Rows missing either column are rejected with a non-zero exit rather than skipped.
    A CSV with a header but zero data rows is a hard error -- it must never degrade
    into "close everything in the tenant."
    """
    path = Path(path)
    if not path.exists():
        sys.exit(f"[close-incidents] Frozen CSV not found: {path}")

    with path.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames is None:
            sys.exit(f"[close-incidents] CSV has no headers: {path}")

        fieldnames_lower = {fn.lower(): fn for fn in reader.fieldnames}
        tenant_col = fieldnames_lower.get("tenant_id")
        incident_col = fieldnames_lower.get("incident_id")
        if not tenant_col or not incident_col:
            sys.exit(
                f"[close-incidents] CSV missing required column(s) 'tenant_id'/'incident_id'. "
                f"Available: {list(reader.fieldnames)}"
            )

        targets: list[tuple[str, str]] = []
        for row in reader:
            tenant_id = (row.get(tenant_col) or "").strip()
            incident_id = (row.get(incident_col) or "").strip()
            if not tenant_id or not incident_id:
                sys.exit(f"[close-incidents] Row missing tenant_id/incident_id: {row}")
            targets.append((tenant_id, incident_id))

    if not targets:
        sys.exit(
            f"[close-incidents] Frozen CSV has a header but zero data rows -- refusing "
            f"(this must never silently degrade into closing everything in a tenant): {path}"
        )
    return targets


# ---------------------------------------------------------------------------
# Core STAGE / SUBMIT routines (extracted for in-process addon dispatch)
# ---------------------------------------------------------------------------

def _graph_for_tenant(tenant_id: str, client_id: str, client_secret: str, cfg) -> GraphClient:
    """Single, patchable seam for building a per-tenant ``GraphClient`` -- one
    GraphClient per tenant_id, never a single ambient client reused across
    tenants (cross-tenant leakage mitigation, T-13-03). Mirrors how
    ``shared/addons/context.py`` builds a GraphClient: construct bare, then set
    ``._app`` from ``get_confidential_app`` -- GraphClient owns token
    acquisition and HTTP-client lifecycle from there.

    Tests patch this single seam (or the transport ``GraphClient._http`` / its
    underlying ``shared.platform.base.make_client``) to guarantee zero real
    network calls.
    """
    app = get_confidential_app(tenant_id, client_id, client_secret, cfg)
    return GraphClient.from_app(cfg, app)


async def stage_incidents(
    cfg,
    client_id: str,
    client_secret: str,
    tenants: list[str],
    filter_tree: dict,
    payload: dict,
    *,
    row_limit: int,
) -> list[dict]:
    """STAGE path: list and preview matching incidents across every tenant.

    Returns a list of result-row dicts (status='dry-run' per matched incident,
    or status='error' for a tenant whose token/network call failed).  Zero PATCH
    calls are ever made on this path.
    """
    odata_filter, residual_tree = _split_server_filter(filter_tree)
    _log_residual_dimensions(residual_tree)
    residual_fields = _collect_leaf_fields(residual_tree)
    expand = "alerts" if residual_fields & {"alert_count", "product", "analytic_rule"} else None

    # One GraphClient per tenant_id -- never a single ambient client reused across
    # tenants (cross-tenant leakage mitigation, T-13-03).
    clients: dict[str, GraphClient] = {}
    tenant_names: dict[str, str] = {}
    tenant_errors: dict[str, str] = {}
    rows: list[dict] = []

    for tenant_id in tenants:
        if tenant_id in tenant_errors:
            continue
        try:
            if tenant_id not in clients:
                clients[tenant_id] = _graph_for_tenant(tenant_id, client_id, client_secret, cfg)

            async with clients[tenant_id]:
                if tenant_id not in tenant_names:
                    tenant_names[tenant_id] = await _resolve_tenant_name(clients[tenant_id], "", tenant_id)

                incidents = await _list_incidents(
                    clients[tenant_id], tenant_id,
                    odata_filter=odata_filter, expand=expand, row_limit=row_limit,
                )

                if expand:
                    for incident in incidents:
                        await _expand_alerts(clients[tenant_id], incident)

                eval_ctx: dict = {"client": None, "token": None}
                matched = [
                    incident for incident in incidents
                    if evaluate_tree(residual_tree, incident, eval_ctx)
                ]
                matched = _apply_status_floor(matched)

                for incident in matched:
                    row = await _patch_incident(
                        clients[tenant_id], "", tenant_id, incident["id"], payload, dry_run=True,
                    )
                    row["tenant_name"] = tenant_names[tenant_id] or TENANT_NAME_UNSET
                    row["display_name"] = incident.get("displayName", "")
                    row["severity"] = incident.get("severity", "")
                    row["incident_status"] = incident.get("status", "")
                    row["created_datetime"] = incident.get("createdDateTime", "")
                    rows.append(row)
        except (HTTPStatusError, RequestError, AuthError) as exc:
            detail = str(exc)[:200]
            tenant_errors[tenant_id] = detail
            timestamp = datetime.now(timezone.utc).isoformat()
            rows.append({
                "tenant_id": tenant_id, "incident_id": "",
                "tenant_name": tenant_names.get(tenant_id) or TENANT_NAME_UNSET,
                "status": "error", "detail": detail,
                "timestamp_utc": timestamp,
            })
    return rows


async def submit_incidents(
    cfg,
    client_id: str,
    client_secret: str,
    targets: list[tuple[str, str]],
    payload: dict,
) -> list[dict]:
    """SUBMIT path: PATCH exactly the frozen (tenant_id, incident_id) set.

    Tenants are processed in first-appearance order of the targets list, and within
    a tenant in targets-list row order.  Returns a list of result-row dicts
    (status='ok' or status='error' per incident).
    """
    clients: dict[str, GraphClient] = {}
    tenant_names: dict[str, str] = {}
    tokens: dict[str, str] = {}
    rows: list[dict] = []

    # Group by tenant, preserving first-appearance order (dict insertion order) --
    # within each tenant, incidents stay in frozen-CSV row order. This is grouping,
    # not a re-sort: a frozen CSV that interleaves two tenants' rows still PATCHes
    # every incident, tenant-contiguously, rather than round-robining token/app
    # acquisition mid-tenant.
    grouped: dict[str, list[str]] = {}
    for tenant_id, incident_id in targets:
        grouped.setdefault(tenant_id, []).append(incident_id)

    for tenant_id, incident_ids in grouped.items():
        try:
            if tenant_id not in clients:
                clients[tenant_id] = _graph_for_tenant(tenant_id, client_id, client_secret, cfg)

            async with clients[tenant_id]:
                # One token per tenant (T-13-03) -- acquired once here and reused
                # for every incident in this tenant's group, never re-acquired
                # per-incident. Acquired BEFORE _resolve_tenant_name so the name
                # resolution reuses it too, instead of triggering its own second
                # acquisition inside client.get().
                if tenant_id not in tokens:
                    tokens[tenant_id] = await clients[tenant_id]._token()
                if tenant_id not in tenant_names:
                    tenant_names[tenant_id] = await _resolve_tenant_name(
                        clients[tenant_id], tokens[tenant_id], tenant_id,
                    )

                for incident_id in incident_ids:
                    row = await _patch_incident(
                        clients[tenant_id], tokens[tenant_id], tenant_id, incident_id, payload, dry_run=False,
                    )
                    row["tenant_name"] = tenant_names[tenant_id] or TENANT_NAME_UNSET
                    rows.append(row)
        except (HTTPStatusError, RequestError, AuthError) as exc:
            # Token/app setup failed before any incident in this tenant was
            # attempted -- every incident_id queued for this tenant gets its
            # own isolated error row; other tenants are unaffected.
            detail = str(exc)[:200]
            timestamp = datetime.now(timezone.utc).isoformat()
            for incident_id in incident_ids:
                rows.append({
                    "tenant_id": tenant_id, "incident_id": incident_id,
                    "tenant_name": tenant_names.get(tenant_id) or TENANT_NAME_UNSET,
                    "status": "error", "detail": detail,
                    "timestamp_utc": timestamp,
                })
    return rows


# ---------------------------------------------------------------------------
# run(ctx, ...) -- shared core for main() (CLI, via shared.addons.cli.execute())
# and close_incidents_addon.py's thin delegator.
# ---------------------------------------------------------------------------

async def run(
    ctx,
    *,
    dry_run: bool = False,
    targets: list[tuple[str, str]] | None = None,
    tenant_ids: str = "",
    filter: str = "",  # noqa: A002
    classification: str = "",
    determination: str = "",
    resolving_comment: str = "",
    row_limit: int = 500,
):
    """Bulk-close Defender XDR incidents per tenant.

    STAGE (dry_run=True): validates the filter tree (duplicated here --
    main()'s own --filter-json/validate_tree pre-check already guards the CLI
    path with its exact sys.exit text BEFORE execute() is ever reached, so this
    internal check can never actually fail for a CLI caller; it is what the
    addon dispatch path -- which never goes through main() -- relies on,
    raising AddonInputError exactly as it always has), resolves tenant IDs from
    tenant_ids / AZURE_TENANT_IDS / DEFENDER_TENANT_ID, and resolves credentials
    via resolve_app_credentials(["DEFENDER_RO", "DEFENDER_RW"]) -- deliberately
    NOT ctx.creds("DEFENDER", write=False): this script's STAGE credential
    mechanism predates the ctx-based convention and is pinned by
    test_stage_never_calls_unlock_rw's exact mod.resolve_app_credentials
    call-identity assertion (do not change this
    without re-confirming that test). Never reaches ctx.ensure_rw(). Zero PATCH
    calls are made.

    SUBMIT (dry_run=False): PATCHes exactly the frozen (tenant_id, incident_id)
    pairs in `targets` -- never re-derived from the filter tree. Calls
    ctx.ensure_rw() (a no-op when ctx.unlock is None, e.g. the FORGE server
    already unlocked RW before SUBMIT dispatch) and then resolves RW
    credentials via ctx.creds("DEFENDER", write=True).

    Returns rows with target_id = f"{tenant_id}:{incident_id}" added (matching
    the addon's existing per-target progress shape).
    """
    payload = _close_payload(classification, determination, resolving_comment)
    if dry_run:
        try:
            tree = json.loads(filter or "{}")
            validate_tree(tree)
        except (json.JSONDecodeError, ValueError) as exc:
            raise AddonInputError(f"invalid filter tree: {exc}") from None
        tenants = _resolve_tenant_ids(SimpleNamespace(tenant_ids=tenant_ids))
        client_id, client_secret = resolve_app_credentials(["DEFENDER_RO", "DEFENDER_RW"])
        rows = await stage_incidents(
            ctx.cfg, client_id, client_secret, tenants, tree, payload, row_limit=row_limit,
        )
    else:
        await ctx.ensure_rw()
        client_id, client_secret = ctx.creds("DEFENDER", write=True)
        rows = await submit_incidents(ctx.cfg, client_id, client_secret, targets or [], payload)
    return [{**r, "target_id": f"{r.get('tenant_id', '')}:{r.get('incident_id', '')}"} for r in rows]


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Bulk-close Microsoft Defender XDR incidents, per tenant, via Graph.",
    )
    p.add_argument(
        "--tenant-ids",
        help="Comma/semicolon-separated tenant GUIDs to sweep (STAGE target discovery)",
    )
    p.add_argument(
        "--filter-json", metavar="JSON",
        help=(
            "Boolean AND/OR/NOT filter tree over age/title/severity/status/"
            "alert_count/product/analytic_rule (STAGE target discovery). "
            "Required with --dry-run."
        ),
    )
    p.add_argument(
        "--incident-ids-csv", metavar="PATH",
        help="Frozen CSV of tenant_id,incident_id rows to close (SUBMIT)",
    )
    p.add_argument(
        "--classification", required=True,
        choices=sorted(_CLASSIFICATION_DETERMINATIONS.keys()),
        help="Defender classification to apply on close",
    )
    _all_determinations = sorted({d for ds in _CLASSIFICATION_DETERMINATIONS.values() for d in ds})
    p.add_argument(
        "--determination", required=True,
        choices=_all_determinations,
        help="Defender determination to apply on close (must be valid for --classification)",
    )
    p.add_argument("--resolving-comment", default="", help="Optional operator-supplied close comment")
    p.add_argument("--output-csv", metavar="PATH")
    p.add_argument("--row-limit", type=int, default=500)
    p.add_argument("--dry-run", action="store_true", help="STAGE: preview matches, zero PATCH calls")
    p.add_argument("--execute", action="store_true", help="SUBMIT: PATCH the frozen incident set")
    p.add_argument("--yes", action="store_true", help="Required with --execute to confirm a live PATCH")
    args = p.parse_args()

    if args.execute and not args.yes:
        p.error("--execute requires --yes")
    if not args.dry_run and not args.execute:
        p.error("Specify --dry-run (STAGE) or --execute --yes (SUBMIT)")
    if args.dry_run and not args.filter_json:
        p.error("--dry-run requires --filter-json")

    valid_determinations = _CLASSIFICATION_DETERMINATIONS.get(args.classification, ())
    if args.determination not in valid_determinations:
        p.error(
            f"--determination {args.determination!r} is not valid for "
            f"--classification {args.classification!r}. Valid: {', '.join(valid_determinations)}"
        )

    return args


def _finish_cli(output_csv: str | None):
    """The CLI's tail: write the results CSV, announce the path, and exit 1 when
    any row errored -- exactly main()'s pre-execute() tail, just reached via
    execute()'s finish= hook instead of inline."""
    def finish(rows: list[dict]) -> int:
        out_path = write_results_csv(
            rows, _STEM,
            output_path=Path(output_csv) if output_csv else None,
        )
        print(f"Results written to {out_path}")
        errors = sum(1 for r in rows if r["status"] == "error")
        if errors:
            print(f"{errors}/{len(rows)} incident(s) failed — check the CSV for details.", file=sys.stderr)
        return 1 if errors else 0
    return finish


async def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)-7s  %(message)s")
    args = _parse_args()

    await ensure_secrets_loaded()
    cfg = load_config()

    on_missing = None

    if args.dry_run:
        # STAGE: filter-tree validation stays here, BEFORE execute()/run() is ever
        # reached, so its exact sys.exit text is unaffected by the run()/execute()
        # dispatch below (run() does its own internal, duplicate validation too --
        # see run()'s docstring -- but that copy can only ever fire for the addon
        # dispatch path, which never reaches this validation at all).
        try:
            filter_tree = json.loads(args.filter_json)
        except json.JSONDecodeError as exc:
            sys.exit(f"[close-incidents] Invalid --filter-json: {exc}")
        try:
            validate_tree(filter_tree)
        except ValueError as exc:
            sys.exit(f"[close-incidents] Invalid filter tree: {exc}")

        params = dict(
            dry_run=True,
            tenant_ids=args.tenant_ids or "",
            filter=args.filter_json,
            classification=args.classification,
            determination=args.determination,
            resolving_comment=args.resolving_comment,
            row_limit=args.row_limit,
        )
    else:
        # SUBMIT: read the frozen CSV (never re-derive targets from the filter tree --
        # SUBMIT must operate on exactly the set STAGE previewed, no re-query). Tenants
        # are processed in first-appearance order of the frozen CSV, and within a
        # tenant in frozen-CSV row order -- the results CSV preserves that order. This
        # all happens BEFORE execute()/ctx.ensure_rw() -- a malformed/empty frozen CSV
        # must never trigger an RW unlock.
        if not args.incident_ids_csv:
            sys.exit("[close-incidents] --incident-ids-csv is required for --execute")
        targets = _load_frozen_targets(args.incident_ids_csv)

        params = dict(
            dry_run=False,
            targets=targets,
            classification=args.classification,
            determination=args.determination,
            resolving_comment=args.resolving_comment,
        )
        # Replays today's exact getenv_required SystemExit text for a missing RW
        # pair (ctx.creds(write=True)'s own MissingCredentialsError message differs)
        # -- mirrors execute()'s own default RO replay (_replay_missing), see
        # shared/addons/cli.py.
        on_missing = lambda exc: require_pair("DEFENDER_RW")  # noqa: E731

    return await execute(
        run,
        tier="rw",
        unlock=unlock_rw,
        unlock_at="lazy",
        env=None,
        params=params,
        platforms=(),
        cfg=cfg,
        on_missing=on_missing,
        finish=_finish_cli(args.output_csv),
    )


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped.")
        raise SystemExit(0)
