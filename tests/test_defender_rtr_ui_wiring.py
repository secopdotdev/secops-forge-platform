"""Source-level drift guard for docs/app-prototype.html's Defender live response
fleet-execution frontend wiring.

This module is a STATIC source-inspection test suite -- it greps/regex-matches the
frontend's JavaScript source text, it does NOT execute it (no headless browser, no
DOM, no real SSE stream), following the exact pattern tests/test_rw_group_ui_wiring.py
established. It exists to catch a future edit silently regressing the generalized
tenant picker, the richer job rows, the D-11/D-15 SUBMIT-modal surfaces, or the D-26
per-run overrides. Passing this suite is NOT shippable proof that any of this actually
works end-to-end in a real browser ("`pytest` passing is NOT
shippable proof for FORGE UI changes"); the only valid verification is the full
package -> sign -> uninstall -> reinstall -> launch-as-Windows-app -> live-Playwright-
browser cycle documented in docs/live-validation-process.md (that document is
not part of this repository).
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP_HTML_PATH = ROOT / "docs" / "app-prototype.html"


@pytest.fixture(scope="module")
def app_html() -> str:
    return APP_HTML_PATH.read_text(encoding="utf-8")


def _extract_function_body(src: str, fn_name: str) -> str:
    """Return the full source text of a top-level `function <fn_name>(...){...}` or
    `async function <fn_name>(...){...}` declaration, matched by balanced braces
    starting at its opening `{`. Raises AssertionError if the function isn't found
    or its braces never balance (both are drift signals worth failing loudly on,
    not silently returning an empty string for)."""
    m = re.search(
        r"(?:async\s+)?function\s+" + re.escape(fn_name) + r"\s*\([^)]*\)\s*\{",
        src,
    )
    assert m, f"{fn_name}() not found in {APP_HTML_PATH}"
    start = m.end() - 1  # index of the opening '{'
    depth = 0
    for i in range(start, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[m.start(): i + 1]
    raise AssertionError(f"{fn_name}() braces never balance in {APP_HTML_PATH}")


def _count_function_definitions(src: str, fn_name: str) -> int:
    return len(re.findall(
        r"(?:async\s+)?function\s+" + re.escape(fn_name) + r"\s*\(",
        src,
    ))


def _strip_js_line_comments(body: str) -> str:
    """Strip `//`-style line comments from a function body's text -- used only where
    a regex must not be fooled by a comment mentioning the pattern it's checking for
    (e.g. this file's own explanatory comments about the old .children[N] indexing)."""
    return re.sub(r"//[^\n]*", "", body)


# ── Generalized tenant picker, all four sites ─────────────────────

def test_act_field_tenant_branch_uses_capability_flag_not_action_id(app_html):
    body = _extract_function_body(app_html, "actField")
    assert "_actHasTenantPicker" in body
    # The tenant_ids branch line itself must carry no action-id string literal
    # comparison.
    m = re.search(r"if\s*\(p\.name===?'tenant_ids'[^\n]*\)\s*return actTenantPicker", body)
    assert m, "actField()'s tenant_ids branch not found in expected shape"
    assert "close-incidents" not in m.group(0)


def test_act_load_tenants_builds_url_from_action_id_template(app_html):
    body = _extract_function_body(app_html, "actLoadTenants")
    assert "actId" in body
    assert "/tenants" in body
    # No action id baked into the URL literal.
    assert "/api/actions/close-incidents/tenants" not in body


def test_act_has_tenant_picker_defined_once_and_reads_flag(app_html):
    assert _count_function_definitions(app_html, "_actHasTenantPicker") == 1
    body = _extract_function_body(app_html, "_actHasTenantPicker")
    assert "tenant_picker" in body


def test_stage_guard_and_collect_params_use_capability_flag(app_html):
    stage_body = _extract_function_body(app_html, "stageAction")
    assert "_actHasTenantPicker" in stage_body
    collect_body = _extract_function_body(app_html, "collectActParams")
    assert "_actHasTenantPicker" in collect_body


def test_collect_params_filter_tree_branch_still_close_incidents_scoped(app_html):
    # The filter-tree branch is genuinely close-incidents-specific and must NOT be
    # swept into the tenant-picker generalization.
    body = _extract_function_body(app_html, "collectActParams")
    assert "filterTreeCollect" in body
    assert "close-incidents" in body


def test_old_tenant_loader_name_fully_removed(app_html):
    # Scoped to the call/definition grammar (not the bare identifier) so an
    # explanatory source comment mentioning the rename can't self-invalidate this gate.
    m = re.search(r"(?:function\s+|[^A-Za-z_$.])loadCloseIncidentTenants\s*\(", app_html)
    assert m is None, f"stale loadCloseIncidentTenants() call/definition found: {m}"


# ── Richer job rows + transcript expand ───────────────────────────

def test_job_render_initial_builds_header_from_column_list(app_html):
    body = _extract_function_body(app_html, "_jobRenderInitial")
    # No fixed literal <th> sequence anywhere in the body.
    assert not re.search(r"<th>Target</th>\s*<th>Status</th>\s*<th>Detail</th>", body)
    for label in ("Tenant", "Device", "Exit", "Output"):
        assert label in body, f"{label!r} column label missing from _jobRenderInitial's column list"
    assert re.search(r"\.map\(\s*(?:function\s*\(|\w+\s*=>)", body), (
        "expected the header to be built by mapping over a column list"
    )


def test_job_render_snapshot_indexes_cells_via_variable(app_html):
    body = _extract_function_body(app_html, "_jobRenderSnapshot")
    stripped = _strip_js_line_comments(body)
    assert not re.search(r"\.children\[\s*[0-9]+\s*\]", stripped), (
        "_jobRenderSnapshot must not index row cells by a numeric literal"
    )
    assert re.search(r"\.children\[\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\]", stripped), (
        "_jobRenderSnapshot must index at least one cell via an identifier subscript"
    )


def test_job_row_expand_and_fetch_transcript_defined_once_each(app_html):
    assert _count_function_definitions(app_html, "_jobRowExpand") == 1
    assert _count_function_definitions(app_html, "_jobFetchTranscript") == 1
    body = _extract_function_body(app_html, "_jobFetchTranscript")
    assert "/jobs/" in body
    assert "/transcript" in body


def test_job_row_html_routes_every_interpolation_through_esc(app_html):
    body = _extract_function_body(app_html, "_jobRowHtml")
    # Every `target.<field>` / `target[...]`-derived interpolation must pass through esc().
    assert "esc(target.status)" in body
    assert "esc(target.target_id)" in body
    assert "esc(target.detail" in body
    assert re.search(r"esc\(raw", body), "generic column value interpolation must route through esc("


# ── Degraded banner, soft-cap warning, per-run overrides ─

def test_degraded_banner_and_soft_cap_warning_defined_once_and_read_their_columns(app_html):
    assert _count_function_definitions(app_html, "actDegradedBanner") == 1
    assert _count_function_definitions(app_html, "actSoftCapWarning") == 1
    degraded_body = _extract_function_body(app_html, "actDegradedBanner")
    assert "degraded_tenants" in degraded_body
    softcap_body = _extract_function_body(app_html, "actSoftCapWarning")
    assert "soft_cap_exceeded" in softcap_body


def test_soft_cap_warning_uses_resolved_target_count_not_row_count(app_html):
    body = _extract_function_body(app_html, "actSoftCapWarning")
    assert "resolved_target_count" in body
    assert "row_count" not in body


def test_submit_confirmed_calls_both_banner_functions(app_html):
    body = _extract_function_body(app_html, "submitConfirmed")
    assert "actDegradedBanner" in body
    assert "actSoftCapWarning" in body


def test_stage_modal_region_calls_neither_banner_function(app_html):
    stage_body = _extract_function_body(app_html, "stageAction")
    assert "actDegradedBanner" not in stage_body
    assert "actSoftCapWarning" not in stage_body


def test_exactly_two_admin_ack_modal_constructions_exist(app_html):
    # D-11: no third acknowledgment was added -- the admin-tier modal chrome
    # ("ADMIN TIER — Arbitrary Code Execution") is constructed exactly twice
    # (STAGE-time in stageAction(), SUBMIT-time in submitConfirmed()).
    count = app_html.count("ADMIN TIER — Arbitrary Code Execution")
    assert count == 2, f"expected exactly 2 admin-tier modal constructions, found {count}"


def test_act_run_overrides_defined_once_and_names_every_dotenv_key(app_html):
    assert _count_function_definitions(app_html, "actRunOverrides") == 1
    body = _extract_function_body(app_html, "actRunOverrides")
    for key in (
        "DEFENDER_RTR_MATCH_MODE",
        "DEFENDER_RTR_DELETE_LIBRARY_FILE",
        "DEFENDER_RTR_DEVICE_TIMEOUT_S",
        "DEFENDER_RTR_BUSY_RETRY_ATTEMPTS",
        "DEFENDER_RTR_BUSY_RETRY_DELAY_S",
        "DEFENDER_RTR_SOFT_CAP",
    ):
        assert key in body, f"{key} not named in actRunOverrides()"


def test_banner_and_warning_interpolations_pass_through_esc(app_html):
    for fn_name in ("actDegradedBanner", "actSoftCapWarning"):
        body = _extract_function_body(app_html, fn_name)
        assert "esc(" in body, f"{fn_name}() must escape every interpolated value"


def test_module_docstring_names_live_validation_as_real_proof():
    # A cheap, load-bearing self-check: this file's own module docstring must point
    # at the real proof path so a future reader doesn't mistake a green pytest run
    # for shippable FORGE UI verification.
    docstring = __doc__ or ""
    assert "docs/live-validation-process.md" in docstring
